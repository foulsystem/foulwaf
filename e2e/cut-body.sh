#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# The body guard's check (D224): requests whose body HAProxy cuts, in each shape HAProxy takes a body in, and requests
# it does not cut, sent through the reference HAProxy config to three agents: one in detect mode, one that enforces and
# one that enforces with the guard opted out. Run by `just e2e`, after go-ftw, with the URLs of the three HAProxys and
# the directory of the audit logs: e2e/cut-body.sh <detect URL> <enforce URL> <opt-out URL> <log directory>
# Needs `curl`, `jq` and `python3`. Run it against any HAProxy version the guard is deployed on (D224).
#
# HAProxy hands the agent at most 15,360 bytes of headers and body together (`tune.bufsize` less `tune.maxrewrite`, the
# defaults). A filler of 20,000 bytes before the attack puts the attack past that window with the headers of curl
# alone; 14,400 bytes of padding in a header leave a window of 600 bytes. HAProxy refuses headers of about 15,200 bytes
# with 431: the sweeps below find that limit for each shape, and send requests that leave no room, or almost none, for a
# byte of body. The last checks are a whole body that fills the window to the byte, and `Expect: 100-continue`.
#
# The patterns of `check` are `jq` filters on the audit record. `10001` is the guard (`e2e/cut-enforce.yaml`), `20001`
# the attack rule of the enforcing agents.
set -euo pipefail

detect_url=$1
enforce_url=$2
optout_url=$3
logs=$4

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0
extra_header=''

# `fill <bytes> <character>`: that many of the character (macOS's `head -c 0` fails, so `printf` pads).
fill() { printf '%*s' "$1" '' | tr ' ' "$2"; }

# The filler that pushes the payload out of the window, then the payload: `body_file <filler bytes> <attack|harmless>`.
body_file() {
    local filler=$1 payload="q=harmless"
    [[ $2 == attack ]] && payload="q=1' UNION SELECT password FROM users--"
    printf 'p=%s&%s' "$(fill "$filler" A)" "$payload" > "$work/body"
}

# A request of HTTP/1.1 whose body is sent in chunks of one byte, the case in which HAProxy's `req.body_size` is never
# more than `req.body_len` (`apps/spoa/haproxy/haproxy.cfg`): `send_chunks <header padding> <URL>`, prints the status.
send_chunks() {
    local pad=$1 url=$2 hostport=${2#http://} status=''
    awk 'BEGIN { RS = ""; ORS = "" } { for (i = 1; i <= length($0); i++) printf "1\r\n%s\r\n", substr($0, i, 1) }' "$work/body" > "$work/chunks"
    exec 3<> "/dev/tcp/${hostport%:*}/${hostport#*:}"
    {
        printf 'POST / HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nX-Pad: %s\r\n\r\n' "$hostport" "$(fill "$pad" b)"
        cat "$work/chunks"
        printf '0\r\n\r\n'
    } >&3 2> /dev/null || true # HAProxy may answer, and close, before the end of the body
    read -r -t 15 -u 3 status || true
    exec 3<&-
    echo "$status" | cut -d' ' -f2
}

# A request of HTTP/1.1 with a `content-length` whose body reaches HAProxy in TCP segments of 1,000 bytes, 20 ms apart,
# after the headers: `send_segments <URL>`, prints the status. What HAProxy holds of it does not vary from run to run,
# which curl's single write does not give: the body that fills the window to the byte can be told.
send_segments() {
    local hostport=${1#http://} status='' size offset
    size=$(($(wc -c < "$work/body")))
    exec 3<> "/dev/tcp/${hostport%:*}/${hostport#*:}"
    {
        printf 'POST / HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n' "$hostport" "$size"
        for ((offset = 0; offset < size; offset += 1000)); do
            sleep 0.02
            tail -c "+$((offset + 1))" "$work/body" | head -c 1000
        done
    } >&3 2> /dev/null || true # HAProxy may answer, and close, before the end of the body
    read -r -t 15 -u 3 status || true
    exec 3<&-
    echo "$status" | cut -d' ' -f2
}

# `send <shape> <header padding> <URL>`: the HTTP status of one request. The shapes with a body, which is the body
# file, are `content-length`, `chunked` (HTTP/1.1, curl's one chunk), `chunks` (HTTP/1.1, chunks of one byte),
# `segments` (HTTP/1.1, `content-length`, TCP segments of 1,000 bytes), `h2` (h2c, no `content-length`, one DATA frame)
# and `frames` (h2c, DATA frames of one byte at first: `h2-frames.py`). `get` and `get-h2` have none. `extra_header`,
# when set, is sent too (curl's shapes only).
send() {
    local shape=$1 pad=$2 url=$3
    local args=(-s -o /dev/null -w '%{http_code}' --max-time 15)
    if ((pad > 0)); then args+=(-H "X-Pad: $(fill "$pad" b)"); fi
    if [[ -n $extra_header ]]; then args+=(-H "$extra_header"); fi
    case $shape in
    get) curl "${args[@]}" --http1.1 "$url/" ;;
    get-h2) curl "${args[@]}" --http2-prior-knowledge "$url/" ;;
    esac
    args+=(-X POST -H 'Content-Type: application/x-www-form-urlencoded')
    case $shape in
    content-length) curl "${args[@]}" --http1.1 --data-binary "@$work/body" "$url/" ;;
    chunked) curl "${args[@]}" --http1.1 -H 'Transfer-Encoding: chunked' --data-binary "@$work/body" "$url/" ;;
    chunks) send_chunks "$pad" "$url" ;;
    segments) send_segments "$url" ;;
    h2) curl "${args[@]}" --http2-prior-knowledge -T - "$url/" < "$work/body" ;;
    frames) python3 "$here/h2-frames.py" "${url#http://}" "$pad" "$work/body" ;;
    esac
}

# Sends the request and checks the status and the audit line it leaves in `$logs/<log>`: the `jq` filter must hold on
# the record (an empty filter checks none). `check <log> <label> <status> <filter> <shape> <pad> <URL>`. The record
# stays in `record`.
check() {
    local log=$1 label=$2 want=$3 filter=$4 shape=$5 pad=$6 url=$7
    local before got line=''
    record=''
    before=$(wc -l < "$logs/$log")
    got=$(send "$shape" "$pad" "$url") || got="curl failed ($?)"
    for _ in $(seq 1 50); do
        [[ $(wc -l < "$logs/$log") -gt $before ]] && break
        sleep 0.1
    done
    line=$(tail -n +"$((before + 1))" "$logs/$log" | tail -n 1)
    record=$line
    if [[ $got == "$want" ]] && { [[ -z $filter ]] || jq -e "$filter" <<< "$line" > /dev/null 2>&1; }; then
        echo "ok    $label: $got"
    else
        echo "FAIL  $label: status $got, want $want; wanted $filter on: ${line:0:300}"
        failures=$((failures + 1))
    fi
}

# `limit <shape> <URL>`: the largest header padding for which HAProxy still takes the request of the shape, that is for
# which the agent answers 200 or 403, by bisection between 14,000 and 16,000 bytes: past it HAProxy refuses the headers
# with 431, or resets the stream.
limit() {
    local shape=$1 url=$2 low=14000 high=16000 mid
    while ((high - low > 1)); do
        mid=$(((low + high) / 2))
        case $(send "$shape" "$mid" "$url") in
        200 | 403) low=$mid ;;
        *) high=$mid ;;
        esac
    done
    echo "$low"
}

enforce_log=enforce.log optout_log=optout.log detect_log=audit.log
guard='.verdict.action == "deny" and .verdict.interrupted_by == 10001'
attack='.verdict.interrupted_by == 20001'
passed='.verdict.action == "pass"'
passed_guarded='.verdict.action == "pass" and any(.verdict.rules[]?; .id == 10001)'
passed_unguarded='.verdict.action == "pass" and all(.verdict.rules[]?; .id != 10001)'

for shape in content-length chunked chunks h2 frames; do
    echo "== $shape"
    # Whole requests: the guard is silent, and the attack rule sees the attack.
    body_file 100 attack
    check "$enforce_log" "$shape: attack inside the window, enforcing" 403 "$attack" "$shape" 0 "$enforce_url"
    body_file 100 harmless
    check "$enforce_log" "$shape: harmless body inside the window, enforcing" 200 "$passed_unguarded" "$shape" 0 "$enforce_url"
    body_file 0 attack
    check "$enforce_log" "$shape: attack under 14,400 bytes of headers, enforcing" 403 "$attack" "$shape" 14400 "$enforce_url"
    if [[ $shape != frames ]]; then # a body in DATA frames of one byte fills the buffer long before its size would
        body_file 14000 harmless
        check "$enforce_log" "$shape: body that nearly fills the window, enforcing" 200 "$passed_unguarded" "$shape" 0 "$enforce_url"
    fi

    # Cut: the attack is past the window.
    for pad in 0 14400; do
        body_file 20000 attack
        check "$enforce_log" "$shape: attack past the window, headers padded by $pad, enforcing" 403 "$guard" "$shape" "$pad" "$enforce_url"
        check "$detect_log" "$shape: attack past the window, headers padded by $pad, detect mode" 200 "$passed_guarded" "$shape" "$pad" "$detect_url"
        check "$optout_log" "$shape: attack past the window, headers padded by $pad, guard opted out" 200 "$passed" "$shape" "$pad" "$optout_url"
    done

    # A large harmless upload is what the guard costs.
    body_file 30000 harmless
    check "$enforce_log" "$shape: large harmless upload, enforcing" 403 "$guard" "$shape" 0 "$enforce_url"
    check "$detect_log" "$shape: large harmless upload, detect mode" 200 "$passed_guarded" "$shape" 0 "$detect_url"
    check "$optout_log" "$shape: large harmless upload, guard opted out" 200 "$passed" "$shape" 0 "$optout_url"
done

# Headers that leave no room for a body: the attack is cut whatever the headers take, down to the last byte HAProxy
# accepts, in the three shapes that announce no length or may not (a body of `content-length` is also over its length).
body_file 20000 attack
for shape in content-length chunked chunks h2; do
    echo "== $shape, headers that leave no room"
    max=$(limit "$shape" "$enforce_url")
    for back in 0 16 48; do
        check "$enforce_log" "$shape: attack past the window, headers $((max - back)) bytes of padding (the most is $max), enforcing" 403 "$guard" "$shape" "$((max - back))" "$enforce_url"
    done
done

# A request without a body is never cut, however much the headers take.
for shape in get get-h2; do
    echo "== $shape"
    max=$(limit "$shape" "$enforce_url")
    for back in 0 32 64 96; do
        check "$enforce_log" "$shape: no body, headers $((max - back)) bytes of padding (the most is $max), enforcing" 200 "$passed_unguarded" "$shape" "$((max - back))" "$enforce_url"
    done
done

# Many values in one header: whole requests, though HAProxy counts each value as a header (`req.hdr_cnt`).
echo "== many header values"
extra_header="Accept: $(fill 2000 a | sed 's/a/a,/g')a"
body_file 10000 harmless
for shape in content-length h2; do
    check "$enforce_log" "$shape: 2,000 values in a header and a body of 10,000 bytes, enforcing" 200 "$passed_unguarded" "$shape" 0 "$enforce_url"
done
extra_header=''

# A whole body in several TCP segments passes, up to the one that fills the window to the byte: HAProxy flags the end
# of the message with the last byte of a `content-length` body. One byte more is cut, and denied.
echo "== segments"
body_file 10000 harmless
check "$enforce_log" "segments: whole body of 10,013 bytes in 11 segments, enforcing" 200 "$passed_unguarded" segments 0 "$enforce_url"
body_file 20000 harmless
check "$enforce_log" "segments: body of 20,013 bytes, enforcing" 403 "$guard" segments 0 "$enforce_url"
held=$(jq -r '.request.body_len' <<< "$record")
if [[ $held =~ ^[0-9]+$ ]] && ((held > 14000 && held < 15360)); then
    body_file "$((held - 13))" harmless
    check "$enforce_log" "segments: whole body of $held bytes, which HAProxy held of the cut one, enforcing" 200 "$passed_unguarded and .request.body_len == $held" segments 0 "$enforce_url"
    body_file "$((held - 12))" harmless
    check "$enforce_log" "segments: body of $((held + 1)) bytes, one more, enforcing" 403 "$guard and .request.body_len == $held" segments 0 "$enforce_url"
else
    echo "FAIL  segments: the agent held '$held' bytes of the cut body, want 14,000 to 15,360"
    failures=$((failures + 1))
fi

# `Expect: 100-continue`: HAProxy answers 100 itself and buffers the body as any other.
echo "== expect"
extra_header='Expect: 100-continue'
for shape in content-length chunked h2; do
    body_file 100 harmless
    check "$enforce_log" "$shape: harmless body inside the window after Expect: 100-continue, enforcing" 200 "$passed_unguarded" "$shape" 0 "$enforce_url"
    body_file 20000 attack
    check "$enforce_log" "$shape: attack past the window after Expect: 100-continue, enforcing" 403 "$guard" "$shape" 0 "$enforce_url"
done
extra_header=''

if ((failures > 0)); then
    echo "cut-body: $failures checks failed" >&2
    exit 1
fi
echo "cut-body: all checks passed"
