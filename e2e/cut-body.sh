#!/usr/bin/env bash
# The body guard's check (D224): requests whose body HAProxy cuts, in each shape HAProxy takes a body in, sent through
# the reference HAProxy config to three agents: one in detect mode, one that enforces and one that enforces with the
# guard opted out. Run by `just e2e`, after go-ftw, with the URLs of the three HAProxys and the directory of the audit
# logs: e2e/cut-body.sh <detect URL> <enforce URL> <opt-out URL> <log directory>
#
# HAProxy hands the agent at most 15,360 bytes of headers and body together (`tune.bufsize` less `tune.maxrewrite`,
# `apps/spoa/haproxy/haproxy.cfg`). A filler of 20,000 bytes before the attack puts the attack past that window with
# the headers of curl alone; 14,400 bytes of padding in a header leave a window of 600 bytes.
#
# `10001` is the guard (`e2e/cut-enforce.yaml`), `20001` the attack rule of the enforcing agents, `942100` CRS's
# libinjection rule of the agent in detect mode.
set -euo pipefail

detect_url=$1
enforce_url=$2
optout_url=$3
logs=$4

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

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

# `send <shape> <header padding> <URL>`: the HTTP status of one request carrying the body file. The shapes are
# `content-length`, `chunked` (HTTP/1.1, curl's one chunk), `chunks` (HTTP/1.1, chunks of one byte) and `h2` (h2c, no
# `content-length`, the body streamed from stdin).
send() {
    local shape=$1 pad=$2 url=$3
    local args=(-s -o /dev/null -w '%{http_code}' --max-time 15 -X POST -H 'Content-Type: application/x-www-form-urlencoded')
    if ((pad > 0)); then args+=(-H "X-Pad: $(fill "$pad" b)"); fi
    case $shape in
    content-length) curl "${args[@]}" --http1.1 --data-binary "@$work/body" "$url/" ;;
    chunked) curl "${args[@]}" --http1.1 -H 'Transfer-Encoding: chunked' --data-binary "@$work/body" "$url/" ;;
    chunks) send_chunks "$pad" "$url" ;;
    h2) curl "${args[@]}" --http2-prior-knowledge -T - "$url/" < "$work/body" ;;
    esac
}

# Sends the request and checks the status and the audit line it leaves in `$logs/<log>`: `<pattern>` must be in the
# line (an empty pattern checks none). `check <log> <label> <status> <pattern> <shape> <pad> <URL>`.
check() {
    local log=$1 label=$2 want=$3 pattern=$4 shape=$5 pad=$6 url=$7
    local before got line=''
    before=$(wc -l < "$logs/$log")
    got=$(send "$shape" "$pad" "$url") || got="curl failed ($?)"
    for _ in $(seq 1 50); do
        [[ $(wc -l < "$logs/$log") -gt $before ]] && break
        sleep 0.1
    done
    line=$(tail -n +"$((before + 1))" "$logs/$log" | tail -n 1)
    if [[ $got == "$want" && ( -z $pattern || $line =~ $pattern ) ]]; then
        echo "ok    $label: $got"
    else
        echo "FAIL  $label: status $got, want $want; wanted $pattern in: ${line:0:300}"
        failures=$((failures + 1))
    fi
}

enforce_log=enforce.log optout_log=optout.log detect_log=audit.log
guard='"interrupted_by":10001'
attack='"interrupted_by":20001'
passed_guarded='"action":"pass".*"id":10001'

for shape in content-length chunked chunks h2; do
    echo "== $shape"
    # Whole requests: the guard is silent, and the attack rule sees the attack.
    body_file 100 attack
    check "$enforce_log" "$shape: attack inside the window, enforcing" 403 "$attack" "$shape" 0 "$enforce_url"
    body_file 100 harmless
    check "$enforce_log" "$shape: harmless body inside the window, enforcing" 200 '"action":"pass"' "$shape" 0 "$enforce_url"
    body_file 0 attack
    check "$enforce_log" "$shape: attack under 14,400 bytes of headers, enforcing" 403 "$attack" "$shape" 14400 "$enforce_url"
    body_file 14000 harmless
    check "$enforce_log" "$shape: body that nearly fills the window, enforcing" 200 '"action":"pass"' "$shape" 0 "$enforce_url"

    # Cut: the attack is past the window.
    for pad in 0 14400; do
        body_file 20000 attack
        check "$enforce_log" "$shape: attack past the window, headers padded by $pad, enforcing" 403 "$guard" "$shape" "$pad" "$enforce_url"
        check "$detect_log" "$shape: attack past the window, headers padded by $pad, detect mode" 200 "$passed_guarded" "$shape" "$pad" "$detect_url"
        check "$optout_log" "$shape: attack past the window, headers padded by $pad, guard opted out" 200 '"action":"pass"' "$shape" "$pad" "$optout_url"
    done

    # A large harmless upload is what the guard costs.
    body_file 30000 harmless
    check "$enforce_log" "$shape: large harmless upload, enforcing" 403 "$guard" "$shape" 0 "$enforce_url"
    check "$detect_log" "$shape: large harmless upload, detect mode" 200 "$passed_guarded" "$shape" 0 "$detect_url"
    check "$optout_log" "$shape: large harmless upload, guard opted out" 200 '"action":"pass"' "$shape" 0 "$optout_url"
done

if ((failures > 0)); then
    echo "cut-body: $failures checks failed" >&2
    exit 1
fi
echo "cut-body: all checks passed"
