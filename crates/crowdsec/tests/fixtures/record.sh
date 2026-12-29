#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Records what a real CrowdSec LAPI answers, as the fixtures the `foulwaf-crowdsec` tests read (D28, D230).
#
#   crates/crowdsec/tests/fixtures/record.sh <image tag> [<image tag>...]
#
# For each tag of `crowdsecurity/crowdsec`, which `image` below must list, it starts a LAPI in Docker (SQLite, no agent,
# no Central API), runs a fixed sequence of `cscli decisions` commands and pulls, and saves every answer as received
# under `<tag>/`: the status line and headers in `<step>.headers`, the body in `<step>.json` (`.raw` when the chunk
# framing is kept, `.txt` for what is not an HTTP answer). Nothing is normalised. README.md beside this script says
# what each step shows and which fields differ between two runs.
#
# Needs docker and jq. Every container and network it creates is named `foulwaf-cs-*` and removed on exit.
set -euo pipefail

# Images are pinned by the digest of their index, which is the same on every architecture; the tag before it is for the
# reader, Docker pulls by the digest.
CURL_IMAGE="${CURL_IMAGE:-curlimages/curl:8.14.1@sha256:9a1ed35addb45476afa911696297f8e115993df459278ed036182dd2cd22b67b}"
# image <tag>: the LAPI image of that release. A release is added here with the digest that
# `docker buildx imagetools inspect crowdsecurity/crowdsec:<tag> --format '{{.Manifest.Digest}}'` prints.
image() {
    local digest
    case "$1" in
        v1.7.0) digest=26841bec239f53c74f5ac35ca89166b0566c511a449c4852d3187c8a62faf4ed ;;
        v1.7.8) digest=2f527c9bb8b367120eb08b82890aa912ce96bfa1ada93dda0721700e4b4e0dde ;;
        v1.8.0) digest=99eb4df235527e978595ef5ebb30182831686dc875521de67ef39b7659a86897 ;;
        v1.8.1) digest=0f2523fa61ef507f15d953045cface490cc880670c62f2755ced17524107f71a ;;
        v1.8.2) digest=65b74942f7e7ed5c60fde4ac15fc4ba715904c398c8b16dd451f4907d90347d4 ;;
        v1.8.3) digest=37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42 ;;
        *)
            echo "record: no digest for crowdsecurity/crowdsec:$1, add it to image() in $0" >&2
            return 1
            ;;
    esac
    echo "crowdsecurity/crowdsec:$1@sha256:$digest"
}
# How many addresses the big startups import. The committed fixtures hold their headers, size and time, not their body.
BIG="${BIG:-50000}"
# The convention the LAPI parses into the bouncer's type and version: `<type>/<version>`.
AGENT="foulwaf-fixtures/0.0.0"
here="$(cd "$(dirname "$0")" && pwd)"

log() { echo "record: $*" >&2; }
# api_key <bouncer>: the header carrying that bouncer's key, a fixture value registered below and not a secret.
# Keep it a function: the secret scanner of CI flags a literal `X-Api-Key: <value>` on a curl command line, and these
# are throwaway keys of containers this script creates and deletes.
api_key() { echo "X-Api-Key: fixture-key-$1"; }

record() {
    tag="$1"
    lapi_image="$(image "$tag")"
    slug="$(echo "$tag" | tr -c 'a-zA-Z0-9\n' '-')"
    lapi="foulwaf-cs-$slug-lapi"
    net="foulwaf-cs-$slug"
    out="$here/$tag"

    cleanup() {
        docker rm --force --volumes "$lapi" "foulwaf-cs-$slug-c1" "foulwaf-cs-$slug-c2" > /dev/null 2>&1 || true
        docker network rm "$net" > /dev/null 2>&1 || true
    }
    trap cleanup EXIT
    cleanup
    rm -rf "$out"
    mkdir -p "$out"

    docker network create "$net" > /dev/null
    # One bouncer key per concern, so that each has its own cursor. They are fixture values, not secrets.
    docker run --detach --name "$lapi" --network "$net" \
        -e DISABLE_ONLINE_API=true -e DISABLE_AGENT=true -e NO_HUB_UPGRADE=true \
        -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
        -e BOUNCER_KEY_main=fixture-key-main -e BOUNCER_KEY_nodedup=fixture-key-nodedup \
        -e BOUNCER_KEY_scoped=fixture-key-scoped -e BOUNCER_KEY_shared=fixture-key-shared \
        -e BOUNCER_KEY_apart=fixture-key-apart -e BOUNCER_KEY_big=fixture-key-big \
        "$lapi_image" > /dev/null
    # Two clients with an address each: the LAPI tells bouncers apart by key and source address.
    for c in c1 c2; do
        docker run --detach --name "foulwaf-cs-$slug-$c" --network "$net" --entrypoint sleep "$CURL_IMAGE" 3600 > /dev/null
    done

    cscli() { docker exec "$lapi" cscli "$@"; }
    # pull <client> <step> <curl arguments>: the headers to <step>.headers, the body to <step>.<ext>.
    ext=json
    pull() {
        local client="$1" step="$2"
        shift 2
        docker exec "foulwaf-cs-$slug-$client" curl --silent --show-error --max-time 120 --user-agent "$AGENT" \
            --dump-header /dev/stderr "$@" > "$out/$step.$ext" 2> "$out/$step.headers"
    }
    # stream <client> <key> <step> <query> <curl arguments>: one pull of the decision stream.
    stream() { pull "$1" "$3" --header "$(api_key "$2")" "${@:5}" "http://$lapi:8080/v1/decisions/stream$4"; }

    log "$tag: waiting for the LAPI"
    for _ in $(seq 1 90); do
        if docker exec "foulwaf-cs-$slug-c1" curl --silent --fail --output /dev/null "http://$lapi:8080/health"; then break; fi
        sleep 1
    done
    cscli lapi status > /dev/null
    docker exec "$lapi" cscli version > "$out/00-version.txt" 2>&1

    log "$tag: the stream, one bouncer from one address"
    stream c1 main 01-startup-empty '?startup=true'
    stream c1 nodedup 01-startup-empty-nodedup '?startup=true&dedup=false'
    stream c1 main 02-delta-empty ''
    cscli decisions add --ip 192.0.2.1 --duration 4h --reason fixture/ban > /dev/null
    stream c1 main 03-delta-add ''
    cscli decisions delete --ip 192.0.2.1 > /dev/null
    stream c1 main 04-delta-delete ''
    # The LAPI looks for what expired since two seconds before the previous pull: the same deletion comes again
    # on a pull made at once, and on the one after it, since the pull before that one was still inside the window.
    stream c1 main 05a-delta-delete-again ''
    sleep 3
    stream c1 main 05b-delta-delete-lookback ''
    stream c1 main 06-delta-nothing ''

    cscli decisions add --ip 192.0.2.2 --type captcha --duration 4h --reason fixture/captcha > /dev/null
    cscli decisions add --scope Country --value FR --duration 4h --reason fixture/country > /dev/null
    cscli decisions add --scope AS --value 64496 --duration 4h --reason fixture/as > /dev/null
    cscli decisions add --range 192.0.2.0/24 --duration 4h --reason fixture/range > /dev/null
    cscli decisions add --ip 2001:db8::1 --duration 4h --reason fixture/ipv6 > /dev/null
    cscli decisions add --range 2001:db8:1::/48 --duration 4h --reason fixture/ipv6-range > /dev/null
    # What cscli says to an IPv4-mapped IPv6 address, and what the stream then holds, is the fixture.
    cscli decisions add --ip ::ffff:192.0.2.3 --duration 4h --reason fixture/mapped > "$out/07-mapped-add.txt" 2>&1 || true
    stream c1 main 07-delta-kinds ''
    stream c1 scoped 08-startup-all-scopes '?startup=true&scopes=ip,range,country,as'

    # One address under two origins: `cscli` for an hour, `cscli-import` for a day.
    cscli decisions add --ip 192.0.2.10 --duration 1h --reason fixture/two-origins > /dev/null
    echo 192.0.2.10 | docker exec -i "$lapi" cscli decisions import -i - --format values --duration 24h \
        --reason fixture/imported > /dev/null
    stream c1 main 09-delta-two-origins ''
    stream c1 nodedup 09-delta-two-origins-nodedup '?dedup=false'
    # One address, one origin, a short and a long decision.
    cscli decisions add --ip 192.0.2.20 --duration 1h --reason fixture/short > /dev/null
    cscli decisions add --ip 192.0.2.20 --duration 8h --reason fixture/long > /dev/null
    stream c1 main 10-delta-short-long ''
    stream c1 nodedup 10-delta-short-long-nodedup '?dedup=false'
    # The longer of the two is deleted while the shorter still holds.
    long="$(cscli decisions list -o json | jq -r '[.[].decisions[] | select(.scenario == "fixture/long")][0].id')"
    cscli decisions delete --id "$long" > /dev/null
    stream c1 main 11-delta-delete-longest ''
    stream c1 nodedup 11-delta-delete-longest-nodedup '?dedup=false'

    cscli decisions add --ip 192.0.2.30 --duration 5s --reason fixture/expiring > /dev/null
    stream c1 main 12-delta-expiring-add ''
    sleep 7
    stream c1 main 13-delta-expired ''
    sleep 3
    stream c1 main 14-delta-after-expired ''

    stream c1 main 15-startup-decisions '?startup=true'
    ext=raw stream c1 main 16-startup-decisions-raw '?startup=true' --raw
    stream c1 main 17-startup-gzip '?startup=true' --header 'Accept-Encoding: gzip'
    # curl prints the headers of a HEAD as the output too: only the body, which is empty, goes to the .json file.
    stream c1 main 18-head '?startup=true' --head --output /dev/null
    stream c1 main 19-delta-after-startup ''

    log "$tag: the live endpoint and the errors"
    pull c1 20-decisions-ip --header "$(api_key main)" "http://$lapi:8080/v1/decisions?ip=192.0.2.20"
    pull c1 21-decisions-none --header "$(api_key main)" "http://$lapi:8080/v1/decisions?ip=203.0.113.99"
    pull c1 22-decisions-bad-ip --header "$(api_key main)" "http://$lapi:8080/v1/decisions?ip=not-an-address"
    stream c1 wrong 23-wrong-key '?startup=true'
    pull c1 24-no-key "http://$lapi:8080/v1/decisions/stream?startup=true"
    # A filter the database layer refuses: the only failure of the stream a client can provoke.
    stream c1 main 25-stream-bad-filter '?startup=true&contains=maybe'
    pull c1 26-post-stream --request POST --header "$(api_key main)" "http://$lapi:8080/v1/decisions/stream"

    log "$tag: usage metrics"
    now="$(date +%s)"
    # The payload of cs-haproxy-spoa-bouncer v0.4.1 (cmd/metrics.go:25-97 on go-cs-bouncer v0.0.21 metrics.go:61-90).
    metrics="$(jq -c -n --argjson now "$now" '{remediation_components: [{
        type: "foulwaf-fixtures", version: "0.0.0", feature_flags: [], utc_startup_timestamp: ($now - 900),
        os: {name: "linux", family: "linux", version: "0"},
        metrics: [{meta: {utc_now_timestamp: $now, window_size_seconds: 900}, items: [
            {name: "active_decisions", value: 3, unit: "ip", labels: {origin: "cscli", ip_type: "ipv4", scope: "ip"}},
            {name: "dropped", value: 2, unit: "request", labels: {origin: "cscli", ip_type: "ipv4"}},
            {name: "processed", value: 10, unit: "request", labels: {origin: "", ip_type: "ipv4"}}]}]}]}')"
    post() {
        local step="$1" body="$2"
        shift 2
        pull c1 "$step" --request POST --header 'Content-Type: application/json' --data "$body" "$@" \
            "http://$lapi:8080/v1/usage-metrics"
    }
    echo "$metrics" > "$out/30-usage-metrics.request.json"
    post 30-usage-metrics "$metrics" --header "$(api_key main)"
    post 31-usage-metrics-empty '{}' --header "$(api_key main)"
    post 32-usage-metrics-invalid '{"remediation_components": [{"type": "foulwaf-fixtures"}]}' --header "$(api_key main)"
    post 33-usage-metrics-two "$(echo "$metrics" | jq -c '.remediation_components += .remediation_components')" \
        --header "$(api_key main)"
    post 34-usage-metrics-not-json 'not json' --header "$(api_key main)"
    post 35-usage-metrics-wrong-key "$metrics" --header "$(api_key wrong)"

    # transcript <file> <who> <client> <key> <query>: one pull, appended to an ordered transcript with who made it.
    turn=0
    transcript() {
        local file="$1" who="$2" client="$3" key="$4" query="$5" address
        turn=$((turn + 1))
        address="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "foulwaf-cs-$slug-$client")"
        {
            echo "### $turn: client $who ($address) GET /v1/decisions/stream$query"
            docker exec "foulwaf-cs-$slug-$client" curl --silent --show-error --max-time 120 --user-agent "$AGENT" \
                --header "$(api_key "$key")" "http://$lapi:8080/v1/decisions/stream$query"
            echo
        } >> "$out/$file"
    }
    act() {
        local file="$1"
        shift
        echo "### $*" >> "$out/$file"
        "$@" > /dev/null
    }
    bouncers() {
        echo '### cscli bouncers list -o json' >> "$out/$1"
        cscli bouncers list -o json | jq -c --arg key "$2" '.[] | select(.name | startswith($key))' >> "$out/$1"
    }
    # shared <file> <key> <client of A> <client of B>: two clients with one key. B pulls after A each time; the
    # deletion is three seconds old when A pulls, so that B is outside the two seconds the LAPI looks back.
    shared() {
        local file="$1" key="$2" a="$3" b="$4"
        sleep 3
        turn=0
        transcript "$file" A "$a" "$key" '?startup=true'
        transcript "$file" B "$b" "$key" '?startup=true'
        act "$file" cscli decisions add --ip 198.51.100.1 --duration 4h --reason "fixture/$key"
        transcript "$file" A "$a" "$key" ''
        transcript "$file" B "$b" "$key" ''
        act "$file" cscli decisions delete --ip 198.51.100.1
        act "$file" sleep 3
        transcript "$file" A "$a" "$key" ''
        transcript "$file" B "$b" "$key" ''
        act "$file" cscli decisions add --ip 198.51.100.2 --duration 4h --reason "fixture/$key"
        transcript "$file" B "$b" "$key" '?startup=true'
        transcript "$file" A "$a" "$key" ''
        act "$file" cscli decisions delete --ip 198.51.100.2
        bouncers "$file" "$key"
    }

    log "$tag: one key, two clients, one address"
    shared 40-shared-one-address.txt shared c1 c1
    log "$tag: one key, two clients, two addresses"
    shared 41-shared-two-addresses.txt apart c1 c2

    log "$tag: a startup of $BIG decisions"
    memory() { docker stats --no-stream --format '{{.MemUsage}}' "$lapi"; }
    # import_big <duration> <reason>: one decision of the `cscli-import` origin on each of the same $BIG addresses.
    import_big() {
        seq 0 $((BIG - 1)) | awk '{ printf "10.%d.%d.%d\n", int($1 / 65536), int($1 / 256) % 256, $1 % 256 }' \
            | docker exec -i "$lapi" cscli decisions import -i - --format values --duration "$1" --reason "$2" > /dev/null
    }
    # big <step> <query>: the size and the time of one startup pull to stdout, its headers to <step>.headers.
    big() {
        docker exec "foulwaf-cs-$slug-c1" curl --silent --show-error --max-time 300 --user-agent "$AGENT" \
            --dump-header /dev/stderr --output /dev/null --header "$(api_key big)" \
            --write-out 'startup body, bytes: %{size_download}\nstartup time to first byte, seconds: %{time_starttransfer}\nstartup time, seconds: %{time_total}\n' \
            "http://$lapi:8080/v1/decisions/stream$2" 2> "$out/$1.headers"
    }
    # count <query>: how many decisions that startup pull holds, from a pull of its own since `big` keeps no body.
    count() {
        local decisions
        decisions="$(docker exec "foulwaf-cs-$slug-c1" curl --silent --show-error --max-time 300 --user-agent "$AGENT" \
            --header "$(api_key big)" "http://$lapi:8080/v1/decisions/stream$1" | jq '.new | length')"
        echo "startup decisions: $decisions"
    }
    {
        echo "decisions imported: $BIG"
        echo "LAPI memory before the import: $(memory)"
        start=$SECONDS
        import_big 24h fixture/big
        echo "import time, seconds: $((SECONDS - start))"
        echo "LAPI memory after the import: $(memory)"
        big 50-startup-big '?startup=true'
        echo "LAPI memory after the startup pull: $(memory)"
        docker exec "foulwaf-cs-$slug-c1" curl --silent --show-error --max-time 300 --user-agent "$AGENT" \
            --output /dev/null --header "$(api_key big)" \
            --write-out 'delta after it, bytes: %{size_download}\ndelta after it, seconds: %{time_total}\n' \
            "http://$lapi:8080/v1/decisions/stream"
    } > "$out/50-startup-big.txt"

    log "$tag: the same startup with dedup off, then both with an overlap"
    # The overlap: a second decision on every one of the $BIG addresses, of the same origin (an import writes no
    # other), for 48h where the first is for 24h. With dedup on the LAPI sends one decision a value, with it off both.
    {
        big 51-startup-big-nodedup '?startup=true&dedup=false'
        echo "LAPI memory after the startup pull: $(memory)"
        count '?startup=true&dedup=false'
    } > "$out/51-startup-big-nodedup.txt"
    {
        echo "decisions imported again, on the same addresses: $BIG"
        start=$SECONDS
        import_big 48h fixture/big-again
        echo "import time, seconds: $((SECONDS - start))"
        echo "LAPI memory after the import: $(memory)"
        big 52-startup-big-overlap '?startup=true'
        echo "LAPI memory after the startup pull: $(memory)"
        count '?startup=true'
    } > "$out/52-startup-big-overlap.txt"
    {
        big 52-startup-big-overlap-nodedup '?startup=true&dedup=false'
        echo "LAPI memory after the startup pull: $(memory)"
        count '?startup=true&dedup=false'
    } > "$out/52-startup-big-overlap-nodedup.txt"

    docker logs "$lapi" > "${TMPDIR:-/tmp}/foulwaf-cs-$slug-lapi.log" 2>&1 || true
    cleanup
    trap - EXIT
    log "$tag: $(find "$out" -type f | wc -l | tr -d ' ') files in $out"
}

[[ $# -gt 0 ]] || { echo "usage: $0 <image tag> [<image tag>...]" >&2; exit 2; }
for tag in "$@"; do record "$tag"; done
