#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# The tests against a real CrowdSec LAPI in Docker (D257), on one release of it:
#
#   e2e/crowdsec.sh diff <tag>@<digest>   `just crowdsec-diff`: what `foulwaf-crowdsec` holds against what the LAPI says
#                                         is active (`crates/crowdsec/tests/lapi.rs`).
#   e2e/crowdsec.sh http <tag>@<digest>   `just crowdsec-e2e`: requests through HAProxy to the agent, while the LAPI
#                                         changes, stops and comes back, and while a reload turns to another.
#   e2e/crowdsec.sh loop <tag>@<digest>   `just crowdsec-e2e` too: CrowdSec reads the agent's audit log, bans who attacks
#                                         repeatedly, and the ban ends although its denials are logged (D258).
#
# Needs docker, curl and jq. The containers, the network and the files are of this run alone and removed at its end; after
# a failure, the logs stay in target/foulwaf-lapi-<pid>.
set -euo pipefail

mode=$1
export LAPI_VERSION=$2
cd "$(dirname "$0")/.."
run=foulwaf-lapi-$$
export OUT=$PWD/target/$run
HAPROXY_VERSION=$(grep -m1 'HAPROXY_VERSION:' .github/workflows/haproxy.yml | cut -d'"' -f2)
E2E_USER="$(id -u):$(id -g)"
# Made here, so that no key is in the repository.
LAPI_KEY=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export HAPROXY_VERSION E2E_USER LAPI_KEY
compose=(docker compose -p "$run" -f e2e/crowdsec-compose.yaml)

finish() {
    local status=$?
    if ((status == 0)); then rm -rf "$OUT"; else
        "${compose[@]}" logs --no-color --timestamps > "$OUT/compose.log" 2>&1 || true
        # CI uploads the rest.
        rm -f "$OUT/agent/key"
        echo "crowdsec: failed on $LAPI_VERSION, the logs are in $OUT" >&2
    fi
    "${compose[@]}" down --volumes --remove-orphans --rmi local --timeout 2 > /dev/null 2>&1 || true
}
trap finish EXIT
trap 'exit 130' INT TERM
mkdir -p "$OUT/agent" "$OUT/haproxy"

echo "== $mode, CrowdSec ${LAPI_VERSION%@*}"
# up <service>...: starts them, and waits for the health of the LAPIs.
up() { "${compose[@]}" --progress quiet up --detach --wait --wait-timeout 90 "$@"; }

if [[ $mode == diff ]]; then
    up lapi
    LAPI_URL="http://$("${compose[@]}" port lapi 8080)" LAPI_CONTAINER=$("${compose[@]}" ps --quiet lapi) \
        cargo test --quiet --locked -p foulwaf-crowdsec --test lapi -- --ignored --nocapture
    exit
fi

fail() {
    echo "FAIL  $*" >&2
    exit 1
}
# await <seconds> <what> <command>...: runs the command until it succeeds.
await() {
    local end=$((SECONDS + $1)) seconds=$1 what=$2
    shift 2
    until "$@"; do
        ((SECONDS < end)) || fail "waited $seconds s for: $what"
        sleep 0.2
    done
    echo "ok    $what"
}
cscli() { "${compose[@]}" exec -T "$1" cscli decisions "${@:2}" > /dev/null 2>&1 || fail "cscli on $1: ${*:2}"; }
# ban <LAPI> <address> <duration>
ban() { cscli "$1" add --ip "$2" --duration "$3"; }

# gets <status> <client> [<target>]: whether HAProxy answers the client so.
gets() {
    local got
    got=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "x-forwarded-for: $2" "$url${3:-/}") || true
    [[ $got == "$1" ]]
}
# metric <sample>: its value, 0 when it is absent.
metric() { curl -s --max-time 5 "$metrics" | awk -v sample="$1" '$1 == sample { value = $2 } END { print value + 0 }'; }
is() { [[ $(metric "$1") == "$2" ]]; }
# audited <jq filter>: whether a record of the audit log matches.
audited() { jq -se "any(.[]; $1)" "$OUT/agent/audit.log" > /dev/null 2>&1; }
# The queries of the pulls that the LAPI answered, by its own log.
answered() { "${compose[@]}" logs --no-log-prefix lapi | sed -n 's/.*GET \/v1\/decisions\/stream\([^ ]*\) .*/pull\1/p'; }

# configure <LAPI> <interval>
configure() {
    cat > "$OUT/agent/new.yaml" << EOF
bind: 0.0.0.0:9000
metrics: {bind: "0.0.0.0:9001"}
audit_log: /foulwaf/audit.log
audit: all
lists:
  - name: bans
    sources: [{crowdsec: "http://$1:8080", api_key_file: key, interval: $2}]
deny: {lists: bans}
default_application: main
applications:
  - name: main
    directives: |
      SecRuleEngine On
      SecRule ARGS "@rx (?i)union\s+select" "id:20001,phase:1,deny,status:403,log,msg:'SQL injection'"
EOF
    mv "$OUT/agent/new.yaml" "$OUT/agent/foulwaf.yaml"
}
reload() {
    configure "$@"
    "${compose[@]}" kill --signal HUP agent > /dev/null 2>&1
}

echo "$LAPI_KEY" > "$OUT/agent/key"
configure "$([[ $mode == loop ]] && echo detector || echo lapi)" 1s
# The reference config (D108), with the client's address from `x-forwarded-for`, as its comment says for a proxy in front.
cp apps/spoa/haproxy/*.cfg "$OUT/haproxy/"
sed 's/^    #\(http-request set-src \)/    \1/' apps/spoa/haproxy/haproxy.cfg > "$OUT/haproxy/haproxy.cfg"
grep -q '^    http-request set-src ' "$OUT/haproxy/haproxy.cfg" || fail "no set-src in the reference config"
echo 0.0.0.0/0 > "$OUT/haproxy/trusted-networks.lst"

unbanned=192.0.2.1 kept=192.0.2.2 brief=192.0.2.3 late=192.0.2.4 second=192.0.2.5
if [[ $mode == loop ]]; then
    : > "$OUT/agent/audit.log"
    # Without its blackhole, which would hide for a minute that the denials of a banned client count, and without its
    # condition on the rule that denied: the parser alone must keep those denials out.
    sed '/^blackhole:/d; /interrupted_by ?? 0) > 0/d' crowdsec/scenarios/foulsystem/foulwaf-repeated-denials.yaml > "$OUT/scenario.yaml"
    up detector
else
    up lapi lapi-two
    ban lapi-two "$second" 4h
    "${compose[@]}" --progress quiet stop lapi-two
fi
"${compose[@]}" --progress quiet up --build --detach agent haproxy
url="http://$("${compose[@]}" port haproxy 8080)"
metrics="http://$("${compose[@]}" port agent 9001)/metrics"
synced='foulwaf_crowdsec_synced{list="bans"}'
failed() { echo "foulwaf_list_fetch_total{list=\"bans\",source=\"http://$1:8080\",result=\"transport\"}"; }

attack='/?q=1%20union%20select%202'
await 60 "a benign request passes" gets 200 "$unbanned"
await 30 "the agent has the bans of the LAPI" is "$synced" 1

if [[ $mode == loop ]]; then
    attacker=192.0.2.10 marker=192.0.2.11
    # attacks <count> <client>
    attacks() { for _ in $(seq "$1"); do gets 403 "$2" "$attack" || fail "an attack of $2 is not denied"; done; }
    # Each ban is an alert, a renewed one too.
    alerted_once() {
        local alerts
        alerts=$("${compose[@]}" exec -T detector cscli alerts list --ip "$1" --output json | jq -c '[.[]?.scenario]')
        [[ $alerts == '["foulsystem/foulwaf-repeated-denials"]' ]] || fail "the alerts on $1: $alerts"
    }
    # Its LAPI is healthy before it reads the log, which it does from the end: what is written until then is lost to it.
    reads() {
        gets 200 "$unbanned" &&
            "${compose[@]}" exec -T detector wget -q -O - http://127.0.0.1:6060/metrics | grep '^cs_filesource_hits_total' > /dev/null
    }
    await 30 "CrowdSec reads the audit log" reads
    attacks 5 "$unbanned"
    attacks 6 "$attacker"
    await 15 "a client whose attacks repeat is banned" gets 403 "$attacker"
    alerted_once "$attacker"
    gets 200 "$unbanned" || fail "five denied requests banned a client"
    attacks 20 "$attacker"
    await 5 "its denials name the list" audited "[.request.client.address, .access.action] == [\"$attacker\", \"deny\"]"
    # CrowdSec has read those lines when it bans for the ones after them.
    attacks 6 "$marker"
    await 15 "another client is banned after it" gets 403 "$marker"
    alerted_once "$attacker"
    await 40 "the ban ends" gets 200 "$attacker"
    echo "crowdsec: all checks passed in $SECONDS s"
    exit
fi

echo "-- a ban and its end by hand"
gets 403 "$unbanned" "$attack" || fail "the attack of an unbanned client is not denied"
await 10 "an attack is denied by a rule" audited '.verdict.interrupted_by == 20001 and .access == null'
ban lapi "$unbanned" 4h
await 15 "a banned client is denied" gets 403 "$unbanned"
await 10 "its audit record names the list and no rule" audited ".request.client.address == \"$unbanned\" and
    .access.action == \"deny\" and .access.list == \"bans\" and .verdict.interrupted_by == null"
gets 200 "$kept" || fail "a client that is not banned is denied"
cscli lapi delete --ip "$unbanned"
await 15 "it passes once unbanned" gets 200 "$unbanned"

echo "-- the LAPI stops for one pull"
# From here a pull is every 20 s: the LAPI has that long to come back after the one that fails. An interval of 10 s would
# be the delay of a source's first minute.
interval=20
ban lapi "$kept" 4h
ban lapi "$brief" 15s
await 10 "a long ban applies" gets 403 "$kept"
await 10 "a short ban applies" gets 403 "$brief"
reload lapi "${interval}s"
await 15 "a reload pulls again" is 'foulwaf_crowdsec_startup_pulls_total{list="bans"}' 2
"${compose[@]}" --progress quiet stop lapi
before=$(answered | wc -l)
is 'foulwaf_crowdsec_changes_total{list="bans",change="expired"}' 0 || fail "the short ban ended before the LAPI stopped"
await 25 "the short ban ends without the LAPI" gets 200 "$brief"
is 'foulwaf_crowdsec_changes_total{list="bans",change="expired"}' 1 || fail "the short ban did not end by its time"
gets 403 "$kept" || fail "the long ban ended with the LAPI stopped"
await $((interval + 10)) "a pull fails" is "$(failed lapi)" 1
since=$SECONDS
is "$synced" 0 || fail "the agent says it has the bans of a LAPI that is stopped"
gets 403 "$kept" || fail "the long ban ended with a failed pull"
up lapi
ban lapi "$late" 60s
await $((interval + 10)) "a new ban applies once the LAPI is back" gets 403 "$late"
took=$((SECONDS - since))
((took >= interval - 2)) || fail "the pull after a failed one came after $took s, not $interval"
is "$(failed lapi)" 1 || fail "more than one pull failed: the LAPI took too long to come back"
[[ $(answered | sed -n "$((before + 1))p") == *startup=true* ]] || fail "the pull after a failed one was a delta"
gets 403 "$kept" || fail "the long ban ended with the LAPI back"
echo "ok    the pull after the failed one was a whole one, $took s later"

echo "-- a reload to a LAPI that is down, within the 60 s of the last ban"
reload lapi-two "${interval}s"
await 20 "the first pull of the new LAPI fails" is "$(failed lapi-two)" 1
since=$SECONDS
# The pull itself takes 5 s to fail on a runner of CI, to look up the name of a container that is gone.
await 25 "the second is 10 s later" is "$(failed lapi-two)" 2
((SECONDS - since >= 8)) || fail "the second pull came after $((SECONDS - since)) s, not 10"
{ gets 403 "$kept" && gets 403 "$late"; } || fail "the reload dropped the bans before the new LAPI answered"
await 60 "a ban of the old LAPI ends by its time" gets 200 "$late"
gets 403 "$kept" || fail "a ban of the old LAPI ended before its time"
up lapi-two
# In this order: a list that is replaced whole holds the one or the other.
replaced() {
    gets 403 "$kept" || gets 403 "$second" || fail "neither the old bans nor the new ones apply"
    gets 403 "$second"
}
await 30 "the bans of the new LAPI apply" replaced
gets 200 "$kept" || fail "the bans of the old LAPI stayed"
echo "ok    those of the old one are gone"
echo "crowdsec: all checks passed in $SECONDS s"
