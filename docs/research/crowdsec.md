# Research: CrowdSec decisions in the SPOE agent

Sources: cs-haproxy-spoa-bouncer at tag `v0.4.1` (HEAD `f3a79a1`), go-cs-bouncer
`v0.0.21` (from the Go module cache, the version the bouncer's `go.mod` pins),
CrowdSec `v1.7.5` (LAPI handlers and `pkg/models/localapi_swagger.yaml`, read with
`git show v1.7.5:<path>`), and crates.io on 2026-12-15. Bouncer citations are
`v0.4.1:<path>:<line>`, go-cs-bouncer `csb:<file>:<line>`, CrowdSec
`v1.7.5:<path>:<line>`. Numbers marked *(inferred)* were not measured.

The question: how hard is it for foulwaf to pull CrowdSec's ban list and enforce
it in the same SPOE agent that runs CRS, as cs-haproxy-spoa-bouncer does?

Short answer: the useful part (stream decisions, ban on `Ip` and `Range`, usage
metrics) is about 1k lines of Rust and a week. It needs no HAProxy change at all if
the check rides on the existing `coraza-req` message. Full parity with the bouncer
(captcha, AppSec, challenge pages, GeoIP, per-host config) is about five times
that, and mostly duplicates features CrowdSec already ships elsewhere.

## What the bouncer does

cs-haproxy-spoa-bouncer is a Go SPOE agent (module `crowdsec-spoa`, about 4.9k
lines of non-test Go). It runs three loops: a decision puller, the SPOA server and
an optional Prometheus listener (`ARCHITECTURE.md`).

- **Decisions.** go-cs-bouncer polls the LAPI and feeds new and deleted decisions
  into an in-memory dataset (`v0.4.1:cmd/root.go:199-219`). It does not hold a
  connection open: it is plain polling, every `update_frequency` (default 10 s,
  `csb:stream_bouncer.go:118-122`).
- **Lookup.** Per request it checks the source IP: exact match first, then
  longest-prefix match over ranges, then country (`v0.4.1:pkg/dataset/root.go:278`,
  `v0.4.1:pkg/spoa/root.go:1188-1232`).
- **Answer.** It sets transaction variables; HAProxy rules render the ban or
  captcha page with `http-request return ... lf-file` (`v0.4.1:config/haproxy.cfg:52-60`).
  Lua rendering still ships but is optional legacy (`v0.4.1:README.md:139-146`).
- **Extras.** Captcha (hCaptcha, reCAPTCHA, Turnstile, custom), forwarding of the
  request to CrowdSec's AppSec component, AppSec browser challenges served through
  a side HTTP listener, GeoIP country and ASN, per-host settings, Prometheus
  metrics and usage metrics pushed to the LAPI.

### SPOE messages

`v0.4.1:config/crowdsec.cfg:5-40`: one agent `crowdsec-agent`, `option var-prefix
crowdsec`, `option set-on-error error`, `timeout processing 500ms`.

| Message | Event | Arguments |
| --- | --- | --- |
| `crowdsec-tcp` | `on-client-session` | `id=unique-id src-ip=src src-port=src_port` (`:20-22`) |
| `crowdsec-http-body` | `send-spoe-group` | `remediation=var(txn.crowdsec.remediation) id method path query version=req.ver headers=req.hdrs body=req.body url ssl=ssl_fc src-ip src-port` (`:26-27`) |
| `crowdsec-http-no-body` | `send-spoe-group` | the same without `body` (`:31-32`) |

The TCP message gives an early answer per connection. The HTTP message re-checks
the IP, matches the `Host` header against per-host config and runs captcha and
AppSec (`v0.4.1:pkg/spoa/root.go:567-707`, `:1286-1323`). `haproxy.cfg` picks the
body or no-body group by `req.body_size le 51200` (`v0.4.1:config/haproxy.cfg:31,42-43`).

### Variables it sets (all `txn.crowdsec.*`)

- `remediation`: `allow`, `ban`, `captcha` or `challenge`
  (`v0.4.1:pkg/spoa/root.go:1322`, `:631`). Values come from an ordered enum
  `allow < unknown < captcha < challenge < ban`; any other decision type, such as a
  custom `mfa`, becomes `unknown` and does not block
  (`v0.4.1:internal/remediation/root.go:4-10`).
- `isocode` (GeoIP country), `contact_us_url` (ban page,
  `v0.4.1:internal/remediation/ban/root.go:25-34`).
- Captcha: `captcha_status`, `captcha_cookie`, `redirect`, `captcha_site_key`,
  `captcha_frontend_key`, `captcha_frontend_js`, `captcha_frontend_js_type`,
  `captcha_frontend_tag`, `captcha_frontend_attrs`, `captcha_response_field`
  (`v0.4.1:pkg/captcha/captcha.go:164-175`).
- AppSec challenge: `challenge_url` (`v0.4.1:pkg/spoa/root.go:822`).

### HAProxy config it ships

`v0.4.1:config/haproxy.cfg`: `tune.bufsize 65536` (`:4`), `option
http-buffer-request` (`:12`), `unique-id-format %[uuid()]` (`:23`), the SPOE filter
(`:25`), the two groups (`:42-43`), `X-Crowdsec-Remediation` and
`X-Crowdsec-IsoCode` request headers (`:45-46`), a 302 after a solved captcha
(`:49`), `http-request return` with HTML templates for ban (403) and captcha (200)
(`:52-60`), `Set-Cookie` from `captcha_cookie` (`:63-64`), routing to the challenge
backend on `127.0.0.1:9100` (`:66-71`, `:84-92`) and the agent backend on
`127.0.0.1:9000` (`:74-78`).

### Data structure

`v0.4.1:pkg/dataset/root.go:16-24`: a `sync.Map` per address family for single IPs
(`ipmap.go:22-41`), a `gaissmai/bart` table for CIDR longest-prefix match
(`bart_types.go:35-36`, `:266-297`) and a set of countries. Both IP stores are
copy-on-write behind atomic pointers: reads take no lock, the single writer builds
and swaps. Each prefix maps to `type -> origin`, and the most severe type wins
(`types.go:16-24`).

Two details matter for a port:

- The dataset key is (value, type, origin), not the decision id. Origin `lists`
  becomes `lists:<scenario>` (`root.go:58-63`). A comment notes that LAPI returns
  only the longest decision per IP at startup, and later only longer ones
  (`types.go:16-24`).
- **There is no local expiry.** Durations are ignored; an IP is unbanned only when
  the LAPI lists it as deleted. If the LAPI goes away, bans live forever.

### Failure behaviour

- **Startup.** If the first pull fails, go-cs-bouncer closes the stream and the
  bouncer exits, unless `retry_initial_connect` is set; then it retries every 10 s
  (`csb:stream_bouncer.go:194-205`). The errgroup takes the whole process down
  (`v0.4.1:cmd/root.go:102-105`).
- **Later.** Errors are logged and the last dataset stays (`csb:stream_bouncer.go:208-210`).
- **AppSec.** 401, 500 or any unexpected status counts as `allow` (fail open,
  `v0.4.1:internal/appsec/root.go:291-303`).

### Captcha

Per-host config: `provider`, `secret_key`, `site_key`, `custom`,
`fallback_remediation`, `timeout`, `cookie.{secure,http_only}`, `pending_ttl` (30m),
`passed_ttl` (24h), `signing_key` (at least 32 bytes)
(`v0.4.1:pkg/captcha/captcha.go:42-56`). State is a signed JWT in a cookie
(`internal/captcha/jwt/jwt.go`), so the agent stays stateless. A submission is
verified with an outbound HTTP call to the provider's `siteverify`
(`pkg/captcha/providers.go:22-34`). A captcha decision for a host without captcha
config becomes a ban (`pkg/spoa/root.go:615-618`).

### AppSec forwarding

The bouncer forwards each request to CrowdSec's AppSec component (a separate
CrowdSec acquisition that runs WAF rules, by default CRS and CrowdSec virtual
patches): `GET`, or `POST` with the body (`v0.4.1:internal/appsec/root.go:216-218`),
with headers `X-Crowdsec-Appsec-Ip`, `-Uri`, `-Host`, `-Verb`, `-Api-Key`,
`-User-Agent`, `-Http-Version` (`:240-257`). 200 means allow, 403 means ban, or a
JSON body with `action: challenge` carries a browser challenge page
(`:262-290`). It runs when the IP verdict is below captcha, or always with
`always_send` (`v0.4.1:pkg/spoa/root.go:724-727`); default timeout 200 ms. The
challenge flow adds a second HTTP listener, a response cache and relay cookies
(`CHALLENGE.md`).

For foulwaf this is a second WAF behind the first. Skip it.

### Config keys

`v0.4.1:config/crowdsec-spoa-bouncer.yaml` and `pkg/cfg/config.go:31-47`:
`log_*`, `update_frequency`, `api_url`, `api_key`, `insecure_skip_verify`,
`listen_tcp`, `listen_unix`, `challenge_http_listen`, `challenge_cache_max_entries`,
`asn_database_path`, `city_database_path`, `appsec_url`, `appsec_timeout`,
`prometheus.*`, `pprof.*`, `hosts`, `hosts_dir`. go-cs-bouncer adds `cert_path`,
`key_path`, `ca_cert_path`, `retry_initial_connect`, `scopes`,
`scenarios_containing`, `scenarios_not_containing`, `origins`
(`csb:stream_bouncer.go:30-51`).

### Usage metrics

Every 15 minutes (`csb:metrics.go:18`) it POSTs to `/v1/usage-metrics`
(`csb:metrics.go:93-114`, expects 201; 404 means an old LAPI and is only a
warning). The payload is one remediation component with `version`, `os`,
`utc_startup_timestamp`, `type`, `feature_flags` and these items
(`v0.4.1:cmd/metrics.go:25-97`):

| name | unit | labels | value |
| --- | --- | --- | --- |
| `active_decisions` | `ip` | `origin`, `ip_type` | gauge |
| `dropped` | `request` | `origin`, `ip_type` | delta since last push |
| `processed` | `request` | `ip_type` | delta since last push |

This is what `cscli metrics` shows per bouncer.

## The LAPI contract we need

From `v1.7.5:pkg/models/localapi_swagger.yaml` and
`v1.7.5:pkg/apiserver/controllers/v1/decisions.go`.

- **Base path** `/v1` (`swagger.yaml:9`). Routes under API-key auth:
  `GET|HEAD /v1/decisions`, `GET|HEAD /v1/decisions/stream`; `POST
  /v1/usage-metrics` takes either API key or machine JWT
  (`v1.7.5:pkg/apiserver/controllers/controller.go:139-151`).
- **Auth.** Header `X-Api-Key` (`v1.7.5:pkg/apiserver/middlewares/v1/api_key.go:21`),
  or a TLS client certificate whose OU is allowed; the bouncer is then registered
  as `<CN>@<ip>` (`api_key.go:103`, `v1.7.5:pkg/apiserver/middlewares/v1/tls_auth.go:91-117`). go-cs-bouncer refuses
  both at once (`csb:client.go:22-24`).
- **`GET /v1/decisions/stream`** (`swagger.yaml:27-74`). Query parameters:
  `startup` (bool: send every active decision), `scopes`, `origins`,
  `scenarios_containing`, `scenarios_not_containing`, each comma-separated. Without
  `scopes` the server uses `ip,range` (`decisions.go:414-417`). There is **no type
  filter**: captcha and custom decisions arrive too.
- **Response** `{"new": [Decision], "deleted": [Decision]}`
  (`swagger.yaml:1159-1166`). Either list can be `null`: the handler starts with
  empty lists but replaces them with `FormatDecisions(nil)`, a nil Go slice
  (`decisions.go:330-388`). A `Decision` (`swagger.yaml:1086-1127`) as the stream
  sends it has `id`, `uuid`, `origin`, `type`, `scope`, `value`, `duration`,
  `scenario` (`decisions.go:19-38`). `duration` is a Go duration string, time left
  rounded to the second, such as `3h59m58s`. Scopes seen in practice are `Ip`,
  `Range` and `Country`; match them case-insensitively, as the bouncer does
  (`v0.4.1:pkg/dataset/root.go:65`).
- **Cursor.** Without `startup`, the server sends decisions created since the
  bouncer's `LastPull` and those that expired or were deleted since `LastPull - 2s`
  (`decisions.go:364-388`). `LastPull` lives on the server, per bouncer row, and
  moves only after a successful answer (`decisions.go:425-431`). A key shared from
  several client IPs gets one row per IP (`api_key.go:33-40`, `:166-200`).
- **Big startups.** The startup answer is paged internally by 30,000 rows
  (`decisions.go:143-200`); a feature flag streams it as chunked JSON
  (`decisions.go:261-320`, `:419`). The client sees one JSON document either way.
- **`POST /v1/usage-metrics`** (`swagger.yaml:709-738`): body `AllMetrics` with
  one `remediation_components[]` entry (`:1194-1208`): `BaseMetrics` (`version`
  and `utc_startup_timestamp` required, `os{name,version}`, `feature_flags`,
  `metrics[]` of `{meta{window_size_seconds,utc_now_timestamp}, items[]}`, items
  `{name,value,unit,labels}`) plus `type` and `name`
  (`:1258-1351`). More than one component is a 400
  (`v1.7.5:pkg/apiserver/controllers/v1/usagemetrics.go:140-163`); success is 201
  (`:204`).

The minimal subset: `GET /v1/decisions/stream` with `startup=true` once, then
without, every 10 s; API key over HTTP or HTTPS (custom CA, optional client
certificate); keep `type == ban` on scopes `Ip` and `Range`; push usage metrics
every 15 minutes. Live mode (`GET /v1/decisions?ip=` per request,
`csb:live_bouncer.go:89-108`) is not worth it: it puts a LAPI round trip on the
request path.

## Wire contract options

| Option | HAProxy change | Swap with the bouncer | Cost | Verdict for us |
| --- | --- | --- | --- | --- |
| **A. Check `src-ip` inside the existing `coraza-req` NOTIFY** | none: `coraza-req` already sends `src-ip=src` (D15) | no | lowest; a ban short-circuits before the evaluation queue | **recommended** |
| B. A separate foulwaf message (`foulwaf-ip`, `on-client-session`), like `crowdsec-tcp` | a second message and a deny rule; n42-gateway's template has neither | no | one extra NOTIFY per connection | only if blocking before the body buffers matters |
| C. Speak the bouncer's contract: `crowdsec-tcp` (and `crowdsec-http-*`) under a second `spoe-agent` with `var-prefix crowdsec` | the user's existing bouncer config, pointed at foulwaf | yes, for `ban` | about 100 extra lines; captcha must map to ban or allow | add later, for users migrating off the bouncer |

**A** fits D15 and D19. n42-gateway generates
`spoe-message coraza-req args app=hdr(host) id=unique-id src-ip=src ... event
on-backend-http-request` (`docs/research/experiments/n42-haproxy32/out/default/spoe-modsecurity.conf:19-21`),
so production needs no template change. A banned IP gets the normal deny answer
(`action=deny`, `status=403`, D38) and HAProxy's existing deny rule applies. Add
one variable, for example `txn.coraza.crowdsec` set to the decision type and origin,
so logs and dashboards can tell a ban from a CRS block; HAProxy ignores variables
it does not read. In detect mode the ban is only logged, which gives D19's
shadow rollout for free. The ban check runs before the request enters the queue,
so a banned flood costs a hash lookup, not a CRS evaluation.

The downside of A: the check happens at `on-backend-http-request`, after HAProxy
has buffered the body (D18). Banned clients still upload. The bouncer's
`on-client-session` message rejects earlier.

**C** is feasible because one SPOA can serve several `spoe-agent` sections: the
agent only sees message names, and HAProxy applies each agent's `var-prefix` to the
`set-var` actions. Answering `crowdsec-tcp` with `remediation=ban|allow` makes the
bouncer's `http-request return ... if { var(txn.crowdsec.remediation) -m str "ban" }`
rules work unchanged. Returning `captcha` without the captcha variables would
render a broken page, so map it to `ban` or `allow` by config, as the bouncer
itself does for hosts without captcha config (`v0.4.1:pkg/spoa/root.go:615-618`).

`src` is the client only if HAProxy sees the client. Behind a CDN or load balancer
it is the proxy's address, unless HAProxy rewrites it (`http-request set-src`,
PROXY protocol). The bouncer has the same constraint. HAProxy may hand over IPv4 as
`::ffff:a.b.c.d`; normalise with `IpAddr::to_canonical` before the lookup.

## Captcha, AppSec and the rest: what to skip

| Feature | Lines in the bouncer | Verdict for us |
| --- | --- | --- |
| Ban on `Ip` and `Range` | dataset about 1.2k, mostly concurrency plumbing | **build** |
| Usage metrics to LAPI | about 230 | **build**: without it, `cscli metrics` shows nothing |
| Captcha | about 1.1k Go, plus templates and HAProxy rules | skip; treat `captcha` as `ban` or ignore, by config |
| AppSec forwarding and challenges | about 520 Go, plus a second HTTP listener | skip: it is a second WAF, and foulwaf is the WAF |
| Country decisions, GeoIP | about 270, plus MaxMind databases | skip in v1; `Country` decisions are ignored and counted |
| `AS` scope | not handled by the bouncer either | skip |
| Per-host config | about 200 | skip; foulwaf already has per-application config |
| Live mode | not used by the bouncer | skip |

## Data structure in Rust

Shape: one writer thread, many readers on the request path. The writer keeps the
truth as `HashMap<(Scope, value, type, origin), ...>`, applies each delta, then
builds an immutable snapshot and publishes it with one atomic swap. Readers load the
snapshot without a lock. That is the Go bouncer's design without per-entry atomics,
and the same pattern as D31's program swap.

Snapshot candidates:

| Structure | Lookup | Deps | Verdict for us |
| --- | --- | --- | --- |
| `HashMap<IpAddr, Hit>` for `Ip` + `prefix_trie::PrefixMap<Ipv4Net/Ipv6Net, Hit>` for `Range` (LPM via `get_lpm`) | O(1) + O(prefix depth; h ≤ 7 for IPv4, ≤ 26 for IPv6, from the crate's README) | `prefix-trie`, `ipnet` | **recommended**; mirrors the bouncer's `IPMap` + bart split |
| Sorted, merged `Vec<(start, end, Hit)>` per family, binary search | O(log n), about 17 steps at 100k | none | fine too; overlapping ranges with different origins need splitting, which costs code |
| `ip_network_table` (treebitmap) | LPM | 2 crates, last release 2021 | stale |
| `iprange` | membership only, no value | last release 2022 | no origin for metrics |

crates.io, 2026-12-15:

| Crate | Version | Downloads | Last release | Licence | Note |
| --- | --- | --- | --- | --- | --- |
| `prefix-trie` | 0.10.2 | 45M | 2026-11 | MIT OR Apache-2.0 | LPM, IPv4 and IPv6, optional `ipnet` feature |
| `ipnet` | 2.12.3 | 847M | 2026-11 | MIT OR Apache-2.0 | prefix types |
| `ip_network_table` | 0.2.0 | 9.9M | 2021-07 | BSD-2-Clause | treebitmap |
| `iprange` | 0.6.7 | 7.6M | 2022-01 | MIT | set only |
| `ipnet-trie` | 0.3.1 | 0.6M | 2026-07 | MIT | alternative |
| `iptrie` | 0.11.2 | 0.2M | 2026-09 | MIT | alternative |
| `arc-swap` | 1.9.5 | 472M | 2026-11 | MIT OR Apache-2.0 | snapshot swap; `RwLock<Arc<_>>` also works |
| `ureq` | 3.6.0 | 313M | 2026-12 | MIT OR Apache-2.0 | blocking HTTP with rustls |

(The Rust crate named `bart` is a template engine, not the Go trie.)

The HTTP client should be blocking (`ureq`) on its own thread: the runtime has no
async runtime dependency (D29). `reqwest` would pull tokio into the runtime.

**No Rust CrowdSec client exists.** A crates.io search for `crowdsec` returns 8
crates; none is a LAPI client. The only one mentioning CrowdSec,
`jeffersongoncalves-laravel-rust-ip-reputation` 0.2.0 (23 downloads), queries the
CTI reputation API. The names `crowdsec`, `crowdsec-bouncer`, `crowdsec-client`,
`crowdsec-rs`, `crowdsec-lapi` and `cs-bouncer` are free. The client is small
enough to write: one GET, one POST, serde structs for six types.

## Effort

| Part | Minimal (lines) | Notes |
| --- | --- | --- |
| LAPI client: stream GET, usage-metrics POST, API key, CA file, client cert, `insecure_skip_verify` | 200 | `ureq` + rustls |
| Models, serde, duration parsing | 100 | tolerate `null` lists and unknown fields |
| Store: writer map, snapshot build, lookup, IPv4-mapped normalisation | 250 | |
| Puller thread: startup, interval, backoff, shutdown, reload | 150 | |
| Usage-metrics payload and deltas | 120 | |
| Config section and validation | 80 | under a `crowdsec:` key (D30) |
| `metrics` facade counters and gauges | 50 | |
| SPOE glue: check before enqueue, extra variable | 50 | |
| **Production total** | **about 1,000** | |
| Tests: store table tests, fake LAPI over HTTP, one SPOE profile | 500 | |

- **Minimal** (stream + ban + `Ip`/`Range` + usage metrics): about 1.5k lines with
  tests, **4 to 6 days** for one developer *(inferred)*, agent-assisted, including
  a check against a real LAPI in docker compose.
- **Plus option C** (the bouncer's `crowdsec-tcp` contract, ban only): about 100
  lines, half a day.
- **Full parity** (captcha with four providers and JWT cookies, AppSec forwarding
  and challenge relay, GeoIP country and ASN, per-host config, HTML templates and
  HAProxy rules): the bouncer is about 4.9k lines of non-test Go; expect 5 to 6k
  lines of Rust and **4 to 6 weeks** *(inferred)*, plus browser testing for captcha
  and challenges.

## Risks

- **Volume and memory.** The source gives no blocklist size; the bats fixture
  holds 3.8k community-blocklist decisions (`v1.7.5:test/bats/08_metrics_bouncer.bats:237`),
  which is a test value. CrowdSec's public docs put the free community blocklist
  at about 15k IPs and paid blocklists far higher *(not verified in source)*. Size
  for 100k to 1M. Per decision, about 180 bytes of JSON at startup and about 100
  bytes in the writer map *(inferred)*, plus a small snapshot entry: 100k decisions
  cost about 20 MB transient at startup and 10 to 15 MB steady *(inferred)*; 1M is
  ten times that. Two snapshots coexist briefly during a swap. Rebuilding a 100k
  snapshot every 10 s is a few milliseconds of one thread *(inferred)*; if that
  grows, apply deltas to a persistent structure instead.
- **Startup sync.** The first pull can take seconds on a large LAPI. Do not block
  CRS on it: start serving with an empty ban list, log, and expose a
  `foulwaf_crowdsec_synced` gauge and the time of the last good pull.
- **LAPI unavailable.** The bouncer exits at startup and keeps stale data
  forever afterwards. For foulwaf: never let the LAPI take the WAF down (that would
  break D37's enforcing routes for a reason unrelated to CRS); the ban list fails
  open. Keep the last snapshot while the LAPI is away, and expire entries locally
  from `duration` so a long outage cannot keep bans forever. Retry with capped
  backoff. Count errors in `errors_total{kind="crowdsec"}` (D32).
- **Shared cursors.** `LastPull` is per bouncer row on the server. Two foulwaf
  instances with the same key, seen by the LAPI from the same address (same host,
  NAT, a proxy in front of the LAPI), steal each other's deltas and drift apart.
  Document one key per instance, or one per host.
- **Restart and reload.** A restart re-pulls with `startup=true`, which is
  correct. A reload that changes the `crowdsec:` section restarts the puller with
  `startup=true`; one that does not leaves it alone (D31's hash covers the file).
- **Scope of trust.** A LAPI answer is input: cap the decision count and the body
  size, reject unparsable values per decision, never the whole pull.
- **Source address.** Without correct `set-src` or PROXY protocol, the agent bans
  the load balancer.

## Where it plugs in

Recommended name: **`foulwaf-crowdsec`**, in `crates/crowdsec`. It owns the LAPI
client, the decision models, the store and the puller thread, and exposes
something like `Decisions::check(IpAddr) -> Option<Hit>` plus `start(config) ->
Handle`.

- **Not the engine:** the engine is a CRS evaluator with no I/O (D12, D29).
- **Not the SPOE app:** every integration (Envoy, nginx) would need it again, which
  is exactly what D29's runtime layer exists to avoid.
- **The runtime wires it**, behind a cargo feature `crowdsec`: it reads the
  `crowdsec:` section (D30's rule for integration-specific settings applies to any
  subsystem), starts the puller, reloads it (D31), records metrics (D32), and offers
  the check before a request enters the queue. The SPOE app only maps a hit to its
  answer and the extra variable. A separate crate rather than a module of the
  runtime keeps `ureq`, rustls and the trie out of builds that do not want them,
  and answers D25's revisit trigger ("code that fits neither its app nor
  `foulwaf-runtime`") without bending the layout.

## Proposed decisions

These are proposals, not recorded decisions.

- Add CrowdSec support as `crates/crowdsec` (`foulwaf-crowdsec`), wired by
  `foulwaf-runtime` behind a `crowdsec` cargo feature, configured under a
  `crowdsec:` YAML key.
- Pull with `GET /v1/decisions/stream` only: `startup=true` once, then deltas every
  10 s by default; API key or client certificate; no live mode.
- Enforce `ban` on `Ip` and `Range` scopes. `captcha` maps to `ban` or is ignored,
  by config (default: ignore). Ignore and count other types and scopes.
- Check `src-ip` from the existing `coraza-req` message before queueing; answer
  with the normal deny (D15, D38) plus a `crowdsec` variable naming type and origin.
  No HAProxy or n42-gateway change.
- The ban list fails open: start without waiting for the LAPI, keep the last
  snapshot on errors, expire entries locally from `duration`.
- Push usage metrics to `/v1/usage-metrics` every 15 minutes, with the bouncer's
  item names (`active_decisions`, `dropped`, `processed`), so `cscli metrics`
  works.
- Skip captcha, AppSec forwarding, challenges, GeoIP and per-host config. Revisit
  the bouncer's `crowdsec-tcp` contract (option C) when a user wants to migrate off
  cs-haproxy-spoa-bouncer.
