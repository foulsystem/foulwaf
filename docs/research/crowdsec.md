# Research: CrowdSec decisions in the SPOE agent

Status: decided in D41, D81, D230, D232, D235, D253, D254 and D256.

Sources: cs-haproxy-spoa-bouncer at tag `v0.4.1` (HEAD `f3a79a1`), go-cs-bouncer
`v0.0.21` (the version the bouncer's `go.mod` pins), CrowdSec `v1.7.0` to `v1.8.3`
(LAPI handlers and `pkg/models/localapi_swagger.yaml`, read with
`git show <tag>:<path>`), the answers of six LAPI releases recorded in
`crates/crowdsec/tests/fixtures/` (cited as `fixtures:<step>`), crates.io on
2026-12-15 and 2026-12-27, gin `v1.10.0` and `v1.11.0` (what CrowdSec's `go.mod`
pins at v1.7.0 and from v1.7.8 on; cited as `gin <tag>:<file>:<line>`), and, for
[Kubernetes](#in-kubernetes-when-the-network-rewrites-the-source-address), the
documentation of Kubernetes and Cilium. Bouncer citations are `v0.4.1:<path>:<line>`,
go-cs-bouncer `csb:<file>:<line>`, CrowdSec `<tag>:<path>:<line>`, where a bare
`decisions.go` is `pkg/apiserver/controllers/v1/decisions.go` and a bare
`api_key.go` is `pkg/apiserver/middlewares/v1/api_key.go`. Numbers marked
*(inferred)* were not measured.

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
| `active_decisions` | `ip` | `origin`, `ip_type`, `scope` | gauge |
| `dropped` | `request` | `origin`, `ip_type` | delta since last push |
| `processed` | `request` | `origin`, `ip_type` | delta since last push |

This is what `cscli metrics` shows per bouncer.

## The LAPI contract we need

foulwaf supports every LAPI release from v1.7.0 on, v1.7.x and v1.8.x, with one
client and no version switch (D230). This section is what that takes: what the LAPI
does, per release, read in its source and then recorded from six releases
(`crates/crowdsec/tests/fixtures/README.md` lists the steps). Where the reading and
a recording disagreed, the recording is what is written here, and
[Read against recorded](#read-against-recorded) names the difference.

| Release | Commit | Date | Read | Recorded |
| --- | --- | --- | --- | --- |
| v1.7.0 | `c3036e21` | 2025-09-01 | yes | yes |
| v1.7.1 to v1.7.7 | | | the commits on the files below; v1.7.5 (`6787990e`) in full | no |
| v1.7.8 | `63227459` | 2026-05-11 | yes | yes |
| v1.8.0 | `cc76dbbc` | 2026-08-31 | yes | yes |
| v1.8.1 | `909b5157` | 2026-09-03 | yes | yes |
| v1.8.2 | `3d369d64` | 2026-10-26 | the commits on the files below | yes |
| v1.8.3 | `8a7a1774` | 2026-12-04 | the commits on the files below | yes |

The files: `pkg/apiserver/controllers/v1/decisions.go`,
`pkg/apiserver/controllers/v1/usagemetrics.go`,
`pkg/apiserver/controllers/controller.go`,
`pkg/apiserver/middlewares/v1/api_key.go`, `pkg/database/decisions.go`,
`pkg/database/decisionfilter.go`, `pkg/database/bouncers.go`,
`pkg/models/localapi_swagger.yaml`, `pkg/fflag/crowdsec.go`. v1.7.8 is not an
ancestor of v1.8.0: the v1.7 branch received backports after v1.8 forked.
v1.7.1 to v1.7.7 are not recorded, by D230's rule (the first and the newest patch
release of a minor, and any release that touches the stream): none of their
commits on these files was seen to change an answer of the stream.

### Routes and authentication

- **Base path** `/v1` (`v1.8.3:pkg/models/localapi_swagger.yaml:9`). Under the API
  key: `GET|HEAD /v1/decisions` and `GET|HEAD /v1/decisions/stream`;
  `POST /v1/usage-metrics` takes an API key or a machine JWT
  (`v1.7.0:pkg/apiserver/controllers/controller.go:142-151`, `v1.8.3:…:149-158`).
  Another method is a 405 with an `Allow` header and no body
  (`fixtures:26-post-stream`).
- **Key.** Header `X-Api-Key` (`v1.7.0:api_key.go:20`, `v1.8.1:api_key.go:21`),
  compared by its SHA-512 (`v1.8.1:api_key.go:147`); or a TLS client certificate
  whose OU is allowed, the bouncer then being `<CN>@<address>`
  (`v1.8.1:api_key.go:87-134`). go-cs-bouncer refuses both at once
  (`csb:client.go:22-24`).
- **A wrong key or no key** is a 403 with `{"message":"access forbidden"}`
  (`v1.8.1:api_key.go:236`; `fixtures:23-wrong-key`, `fixtures:24-no-key`), on
  every route and release. No route answers 401 to a bouncer: the handlers' 401
  `not allowed` (`v1.8.1:decisions.go:282`) needs a request that passed the
  middleware without a bouncer, which the middleware does not produce.
- **`User-Agent`.** The middleware splits it on `/` and stores the two parts as the
  bouncer's type and version, which `cscli bouncers list` shows
  (`v1.7.0:api_key.go:231-240`, `v1.8.1:api_key.go:261-270`); another shape is
  logged as `bad user agent` and stored with the version `N/A`, and the request is
  served. The bouncer sends `<name>/<version>`
  (`v0.4.1:cmd/root.go:87`). The recordings send `foulwaf-fixtures/0.0.0` and the
  LAPI lists type `foulwaf-fixtures`, version `0.0.0`
  (`fixtures:40-shared-one-address`).
- **`HEAD`** checks the key and nothing else: no address, no row created, no
  cursor moved (`v1.8.1:api_key.go:151-165`, `v1.8.1:decisions.go:287-292`). The
  answer is 200, `text/plain`, no body (`fixtures:18-head`). It is the way to test
  a key without disturbing a stream.
- **Compression.** The LAPI decompresses a gzip request and never compresses an
  answer (`v1.8.3:pkg/apiserver/controllers/controller.go:106`,
  `gzip.WithDecompressOnly()`; `fixtures:17-startup-gzip` has no
  `Content-Encoding`).
- **Rate limits.** None in the LAPI's routes on any release read. From v1.8.2 an
  operator can cap the stream pulls in flight (`decisions_stream.max_concurrent_requests`,
  0 by default, which is no limit): a pull that waits longer than `max_queue_wait`
  (10 s) gets a **503 with no body**, and its cursor does not move
  (`v1.8.2:pkg/csconfig/api.go:254-267`, `v1.8.2:decisions.go:276-296`).

### What a bouncer is

The LAPI keeps one row per bouncer, and the row holds the cursor. A row is found by
**the key and the source address of the request**, in this order
(`v1.8.1:api_key.go:136-217`; `v1.7.0:api_key.go:110-187`):

1. the row with that key and that address (`SelectBouncerWithIP`,
   `v1.8.1:api_key.go:167`);
2. otherwise, when a row has that key: a new row named `<name>@<address>`, marked
   `auto_created` (`v1.8.1:api_key.go:184-210`). The first request a key ever makes
   finds its row with an empty address and gives it its own
   (`v1.8.1:api_key.go:250-252`), so the first client keeps the name and each
   other address gets a `<name>@<address>` row.

So a key used from two addresses is two bouncers, each with its cursor, and a key
used by two clients from one address is one bouncer, with one cursor. Both were
recorded, with the same result on the six releases:

- **One key, two addresses** (`fixtures:41-shared-two-addresses`): each client
  gets every addition and every deletion; a `startup=true` by one does not disturb
  the other. The LAPI lists `apart` and `apart@172.21.0.4`.
- **One key, one address** (`fixtures:40-shared-one-address`): the client that
  pulls first gets the delta and the other gets nothing, for an addition and for a
  deletion; a `startup=true` by one moves the cursor past an addition the other
  never sees. The second client keeps a ban list that is wrong until its next
  startup. Run with foulwaf's own puller at v1.8.3 (2026-12-28): of 5 bans added
  while three pullers shared a key and an address, two pullers got one each and
  the third, there for a few seconds, the other 3. None saw a failure.

What follows for a deployment:

- Pods that each have their own address (Wiremind: many HAProxy pods, one key) are
  as many bouncers. Nothing is lost. The rows pile up as pods come and go, unless
  the LAPI's `db_config.flush.bouncers_autodelete` removes the ones that stopped
  pulling (`v1.8.3:pkg/csconfig/database.go:67`, `v1.8.3:pkg/database/flush.go:94-112`).
- Two clients behind one address (two agents on a host, a NAT, a proxy in front of
  the LAPI, **an agent beside a bouncer in the same pod with the bouncer's key**)
  share a cursor and lose deltas. Each needs its own key.
- The address is what gin's `ClientIP()` returns (`v1.7.0:api_key.go:117`,
  `v1.8.1:api_key.go:143`): the peer address of the TCP connection, unless the
  LAPI's configuration sets `use_forwarded_for_headers` or `trusted_proxies`, in
  which case a forwarded header from a trusted proxy is read
  (`v1.8.1:pkg/apiserver/apiserver.go:143-157`,
  `v1.8.1:pkg/csconfig/api.go:417-422`). Behind a proxy the LAPI does not trust it
  is the proxy's address.
- Several LAPI replicas on one database share the rows, so the replica that
  answers does not matter to the cursor.
- v1.7.0 names the new row after the first row found with the key, so a third
  address can be `<name>@<a>@<b>` (`v1.7.0:api_key.go:176`); v1.7.1 strips the
  addresses first (`dbe9ff05`, `v1.8.1:api_key.go:41-56`, `:206`). Cosmetic.
- Until v1.8.2, two first requests made at the same time from a new address race
  to create the row and the loser is answered 403 once; v1.8.3 reads the row the
  winner created (`523ecb54`, `v1.8.3:api_key.go:221-224`). A client makes its
  first request alone and retries a 403.
- `GET /v1/decisions` (live mode) sets the same row's `last_pull` when it is older
  than a minute (`v1.7.0:decisions.go:77-78`, `v1.8.1:decisions.go:92-93`): a
  client that mixes live queries with the stream loses deletions on every release
  and additions on v1.7. foulwaf never calls it.

#### In Kubernetes: when the network rewrites the source address

"Pods that each have their own address" holds while the packet reaches the LAPI
with the pod's address as its source. When something on the way rewrites it to
the node's, every HAProxy pod of that node is one row, `<name>@<node address>`,
and they steal each other's deltas as two clients behind one address do
(`fixtures:40-shared-one-address`). Read in the documentation of Kubernetes
(kubernetes/website `main` on 2026-12-27) and of Cilium 1.20; **none of it was
run on a cluster**:

| Path from the agent to the LAPI | Source address the LAPI sees |
| --- | --- |
| a `ClusterIP` Service, from a pod of the same cluster | the pod's: "Packets sent to ClusterIP from within the cluster are never source NAT'd if you're running kube-proxy in iptables mode, (the default)" (`content/en/docs/tutorials/services/source-ip.md:78-81`). kube-proxy's `--masquerade-all` changes that: "SNAT all traffic sent via Service cluster IPs" (the kube-proxy reference page) |
| a `NodePort` or `LoadBalancer` Service, from outside the LAPI's cluster | a node's: both are "source NAT'd by default" (`source-ip.md:170-172`, `:263-265`), the node replacing "the source IP address (SNAT) in the packet with its own IP address" (`:205`); `externalTrafficPolicy: Local` keeps the source (`:218-221`) |
| a LAPI outside the pod network (another cluster, a virtual machine), with Cilium | the node's by default: "Cilium will automatically masquerade the source IP address of all traffic that is leaving the cluster to the IPv4 address of the node" (docs.cilium.io, Masquerading). Not for a destination inside `ipv4-native-routing-cidr` or in the `nonMasqueradeCIDRs` of its ip-masq-agent |
| a proxy or a mesh sidecar in front of the LAPI | the proxy's, unless the LAPI trusts it (above) |

Not verified: the other kube-proxy modes (IPVS, nftables), kube-proxy replaced by
Cilium, other network plugins, and Wiremind's cluster.

**The check, on the real cluster:** with two or more HAProxy pods pulling,
`cscli bouncers list` on the LAPI shows one row per pod, the first under the key's
name and the others as `<name>@<address>`, and the addresses are the pods'
(`kubectl get pods -o wide`). One row for several pods, or a row with a node's
address, means the pods share a cursor: each then needs its own key, or the path
must stop rewriting the address.

#### Which key a client gets

What an operator is told, from the above:

- one key can serve every client the LAPI sees under an address of its own, which
  is what HAProxy pods in one cluster with the LAPI are, once the check above
  passed;
- a client that shares its address with another client needs its own key: two
  agents on one host, clients behind a NAT or a proxy, and, during a migration, an
  agent beside the CrowdSec bouncer it replaces in one pod;
- `HEAD /v1/decisions/stream` tests a key without creating a row or moving a
  cursor.

### The stream

`GET /v1/decisions/stream` (`v1.8.3:pkg/models/localapi_swagger.yaml:27-74`; the
same lines since v1.7.0).

| Parameter | Default | Effect |
| --- | --- | --- |
| `startup` | absent | only the value `true` counts (`v1.7.0:decisions.go:270`, `:334-335`, `v1.8.1:decisions.go:300-301`): every active decision, and every expired one still in the database |
| `scopes` | `ip,range` (`v1.7.0:decisions.go:414-417`, `v1.8.1:decisions.go:295-298`) | comma-separated, any case; known: `ip`, `range`, `country`, `as` (`v1.7.0:pkg/database/decisionfilter.go:45-59`) |
| `origins` | all | comma-separated, exact |
| `scenarios_containing`, `scenarios_not_containing` | none | comma-separated, case-insensitive substrings |
| `dedup` | on | not in the swagger; `dedup=false` turns the "longest decision" rule off (`v1.7.0:pkg/database/decisions.go:33`, `v1.8.1:…:36`) |

The whole query string goes to the database filter
(`v1.7.0:pkg/database/decisionfilter.go:38-104`, `v1.8.3:…:36-100`), so `type`,
`value`, `ip`, `range`, `contains`, `simulated`, `limit`, `offset` and `id_gt` act
on the stream too, undocumented; `limit` and `id_gt` are the LAPI's own paging keys
and a client that sent them would break it. A key the filter does not know is
ignored. `community_pull` and `additional_pull` are options of CrowdSec's Go client
for the Central API (`v1.7.0:pkg/apiclient/decisions_service.go:32-55`), not
parameters of the LAPI. There is no documented type filter: `captcha` and custom
decisions arrive (`fixtures:07-delta-kinds`).

**The answer** is one JSON document with the lists `new` and `deleted`
(`v1.8.3:pkg/models/localapi_swagger.yaml:1162-1169`). A decision has, in this
order on every release, `duration`, `id`, `origin`, `scenario`, `scope`, `type`,
`uuid`, `value` (`v1.8.1:decisions.go:40-53`); the swagger's `until` and
`simulated` (`:1089-1130`) are not sent. `duration` is a Go duration, the time left
rounded to the second (`3h59m58s`; `0s` or negative in `deleted`). `scope` is `Ip`,
`Range`, `Country` or `AS` as `cscli` writes them (`fixtures:08-startup-all-scopes`);
match it case-insensitively, as the bouncer does (`v0.4.1:pkg/dataset/root.go:65`).
An IPv4-mapped IPv6 address is stored and sent as written, `::ffff:192.0.2.3`,
scope `Ip` (`fixtures:07-delta-kinds`).

The framing and the punctuation differ between releases:

| | v1.7.0 to v1.7.7 | v1.7.8 and v1.8.x |
| --- | --- | --- |
| Framing | `Content-Length`; `Transfer-Encoding: chunked` once the body is large (Go's HTTP server: `fixtures:50-startup-big`, 8.9 MB) | always `Transfer-Encoding: chunked` (`fixtures:16-startup-decisions-raw`) |
| `Content-Type` | `application/json; charset=utf-8` | `application/json` |
| An empty answer | `{"deleted":null,"new":null}` | `{"new": [], "deleted": []}` |
| Key order | `deleted`, `new` | `new`, `deleted` |
| An empty list | `null` | `[]` |
| A database error | 500 `{"message":"…"}` | 200 and a well-formed document cut short (below) |
| Where | `StreamDecisionNonChunked`, `v1.7.0:decisions.go:322-392` | `streamDecisions`, `v1.7.8:decisions.go:294-360`, `v1.8.1:decisions.go:229-275` |

v1.7.0 to v1.7.7 answer in the right-hand form when the LAPI runs with
`CROWDSEC_FEATURE_CHUNKED_DECISIONS_STREAM=true`
(`v1.7.0:pkg/fflag/crowdsec.go:7`, `v1.7.0:decisions.go:419`). `ef8e8c5d` (#4413)
made it the only form in v1.8.0 and `96da70cd` backported that to v1.7.8, where the
flag is deprecated and does nothing (`v1.7.8:pkg/fflag/crowdsec.go:9`). No release
has a configuration key that brings the left-hand form back.

**A database error in the chunked form is not visible in the answer.** The status
and `{"new": [` are sent before the first query. When the query of the active
decisions fails, the handler closes the document with `], "deleted": []}`; when
the query of the expired ones fails, with `]}` (`v1.8.1:decisions.go:236-241`,
`:263-268`; `v1.7.8:decisions.go:308`, `:319`, `:331`, `:349`). The client gets
200 and valid JSON holding fewer decisions than exist. Recorded with a filter the
database layer refuses: 500 on v1.7.0, 200 with two empty lists from v1.7.8 on
(`fixtures:25-stream-bad-filter`). The cursor does not move after such an answer
(`v1.8.1:decisions.go:322-328`), so a delta repeats itself on the next pull and
nothing is lost; a **startup** that is cut short looks like a smaller ban list.

### The cursor

| | v1.7.x | v1.8.x |
| --- | --- | --- |
| `new` in a delta | active decisions with `created_at` after the row's `last_pull` (`v1.7.0:pkg/database/decisions.go:195-203`, `v1.7.8:…:201-211`) | active decisions with an id above the row's `stream_cursor`: read at `v1.8.1:decisions.go:313`, passed as the first id at `:236`, made the `id_gt` filter at `:178-181` (`d591245b`, #4620) |
| `deleted` in a delta | decisions whose `until` is past and after `last_pull` minus two seconds (`v1.7.0:decisions.go:374-380`, `v1.7.8:decisions.go:339-346`) | the same (`v1.8.1:decisions.go:250-259`) |
| Moved | `last_pull` becomes the time the request arrived, when the handler ends without an error (`v1.7.0:decisions.go:425-431`, `v1.7.8:decisions.go:387-392`) | `stream_cursor` becomes the highest decision id, read before the answer is written, and `last_pull` as before (`v1.8.1:decisions.go:306`, `:322-328`, `v1.8.1:pkg/database/bouncers.go:143-146`) |
| `startup=true` | every active decision, every expired one in the database; moves `last_pull` | the same with the cursor taken as 0 (`v1.8.1:decisions.go:314-318`); moves both |

What the client can rely on, on every release:

- A deleted decision (`cscli decisions delete`) has its
  `until` set to the time of the deletion, so a deletion and an expiry are the
  same thing to the stream: the decision comes in `deleted` on the first delta
  after its end (`fixtures:04-delta-delete`, `fixtures:13-delta-expired`), and
  again on every delta that starts within two seconds of the one before
  (`fixtures:05a-delta-delete-again`, `fixtures:05b-delta-delete-lookback`), then
  no more (`fixtures:06-delta-nothing`, `fixtures:14-delta-after-expired`). A
  client that stops pulling for longer than a decision's life never hears of its
  end from a delta: it expires the decision itself from `duration`.
- Not every end comes in `deleted`: the LAPI also removes active decisions from
  its database, and no delta names those. A client that keeps decisions by id
  holds them until their own end or the next startup pull. The cases:
  - an update of the community blocklist or of a subscribed one deletes the older
    decisions of the same origin and value, then inserts new ones with new ids
    (`v1.7.0:pkg/database/alerts.go:336-341`,
    `v1.8.3:pkg/database/alerts.go:332-337`). Run at v1.7.0 and v1.8.3: after
    three renewals of a list of 2 addresses the LAPI has 2 decisions and such a
    client 8, and a deletion by address then names the last id alone;
  - `cscli alerts delete` (`v1.7.0:pkg/database/alerts.go:892`, `:929`,
    `v1.8.3:pkg/database/alerts.go:922`, `:959`; run at v1.7.0, v1.7.8, v1.8.0
    and v1.8.3);
  - a LAPI that comes back on an empty database with the same API key: the next
    delta is a 200 (run at v1.7.0 and v1.8.3);
  - on v1.7, the flush of the alerts past `max_items`, whose active decisions go
    with them (`v1.7.0:pkg/database/flush.go:294`; read, not run). v1.8 keeps an
    alert that has one (`v1.8.3:pkg/database/flush.go:355-360`).
- A startup's `deleted` holds every expired decision the LAPI has not yet flushed
  from its database, whatever its age (`fixtures:15-startup-decisions`). It is not
  a list of what the client holds.
- A delta right after a startup is empty (`fixtures:19-delta-after-startup`).
- A status other than 200 leaves the cursor where it was. A 200 the client did
  not receive whole can have moved it, because a client that went away is not
  always an error to the handler *(read in the source, not reproduced)*:
  - the non-chunked form of v1.7.0 to v1.7.7 writes the document with `gctx.JSON`
    and returns no error (`v1.7.0:decisions.go:357-359`, `:389-391`); gin keeps a
    failed write to itself (`gin v1.10.0:context.go:960-964`);
  - the chunked form checks the write of each decision
    (`v1.7.8:decisions.go:271-274`, `v1.8.1:decisions.go:206-210`) and neither the
    brackets nor the last flush (`v1.8.1:decisions.go:271-272`; gin's `Flush`
    returns nothing, `gin v1.11.0:response_writer.go:127-130`). An answer that fits the
    server's buffers, which a delta does, is written without an error whether or
    not it reaches the client.

  The next delta then skips what the lost one held. The client can tell: the
  answer did not end, or did not parse. A `startup=true` pull after any failed
  pull repairs it (D232).

What differs:

- **v1.7 can skip a decision.** `created_at` is the clock of the LAPI replica that
  inserted the alert and `last_pull` the clock of the replica that answered: a
  decision committed after a pull started but stamped before it (one replica is
  enough for that), or written by a replica whose clock is behind *(read in the
  code, not reproduced)*, is never in a delta. Run on 2026-12-28 with one replica,
  5 imports of 5,000 addresses a release and a delta every 0.1 s: the deltas named
  4,000 of the 5,000 in 2 imports at v1.7.0, 3,000 in one and none in four at
  v1.7.8, all of them at v1.8.3; without a pull during the import, v1.7.8 named
  all. With a pull a second, one import at v1.7.8, committed in 0.2 s, lost 1,000.
  The id cursor of v1.8 closes this for one database
  (`v1.8.1:decisions.go:303-305`,
  `v1.8.1:pkg/database/ent/schema/bouncer.go:33-36`). What is left on v1.8 is two
  transactions that take their ids in one order and commit in the other, on a
  database whose sequence allows it *(inferred from the code, not reproduced)*.
  No error tells the client of such a skip, so no pull is made for it: the
  decision is missing until the next `startup=true` pull, within `full_interval`
  (an hour by default; D254, D261).
- **v1.8 resends everything once.** A row that never pulled on v1.8 has cursor 0
  (`v1.8.1:pkg/database/ent/schema/bouncer.go:36`), so the first delta after a
  LAPI is upgraded from v1.7 holds every active decision in `new`; so does a delta
  whose cursor is above the highest id, after a restore
  (`v1.8.1:decisions.go:314-318`). Applying `new` must be idempotent.

Neither is visible in the recordings: one client against one SQLite LAPI gets the
same documents from v1.7.8 and v1.8.3.

### The longest decision

With `dedup` on, the LAPI sends, of the active decisions on one scope, type and
value, only the one that ends last, whatever its origin (`longestDecisionForScopeTypeValue`,
`v1.7.0:pkg/database/decisions.go:137-162`, `v1.8.1:…:159-184`):

- `192.0.2.10` banned for 1 h by `cscli` and for 24 h by a list: only the list's
  decision is sent (`fixtures:09-delta-two-origins`). The origin a client counts a
  dropped request under is the origin of the longest decision.
- `192.0.2.20` banned for 1 h, then for 8 h: only the second
  (`fixtures:10-delta-short-long`). The bouncer keeps the longest per origin
  itself (`v0.4.1:pkg/dataset/types.go:16-24`).
- **The 8 h decision deleted by its id, the 1 h one still active: the delta is
  empty** (`fixtures:11-delta-delete-longest`). The deletion is not sent, because
  the deleted list keeps only values with no active decision; the 1 h decision is
  not sent, because it is older than the cursor. The client goes on denying for
  8 h what the LAPI denies for 1 h, until its next startup. On the six releases.

With `dedup=false` the client gets every decision and every deletion
(`fixtures:09-delta-two-origins-nodedup`, `fixtures:10-delta-short-long-nodedup`,
`fixtures:11-delta-delete-longest-nodedup`) and can keep them by id. The cost is a
larger startup where a value has several decisions, twice the size when every
value has two ([Size and time](#size-and-time)). foulwaf sends it (D232). v1.8.2 fixed a neighbouring case, a simulated
decision hiding a real ban on the same value (`d62718e3`, #4679,
`v1.8.2:pkg/database/decisions.go:158-160`).

### Size and time

A startup with 50,000 imported addresses, per release
(`fixtures:50-startup-big`; SQLite, one client, the LAPI in Docker on an arm64
laptop, one pull each, recorded 2026-12-27): 8.94 MB, 179 bytes a decision, in
0.30 s to 0.52 s. The LAPI reads the decisions in pages of 30,000
(`v1.8.1:decisions.go:162`; configurable from v1.8.2,
`decisions_stream.page_size`, `v1.8.2:pkg/csconfig/api.go:254-260`). v1.7.0 builds
the whole answer before sending it: the first byte came after 0.40 s of 0.41 s,
and its memory rose across the pull (by 17 MiB here, by 60 MiB in the recording
before: one `docker stats` reading each, page cache included). The chunked
releases sent the first byte after 0.15 s to 0.26 s. The delta after it is 26 or
27 bytes, in 26 ms on v1.7.0, 39 ms on v1.7.8 and 5 to 8 ms on v1.8.x.

**What `dedup=false` costs on a startup.** The same pull with `dedup=false`,
then both again after an overlap: a second import on the same 50,000 addresses,
for 48 h where the first is for 24 h, so that every value has two active
decisions of the origin `cscli-import` (an import writes no other origin,
`v1.8.3:cmd/crowdsec-cli/clidecision/import.go:174`, and leaves the decisions
already there: the count below doubles).
Bytes of the body, and seconds to its end:

| Release | `dedup` on | `dedup` off | `dedup` on, overlap | `dedup` off, overlap |
| --- | ---: | ---: | ---: | ---: |
| v1.7.0 | 8,941,154, 0.41 | 8,941,826, 0.33 | 9,252,219, 0.55 | 18,192,145, 0.63 |
| v1.7.8 | 8,941,157, 0.31 | 8,941,829, 0.22 | 9,252,222, 0.47 | 18,192,148, 0.43 |
| v1.8.0 | 8,941,157, 0.32 | 8,941,829, 0.22 | 9,252,222, 0.38 | 18,192,148, 0.43 |
| v1.8.1 | 8,941,157, 0.30 | 8,941,829, 0.23 | 9,252,222, 0.38 | 18,192,148, 0.56 |
| v1.8.2 | 8,941,157, 0.52 | 8,941,830, 0.39 | 9,252,222, 0.54 | 18,192,142, 0.77 |
| v1.8.3 | 8,941,157, 0.33 | 8,941,829, 0.24 | 9,252,222, 0.39 | 18,192,148, 0.46 |
| decisions in `new` | 50,007 | 50,008 | 50,007 | 100,008 |

(`fixtures:51-startup-big-nodedup`, `fixtures:52-startup-big-overlap`,
`fixtures:52-startup-big-overlap-nodedup`. The 7 or 8 decisions over the imported
ones are what the earlier steps left; the count of the first column is that of
the third, the step itself does not count. Every answer is 200 and chunked,
v1.7.0's included.)

- **Without an overlap `dedup=false` costs nothing**: 672 or 673 bytes more, for
  the one value of the earlier steps that has two decisions, and the pull is not
  slower (0.22 s to 0.39 s against 0.30 s to 0.52 s; it ran second, on a database
  the first pull had read, so the difference itself is not a measure). The LAPI
  leaves out the condition that finds the longest decision of each value
  (`v1.8.1:pkg/database/decisions.go:36-37`).
- **With two decisions on every value the startup is twice as large**: 18.19 MB
  against 9.25 MB (1.97 times; 185 bytes a decision, the scenario's name being
  longer), in 0.43 s to 0.77 s against 0.38 s to 0.55 s. The size follows the
  number of active decisions, so a value banned by n decisions costs n times.
- **The client stores what it gets**: a decision per id, 100,008 against 50,007,
  where the overlap is whole.
- The LAPI's memory after each pull is in the `.txt` files; the readings are too
  noisy to compare `dedup` on and off (v1.8.3: 43.84, 56.57, 63.03 and 55.71 MiB
  after the four pulls).

How much real lists overlap was not measured: it depends on the scenarios and
blocklists of the deployment. An address in a blocklist that a scenario also
bans has two decisions.

### Usage metrics

`POST /v1/usage-metrics` (`v1.8.3:pkg/models/localapi_swagger.yaml:709-738`) did
not change between v1.7.0 and v1.8.3 in what a bouncer sends or gets: the six
releases answer the six recorded requests alike. The body is `AllMetrics` with one
`remediation_components[]` entry (`:1197-1211`, `:1255-1270`): `BaseMetrics`
(`:1271-1297`: `version` and `utc_startup_timestamp` required, `os{name,version}`,
`feature_flags`, `metrics[]` of `{meta{window_size_seconds,utc_now_timestamp},
items[]}`, items `{name,value,unit,labels}`) plus `type` and `name`. v1.7.1 added
`os.family` (`cb886e00`), which the bouncer sends (`csb:metrics.go:62-66`) and
v1.7.0 accepts.

| Request | Answer | Fixture |
| --- | --- | --- |
| the bouncer's payload | 201, no body (`v1.8.3:pkg/apiserver/controllers/v1/usagemetrics.go:204`) | `30-usage-metrics` |
| `{}` | 400 `Missing remediation component data` (`:141-142`) | `31-usage-metrics-empty` |
| a component without `version` or `utc_startup_timestamp` | 422 `validation failure list: …` (`:149-152`) | `32-usage-metrics-invalid` |
| two components | 400 `Payload has more than one remediation component` (`:163`) | `33-usage-metrics-two` |
| not JSON | 400 with the parser's message (`:41`) | `34-usage-metrics-not-json` |
| a wrong key | 403 `access forbidden` | `35-usage-metrics-wrong-key` |

A 404 means a LAPI older than the route (before v1.7.0); the bouncer logs a warning
and goes on (`csb:metrics.go:102-104`). A request under the API key finds the
bouncer's row as the stream does, by key and address.

### What differs, and what the client does

| What differs | Releases | What the client does so that it does not matter |
| --- | --- | --- |
| `Content-Length` or chunked | chunked always from v1.7.8; before, by size or by flag | reads both framings on every answer |
| `null` or `[]`, key order, spacing, `charset` | v1.7.0 to v1.7.7 against the rest | parses JSON by key; takes a `null`, absent or empty list as empty; ignores unknown keys; does not compare `Content-Type` |
| a database error: 500, or 200 with a document cut short | 500 before v1.7.8 (without the flag); 200 after | takes any status but 200 as a failed pull and keeps its list; a 200 startup replaces the list whatever it holds, one cut short included (D232) |
| the delta cursor: a time, or a decision id | v1.7.x, v1.8.x | sends no cursor and keeps none: the LAPI holds it. Applies `new` idempotently, by decision id. After a failed pull, pulls with `startup=true` (D232), which repairs a delta lost in flight; what a v1.7 delta skips without an error stays until the next `startup=true` pull, within `full_interval` (D261) |
| 503 with no body from the stream | v1.8.2 on, when the operator sets a limit | a failed pull like another: keeps its list and pulls again on D232's schedule |
| 403 on the first requests of a new address | until v1.8.2 | makes the first request alone; takes a 403 as a failed pull like another and says so in the log |
| the row's name on a third address | v1.7.0 | nothing |
| the page size, the simulated-decision fix, the bulk sizes | v1.8.2 | nothing |

What does not differ and the client still has to get right: one key per client
behind one address; `dedup=false`; local expiry from `duration`; `startup=true` only as
the literal `true`; a `User-Agent` of the form `<type>/<version>`; no call to
`GET /v1/decisions`.

How it is checked: the tests of `foulwaf-crowdsec` parse every recorded answer of
every release and compare the fields that do not move between two recordings
(the fixtures' README names them); `record.sh` records a new release with one more
argument.

### Read against recorded

Where reading the source first gave another answer than the recording:

- **v1.7.0 chunks a large answer.** The non-chunked handler calls `gctx.JSON`,
  which reads as "`Content-Length` always". Go's HTTP server chunks a body it
  cannot buffer: the 50,000-decision startup of v1.7.0 has
  `Transfer-Encoding: chunked` (`fixtures:50-startup-big`). The client needs both
  framings even for v1.7.0 alone.
- **The cursor change of v1.8.0 changes no recorded answer.** The reading
  predicted a different delta for two clients sharing a key; the recordings are
  identical from v1.7.8 to v1.8.3, because the row, not the cursor's type, decides
  who gets a delta.
- **A filter error is a 200 on the chunked releases**, found by recording
  (`fixtures:25-stream-bad-filter`), then confirmed in the source.
- **The deletion of the longest decision is silent** with `dedup` on
  (`fixtures:11-delta-delete-longest`), found by recording.

### What this note said before and is not true

For v1.8, and in three cases for v1.7 as well:

- "Either list can be `null`": only on v1.7.0 to v1.7.7 without the flag. Since
  v1.7.8 they are `[]`.
- "the server sends decisions created since the bouncer's `LastPull`": v1.7 only.
  v1.8 sends the decisions whose id is above the row's `stream_cursor`.
- "`LastPull` […] moves only after a successful answer": it moves after an answer
  the handler wrote without an error, received or not ([The cursor](#the-cursor)).
- "a feature flag streams it as chunked JSON": the flag exists on v1.7.0 to v1.7.7
  only; from v1.7.8 chunked is the only form.
- "There is no type filter": none documented; `type=` reaches the database filter
  on every release.
- The routes were cited at `controller.go:139-151` of v1.7.5; they are at
  `:142-151` in v1.7.0 and `:149-158` in v1.8.3.
- The usage-metrics table gave `active_decisions` two labels and `processed` one:
  the bouncer sends `origin`, `ip_type` and `scope` for the first and `origin` and
  `ip_type` for the third (`v0.4.1:cmd/metrics.go:43-93`).
- "Two foulwaf instances with the same key, seen by the LAPI from the same
  address […] steal each other's deltas": true, and recorded; what was missing is
  that the same holds for an agent and a bouncer sharing a key in one pod, and that
  pods with their own addresses are safe on v1.7 as on v1.8.

The minimal subset: `GET /v1/decisions/stream` with `dedup=false`, with
`startup=true` at the start, every hour and after a failed pull, without it every
10 s, both by default (D232, D254, D261); an API key, over `http`; keep `type == ban` on scopes `Ip` and
`Range`; no usage metrics (D235). Live mode (`GET /v1/decisions?ip=` per
request, `csb:live_bouncer.go:89-108`) is not worth it: it puts a LAPI round trip
on the request path, and it moves the stream's cursor.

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
(`action=deny`, `status=403`, D38) and HAProxy's existing deny rule applies. No
variable names the decision: the audit line names the list that matched (D235).
In detect mode the ban is only logged, which gives D19's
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
| Usage metrics to LAPI | about 230 | skip (D235): `cscli metrics` shows nothing for foulwaf; its own metrics hold the counts |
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
| `HashMap<IpAddr, Hit>` for `Ip` + `prefix_trie::PrefixMap<Ipv4Net/Ipv6Net, Hit>` for `Range` (LPM via `get_lpm`) | O(1) + O(prefix depth; h ≤ 7 for IPv4, ≤ 26 for IPv6, from the crate's README) | `prefix-trie`, `ipnet` | D41's choice, replaced by D81; mirrors the bouncer's `IPMap` + bart split |
| Sorted, merged `Vec<(start, end, Hit)>` per family, binary search | O(log n), about 17 steps at 100k | none | **chosen (D81)**; overlapping ranges with different origins need splitting, which costs code |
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
| `ureq` | 3.6.0 (3.6.1 on 2026-12-27) | 313M | 2026-12 | MIT OR Apache-2.0 | blocking HTTP with rustls |

(The Rust crate named `bart` is a template engine, not the Go trie.)

The HTTP client should be blocking (`ureq`) on its own thread: the runtime has no
async runtime dependency (D29). `reqwest` would pull tokio into the runtime.
[What the HTTP client costs](#what-the-http-client-costs-2026-12-27) measures
`ureq` in the release binary, with and without TLS, against a client written by
hand.

**No Rust CrowdSec client exists.** A crates.io search for `crowdsec` returns 8
crates; none is a LAPI client. The only one mentioning CrowdSec,
`jeffersongoncalves-laravel-rust-ip-reputation` 0.2.0 (23 downloads), queries the
CTI reputation API. The names `crowdsec`, `crowdsec-bouncer`, `crowdsec-client`,
`crowdsec-rs`, `crowdsec-lapi` and `cs-bouncer` are free. The client is small
enough to write: one GET, one POST, serde structs for six types.

## What the HTTP client costs (2026-12-27)

Measured on `origin/main` at `5b7ce6bf` (foulwaf 0.4.0) with throwaway code that is
not in the tree: `foulwaf-crowdsec` got one function that pulls the stream once
(`ureq` 3.6.1, an `X-Api-Key` header, timeouts, no redirect, the body read into
serde structs by `serde_json`, which the workspace already has), and `foulwaf-spoa`
called it behind a cargo feature, so that nothing of it is stripped as dead code.
Each binary was built as the release is (`justfile:160-215`), natively for aarch64
and under emulation for x86_64 on an arm64 host, and each pulled two decisions from
a v1.8.3 LAPI.

| Variant | aarch64 musl, bytes | over (a) | x86_64 musl, bytes | over (a) | `Cargo.lock` | Crates built | Unvetted |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| (a) `origin/main` | 7,541,304 | | 8,347,648 | | 263 | 163 | 0 |
| (b) `ureq`, no TLS | 7,840,952 | +299,648 (4.0 %) | 8,682,488 | +334,840 (4.0 %) | +3 | +3 | 3 |
| (c) `ureq`, rustls, `ring` | 8,930,536 | +1,389,232 (18.4 %) | 10,030,768 | +1,683,120 (20.2 %) | +11 | +11 | 20 |
| (d) `ureq`, rustls, `aws-lc-rs` | 10,239,544 | +2,698,240 (35.8 %) | 12,155,216 | +3,807,568 (45.6 %) | +17 | +15 | 26 |

- **Bytes** are the stripped binary's, the file the release ships.
- **`Cargo.lock`** counts packages. (b) adds `ureq`, `ureq-proto` and `utf8-zero`.
  (c) adds `ring`, `rustls`, `rustls-pki-types`, `rustls-webpki`, `subtle`,
  `untrusted`, `zeroize` and `windows-sys` 0.52.0, which `ring` names and Linux
  never builds. (d) adds to those `aws-lc-rs`, `aws-lc-sys`, `cmake`, `dunce`,
  `jobserver` and `pkg-config`; `ring` stays in the lock and is not built.
- **Crates built** is what `cargo tree` lists for `foulwaf-spoa` and the target,
  build dependencies included (165 for x86_64, with the same additions);
  `foulwaf-crowdsec` itself is not counted. (c) builds a second `getrandom`
  (0.2.17, already in the lock).
- **Unvetted** is what `cargo vet --locked` reports missing `safe-to-deploy`: each
  is an exemption to record (`just vet-exempt`, D95) or an audit to write. Ten of
  the 20 and of the 26 are the Windows crates under `windows-sys` 0.52.0. `main`
  passes with 58 crates audited, 17 partly and 182 exempted.
- **Licences:** `cargo deny check licenses` passes on the four trees with
  `deny.toml` as it is: its list already has ISC for `rustls-webpki` and
  `untrusted` (D41), and BSD-3-Clause, which `subtle` and `aws-lc-sys` need.
- **Toolchain:** `main` already needs a C compiler (`libmimalloc-sys`, through
  `cc`). `ring` and `aws-lc-sys` compile C and assembly with the same compiler, the
  image's gcc 15.2.0. No CMake, NASM, Perl or Go is in the image, and none was
  needed: `aws-lc-sys` builds the `cmake` crate and does not run CMake on these
  targets. The eight builds succeeded.
- **Not measured:** the Mozilla roots (`webpki-roots`): (c) and (d) read the
  authorities from a PEM file, which is what a private LAPI needs; `ureq`'s `gzip`
  feature, which the LAPI never uses; the release runner's own x86_64 build.

The commands, in `rust:1.100.1-alpine` (the image `justfile` pins, one container
per architecture with `--platform`, the tree at `/src`, `mold file binutils git`
added, `cargo-auditable` 0.7.8 installed):

```sh
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/target RUSTUP_TOOLCHAIN=1.100.1 SOURCE_DATE_EPOCH=0
export CARGO_BUILD_TARGET="$(uname -m)-unknown-linux-musl"
cargo auditable build --profile profiling --locked -p foulwaf-spoa --features crowdsec-probe
objcopy --strip-all "/target/$CARGO_BUILD_TARGET/profiling/foulwaf-spoa" foulwaf-spoa
stat -c %s foulwaf-spoa
grep -c '^name = ' Cargo.lock
cargo tree --locked -p foulwaf-spoa --features crowdsec-probe --target "$CARGO_BUILD_TARGET" \
    -e normal,build --prefix none --format '{p}' | sed 's/ (.*//' | sort -u | wc -l
# on the host, in each variant's tree
cargo vet --locked
cargo deny --all-features --locked check licenses
```

(a) is built without `--features`. The dependencies of `foulwaf-crowdsec` in each
variant, beside `serde` and `serde_json`:

```toml
# (b)
ureq = { version = "3.6.1", default-features = false }
# (c)
ureq = { version = "3.6.1", default-features = false, features = ["rustls-no-provider"] }
rustls = { version = "0.23.49", default-features = false, features = ["ring", "std", "tls12"] }
# (d): (c) with "aws_lc_rs" in place of "ring"
```

### A client written by hand instead

Wiremind's LAPI is reached in cleartext inside the cluster
(`http://crowdsec-service.crowdsec.svc.cluster.local:8080`). For that case alone, a
client over `std::net::TcpStream` has to cover:

- an `http://host:port` URL and its resolution, a connect timeout per address, read
  and write timeouts, and one deadline for the whole exchange;
- one request per connection (`Connection: close`): `GET` with `Host`, `X-Api-Key`
  and `User-Agent`; `POST` with `Content-Type` and `Content-Length` for the usage
  metrics;
- the status line and the headers, with a cap on their size and number, and an
  interim 1xx answer skipped;
- a body framed by `Content-Length`, by chunks (sizes in hexadecimal, chunk
  extensions, trailers) or by the end of the connection, with a cap on its size:
  the first two are needed on every release ([The stream](#the-stream)). An answer
  with a `Content-Encoding` is refused, since the LAPI never compresses;
- no redirect followed, no proxy, no connection reused, no TLS.

That is about 300 to 350 lines and as many of tests *(inferred)*. The fixtures'
`.headers` and `.raw` files are its test data, and the answer parser needs a fuzz
target of its own (D22), `http_response`: arbitrary bytes in, a status, a framing
and a body or a typed error out. It adds no crate and a small part of (b)'s
300 KB.

What it cannot do is HTTPS, so neither a LAPI across a network that is not trusted
nor a client certificate, both of which D41 promises; and D81's `http` list source
is `https` only, so `ureq` and rustls enter the binary with that source whatever
the LAPI client is.

**Decided (D232):** (b), in every build. The LAPI client has no TLS for now, so
no client certificate either; (c)'s 18 % to 20 % would take the binary over
D33's size target by D232's estimate.

No closed list governs a dependency of the runtime, of another crate under
`crates/` or of an app: D12's list is the engine's. Such a dependency is named by
the decision of the feature that needs it (D41 and D81 name `ureq`), and `just vet`
(D95) and `just deny` (`deny.toml`) gate it.

## Effort

| Part | Minimal (lines) | Notes |
| --- | --- | --- |
| LAPI client: stream GET, usage-metrics POST, API key | 200 | `ureq`, no TLS (D232) |
| Models, serde, duration parsing | 100 | tolerate `null` lists and unknown fields |
| Store: writer map, snapshot build, lookup, IPv4-mapped normalisation | 250 | |
| Puller thread: startup, interval, the pulls after a failure (D232), the hourly one (D254), shutdown, reload | 150 | |
| Usage-metrics payload and deltas | 120 | not built (D235) |
| Config section and validation | 80 | under a `crowdsec:` key (D30) |
| `metrics` facade counters and gauges | 50 | |
| SPOE glue: check before enqueue, extra variable | 50 | no variable (D235) |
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
  for 100k to 1M. Per decision, and a value has as many as it has bans now that
  the client asks for all of them (D232), 179 bytes of JSON at startup
  ([Size and time](#size-and-time)).
  D253 has the measured memory, and why the set is made again at each delta. Two
  snapshots coexist briefly during a swap.
- **Startup sync.** The first pull can take seconds on a large LAPI. Do not block
  CRS on it: start serving with an empty ban list, log, and expose a
  `foulwaf_crowdsec_synced` gauge and the time of the last good pull.
- **LAPI unavailable.** The bouncer exits at startup and keeps stale data
  forever afterwards. For foulwaf: never let the LAPI take the WAF down (that would
  break D37's enforcing routes for a reason unrelated to CRS); the ban list fails
  open. Keep the last snapshot while the LAPI is away, and expire entries locally
  from `duration` so a long outage cannot keep bans forever. Pull again on D232's
  schedule. Count errors in `errors_total{kind="crowdsec"}` (D32).
- **Shared cursors.** The cursor is per bouncer row on the server, and a row is a
  key and a source address ([What a bouncer is](#what-a-bouncer-is)). Two clients
  with the same key, seen by the LAPI from the same address (same host, same pod,
  NAT, a proxy in front of the LAPI, a cluster network that rewrites the pods'
  source address to the node's), steal each other's deltas and drift apart, on
  v1.7 and on v1.8. Document one key per client behind one address; pods with their
  own addresses can share a key.
- **Silent gaps.** Three cases leave the list wrong with no error: a delta skipped
  on v1.7, the deletion of a longest decision with `dedup` on, and a startup cut
  short by a database error on the chunked releases ([The cursor](#the-cursor),
  [The longest decision](#the-longest-decision), [The stream](#the-stream)). D232
  closes the second with `dedup=false`, leaves the first to the next
  `startup=true` pull, within `full_interval` (D261), and accepts the third: a startup
  replaces the list whatever it holds.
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
  `crowdsec:` section (a top-level key; D41 amends D30), starts the puller, reloads it (D31), records metrics (D32), and offers
  the check before a request enters the queue. The SPOE app only maps a hit to its
  answer and the extra variable. A separate crate rather than a module of the
  runtime keeps the HTTP client and TLS out of builds that do not want them;
  D25's layout lists it under `crates/`.
