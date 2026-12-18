# Decisions: integrations

How the engine meets proxies: the integration-neutral layers, the HAProxy SPOE agent (the first integration), its wire contract, the HAProxy versions it serves and the production rollout. Evidence: `docs/research/haproxy-spoe.md`, `docs/research/haproxy-2.8-n42.md`.

## D14: The first integration is an HAProxy SPOE agent

- **Decision:** the first integration, and the main target, is an SPOE agent (SPOA) binary on a unix socket or loopback next to HAProxy. Others follow through the layers of D29.
- **Because:** it is the only isolated HAProxy option without a second HTTP hop. The cheaper options (Rust in-process through Lua `lua-load`, a C filter compiled into HAProxy) run CRS evaluation, about 0.1–1 ms *(inferred)*, on HAProxy's event loop and let a WAF crash take HAProxy down. A Lua `httpclient` bridge is slower and adds a Lua layer; a reverse-proxy hop needs a full HTTP stack and doubles the hops.
- **Cost:** the body is limited to what fits in one HAProxy buffer (D35); the status code of a deny cannot come from a variable, so there is one `deny` rule per status.
- **Revisit when:** large bodies must be fully inspected: then the reverse-proxy hop is the only HAProxy option.

## D15: The agent speaks coraza-spoa's wire contract

- **Decision:**
  - message `coraza-req`, variable prefix `coraza`;
  - the ACK sets `action` (`deny`; the contract's `redirect` and `drop` are never produced, since no rule in the CRS profile can ask for them, D2), `data`, `status`, `error`, `id`, `rule_ids` and `anomaly_score`, and always at least one `set-var`, even on pass;
  - arguments accepted under coraza-spoa's names (`app`, `id`, `src-ip`, `src-port`, `dst-ip`, `dst-port`, `method`, `path`, `query`, `version`, `headers`, `body`) plus our optional `url`, `body-len`, `body-size`;
  - `headers` accepted as `req.hdrs` (string) or `req.hdrs_bin` (binary), told apart by the argument's type. Our own configs send `url` and `req.hdrs_bin`.
- **Because:** n42-gateway (v0.16.4, v0.17.0) already generates a Coraza SPOE config (`modsecurity-*` keys, `waf`/`waf-mode` annotations). Speaking the same contract means production needs config only, and coraza-spoa and foulwaf swap behind the same config for A/B. An empty ACK stalled until the processing timeout on 3.1 (fixed in HAProxy `851e52b55`).
- **Revisit when:** n42-gateway changes its template contract.

## D16: HAProxy 3.2 and later only

- **Decision:** the agent serves HAProxy 3.2 and later. It answers HAPROXY-HELLO with `version=2.0`, `capabilities=pipelining` and `max-frame-size` = HAProxy's value, ignores unknown capabilities, and on a health-check HELLO replies and closes. It never announces `async` or `fragmentation`; a frame without FIN is fatal (AGENT-DISCONNECT status 10). It ACKs pipelined frames out of order on the same connection. Our configs declare the agent backend `mode spop` and use no pre-3.1 SPOE option. n42-gateway's template still emits `mode tcp` and `timeout hello/idle`, which 3.2 converts and ignores (`v3.2.0:src/flt_spoe.c:1281-1284`, `:1615-1622`).
- **Because:** the user chose simplicity: 3.2 is an LTS release and runs the SPOE engine rewritten in 3.1 (an applet over a real SPOP multiplexer), so there is one behaviour to match. It drops 2.8's oversized-message stall (a reconnect loop until `timeout processing`, then the request passes) and the fragment question.
- **Cost:** production, n42-gateway v0.16.4 with HAProxy 2.8.32, cannot run foulwaf until it runs HAProxy 3.2 (D19).
- **Revisit when:** a deployment must stay on an older HAProxy.

## D17: The SPOE agent on tokio and `spop`

- **Decision:** the agent reads and writes frames on tokio with the `spop` crate (call `set_max_frame_size` after negotiation; the codec default is 1 MiB), decodes each NOTIFY into the engine's request type, submits it to `foulwaf-runtime`'s evaluation pool (D29) and ACKs through the connection's writer task.
- **Because:** `spop` handles the handshake correctly by inspection; its CI tests HAProxy 3.2 and 3.4, and the newest release is tested only through our e2e (D23). Evaluation, about 0.1–1 ms of CPU *(inferred)*, stays off tokio's I/O workers.
- **Revisit when:** `spop` falls behind; a hand-written codec is about 1k lines.

## D18: HAProxy-side rules every config follows

- **Decision:**
  - cap the body in the message: `req.body,bytes(0,N)`, N leaving room for headers under `max-frame-size` (`tune.bufsize - 4`); 8192 with the default 16 KB buffer;
  - buffer the body before the agent runs: `option http-buffer-request` or `http-request wait-for-body`;
  - send `req.body_len` and `req.body_size`, and treat `body_len < body_size`, or chunked with a full buffer, as truncated;
  - enforce with ordinary rules on `txn.coraza.action`, one `deny` per supported status;
  - log `txn.coraza.anomaly_score` and `txn.coraza.rule_ids` in HAProxy's access log.
- **Because:** an oversized NOTIFY fails the whole message (error 3), and the request passes unless `set-on-error` and a deny rule say otherwise. Without buffering, coraza-spoa #377 sees partial JSON bodies in 10–15% of requests.
- **Revisit when:** D14's body limit is lifted.

## D19: Roll out through n42-gateway with an external HAProxy 3.2, in detect mode

- **Decision:** production moves to n42-gateway v0.17 in external-HAProxy mode: `--master-socket`, with an HAProxy 3.2 sidecar sharing `/etc/haproxy`, `/var/lib/haproxy` and `/var/run/haproxy` (`v0.17.0:docs/content/en/docs/configuration/command-line.md:450-462`); rebuilding n42-gateway's image on `haproxy:3.2` is the fallback. The first rollout then uses n42-gateway's keys as they are:
  - `waf: modsecurity` and `waf-mode: detect` on the chosen routes, so the template's fail-open is acceptable;
  - `modsecurity-args` with a capped body (`body=req.body,bytes(0,8192)`) and the URL sent once (`url`, or `path`+`query`);
  - `option http-buffer-request` through the `config-backend` annotation on WAF-enabled backends;
  - `modsecurity-timeout-processing: 200ms`, D37's `timeout processing` (the key defaults to 1 s);
  - coraza-spoa and foulwaf swapped behind the same config, comparing verdicts, scores and latency. Requests whose body was cut are left out of the comparison: coraza-spoa flags truncated multipart and JSON bodies with 200002/200003 (`docs/research/haproxy-spoe.md`, "Truncated bodies in Coraza and coraza-spoa").

  `waf-mode: deny` waits for D20's fix to be released.
- **Because:** v0.17.0 embeds HAProxy 3.0.31 (`v0.17.0:rootfs/Dockerfile:15`), below D16's floor. The user chose "detect and upstream fix" over our own SPOE file through n42-gateway's raw snippets, which would lose the per-path `waf-mode` wiring.
- **Measured:** v0.17.0's full generated config runs on HAProxy 3.2.28 with one harmless Lua warning. HAProxy 3.5 refuses it, because external mode always writes `master-worker` (`docs/research/haproxy-2.8-n42.md`, "Measured: n42-gateway v0.17.0's generated config"). The sidecar is therefore pinned to the 3.2 branch.
- **Cost:** `waf` on any path of a backend runs the filter for the whole backend (`v0.16.4:pkg/haproxy/types/backend.go:228-235`). In Coraza mode, one `deny` path makes the deny rules apply to the backend's `detect` paths as well (`v0.17.0:rootfs/etc/templates/haproxy/haproxy.tmpl:694-705`), so every path of a backend must use the same `waf-mode` until D20 lands.
- **Revisit when:** n42-gateway embeds HAProxy 3.2 or later: drop the sidecar. Or D20 is released, or verdicts and latency match coraza-spoa's well enough to enforce.

## D20: Upstream the SPOE template fix to n42-gateway

- **Decision:** pull requests to n42-gateway's `rootfs/etc/templates/modsecurity/modsecurity.tmpl` and `haproxy/haproxy.tmpl`:
  - the `modsecurity-on-error` key: global, Coraza only, `pass` by default; `deny` adds `option set-on-error error` to the SPOE agent. Optionally a body-buffering key later;
  - apply the `txn.pathID` condition to each of the eight Coraza rules, not only the last (`v0.17.0:haproxy.tmpl:694-705`);
  - stop writing the bare `master-worker` keyword, which 3.5 rejects (`v0.17.0:haproxy.tmpl:68-69`); every supported start path already passes `-W`.

  Drafts, one branch each, with their descriptions in `docs/upstream/n42-gateway/`. The `modsecurity-on-error` branch is built on the per-path fix and merges after it.
- **Because:** with today's template:
  - agent errors and oversized messages always fail open: `txn.coraza.error` is only set by the agent, so nothing denies when the agent cannot answer (confirmed by the run in D19);
  - a `detect` path is blocked as soon as another path of its backend is in `deny` mode;
  - external mode cannot run HAProxy 3.5.
- **Revisit when:** merged and released.

## D29: Integration-neutral engine, shared runtime, thin integrations (amended by D40, D41, D69)

- **Decision:** three layers, each depending only on the one below, plus optional runtime subsystems in their own crates (D41):
  - **`foulwaf-engine`** knows no proxy. A normalised request goes in (connection, request line, headers, body with a truncation flag) and a verdict comes out (interruption, matched rules, anomaly scores). Response phases can be added later without breaking callers (D4).
  - **`foulwaf-runtime`** holds what every out-of-process integration needs: config and rule loading, the bounded pool of evaluation threads fed by a bounded queue (a full queue fails the request fast), the audit-log writer thread, and the verdict summary every contract encodes (action, status, rule ids, score). It has no async executor dependency: results come back through an executor-agnostic one-shot channel (D40).
  - **`apps/<integration>`** is one thin binary per integration: decode its wire contract into the engine's request, encode the summary into its answer. `apps/spoa` is the first (D14–D18). Candidates: Envoy ext_proc or ext_authz, nginx, Traefik. An in-process embedding (tower, pingora) uses the engine directly.
- **Because:** the user wants the SPOE agent as the main target but not the only one. The contract-specific part of an integration is small; loading, pooling, logging and verdict mapping are the same everywhere and must not be written twice.
- **Cost:** a second crate, and an engine API kept stable across integrations.
- **Revisit when:** the second integration lands: check that the runtime fits it unchanged.

## D37: Fail closed once enforcing

- **Decision:** wherever `waf-mode` is `deny`, the SPOE config sets `option set-on-error error`, denies when `txn.coraza.error` is greater than 0, and sets `timeout processing 200ms`. HAProxy then rejects the request when the agent errors, times out, is unreachable, or the message is too big. Our own config denies these with 504, like n42-gateway's template. In detect mode HAProxy keeps its default, fail open (D19). Through n42-gateway, this needs the `modsecurity-on-error` key set to `deny` (D20) and `modsecurity-timeout-processing: 200ms`; the template's deny-mode 504 rule on `txn.coraza.error` already exists.
- **Because:** a WAF that enforces but lets every request through when it is down or overloaded protects nothing at the moments that matter. The runtime's bounded queue fails fast with `error` set (D29), so overload turns into a quick reject rather than a timeout.
- **Cost:** an agent outage becomes an outage of the WAF-enabled routes. 200 ms bounds the latency an evaluation can add.
- **Revisit when:** the agent's availability in production says otherwise, or a route needs to stay up rather than stay protected; that is the per-route `detect` mode.

## D38: 403 by default, 400 for body and protocol errors, 413 for a body over the limit (amended by D92)

- **Decision:** HAProxy cannot take the status of a deny from a variable (D14), so our own HAProxy config has one deny rule per status: 403 by default, 400 for rules 200002–200009, 413 for a body at or past `SecRequestBodyLimit` under `Reject`, which no rule makes (rule id 0, D92), and one rule for each other `status:` value CRS uses. The agent sets `txn.coraza.status` to the rule's status, and each rule matches its value. Through n42-gateway's template, every verdict deny is 403 and every agent error 504 (`docs/research/haproxy-2.8-n42.md`).
- **Because:** 403 is what n42-gateway's template returns. A malformed body (200002–200009) is a client error, and 400 says so to the client; a body over the limit is Coraza's 413 (D59, D92).
- **Revisit when:** a client depends on another status, or n42-gateway's template supports a status from the agent.

## D40: Runtime robustness (amends D29, D30, D32; amended by D69, D85)

- **Decision:** the runtime of D29 also:
  - **isolates panics:** each evaluation thread runs one transaction inside `std::panic::catch_unwind`. A panic answers that request with `error` set, counts `errors_total{kind="panic"}`, and the thread keeps serving. This needs `panic = "unwind"` in release builds;
  - **drops expired jobs:** each job carries its arrival `Instant`. At dequeue, a job older than `queue_timeout` (D30; default in D85) is answered with `error` set without being evaluated, and counted as `errors_total{kind="expired"}`;
  - **bounds the audit channel:** the channel to the audit writer has `queue_size` slots. When it is full, the line is dropped and `audit_dropped_total` is counted;
  - **answers through the `oneshot` crate:** its sender works from a plain thread and its receiver can be awaited or blocked on, so the runtime needs no tokio.
- **Because:**
  - a panic would kill an evaluation thread; losing the pool fails every request closed in deny mode (D37);
  - a request HAProxy has already given up on wastes CPU exactly when the agent is overloaded;
  - an unbounded audit queue grows memory when the disk is slow, which SECURITY.md counts as a vulnerability;
  - `tokio::sync::oneshot` also works without a tokio runtime, but it puts tokio in the runtime's dependency tree for every integration.
- **Cost:** under disk pressure the audit log loses lines; only `audit_dropped_total` shows it. `queue_timeout` must be kept in step with HAProxy's `timeout processing` by hand.
- **Revisit when:** the audit log must be lossless: apply back-pressure instead.


## D41: CrowdSec ban list, minimal (amends D29, D30, D32; amended by D81)

- **Decision:** a crate `foulwaf-crowdsec` (`crates/crowdsec`), wired in by `foulwaf-runtime` behind a `crowdsec` cargo feature and configured under a `crowdsec:` key (D30):
  - pulls decisions from the CrowdSec LAPI with `GET /v1/decisions/stream` only: `startup=true` once, then deltas every 10 s by default; API key or client certificate; blocking `ureq` on its own thread, since the runtime has no async executor (D29);
  - enforces `ban` on the `Ip` and `Range` scopes, from a `HashMap` of addresses and a `prefix-trie` of ranges, rebuilt off the request path and swapped in whole, so lookups take no lock. `captcha` is ignored, or mapped to `ban` by config. Other types and scopes are ignored and counted;
  - checks `src-ip` from the existing `coraza-req` message (D15) before the request is queued for evaluation. A banned address gets the normal deny (D15, D38) plus a variable naming the decision's type and origin; CRS does not run;
  - fails open: starts without waiting for the LAPI, keeps the last snapshot on errors, and expires entries locally from their `duration`;
  - pushes usage metrics to `POST /v1/usage-metrics` every 15 minutes with the bouncer's names (`active_decisions`, `dropped`, `processed`), so `cscli metrics` shows foulwaf;
  - records `crowdsec_synced`, `crowdsec_decisions{type,origin}`, `crowdsec_ignored_total{type,scope}` and `errors_total{kind="crowdsec"}` (D32);
  - on a reload (D31) that changes `crowdsec:`, restarts the puller with `startup=true`; a reload that leaves it unchanged leaves the puller alone;
  - treats a LAPI answer as untrusted input: the decision count and the body size are capped, and a decision that does not parse is skipped, not the whole pull.
- **Because:** one agent gives both the ban list and CRS, with no HAProxy or n42-gateway change, and the existing `detect` mode gives a shadow rollout. No Rust CrowdSec client exists; the subset needed is one GET, one POST and a few serde types (`docs/research/crowdsec.md`). Estimate, not measured: about 1k lines and 500 of tests, 4–6 days.
- **Cost:**
  - a banned client still sends its body before it is denied, because the check rides on the WAF message;
  - a ban list kept fail-open: a LAPI outage keeps stale bans until they expire, and a fresh start has none;
  - two instances sharing one API key from the same address steal each other's deltas, so each instance gets its own key;
  - behind another proxy, `src-ip` is that proxy unless HAProxy restores the client address first.
- **Out of scope:** captcha, challenges, AppSec forwarding, GeoIP, per-host config, per-request LAPI queries, the bouncer's `crowdsec-tcp` contract.
- **Revisit when:** a user migrates from cs-haproxy-spoa-bouncer (speak its contract, about 100 lines), or the ban check must run before the body is buffered (a separate message on `on-frontend-tcp-request` or `on-frontend-http-request` without the body).


## D84: Health endpoints

- **Decision:** each integration serves `/healthz` and `/readyz` beside `/metrics` on `metrics.bind` (D32). `/healthz` answers 200 while the process serves. `/readyz` answers 200 once the runtime has started and the integration listens, and 503 from the start of a graceful shutdown. Neither waits for an `http` or `crowdsec` list (D81). The app serves the three paths itself, rendering `/metrics` through the exporter's handle; the HTTP server crate is picked at implementation, preferring one already in the lock through the exporter.
- **Because:** the user wants the agent deployable on Kubernetes, which probes these. Readiness on the listener, not on the lists, keeps the agent's start independent of a third party, as D41 does.
- **Revisit when:** readiness must account for queue saturation.
