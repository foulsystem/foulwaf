# Decisions: integrations

How the engine meets proxies: the integration-neutral layers, the HAProxy SPOE agent (the first integration), its wire contract, the HAProxy versions it serves and the production rollout. Evidence: `docs/research/haproxy-spoe.md`, `docs/research/haproxy-2.8-n42.md`.

## D14: The first integration is an HAProxy SPOE agent

- **Decision:** the first integration, and the main target, is an SPOE agent (SPOA) binary on a unix socket or loopback next to HAProxy. Others follow through the layers of D29.
- **Because:** it is the only isolated HAProxy option without a second HTTP hop. The cheaper options (Rust in-process through Lua `lua-load`, a C filter compiled into HAProxy) run CRS evaluation, about 0.1–1 ms *(inferred)*, on HAProxy's event loop and let a WAF crash take HAProxy down. A Lua `httpclient` bridge is slower and adds a Lua layer; a reverse-proxy hop needs a full HTTP stack and doubles the hops.
- **Cost:** the body is limited to what fits in one HAProxy buffer (D35); the status code of a deny cannot come from a variable, so there is one `deny` rule per status.
- **Revisit when:** large bodies must be fully inspected: then the reverse-proxy hop is the only HAProxy option.

## D15: The agent speaks coraza-spoa's wire contract (amended by D99, D100, D101)

- **Decision:**
  - message `coraza-req`, variable prefix `coraza`;
  - the ACK sets the variables of D101 (`action` is `deny` only; the contract's `redirect` and `drop` are never produced, since no rule in the CRS profile can ask for them, D2), and always at least one `set-var`, even on pass, but for a NOTIFY with no `coraza-req` (D100);
  - arguments accepted under coraza-spoa's names (`app`, `id`, `src-ip`, `src-port`, `dst-ip`, `dst-port`, `method`, `path`, `query`, `version`, `headers`, `body`) plus our optional `url`, `body-len`, `body-size`;
  - the type each argument takes is D100's, and `headers`'s, `req.hdrs` or `req.hdrs_bin`, is D99's. Our own configs send `url=url,bytes(0)` (BINARY: `bytes` turns a STRING sample into a binary one, `v3.2.0:src/sample.c:1053`, `doc/configuration.txt:20051-20058`) and `headers=req.hdrs_bin`.
- **Because:** n42-gateway (v0.16.4, v0.17.0) already generates a Coraza SPOE config (`modsecurity-*` keys, `waf`/`waf-mode` annotations). Speaking the same contract means production needs config only, and coraza-spoa and foulwaf swap behind the same config for A/B. An empty ACK stalled until the processing timeout on 3.1 (fixed in HAProxy `851e52b55`).
- **Revisit when:** n42-gateway changes its template contract.

## D16: HAProxy 3.2 and later only

- **Decision:** the agent serves HAProxy 3.2 and later. It answers HAPROXY-HELLO with `version=2.0`, `capabilities=pipelining` and `max-frame-size` = HAProxy's value, ignores unknown capabilities, and on a health-check HELLO replies and closes. It never announces `async` or `fragmentation`; a frame without FIN is fatal (AGENT-DISCONNECT status 10). It ACKs pipelined frames out of order on the same connection. Our configs declare the agent backend `mode spop` and use no pre-3.1 SPOE option. n42-gateway's template still emits `mode tcp` and `timeout hello/idle`, which 3.2 converts and ignores (`v3.2.0:src/flt_spoe.c:1281-1284`, `:1615-1622`).
- **Because:** the user chose simplicity: 3.2 is an LTS release and runs the SPOE engine rewritten in 3.1 (an applet over a real SPOP multiplexer), so there is one behaviour to match. It drops 2.8's oversized-message stall (a reconnect loop until `timeout processing`, then the request passes) and the fragment question.
- **Cost:** production, n42-gateway v0.16.4 with HAProxy 2.8.32, cannot run foulwaf until it runs HAProxy 3.2 (D19).
- **Revisit when:** a deployment must stay on an older HAProxy.

## D17: The SPOE agent on tokio and `spop` (amended by D98, D103)

- **Decision:** the agent reads and writes frames on tokio with the `spop` crate (call `set_max_frame_size` after negotiation; the codec default is 1 MiB), decodes each NOTIFY into the engine's request type, submits it to `foulwaf-runtime`'s evaluation pool (D29) and ACKs through the connection's writer task.
- **Because:** `spop` handles the handshake correctly by inspection; its CI tests HAProxy 3.2 and 3.4, and the newest release is tested only through our e2e (D23). Evaluation, about 0.1–1 ms of CPU *(inferred)*, stays off tokio's I/O workers.
- **Revisit when:** `spop` falls behind; a hand-written codec is about 1k lines.

## D18: HAProxy-side rules every config follows (amended by D100)

- **Decision:**
  - cap the body in the message: `req.body,bytes(0,N)`, N leaving room for headers under `max-frame-size` (`tune.bufsize - 4`); 8192 with the default 16 KB buffer;
  - buffer the body before the agent runs: `option http-buffer-request` or `http-request wait-for-body`;
  - send `req.body_len` and `req.body_size`: the agent reads the body as truncated by the rule of D100;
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

## D29: Integration-neutral engine, shared runtime, thin integrations (amended by D40, D41, D69, D102)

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

- **Decision:** HAProxy cannot take the status of a deny from a variable (D14), so our own HAProxy config has one deny rule per status: 403 by default, 400 for rules 200002–200009, 413 for a body over the limit (D92), and one rule for each other `status:` value CRS uses. The agent sets `txn.coraza.status` to the rule's status, and each rule matches its value. Through n42-gateway's template, every verdict deny is 403 and every agent error 504 (`docs/research/haproxy-2.8-n42.md`).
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

## D98: `spop` 0.14.0 fits the agent, with workarounds (amends D17)

- **Decision:** the agent uses `spop` 0.14.0, pinned `=0.14.0`, for frames and typed data, and works around four gaps:
  - **decode errors are untyped:** missing FIN, reserved bits and an unknown type all read as one `io::Error` (`spop 0.14.0:src/parser.rs:66-93`, `src/codec.rs:105-110`), and a stream that ends inside a frame as an I/O error (`tokio-util 0.7.20:src/codec/decoder.rs:144-151`). `apps/spoa/src/codec.rs` wraps `SpopCodec` and reads each frame's length and header before it, so that a frame is refused at its header and not buffered whole (HAProxy waits for the whole header, `v3.2.0:src/mux_spop.c:1061-1078`). A refusal is a typed `Refusal`, whose `status` is the AGENT-DISCONNECT status; **this table is the one place that states the mapping**:

    | Refusal | Status | Reason |
    | --- | --- | --- |
    | `TooLarge`: length over the limit | 9 | HAProxy 3.2 as reader (`mux_spop.c:2132-2133`); the spec table says 3 (`doc/SPOE.txt:1112`). The bound `length > limit` is HAProxy's as sender (`:1550`, `:3238`): a frame at the limit is accepted, and none HAProxy sends is refused |
    | `TooShort`: length under 7, the smallest header (type 1, flags 4, two ids of at least 1) | 9 | HAProxy subtracts the header from the length, which goes negative (`:1082`, `:2132`) |
    | `NoFin` | 10 | D16: the agent never announces fragmentation (`:2148-2149`, `SPOE.txt:718-721`) |
    | `Abort` | 10 | the agent's choice, following nbari/spop#18, and an extension of D16, which covers FIN only. HAProxy 3.2 never reads ABORT (`include/haproxy/spoe-t.h:50` defines it, nothing uses it) and `SPOE.txt:723-724` says only that processing is cancelled; in 2.8 FIN with ABRT cancelled a fragmented frame (`v2.8.0:src/flt_spoe.c:585`, `:993`), so ABORT belongs to fragmentation |
    | `ReservedFlags` | 4 | `SPOE.txt:1113`; `spop` refuses them (`src/frame.rs:206-214`) |
    | `UnknownType` | 4 | HAProxy gives 4 during the handshake (`:2083-2084`) and on stream 0 (`:2196-2197`), and skips the frame on a live stream (`:2232-2240`); the spec allows either (`SPOE.txt:778-779`); the agent refuses |
    | `FromAgent`: AGENT-HELLO, AGENT-DISCONNECT or ACK | 4 | HAProxy sends only HAPROXY-HELLO, HAPROXY-DISCONNECT and NOTIFY (`spoe-t.h:124-132`, `SPOE.txt:754-776`); same reading as an unknown type |
    | `Malformed`: `SpopCodec` refused the whole frame | 4 | `SPOE.txt:1113` |
    | `Truncated`: the stream ended inside a frame | 4 | HAProxy gives 4 (`mux_spop.c:2274-2276`) |

    The mapping is that of nbari/spop#18's `DecodeError::status` plus `TooShort` and `Truncated`, so `codec.rs` can go when a release has it. The checks run in `spop`'s order: length, type, FIN, reserved bits, ABORT (`parser.rs:66-93`, `frame.rs:206-214`). HAProxy's differs: once running, it checks the length, then FIN, then the type. The one visible effect is a frame with an unknown type and no FIN: 4 here, 10 from HAProxy (`:2148-2149` before `:2232-2240`). **Fuzzing (D22):** the `spoa_codec` target decodes a stream whole and in chunks, then signals its end, and requires the same frames and the same refusal, with one of those three statuses (`fuzz/seeds/spoa_codec/`, the frames of the `codec_*` tests);
  - **a STRING that is not UTF-8 is replaced with U+FFFD** (`src/frame/message.rs:226-232`), so a STRING `url`, `path`, `query`, `method` or `req.hdrs` loses its raw bytes. Until `spop` exposes them (nbari/spop#17), an argument that holds U+FFFD answers `error` (a client's own U+FFFD is refused too). A BINARY argument arrives intact: our configs send `url=url,bytes(0)` and `req.hdrs_bin` (D15), so only a config that sends STRING meets the loss (n42-gateway's template, coraza-spoa's);
  - **one limit serves both directions, and no connection state is kept:** the agent sets the negotiated size on a copy of the codec for each half of the split connection, and keeps the handshake and stream state itself;
  - **an ACK over the limit is dropped at encode,** which HAProxy sees as a timeout: the agent bounds `rule_ids` so an ACK fits.
- **Because:** the audit found the wire format matching HAProxy 3.2: header, varints (10-byte cap), typed data, the `set-var` layout, HELLO negotiation, the frame-size check before buffering, and a prefix not counted in the size. Decoding cannot panic (`unwrap_used`, `indexing_slicing` and `panic` are denied in the crate), and the crate has one `unsafe` (`src/frame/message.rs:238`). It is BSD-3-Clause and brings `bytes`, `nom`, `semver`, `thiserror` and `tokio-util`, which brings `tokio`. INT32 and UINT32 truncation and a fatal ABORT flag are harmless: HAProxy 3.2 sends INT64 and never sets ABORT (`v3.2.0:include/haproxy/spoe-t.h:50` defines it and nothing uses it). `apps/spoa/src/spec.rs` pins each difference from the specification in a `spop_*` test, so a release that changes one shows.
- **Cost:** two upstream changes to nbari/spop are pending, and the workarounds stay until a release has them: #17 (`Message::get_bytes`, the raw bytes of a STRING argument) and #18 (`DecodeError::status`, typed decode errors; an oversized frame reads as status 9, mirroring HAProxy 3.2). `spop` refuses a HAPROXY-HELLO with a missing item at decode (`spop 0.14.0:src/parser.rs:135-136`), so the agent answers 4 where HAProxy, reading an AGENT-HELLO that lacks one, answers 5 or 6 (`mux_spop.c:1770-1775`); likewise ids whose varints run past the frame read as 4, where HAProxy says 9 (`:1082`). `bytes` and `tokio-util` are dependencies of `apps/spoa`, no longer only dev-dependencies, because the codec wraps `SpopCodec`, a `tokio_util` codec over `BytesMut`; `spop`, `nom`, `tokio`, `tokio-util` and `bytes` are already cargo-vet exemptions (D95), and `apps/` is outside D12's list of engine dependencies.
- **Revisit when:** a `spop` release contains #17 or #18 (drop that workaround), or a third gap appears (D17: a hand-written codec is about 1k lines).

## D99: The `headers` argument and the agent's oracle (amends D15)

- **Decision:** the `headers` argument (D15) is decoded to the runtime's `Request::headers` byte for byte and in order, with no UTF-8 requirement, case folding or deduplication (the engine lowercases names, D7). Input that is not a whole list is an error, never a partial list:
  - **`req.hdrs_bin` (BINARY):** `*(<str:header-name><str:header-value>)<empty string><empty string>`, each `str` a varint length and that many bytes (HAProxy `v3.2.0:doc/configuration.txt:25629-25640`). A truncated list, a missing terminator, bytes after it and a length over 64 bits are errors. A header with an empty name and a value is a header; only two empty strings end the list;
  - **`req.hdrs` (STRING):** as coraza-spoa's `readHeaders` (`381ab07:internal/application.go:252-275`): split at `\n`, trim each line as Go's `bytes.TrimSpace`, skip a blank line, split at the first `:`, trim name and value. A line that is not blank and has no `:` fails the request (`:260-263`). Differences: coraza-spoa's `bufio.Scanner` stops without an error at a line of 64 KiB or more, so the headers after it reach no rule, and the agent reads every line; the agent does not require HAProxy's final blank line, which `configuration.txt:25624-25626` offers to detect a truncated block, because 3.2 returns no sample rather than a truncated one (`src/http_fetch.c:522-527`).
  - **A NULL or missing `headers` argument is an error,** not an empty list: HAProxy sends NULL when the fetch returns no sample (`v3.2.0:include/haproxy/spoe.h:103-105`), and `req.hdrs` and `req.hdrs_bin` both return none when the headers do not fit the trash buffer (`src/http_fetch.c:522-527`, `:575-588`). coraza-spoa then evaluates without headers: its decoder reads NULL as empty bytes (haproxy-go `v0.1.1:pkg/encoding/kvscanner.go:181`, `:213-214`) and `readHeaders` returns none (`381ab07:internal/application.go:133`, `:227`), which lets a request through that its headers would block. The agent's NOTIFY decoding enforces it.
- **The oracle (D28):** the agent's tests build HAProxy's frames and `req.hdrs_bin` with an encoder written from `SPOE.txt` and `configuration.txt`, with HAProxy v3.2.0's source where the text is silent (`apps/spoa/src/spec.rs`, `cfg(test)`), not from `spop`, which in the agent only decodes. `encoder_agrees_with_spop_*` check each frame kind it builds (HELLO, NOTIFY of one or several messages, DISCONNECT, every typed value, the varint boundaries) against `SpopCodec`, so the encoder is trusted before the agent's tests use it; a golden test pins the HELLO header to the literal of `v3.2.0:src/mux_spop.c:1390`. The go-ftw run through a real HAProxy 3.2 (D23) is the end-to-end check.
- **Fuzzing (D22):** the `spoa_headers` target runs both decoders on arbitrary bytes, seeded from the `hdrs_bin_*` and `hdrs_text_*` cases (`fuzz/seeds/spoa_headers/`). `apps/spoa` is a library and a thin binary so that `fuzz/` can reach the decoders.
- **Because:** the headers are most of what CRS reads. An evaluation on a list the agent half-read would pass what the whole list blocks, so a malformed argument is an error, answered like any other (D37). The specification is the oracle, not a differential against coraza-spoa (D28); coraza-spoa is the reference only for the string form, which HAProxy documents without a grammar. An encoder that `spop` also built would hide a defect they share.
- **Cost:** `req.hdrs` reaches the agent as a STRING, so it carries D98's UTF-8 loss, which the BINARY form of D15's configs avoids.
- **Revisit when:** a go-ftw or HAProxy run shows the encoder differs from what HAProxy sends.

## D100: The NOTIFY becomes a request (amends D15, D18, D35)

- **Decision:** the agent evaluates the first message named `coraza-req` of a NOTIFY and ignores the others; a NOTIFY with none is ignored, answered with an ACK with no action (D101). `apps/spoa/src/notify.rs` reads its arguments, under D15's names, as follows:
  - **Order, repeats, extras:** any order (coraza-spoa needs `app` first, `381ab07:internal/agent.go:94-105`); an argument sent twice takes its last value, as coraza-spoa's loop does (`internal/application.go:108` and the like). Unknown arguments, `exportRuleIDs` and `detect-only` are ignored whatever their type, and silently: the ACK carries the rule ids whatever the config says, and the engine mode is the application's (D30).
  - **NULL:** HAProxy sends NULL when a fetch has no sample (`v3.2.0:include/haproxy/spoe.h:103-105`). A NULL reads as an argument not sent, `headers` included, which is required (D99). A NULL that comes after a value resets the argument to not sent, as coraza-spoa's loop overwrites it with nil (`381ab07:internal/application.go:108`; haproxy-go `v0.1.1:pkg/encoding/kvscanner.go:181`, `:194`).
  - **`app`, `id`:** STRINGs, taken as they are; empty reads as missing. No `app` takes the default application (D30). No `id` is `<connection>-<stream>-<frame>`, the agent's number of the connection and the frame's two ids: the same frame always gets the same id, where coraza-spoa draws 16 random letters (`381ab07:internal/application.go:159-167`). It is not unique across restarts, nor across replicas, which each count their own connections.
  - **`src-ip`, `dst-ip`, `src-port`, `dst-port`:** IPv4 or IPv6; a port of any of the four integer types (HAProxy sends INT64), from 0 to 65535, else an error. A missing one reads as `0.0.0.0` and port 0: a frontend on a UNIX socket has no `src`, and HAProxy sends NULL.
  - **`method`, `url`, `path`, `query`, `version`, `body`:** STRING or BINARY, the bytes as sent. A STRING that holds U+FFFD is an error (D98). A missing or NULL one is empty; a `bytes(0)` of an empty input is an empty BINARY, not a missing argument (`v3.2.0:src/sample.c:2770-2776`, `src/flt_spoe.c:628`).
  - **`headers`:** `req.hdrs` (STRING) or `req.hdrs_bin` (BINARY), D99.
  - **`body-len`, `body-size`:** an integer of any of the four types, from 0, else an error.
  - **The request target** is `url` when it is not empty, else `path`, and `?` and `query` when there is a query, an empty one included (`application.go:216-225`). HAProxy's `query` fetch has no sample for `/a`, so the argument is NULL, and an empty one for `/a?` (`v3.2.0:src/http_fetch.c:1263-1294`): the two read as `/a` and `/a?`.
  - **The protocol** is `HTTP/<version>`; it is empty when `version` is empty or missing, where coraza-spoa sends `HTTP/` (`application.go:224`), because the runtime reads an empty protocol as absent.
  - **A NOTIFY with no `coraza-req`,** a `coraza-res` alone included, is ignored, as coraza-spoa ignores a message it does not know (`381ab07:internal/agent.go:86-89`). coraza-spoa evaluates `coraza-res` as a response (`:83-85`); the agent evaluates requests only (D4), so a config that sends it gets no `txn.coraza.*` on responses.
  - **A known argument of another type, or an integer out of its range,** is an error that names the argument; coraza-spoa reads a wrong type as zero or empty.
- **Truncation (amends D18, D35):** the body is truncated when the frame holds fewer bytes than `body-len`, or when `body-len` is less than `body-size`; the size sent is the largest of `body-len`, `body-size` and what the frame holds, and goes to `Request::body_truncated`. An absent `body-len` reads as what the frame holds, an absent `body-size` as 0. D18's clause "chunked with a full buffer" is dropped: the agent sees the frame and not HAProxy's buffer, and the frame of a chunked body that fills the buffer is the frame of a whole one, with `body-len` equal to `body-size`.
- **Because:** the agent reads what HAProxy sent, exactly, or refuses: a request evaluated on bytes that are not the client's passes or denies on the wrong ones, and a refusal is answered like any failure (D37). coraza-spoa's names and formats stay, so configs and A/B runs keep working (D15); the differences are the ones above, each a place where its behaviour hides a gap (random ids, `HTTP/`, a required first argument, an argument of the wrong type read as empty). A NOTIFY with no `coraza-req` is answered as coraza-spoa answers one it does not know, so its example config, which can send `coraza-res` and denies with 500 when `txn.coraza.error` is above 0 (`381ab07:example/haproxy/coraza.cfg:6`, `:24-25`, `example/haproxy/haproxy.cfg:42-43`), works unchanged.
- **Fuzzing (D22):** the `spoa_notify` target decodes arbitrary bytes as a frame with the agent's codec (`codec.rs`, D98), then reads a NOTIFY as a request; its seeds (`fuzz/seeds/spoa_notify/`) are whole frames of the `notify_*` cases.
- **Cost:** a chunked body that fills HAProxy's buffer, with the cap of D18 not reached, is inspected as whole. A client's own U+FFFD in a STRING is refused (D98). Two replicas can give the same id to different requests, since the default is `<connection>-<stream>-<frame>` with no prefix. A config that misspells `coraza-req` gets no evaluation and no error: every request passes, with no `txn.coraza.id` to show it.
- **Revisit when:** `spop` exposes the raw bytes of a STRING (nbari/spop#17): the U+FFFD refusal goes. Or a config needs the chunked case: then HAProxy must tell the agent, in an argument of its own.

## D101: The ACK's variables and error codes (amends D15)

- **Decision:** the ACK is `set-var` actions of scope `txn`, named and typed as coraza-spoa sets them (`381ab07:internal/agent.go:132-135`, `internal/application.go:672-730`), so HAProxy reads `txn.coraza.<name>` (D15). `apps/spoa/src/ack.rs` builds it from the runtime's `Result<Summary, Failure>`, a `BadMessage`, or nothing for an ignored NOTIFY (D100):

  | Answer | Variables |
  | --- | --- |
  | verdict | `id` (STRING), `rules_hit` (INT64: the number of ids in `Summary::rule_ids`, before any cut, so that HAProxy can tell a cut list), `anomaly_score` (INT64), `rule_ids` (STRING: decimal ids joined by `,`, empty for none) |
  | verdict that denies | the above and `status` (INT64), `action` (STRING `deny`), `data` (STRING, empty), `ruleid` (INT64, 0 when no rule interrupted) |
  | failure | `id`, `error` (INT64) |
  | bad message | `id`, `error` |
  | ignored NOTIFY | none |

  - **`rule_ids` is always set,** where coraza-spoa sets it when `exportRuleIDs` is (D100). The ids are the runtime's `Summary::rule_ids`: rules with a message and an id in 910000..960000 or 190000..200000, in matching order, which is coraza-spoa's filter and count (`application.go:672-703`).
  - **`data` is empty:** the interruption of a `deny` carries no data in the CRS profile, and `redirect` and `drop` are never produced (D15).
  - **`error` codes:** 2001 queue full, 2002 expired in the queue, 2003 panic, 2004 unknown application, 2005 evaluation timeout, 2006 engine error, 2007 stopping, 2008 bad message. A new `Failure` fails the build of `ack.rs` until it has a code: `Failure` is not `non_exhaustive`, so that no failure answers with a code nobody chose. coraza-spoa sets `error` only for a response it cannot correlate, to 1000 plus a reason (`internal/agent.go:148`, `internal/application.go:620-625`), and panics on any other failure, which ends the stream; ours has a code per cause, from 2001 so as not to overlap those (D37, D40).
  - **A bad message's `id`** is the one HAProxy sent in `coraza-req`, else the default (D100), so that `txn.coraza.id` is set for the requests worth tracing.
  - **The ACK fits the negotiated `max-frame-size`** (at least 256, `spop`'s `MIN_FRAME_SIZE`; the `FrameSize` type refuses less and the handshake builds it), the size `spop` refuses to encode over, which HAProxy sees as a timeout (D98). `rules_hit`, `anomaly_score`, the denial's variables and `error` stay, at most about 110 bytes. The rest takes what is left, in this order: `id`, left out when it does not fit, because the config's `id` (`unique-id-format`) can be as long as the frame; then `rule_ids`, the longest prefix of whole ids, in the runtime's order, that fits, and left out only when not even the empty one does.
- **Because:** an ACK with no variable stalled until the processing timeout on 3.1 (D15), so an answer to a request always sets one. The ignored NOTIFY's ACK is empty, as coraza-spoa's: 3.2.0 holds the fix, `851e52b55`, and D16 serves 3.2 and later. Always setting `rule_ids` and `rules_hit` gives the access log what A/B against coraza-spoa compares, whatever the config's `exportRuleIDs`. A cut list is better than an ACK that is dropped.
- **Oracle (D28):** `apps/spoa/src/spec.rs` reads an ACK back from `SPOE.txt` § 3.2.7 and § 3.4 (`set-var`), checked against `spop`'s encoder by `encoder_agrees_with_spop_ack` and a hand-written example; the `ack_*` tests read what the agent's ACK encodes to, with the limit `spop` enforces. **Fuzzing (D22):** `spoa_notify` encodes the ACKs of what it reads, with the frame's ids and `rule_ids` from its bytes, at 256 and 16380 bytes.
- **Cost:** a `rule_ids` cut at 256 bytes keeps about 15 ids of 6 digits.
- **Revisit when:** a config needs the full list of a long one: then HAProxy's `tune.bufsize` raises the frame size.

## D102: An integration may depend on the engine (amends D29)

- **Decision:** an `apps/<integration>` may depend on `foulwaf-engine` for its types and helpers, as `apps/spoa` trims `req.hdrs` with the engine's port of Go's `bytes.TrimSpace` (`foulwaf_engine::trim_unicode`). It still evaluates only through `foulwaf-runtime`: loading, the pool and the verdict summary stay there (D29, D69).
- **Because:** the alternatives cost more than the rule they keep. A copy in the app drifts from the engine's; a re-export through the runtime adds to the runtime's API what it does not use; a shared crate for one function adds a crate.
- **Cost:** what an integration uses joins the engine's public API, and an engine change can break an integration without passing through the runtime.
- **Revisit when:** an integration calls the engine's evaluation directly, or the engine's public items for integrations outgrow helpers.

## D103: The connection: one task, a task per NOTIFY, a bound on their number (amends D17, D30, D31)

- **Decision:** `apps/spoa/src/connection.rs` serves one connection over any byte stream (`serve`; accepting sockets and shutting down are the app's, `TCP_NODELAY` included, which is set where the socket is accepted).
  - **Handshake:** the first frame must be HAPROXY-HELLO, else AGENT-DISCONNECT 4. The agent answers AGENT-HELLO with version `2.0`, capability `pipelining` and `max-frame-size` the smaller of its own (1 MiB, `spop`'s limit) and HAProxy's, which D98's `FrameSize` refuses under 256 (status 9). A HELLO that lacks `pipelining` is served all the same: HAProxy then keeps one stream in flight (`v3.2.0:src/mux_spop.c:679`, `:1422-1425`), and the bound below is a ceiling, not a promise. A HELLO with `healthcheck=true` is answered with AGENT-HELLO, flushed, and the connection closes. Until the HELLO, frames are held to the largest size; after it, the negotiated size is set on a copy of the codec for each half (D98). No supported version: status 8.
  - **Ids:** HELLO and DISCONNECT carry stream-id 0 and frame-id 0, a NOTIFY neither at 0 (`SPOE.txt:863-865`, `:942-943`, `:964-965`). HAProxy holds the agent's frames to the mirror of this (`mux_spop.c:2090`, `:2154`, `:2160`), and its own streams count from 1 (`:784`, `:3227`). `spop` checks none: a frame against it, or a second HELLO, is answered with AGENT-DISCONNECT 4. D98's table gives a refused frame's status.
  - **End:** HAPROXY-DISCONNECT is answered with AGENT-DISCONNECT 0 and the connection closes (`SPOE.txt:982-985`); a status other than 0 in it is logged with HAProxy's message. The peer's end of the stream is a quiet close, answering what is in flight first; a reset, an abort or a broken pipe is a quiet close too; any other I/O error is the caller's to log. A refusal or HAPROXY-DISCONNECT ends the connection at once: AGENT-DISCONNECT is the last frame it writes, whatever is in flight, and the tasks are aborted.
  - **Pipelining:** one task per connection `select!`s between reading the next frame and the first request to finish. A NOTIFY is decoded (D100) and submitted to the runtime, and a task of the connection's `JoinSet` awaits the reply and builds the ACK (D101); the connection task writes and flushes each ACK as its task finishes, so ACKs leave in the order evaluations finish and cross between streams, which the capability allows (`SPOE.txt:741-744`). The `JoinSet` belongs to the connection: dropping `serve`, at the end or on shutdown, aborts every task, and the runtime then finds no one awaiting a reply.
  - **The in-flight bound is the `JoinSet`'s length:** no frame is read while it holds `max_in_flight` tasks, as TCP back-pressure on HAProxy. A write that waits for HAProxy to read pauses reading too, which is the same back-pressure. `max_in_flight` is a top-level key of the config, 1 to 65 535, read by the app as `bind` is (D30), default 20: HAProxy sends at most 20 on a connection to an agent that announces `pipelining` (`mux_spop.c:715-717`). The bound is not exactly HAProxy's: a stream HAProxy aborts stops counting for it (`mux_spop.c:1110-1114`) while the agent still evaluates it, so more than 20 can be in flight, and the agent can stop reading while HAProxy holds fewer than 20.
  - **Failures:** a failed request (D37, D40) is answered as D101 says, with `error` set, or the empty ACK for an ignored NOTIFY, and neither closes the connection nor stops the agent. A task that panics before its ACK leaves the request to HAProxy's timeout and is logged.
- **Because:** one task owns both halves of the stream and the `JoinSet`, so there is no lock, no channel and no counter to keep equal to the tasks; a task per NOTIFY lets a slow evaluation not hold the ones behind it, which pipelining is for. Reading no more than the bound bounds the tasks and the unwritten ACKs by a number the operator can see, and a wedged evaluation then holds slots, not memory. The read is cancel-safe (the codec's buffer outlives the read), so a finished request interrupts it without losing a byte.
- **Cost:** a connection whose slots are all held by slow evaluations does not read HAProxy's DISCONNECT until one finishes; HAProxy's own timeouts cover it. A value of `max_in_flight` under HAProxy's 20 slows a pipelined connection. The key needs a restart (D31): the app reads it once, with `bind`, and applying a new value to live connections would need a bound that can change while a connection runs. `apps/spoa` depends on `tokio` with `io-util`, `macros` and `rt` (`select!` and the tests' `#[tokio::test]`), and its tests with `sync` and `time`; `tokio` is already a cargo-vet exemption (D95) and `tokio-macros` joins it.
- **Revisit when:** shutdown and draining are built (step C: `serve` then takes a shutdown signal), or a measurement shows the task per NOTIFY costs more than the evaluation.
