# Research: HAProxy 2.8 and n42-gateway

> **Scope change:** D16 now targets HAProxy 3.2 and later only. The 2.8/3.0 sections below are kept as evidence for that choice; the n42-gateway hook section and "n42-gateway with HAProxy 3.2" still apply.

Production runs n42-gateway v0.16.4, which embeds `haproxy:2.8.32-alpine`
(`n42-gateway v0.16.4:rootfs/Dockerfile:15`). Sources:
- n42-gateway at tags v0.16.4 and v0.17.0;
- HAProxy `v2.8.0` from the main repo, plus the 2.8 maintenance repo
  (`https://git.haproxy.org/git/haproxy-2.8.git`, latest tag v2.8.33,
  2026-11-26);
- coraza-spoa.

## n42-gateway already has an SPOE WAF hook

n42-gateway is the renamed HAProxy Ingress (jcmoraisjr). v0.16.4 ships
built-in ModSecurity/Coraza SPOA support:

- **Global ConfigMap keys** (`v0.16.4:pkg/converters/ingress/types/global.go:79-86`,
  `defaults.go:96-101`):
  - `modsecurity-endpoints`: a list of `IP:port` agents;
  - `modsecurity-use-coraza: "true"`;
  - `modsecurity-args`: the SPOE message arguments, as raw sample
    expressions;
  - `modsecurity-timeout-{connect,server}` (5s), `-hello` (100ms), `-idle`
    (30s) and `-processing` (1s).
- **Per-path keys:** `waf: modsecurity` and `waf-mode: deny|detect`, as
  Ingress annotations or, with Gateway API, annotations on the backend
  Service (`v0.16.4:pkg/converters/gateway/gateway.go:335`). There is no
  policy CRD.
- **Generated SPOE file** (`v0.16.4:rootfs/etc/templates/modsecurity/modsecurity.tmpl`):
  - `spoe-agent modsecurity-agent` with `messages coraza-req` and
    `option var-prefix coraza`;
  - `event on-backend-http-request`;
  - timeouts `hello`, `idle` and `processing`;
  - `use-backend spoe-modsecurity`.
- **Generated backend rules** (`v0.16.4:rootfs/etc/templates/haproxy/haproxy.tmpl:659-675`):
  - `filter spoe engine modsecurity config .../spoe-modsecurity.conf`;
  - `redirect` if `txn.coraza.action` is `redirect`, `deny 403` with
    `hdr waf-block` if it is `deny`, `silent-drop` if it is `drop`;
  - `deny 504` if `txn.coraza.error > 0`.
  - In `detect` mode none of these rules are emitted, so the agent's verdict
    is only logged.
- **Agent backend:** `backend spoe-modsecurity` with `mode tcp` and servers
  `modsec-spoa<N>` (`haproxy.tmpl:1715-1731`). Snippets can be appended
  through `config-proxy`.
- **Catch:** if any path of a backend has `waf`, the filter runs for the
  **whole backend** (`v0.16.4:pkg/haproxy/types/backend.go:228-235`).
  `waf-mode` per path only decides whether deny rules are emitted.
- **v0.17.0 changes nothing here:** same keys and templates, rebranded. It
  moves to `haproxy:3.0.31`, which still has the *old* SPOE engine. v0.18,
  the next LTS, is due in January, probably on 3.2 *(inferred)*. The external
  HAProxy sidecar mode already lets us pin another HAProxy image.

**Consequence: our agent speaks the coraza-spoa contract**, so production
needs config only, no gateway change:
- message `coraza-req`;
- variable prefix `coraza`;
- it sets `action` (`deny|redirect|drop`), `data`, `status`, `error`, `id`,
  `rule_ids` and `anomaly_score`;
- it accepts coraza-spoa's argument names: `app`, `id`, `src-ip`,
  `src-port`, `dst-ip`, `dst-port`, `method`, `path`, `query`, `version`,
  `headers`, `body`. We add our own optional ones: `url`, `body-len`,
  `body-size`.
- It accepts both `req.hdrs` (text) and `req.hdrs_bin` (binary) for
  `headers`, told apart by the argument's type: string or binary.

Since `modsecurity-args` is free-form, we pick the argument expressions.
Always ACK with at least one `set-var`, even for a pass: on 3.1 an empty ACK
stalled until the processing timeout (fixed in `851e52b55`).

## SPOE on 2.8: what differs from 3.x

- **The engine:** each thread keeps its own applets, and each applet is one
  TCP connection to a `mode tcp` backend. Applets are spawned by a rate
  heuristic, and idle applets are kept between `timeout idle` periods
  (`v2.8.0:src/flt_spoe.c:2069-2091`). The 3.1 rework (issue #2502) replaced
  all of this with the pooled SPOP multiplexer.
- **The protocol is the same SPOP 2.0** (`v2.8.0:src/flt_spoe.c:300` and
  `v3.5.0:src/mux_spop.c:262`).
  - HAProxy 2.8 announces `pipelining,async` and never `fragmentation`.
  - The agent announces `pipelining` only: no async, no fragmentation.
  - Up to `max-waiting-frames` (20) pipelined frames per connection, with
    out-of-order ACKs. This matches 3.x's hardcoded 20.
  - The coraza-spoa library (haproxy-go v0.1.1) announces no capabilities at
    all, so it gets one connection per request in flight.
- **⚠ Oversized NOTIFY trap (2.8 only).**
  - `option send-frag-payload` is **on by default** (`v2.8.0:doc/SPOE.txt:294-297`).
  - When a message does not fit in `max-frame-size`, HAProxy wants to
    fragment. Our agent did not announce fragmentation, so HAProxy closes
    the connection with status 10 instead (`v2.8.0:src/flt_spoe.c:529-535,1554-1556`).
  - It then *re-spawns an applet and retries the same request* until
    `timeout processing` expires, and requests pipelined on that connection
    fail with 256+10 *(inferred from `flt_spoe.c:1313-1353`)*.
  - With n42's template that means a 1 s stall, then fail-open: the template
    sets neither `no option send-frag-payload` nor `set-on-error`, so
    `txn.coraza.error` is only ever set by the agent.
- **Mitigations:**
  1. Keep the message under `max-frame-size` (`tune.bufsize - 4` = 16380 by
     default):
     - cap the body with `body=req.body,bytes(0,8192)`;
     - don't send the URL twice (`url` *or* `path`+`query`).

     Headers and the buffered body share the same HTX buffer
     (`bufsize - maxrewrite`, about 15 KB), so an uncapped body plus large
     headers can overflow it *(inferred)*.
  2. Upstream a small n42-gateway template change: `no option
     send-frag-payload`, `option set-on-error error` and a `waf-fail` policy.
     Until then, run our own SPOE file through `config-sections` and
     `config-backend` snippets (we lose the per-path `waf-mode` wiring).
  3. Agent-side alternative: announce `fragmentation` and reassemble the
     NOTIFY fragments (about 100 lines). This works on 2.8 and 3.0 only and
     is unnecessary on 3.1+ *(inferred from the capability AND at
     `v2.8.0:src/flt_spoe.c:803-807`; to verify)*. Only worth it if
     mitigation 1 proves insufficient.
  4. Either way, monitor HAProxy's SPOE log (`qT`, error fields) and compare
     the agent's request rate with HAProxy's.
- **The body is not buffered.** n42 emits neither `option http-buffer-request`
  nor `wait-for-body`, so `req.body` holds whatever happened to arrive.
  coraza-spoa #377 sees partial JSON bodies in 10–15% of requests.
  - Add `option http-buffer-request` through the `config-backend` annotation
    on WAF-enabled backends.
  - In 2.8 the body analyzer `AN_REQ_HTTP_BODY` (0x08) runs before
    `AN_REQ_HTTP_PROCESS_BE` (0x100), where `on-backend-http-request` fires
    (`v2.8.0:include/haproxy/channel-t.h:122-127`).
  - It buffers at most one buffer, which is the same truncation story as in
    [`haproxy-spoe.md`](haproxy-spoe.md).
- **Fail mode with n42 defaults is fail-open** (no `set-on-error`). Decide
  whether that is acceptable in the first rollout (detect mode first is the
  usual path anyway).
- **2.8 backports worth having:** six SPOE BUG/MEDIUM fixes after 2.8.0, for
  example `5bacdae3f` "always retry on send failure" and `22878427f`
  "create an applet if the thread has none". 2.8.32 has all of them. 2.8 is
  maintained "till around Q2 2028" (`INSTALL:4-5` in haproxy-2.8).

## One agent for 2.8, 3.0 and 3.1+

| Concern | 2.8 / 3.0 (old engine) | 3.1+ (mux) | What the agent does |
| --- | --- | --- | --- |
| HELLO | announces `pipelining,async` | announces `pipelining` | reply `version=2.0`, `capabilities=pipelining`, `max-frame-size` = HAProxy's value, ignore unknown capabilities |
| Health check | `option spop-check` (HELLO with `healthcheck=true`) | same, re-added as a tcp-check | reply AGENT-HELLO, then close |
| Fragments | possible unless `no option send-frag-payload`, but never sent to us | removed | treat non-FIN or UNSET frames as fatal: AGENT-DISCONNECT status 10 |
| Pipelining | up to `max-waiting-frames` (20) | 20 per connection, hardcoded | ACK out of order on the same connection |
| Backend | `mode tcp` | `mode tcp` is auto-converted to `mode spop`; `mode spop` is a parse error before 3.1 | template `mode tcp` for both |
| SPOE file options | `timeout hello/idle`, `no option send-frag-payload`, `max-waiting-frames` | accepted and ignored | keep them in one template |

The Rust `spop` crate handles this handshake correctly by inspection: it
drops unknown capabilities, negotiates the minimum frame size and always sets
FIN. But its CI only tests HAProxy 3.2 and 3.4, and its example uses
`mode spop`. **We add our own HAProxy 2.8 integration test.** Also call
`set_max_frame_size` after negotiation; the codec default is 1 MiB.

## n42-gateway with HAProxy 3.2

- v0.17.0 still embeds HAProxy 3.0.31 (`v0.17.0:rootfs/Dockerfile:15`, `builder/Dockerfile:42`); master at the time of reading embeds 3.0.27.
- **External HAProxy mode** (`--master-socket`, since v0.12) drives an HAProxy in master-worker mode in another container. `/etc/haproxy`, `/var/lib/haproxy` and `/var/run/haproxy` must be shared, n42-gateway needs write access to all three (`v0.17.0:docs/content/en/docs/configuration/command-line.md:450-462`). v0.17 supports external HAProxy 2.6 and later in that mode (`v0.17.0:README.md:25`, footnote at `:33`). This is how v0.17 runs HAProxy 3.2; rebuilding the image `FROM haproxy:3.2` is the alternative.
- **The SPOE template parses on 3.2:** `timeout hello` and `timeout idle` are ignored (`v3.2.0:src/flt_spoe.c:1615-1622`), and a `mode tcp` agent backend is converted to `mode spop` (`v3.2.0:src/flt_spoe.c:1281-1284`).

### Measured: n42-gateway v0.17.0's generated config on 3.0, 3.2 and 3.5

`experiments/n42-haproxy32/run.sh` runs the real v0.17.0 controller in external mode against a throwaway kind cluster, with Coraza enabled. The Ingresses mix `waf-mode: deny` and `detect` paths, plus TLS, ssl-redirect and a default backend. The script checks the rendered files with `haproxy -c -W -S …` and starts HAProxy for a smoke test. The rendered configs and outputs are in `experiments/n42-haproxy32/out/`.

| HAProxy | Result |
|---|---|
| 3.0.31 (embedded) | clean |
| 3.2.28 | **works**, one harmless warning: set `tune.lua.bool-sample-conversion` explicitly. It comes from `lua-load-per-thread` (`v0.17.0:rootfs/etc/templates/haproxy/haproxy.tmpl:111-112`); the default keeps 3.0's behaviour. |
| 3.5.0 | **does not start**: `support for 'master-worker' was removed in version 3.5`. External mode always writes the keyword (`haproxy.tmpl:68-69`, `pkg/converters/ingress/annotations/updater.go:184`). Setting `master-exit-on-failure: "false"` makes it start, but then the master no longer exits when a worker crashes, a mode HAProxy documents as for debugging only. |

Not run: 3.3 and 3.4 (expected: the 3.2 result plus a `master-worker` deprecation warning), a real SPOP exchange with coraza-spoa, reloads through the master socket.

Two n42-gateway bugs, the same on every HAProxy version:
- **Per-path `waf-mode` is wrong in Coraza mode.** The `{ var(txn.pathID) … }` condition is appended only to the last of the eight Coraza rules (`haproxy.tmpl:694-705`). So when one path of a backend is in `deny` mode, the redirect, deny and drop rules apply to that backend's `detect` paths too.
- **The template fails open when the agent is unreachable.** There is no `option set-on-error`, so the 504 rule on `txn.coraza.error` only fires when the agent itself sets the variable. In the test, a deny-mode request against a dead agent reached the (also dead) backend and got 503. This confirms D20's premise.

## Effect on the plan (as first written, for 2.8/3.0)

- No change to the engine. The agent gains one requirement: the coraza-spoa
  wire contract. The integration test matrix becomes HAProxy 2.8, 3.0 and
  3.2 (n42 v0.16 / v0.17 / v0.18), like coraza-spoa's.
- Go-ftw through HAProxy should run against n42-gateway's *generated*
  config (a kind cluster, or the rendered templates in plain HAProxy
  containers), not only our own hand-written config, because the template is
  what production runs.
- **Drop-in comparison:** since both agents speak the same contract, coraza-spoa
  can replace ours (and the reverse) behind the same n42 config. That gives a
  free A/B setup: same traffic, compare verdicts, scores and latency before
  switching.
