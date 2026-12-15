# Research: HAProxy integration through SPOE


Sources: HAProxy v3.5.0 source (`doc/SPOE.txt`, `src/flt_spoe.c`,
`src/mux_spop.c`, `doc/configuration.txt`) and coraza-spoa at its
2026-12 HEAD. Latencies marked *(inferred)* were not measured. This note
describes HAProxy 3.1+, which covers D16's 3.2 floor. [`haproxy-2.8-n42.md`](haproxy-2.8-n42.md)
covers the older versions and the n42-gateway integration.

## Options

| Option | Isolation | Overhead per request | Body | Verdict | Verdict for us |
| --- | --- | --- | --- | --- | --- |
| **SPOE + Rust agent (SPOA)** | separate process | about 30–150 µs over a unix socket *(inferred)* | up to about `tune.bufsize`, no streaming | `set-var`, then HAProxy rules | **chosen** |
| Lua action + `core.httpclient` to the WAF over HTTP | separate process | about 100–300 µs *(inferred)* | same buffer limit | `txn:reply`, any status | slower, plus a Lua layer to maintain |
| Rust loaded in-process (mlua `cdylib` via `lua-load`) | none | µs | same buffer limit | any | CRS evaluation (about 0.1–1 ms) blocks HAProxy's event loop and watchdog unless we add our own thread pool and async bridge. A WAF crash takes down HAProxy. Rejected. |
| C filter compiled into HAProxy, with Rust over FFI | none | lowest | full streaming | any | requires building our own HAProxy (no dynamic modules; only static addons like `addons/promex`), and has the same blocking problem. Rejected. |
| WAF as an HTTP reverse-proxy hop (`server waf`) | separate process | about 100–500 µs plus a body copy *(inferred)* | unlimited, streaming | any | needs a full HTTP stack in the WAF and doubles the hops. Only worth it if large bodies must be fully inspected. |

SPOE is the most efficient *isolated* option. The only cheaper ones run the
WAF on HAProxy's threads, which is exactly what HAProxy's architecture
forbids. The SPOE overhead is likely of the same order as CRS evaluation
itself ([`prior-art.md`](prior-art.md)), so keep the agent on a unix socket on the same host.

## How SPOE works in HAProxy 3.1+

- **The 3.1 rework** (2.8 and 3.0 still use the old engine; see [`haproxy-2.8-n42.md`](haproxy-2.8-n42.md)):
  the SPOE filter now runs an applet per stream on top of
  a real SPOP multiplexer. The backend is `mode spop`; a legacy `mode tcp`
  backend is converted automatically. Connections are pooled and reused
  (`CHANGELOG:6759-6787`, `src/flt_spoe.c:1380-1385`).
- **Protocol:**
  - SPOP 2.0 only (`src/mux_spop.c:255-262`).
  - Fragmentation and async mode were removed.
  - Pipelining is on, with up to 20 concurrent streams per connection
    (`src/mux_spop.c:730`); ACKs may come back out of order.
- **Frame size:** `max-frame-size` is at most `tune.bufsize - 4`, and 32 bytes
  of that are the header (`doc/SPOE.txt:231-234`).
- **Errors:**
  - Agent down, a timeout or a frame that is too big sets the variable named
    by `set-on-error` (1=timeout, 3=too big, 256+N=SPOP error;
    `doc/SPOE.txt:306-343`).
  - The default is **fail-open**: variables stay unset. Fail closed
    explicitly with `deny if { var(txn.waf.error) -m int gt 0 }`.
- **Timeouts:** `timeout processing` covers the whole exchange and defaults
  to infinite. The idle timeout of a SPOP connection is the backend's
  `timeout server`.

## The request body

- SPOE does not wait for the body. Add `http-request wait-for-body time 1s
  at-least <N>` or `option http-buffer-request` before `send-spoe-group`.
  coraza-spoa's example config omits this, and its issue #377 reports JSON
  truncated in 10–15% of requests.
- `req.body` is de-chunked but **silently truncated** to what fits in the
  buffer. Send `req.body_len` and `req.body_size`, and treat
  `body_len < body_size` as truncated.
  - For chunked requests `req.body_size` only counts the chunks received so
    far, so truncation can't be detected reliably. Treat chunked plus a full
    buffer as truncated *(inferred)*.
- A NOTIFY larger than `max-frame-size` is **not** truncated: the whole
  message fails with error 3 and the request goes through unless we fail
  closed (coraza-spoa #217). Always cap the body with `req.body,bytes(0,N)`,
  where N leaves room for the headers.
- **Truncated bodies need explicit semantics in the engine.** Parsing a
  truncated multipart or JSON body raises `REQBODY_ERROR` or
  `MULTIPART_STRICT_ERROR`, and rules 200002/200003 then deny legitimate
  uploads. Model a truncated body as `SecRequestBodyLimitAction
  ProcessPartial`:
  - parsers must accept a truncated tail without raising strict-error flags;
  - the engine sets `INBOUND_DATA_ERROR=1`, as Coraza does when the limit
    is reached (`internal/corazawaf/transaction.go:992-1012`);
  - alternatively, reject the request, depending on policy (open in
    `docs/TODECIDE.md`).

### Truncated bodies in Coraza and coraza-spoa (measured)

`experiments/truncbody/` cuts valid ~40 KB bodies at several points and
runs Coraza v3.8.1+50 with rules 200000–200006 from
`coraza.conf-recommended`, in two scenarios:

- **A, Coraza at its own limit:** `SecRequestBodyLimit` at the cut,
  `ProcessPartial`.
- **B, what coraza-spoa does:** the cut bytes fed as a complete body.
  coraza-spoa passes HAProxy's `body` with no length
  (coraza-spoa `internal/application.go:136-147`, `:235`, `:242`) and keeps
  the 13 MB `Reject` default, so `INBOUND_DATA_ERROR` is never set.

The parsed prefix is inspected in every case. What differs is whether
rules 200002/200003 deny the request with 400:

| Body | A: limit plus `ProcessPartial` | B: truncated, flag unset |
|---|---|---|
| urlencoded | pass | pass |
| multipart | pass: strict errors are suppressed when the flag is set (`internal/bodyprocessors/multipart.go:56`, `:192-208`, since `fbb3f13b`) | **400**, 200003 at almost any cut (200002 when the final `--` is missing) |
| multipart cut inside a part header | pass; that part is dropped silently | pass, the same |
| JSON | **400**, 200002: the parser fills `ARGS_POST`, then returns `invalid JSON` and never checks the flag (`internal/bodyprocessors/json.go:34-47`, `:173-174`) | **400**, 200002 |
| XML | pass: an unexpected EOF is always ignored (`internal/bodyprocessors/xml.go:42`) | pass |

Consequences:

- coraza-spoa behind a default `tune.bufsize` denies or flags legitimate
  multipart uploads and JSON bodies over about 16 KB. In detect mode these
  show up as 200002/200003 hits, so the D19 A/B comparison must leave them
  out.
- The same Coraza run in a third scenario, the cut bytes with
  `SecRequestBodyLimit` set to their exact length, behaves like A: a body
  that ends exactly at the limit counts as reaching it.
- Bytes past the cut are never inspected. Without a flag only multipart and
  JSON show it. Padding past the frame hides the tail of urlencoded and XML
  bodies silently; coraza-spoa lists this as a known limit (`ftw/ftw.yml:71-74`).
- Not checked: real HAProxy framing (the usable body size under
  `tune.bufsize` 16384), `ReadRequestBodyFrom`, uploaded file contents, the
  multiphase build tag.

## Verdict

- The agent ACKs with `set-var` actions. HAProxy enforces the verdict with
  ordinary rules, as coraza-spoa does (`example/haproxy/haproxy.cfg:25-41`):
  - `deny deny_status 403 if { var(txn.waf.action) -m str deny }`
  - `silent-drop if { var(txn.waf.action) -m str drop }`
  - `redirect code 302 location %[var(txn.waf.data)] if { var(txn.waf.action) -m str redirect }`
- The status code can't come from a variable. Use one `deny` rule per status
  we support, which is a short list (403, 400 for rules 200002–200009, and
  the CRS `status:` values). Alternatively use one Lua `txn:reply` action;
  not worth it.
- The body and headers of the reply *can* be dynamic (`return ...
  lf-string`).
- Also export `txn.waf.anomaly_score` and `txn.waf.rule_ids` so HAProxy can
  log them in its access log.

## Sketch of the HAProxy config

```haproxy
global
    tune.bufsize 65536            # body budget; costs memory per buffer

frontend fe
    unique-id-format %{+X}o\ %ci:%cp_%fi:%fp_%Ts_%rt:%pid
    filter spoe engine waf config /etc/haproxy/waf.spoe.conf
    http-request wait-for-body time 1s at-least 64k
    http-request send-spoe-group waf req
    http-request deny deny_status 500 if { var(txn.waf.error) -m int gt 0 }   # fail closed
    http-request deny deny_status 403 if { var(txn.waf.action) -m str deny }
    http-request silent-drop          if { var(txn.waf.action) -m str drop }

backend waf-agents
    mode spop
    timeout connect 100ms
    timeout server 30s
    option spop-check
    server agent unix@/run/waf.sock
```

```haproxy
# waf.spoe.conf
[waf]
spoe-agent waf-agent
    groups req
    option var-prefix waf
    option set-on-error error
    timeout processing 200ms
    use-backend waf-agents
    log global

spoe-message waf-req
    args id=unique-id src=src src-port=src_port dst=dst dst-port=dst_port \
         method=method url=url version=req.ver headers=req.hdrs_bin \
         body=req.body,bytes(0,60000) body-len=req.body_len body-size=req.body_size

spoe-group req
    messages waf-req
```

- Send `url`, not `path`/`query`: `REQUEST_URI` and `REQUEST_LINE` need the
  raw form, and the engine splits it itself.
- Send `req.hdrs_bin` rather than `req.hdrs`, which coraza-spoa uses and
  re-splits on `:`. The binary form is length-prefixed, so there is no parsing
  ambiguity.
- HTTP/2 and HTTP/3 header names arrive lowercased. That is harmless because
  header lookups are case-insensitive anyway.
- A complete `REQUEST_LINE` and the original header order are not visible
  through SPOE. That is fine for CRS.

## The agent

- The `spop` crate (nbari/spop, BSD-3, 0.14.0, released 2026-11-20, about 32k
  downloads, actively maintained) provides a tokio-util codec:
  - frames and typed data;
  - the HELLO version and frame-size negotiation;
  - pipelining;
  - integration tests against HAProxy containers.
- What the agent itself must do:
  - Answer HAPROXY-HELLO with `version=2.0`, `max-frame-size=min(theirs, ours)`
    and `capabilities=pipelining`. On a health-check HELLO, reply and close.
  - Map each NOTIFY to `Waf::transaction`, then run phases 1 and 2, then ACK
    with the same stream-id and frame-id. The ACK sets `action`, `status`,
    `data`, `rule_ids`, `anomaly_score` and `id`.
  - Answer HAPROXY-DISCONNECT with AGENT-DISCONNECT.
  - Reject a frame without the FIN flag (error 10); no fragmentation is
    needed.
  - Write the JSON audit log line off the hot path: a channel to one writer
    thread.
- **Threading:** CRS evaluation takes 0.1–1 ms of CPU per request, which is
  too long to run on a tokio I/O worker. Read frames on tokio and evaluate on
  a fixed pool of N CPU threads (a bounded channel, so a full queue fails
  fast and HAProxy's `set-on-error` takes over). ACKs go back through the
  connection's writer task, out of order, which pipelining allows.
- Size: about 300–500 lines with the `spop` crate, or about 1k with a
  hand-written codec *(inferred)*.
- No response phase means no request/response correlation cache, which removes
  a whole class of coraza-spoa bugs (error codes 1001–1004, its #411 OOM).
