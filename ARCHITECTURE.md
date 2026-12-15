# Architecture

foulwaf is a small, fast web application firewall in Rust that runs the OWASP Core Rule Set (CRS) v4 behind a proxy, HAProxy first. It has three layers (D29):

1. **Engine.** A library that loads the slice of SecLang that CRS uses, compiles it into a flat program per phase, and evaluates requests against it. It knows no proxy (D1–D13).
2. **Runtime.** What every out-of-process integration shares: loading, the evaluation pool, the audit log, the verdict summary (D29).
3. **Integrations.** One thin binary per proxy that translates its wire contract. The first and main one is an HAProxy SPOE agent that returns the verdict as HAProxy variables (D14–D18).

Nothing is implemented yet. This document describes the planned design; the decisions behind it are in [`docs/decisions/`](docs/decisions/README.md).

**Scope:**
- the CRS profile: what CRS v4, its setup file, its documented exclusion mechanisms and `coraza.conf-recommended` use; any other directive, operator, action or variable fails at load (D2, D3, D5);
- request inspection only, phases 1–2 (D4);
- HAProxy 3.2 and later (D16), first deployed through n42-gateway with an external HAProxy (D19);
- other integrations later, on the same engine and runtime (D29);
- paranoia levels 1–4, deployments at PL1–2 (D6).

## Vocabulary

These words have one meaning everywhere: in code, docs, logs and commits.

| Word | Meaning |
|---|---|
| *CRS profile* | The closed subset of SecLang foulwaf implements: 5 directives, 19 operators, 20 transformations, 33 variables, about 23 actions and 6 `ctl:` forms, plus the exclusion directives (D2). |
| *exclusion surface* | `SecRuleRemoveById`/`ByTag`, `SecRuleUpdateTargetById`/`ByTag`, `SecRuleUpdateActionById`, and the `ctl:` forms a CRS plugin or exclusion rule uses (D2). |
| *program* | A compiled rule set: one flat list of operations per phase, with chains folded, `skipAfter` resolved to an index and constant setup `setvar`s pre-evaluated (D9). Immutable and shared by all transactions. |
| *transaction* | One request's evaluation state: collections, `TX`, the transformation cache and the matched rules. Owned by one thread. |
| *transformation chain* | The ordered `t:` list of a rule; interned at compile time and the key of the per-transaction cache (D10). |
| *anomaly score* | The sum CRS keeps in `TX:inbound_anomaly_score_pl*`; rule 949110 blocks when it reaches the threshold. |
| *integration* | A binary in `apps/` that connects one proxy to the runtime by translating that proxy's *wire contract* (D29). |
| *wire contract* | An integration's message format and names; for the SPOE agent, coraza-spoa's (D15). |
| *request* | The engine's normalised input: connection, request line, headers, body and whether it is truncated. Every integration decodes into it. |
| *verdict* | The engine's output (interruption, matched rules, anomaly scores), summarised by the runtime as action (`deny`, `redirect`, `drop` or none), status, rule ids, score and error, which each integration encodes; over SPOE as `txn.coraza.*` variables (D15, D29). |
| *detect mode* | HAProxy logs the verdict but never enforces it (`waf-mode: detect` in n42-gateway, D19). |
| *deny mode* | HAProxy enforces the verdict with its own `deny` rules (D18). |
| *fail open / fail closed* | What HAProxy does when the agent errors or times out: pass the request, or reject it. Open in detect mode, closed in deny mode (D37). |
| *truncated body* | A body HAProxy did not fully send, because it exceeds the buffer or the message cap (D18). |
| *oracle* | An existing implementation the code is compared against: Coraza, C libinjection, the CRS regression suite (D21, D22). |

## Components

```
      HAProxy 3.2+                                       foulwaf-spoa (same host)
  ┌──────────────────────────────┐   SPOP 2.0     ┌─────────────────────────────────────┐
  │ frontend / backend           │   unix socket  │ apps/spoa: tokio, spop (D17)        │
  │  http-buffer-request         │ ─ NOTIFY ────► │  decode → request                   │
  │  filter spoe (coraza-req)    │                │  encode ← verdict summary           │
  │  deny if txn.coraza.action…  │ ◄─── ACK ───── │─────────────────────────────────────│
  │  log anomaly_score, rule_ids │   set-var ×N   │ foulwaf-runtime (D29)               │
  └──────────────────────────────┘                │  bounded queue → N eval threads     │
                                                  │    └ foulwaf-engine (Arc<Program>)  │
   future: Envoy ext_proc, nginx, Traefik …       │  audit writer thread → JSON lines   │
   each another apps/<name> on the same runtime   └─────────────────────────────────────┘

  foulwaf-engine:  SecLang files ─► parser ─► AST ─► compiler ─► Program ─► Transaction
                   (load time: unsupported feature = error)        (request time: no I/O)
```

- **Parser:** reads the SecLang files, handles `Include`, continuations and quoting, and produces an AST. Anything outside the CRS profile is an error naming the feature and its file and line.
- **Compiler:** applies the exclusion directives, resolves `SecDefaultAction` for `block`, folds chains, resolves `skipAfter`, interns transformation chains and macros, compiles regexes in byte mode (D8) and pre-evaluates the CRS setup (D9).
- **Transaction:** fills the collections from the request line, headers and body, runs a phase's program, and returns an interruption and the matched rules. Body processors: urlencoded, multipart, JSON, XML (two pseudo-XPaths only).
- **Detectors:** `@detectSQLi` and `@detectXSS` through `barbacane-libinjection` behind a two-function seam (D11).
- **Runtime:** reads the YAML config (D30) and compiles one program per application, reloads them on SIGHUP or a changed SHA-256 with an atomic swap (D31), runs transactions on a bounded pool of evaluation threads (a full queue fails the request fast), writes the audit log from one thread, summarises verdicts, and records metrics and logs through the `metrics` and `tracing` facades (D13, D29, D32).
- **SPOE agent:** negotiates the HELLO, decodes NOTIFY arguments under coraza-spoa's names into a request, submits it to the runtime, and encodes the verdict summary as `set-var` actions (D14–D18).

## Flows

### Request through the SPOE agent

1. HAProxy buffers the body (`option http-buffer-request`) and sends one `coraza-req` NOTIFY with the client address, method, path, query, version, headers (`req.hdrs_bin`), the body capped to fit the frame, and its lengths (D18).
2. The agent decodes the arguments into a request and submits it to the runtime; a full queue answers with `error` set, and HAProxy's `set-on-error` applies.
3. A runtime thread creates a transaction on the shared program and runs phase 1, then phase 2 if there is no interruption. A truncated body is inspected as far as it goes and sets `INBOUND_DATA_ERROR` (D35).
4. The agent ACKs with at least one `set-var`, even on pass (D15). The runtime thread sends the audit line to the writer thread when the rules ask for logging.
5. HAProxy logs `txn.coraza.anomaly_score` and `txn.coraza.rule_ids`. In deny mode, a rule per supported status denies on `txn.coraza.action`.

### Engine API

The engine mirrors Coraza's phase API, which integrations already understand:

```rust
let waf = Waf::from_files(["coraza.conf", "crs-setup.conf", "rules/*.conf"])?; // Arc-able, immutable
let mut tx = waf.transaction(conn);
tx.request_line(method, uri, proto);
tx.request_header(k, v); /* ... */
if let Some(i) = tx.process_request_headers() { return deny(i) }
tx.request_body_chunk(bytes)?; /* respects limits and limit actions */
if let Some(i) = tx.process_request_body()? { return deny(i) }
tx.process_logging(); // the callback receives the matched rules
```

The engine has no HTTP, async or file-writing dependency, spawns no threads and holds no global state (D12); the runtime and the integrations own all I/O and threads. An in-process embedding (tower, pingora) calls this API directly.

## Layout

| Path | Contents |
|---|---|
| `crates/engine` | `foulwaf-engine`: parser, compiler, program, transaction, body processors, detectors (planned, D25) |
| `crates/runtime` | `foulwaf-runtime`: config, loading and reload, evaluation pool, audit-log writer, verdict summary, metrics (planned, D29–D32) |
| `apps/spoa` | `foulwaf-spoa`: the SPOE agent (planned, D14–D18) |
| `conformance/` | in-process CRS regression runner and its skip list (planned, D21) |
| `oracle/` | Go module running Coraza for differential tests, test-only (planned, D22) |
| `fuzz/` | cargo-fuzz targets, a workspace of its own (planned, D22) |
| `e2e/` | go-ftw through HAProxy 3.2 and the newest release and the agent (planned, D23) |
| `bench/` | latency, throughput, memory and size against coraza-spoa (planned, D33) |
| `docs/research/experiments/` | the throwaway programs behind the research measurements |

## Documents

- [`README.md`](README.md): what foulwaf is and its status.
- [`docs/decisions/`](docs/decisions/README.md): every design choice and its reason (`Dn`), one file per topic, plus an index.
- [`docs/TODECIDE.md`](docs/TODECIDE.md): open questions, each with a proposed default.
- [`docs/roadmap.md`](docs/roadmap.md): where the effort goes, estimates and risks.
- [`REFERENCES.md`](REFERENCES.md): the research notes in `docs/research/` and the upstream sources they cite.
