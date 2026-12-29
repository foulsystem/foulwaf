# Architecture

foulwaf runs the OWASP Core Rule Set (CRS) v4 behind a proxy. It has three layers (D29):

1. **Engine.** One library, `foulwaf-engine`: it loads the slice of SecLang that CRS uses, compiles it into a flat program per phase and evaluates requests against it. It knows no proxy and does no I/O (D1–D12, D35, D36, D43, D45, D46).
2. **Runtime.** What every out-of-process integration shares: loading, the evaluation pool, the audit log, the verdict summary (D29).
3. **Integrations.** One thin binary per proxy that translates its wire contract. The first and main one is an HAProxy SPOE agent that returns the verdict as HAProxy variables (D14–D18).

**Built today:** the engine, parser included (`crates/engine`: parser, compiler, state, transformations, operators, evaluator and the urlencoded, JSON, XML and multipart body processors); the runtime (`crates/runtime`: configuration, routes, lists from files, URLs and CrowdSec, GeoIP databases, the `allow` and `deny` of an application that read both, reload, evaluation pool, audit log, metrics); the SPOE agent (`apps/spoa`); the reader of GeoIP databases (`crates/geoip`, D247); the ranges of addresses that the lists and the routes hold (`crates/address`); the client of CrowdSec's LAPI, the store of its bans and the thread that keeps them up to date (`crates/crowdsec`, D253, D254); the oracles and the conformance runner (M0 closed at D60, M1 at D67; M2 under way, [`docs/roadmap.md`](docs/roadmap.md)).

**Planned, not built:** everything in [Planned](#planned), below; the words of the vocabulary that name only these are marked *Planned*. The rest of this document describes what is built. The decisions behind both are in [`docs/decisions/`](docs/decisions/README.md).

**Scope:**
- the CRS profile: what CRS v4, its setup file, its documented exclusion mechanisms and `coraza.conf-recommended` use; any other directive, operator, action or variable fails at load (D2, D3, D5);
- request inspection only, phases 1–2, plus phase 5 for logging (D4);
- allow and block lists of addresses, from files (D242), URLs (D243) and CrowdSec (D256), checked by each application before its CRS (D240);
- the country and the AS of the client address, from the operator's MaxMind DB files, in the audit record, in HAProxy variables, in route conditions and in an application's `allow` and `deny` (D234, D240, D250);
- HAProxy 3.2 and later (D16), first deployed as a sidecar on n42-gateway v0.16.4, in detect mode (D139);
- Linux on x86_64 and aarch64, as static musl binaries (D49);
- other integrations later, on the same engine and runtime (D29);
- paranoia levels 1–4, deployments at PL1–2 (D6).

## Vocabulary

These words have one meaning everywhere: in code, docs, logs and commits.

| Word | Meaning |
|---|---|
| *CRS profile* | The closed subset of SecLang foulwaf implements, plus the exclusion directives (D2; counts in `docs/research/crs-inventory.md`). `initcol` is in it as a parse-only action: it compiles, and reaching it fails the transaction. |
| *exclusion surface* | `SecRuleRemoveById`/`ByTag`, `SecRuleUpdateTargetById`/`ByTag`, `SecRuleUpdateActionById`, `SecDefaultAction`, and the `ctl:` forms a CRS plugin or exclusion rule uses (D2). |
| *program* | A compiled rule set: one flat list of operations per phase, with chains folded, `skipAfter` resolved to an index and constant setup `setvar`s pre-evaluated (D9). Immutable and shared by all transactions. |
| *transaction* | One request's evaluation state: collections, `TX`, the transformation cache and the matched rules. Owned by one thread. |
| *rule profile* | The time and the evaluations of each rule of one program, added up over the transactions it is lent to; the caller owns it, the engine fills it (D190). Not the *CRS profile*. |
| *transformation chain* | The ordered `t:` list of a rule; interned at compile time and the key of the per-transaction cache (D10). |
| *anomaly score* | The sum CRS keeps in `TX:inbound_anomaly_score_pl*`; rule 949110 blocks when it reaches the threshold. |
| *runtime* | The `foulwaf-runtime` layer: config, loading and reload, evaluation pool, audit log, verdict summary, metrics (D29). Say *async executor* for tokio and the like, and *per-request (`ctl:`)* for rule changes made during a transaction. |
| *application* | A named rule set in the config (`applications[]`, D30), written there or in an *application file*, compiled into one program; a request is evaluated by the application a *route* chooses, else the one the integration names, else `default_application` (D30, D239). |
| *application file* | A YAML file that holds one application, named by `file:` in an entry of `applications[]`; an input of the load, like the config file (D107). |
| *route* | An entry of `routes:` that chooses the application of the requests it matches, by host, path, query, method, protocol, headers, addresses, server port, and the client's country and AS number; first match wins (D77, D239, D250). |
| *shadow evaluation* | *Planned.* An evaluation of a request by a route's `shadow` application, besides the routed one, whose verdict is logged and never returned (D78). |
| *ruleset* | *Planned.* Our description of a rule set: settings, rules and markers, resolved and typed, written as JSON lines; what a frontend produces and the compiler reads, and an input too (D87). Until then the metrics `foulwaf_ruleset_info`, `foulwaf_ruleset_load_seconds` and `foulwaf_ruleset_warnings` use the word for a *program*. |
| *frontend* | *Planned.* What turns a rule language into a ruleset; SecLang's is the only one (D87). |
| *record* | One JSON object per logged request, `request` and `verdict`: an audit line (D151), of at most 16 KiB (D260); a capture will be one that holds the body (D89). |
| *case* | *Planned.* A request and what its evaluation must match, read from JSON lines, records or go-ftw YAML (D88). |
| *capture* | *Planned.* A record with the request's headers and body, written apart from the audit log (D80, D89). |
| *replay* | *Planned.* Evaluating captures in process against a config, compared with their recorded verdict or another config (`foulwaf replay`, D80, D88, D90). |
| *list* | A named set of addresses and ranges, filled from `file`, `http` and `crowdsec` sources, that an application's `allow` and `deny`, and routes, match the client against (D81, D240, D242, D243, D256). |
| *lane* | One of the four parts of the evaluation queue, each for a size of request; a metric label too (D266). |
| *integration* | A binary in `apps/` that connects one proxy to the runtime by translating that proxy's *wire contract* (D29). |
| *wire contract* | An integration's message format and names; for the SPOE agent, coraza-spoa's (D15). |
| *request* | The runtime's normalised input, `Request`: application name, id, connection, request line, headers, body and, for a truncated body, the size the client sent. Every integration decodes into it. |
| *verdict* | The engine's output (interruption, matched rules, anomaly scores), summarised by the runtime as action (`deny` or none; the wire contract's `redirect` and `drop` are never produced), status, rule ids, score and error, which each integration encodes; over SPOE as `txn.coraza.*` variables (D15, D29). |
| *detect mode* | An application whose `SecRuleEngine` is `DetectionOnly`: the agent logs the verdict and never answers `deny` (D30); in the first rollout, HAProxy also ignores it (D139). |
| *deny mode* | An application whose `SecRuleEngine` is `On`: the agent answers `deny`, and HAProxy always enforces it with its own `deny` rules (D18, D38, D108). |
| *fail open / fail closed* | What HAProxy does when the agent errors or times out: pass the request, or reject it. Our config fails closed for every application (D37, D108); the first rollout fails open (D139). |
| *truncated body* | A body HAProxy did not fully send, because it exceeds HAProxy's buffer (D18, D108). |
| *oracle* | An existing implementation the code is compared against: Coraza, C libinjection, the CRS regression suite (D21, D22). |

## Components

```
      HAProxy 3.2+                                       foulwaf-spoa (same host)
  ┌──────────────────────────────┐   SPOP 2.0     ┌─────────────────────────────────────┐
  │ frontend / backend           │   TCP (D106)   │ apps/spoa: tokio, spop (D17)        │
  │  http-buffer-request         │ ─ NOTIFY ────► │  decode → request                   │
  │  filter spoe (coraza-req)    │                │  encode ← verdict summary           │
  │  deny if txn.coraza.action…  │ ◄─── ACK ───── │─────────────────────────────────────│
  │  log anomaly_score, rule_ids │   set-var ×N   │ foulwaf-runtime (D29)               │
  └──────────────────────────────┘                │  queue of 4 lanes → N eval threads  │
                                                  │    └ foulwaf-engine (Arc<Program>)  │
                                                  │  audit writer thread → JSON lines   │
                                                  └─────────────────────────────────────┘

  foulwaf-engine, load time (an unsupported feature is a CompileError):
    SecLang sources ─► parser ─► AST ─► compiler ─► Program (a flat list of ops per phase)
  foulwaf-engine, request time (no I/O):
    Program ─► Transaction (collections, phases 1–2) ─► process_logging ─► Verdict
```

- **Parser:** reads SecLang sources, handles continuations and quoting, and produces an AST of owned nodes, one per directive, each with its file and line. It splits macros into literal and variable segments (D46) and keeps `chain`, `skipAfter` and `SecMarker` as written: it compiles no regex and resolves nothing, which is the compiler's job. `Include` goes through the `Resolver` the runtime supplies (a pattern in, names out; a name in, bytes out); the parser never touches the file system. Anything outside the CRS profile is a `CompileError` naming the feature, its file and its line (D53).
- **Compiler:** reads the AST in passes: folds chains, resolves `SecDefaultAction` for `block` and applies the exclusion directives to the rules loaded before them; interns transformation chains and macros and compiles regexes in byte mode with `(?s)` and, for an `@rx` pattern that names a non-ASCII character, a second regex that reads characters (D8, D36, D122, D148, D203); pre-evaluates the CRS setup; splits the rules into phases and resolves `skipAfter` (D9, D54).
- **Transaction:** fills the collections from the request line, headers and body, runs a phase's program, and returns an interruption and the matched rules. Body processors: urlencoded, multipart, JSON (our own tokenizer, D43) and XML (a port of Go's `encoding/xml` decoder, two pseudo-XPaths only, D65); a truncated body is inspected as far as it goes (D35).
- **Detectors:** `@detectSQLi` and `@detectXSS` through `barbacane-libinjection` behind a two-function seam (D11).
- **Runtime:** reads the YAML config (D30) and compiles one program per application, chooses each request's application, by a route, else the `app` argument, else `default_application` (D30, D239), looks the client up in the GeoIP databases, once per request, for the conditions, the audit record and the reply (D248, D249, D250), answers a client that an entry of the application's `allow` or `deny` holds, a list, a country or an AS number, without evaluating its request (D240, D242, D250), reloads them when an integration asks (the agent: on SIGHUP) or the content SHA-256 changes, with an atomic swap (D31), loads again a GeoIP database whose file changed, at the same request or within `geo.check_interval` (D252), downloads the `http` sources of the lists from one thread, each swapped in alone (D243), pulls the bans of each `crowdsec` source from a thread of its own (D256), runs transactions on a bounded pool of evaluation threads (a full queue fails the request fast), writes the audit log from one thread at each application's audit level (D79, D151), summarises verdicts, records metrics and logs through the `metrics` and `tracing` facades, and keeps a rule profile per evaluation thread when the config asks for one (D190). A panic or an expired job fails only its own request, and an evaluation past its deadline is answered by `on_timeout` and affects only its own request (D13, D29–D32, D40, D85).
- **SPOE agent:** negotiates the HELLO, decodes NOTIFY arguments under coraza-spoa's names into a request, submits it to the runtime, and encodes the verdict summary, and where the client is, as `set-var` actions (D14–D18, D249).
- **CrowdSec hub items:** `crowdsec/`, a parser of the audit log and a scenario, which run in CrowdSec and not in foulwaf; their bans come back through a `crowdsec` source (D256, D258).

## Flows

### Request through the SPOE agent

1. HAProxy buffers the body (`option http-buffer-request`) and sends one `coraza-req` NOTIFY with the client address, method, `url` (the path and query in origin form, D108, D110), version, headers (`req.hdrs_bin`, D15), the body as buffered, and its lengths (D18).
2. The agent decodes the arguments into a request and submits it to the runtime, which picks the application: the first route that matches, else the `app` argument, else `default_application`, and answers with `error` set if there is neither (D30). A client that an entry of the application's `allow` holds passes, and one that its `deny` holds is denied, before the queue; `log_only` records the match and goes on (D240). The client is looked up in the GeoIP databases the config names at the first `country` or `asn` condition reached, of a route or of a block, or else after the blocks (D250). It waits in the lane of the queue for its size, and a free worker takes the next job from the lane served least so far (D266). A full lane, or a job older than `queue_timeout`, is answered with `error` set (D29, D40); HAProxy's rule on `txn.coraza.error` rejects it (D37).
3. A runtime thread creates a transaction on the shared program and runs phase 1, then phase 2 if there is no interruption, and stops at its application's `evaluation_timeout`, answered by `on_timeout` (D85). A truncated body is inspected as far as it goes and sets `INBOUND_DATA_ERROR` (D35).
4. The agent ACKs with at least one `set-var`, even on pass (D15), and adds where the client is, unless a list denied it (D249). The runtime thread sends the audit line to the writer thread at the application's audit level (D79).
5. HAProxy logs `txn.coraza.anomaly_score` and `txn.coraza.rule_ids`. One rule per status denies on `txn.coraza.action`, which only an enforcing application sets (403 by default, 400 for the request rules of `coraza.conf-recommended`, 413, 500, D38, D108), and a rule denies with 504 when `txn.coraza.rules_hit` is unset, which is when the agent errors, times out, is unreachable or ignores the message (`option set-on-error error`, `timeout processing 500ms`, D37, D206).

### Engine API

The engine mirrors Coraza's phase API, which integrations already understand:

```rust
// `sources`: &[Source { name, text: &[u8] }], files already read; `resolver`: &dyn Resolver (D53). Immutable, Arc-able.
let program = Program::compile(&sources, &resolver)?; // Err(CompileError::{Unsupported, Syntax, Unresolved, Invalid}), each with file and line
for w in program.warnings() { /* Warning::NotEvaluated: a phase 3-4 rule loads and never runs (D4); Warning::BodyGuard: the body guard cannot work (D227): log one startup warning each */ }
let mut tx = program.transaction(Connection { client_addr }, UniqueId::Of(id), deadline); // `id`: &'request [u8], the request's id, which `UNIQUE_ID` holds, or `UniqueId::Absent` (D228); `deadline`: Option<Instant>, fixed for the transaction (D85); Transaction<'program, 'request>
// or program.profiled_transaction(connection, id, deadline, &mut profile), `profile` from program.rule_profile() once: adds each rule's time and evaluations to it (D190)
tx.request_line(method, uri, proto); // every argument is &'request [u8]: a client may send what is not UTF-8 (D7), and the buffers outlive `tx` (D57)
tx.request_header(k, v); /* ... */
match tx.process_request_headers()? { Outcome::Interrupted(i) => return deny(i), Outcome::DeadlineExceeded => return timed_out(tx), Outcome::Continue => {} } // Err(Error): the transaction cannot go on (D10, D40)
let _ = tx.request_body_chunk(bytes); // respects limits and limit actions; an Err (a refusal) is no reason to stop: the interruption comes from process_request_body, and under DetectionOnly as Verdict::would_interrupt (D59, D92)
let _ = tx.request_body_truncated(sent); // only for a truncated body; `sent` is the size the client sent, at least; refuses as above (D35, D92)
match tx.process_request_body()? { Outcome::Interrupted(i) => return deny(i), Outcome::DeadlineExceeded => return timed_out(tx), Outcome::Continue => {} }
let verdict = tx.process_logging()?; // consumes the transaction, and after a deadline runs no rule; Verdict { interruption, would_interrupt, matched_rules, blocking_anomaly_score, detection_anomaly_score, deadline_exceeded: Option<Phase>, rule_engine }, for the runtime's audit line (D58)
```

An `Interruption` carries the rule id, the status and the `Phase` that produced it; under `SecRuleEngine DetectionOnly` no phase returns `Outcome::Interrupted`, and the first a rule asked for is `Verdict::would_interrupt` (D58); phases are an enum so response phases can be added without breaking callers (D4). `Resolver` returns file bytes owned, not borrowed: loading is not the request path (D51, D53).

The engine does no I/O and spawns no threads (D10, D12); the runtime and the integrations own both. An in-process embedding (tower, pingora) calls this API directly.

## Planned

None of this is built; the decision holds the detail.

- **The ruleset and the split of the engine (D87, D88).** A `Ruleset`, our resolved rule format, written as JSON lines, becomes the compiler's only input; the engine splits into `foulwaf-format` (our formats), `foulwaf-seclang` (the *frontend*: parser, and translation of the AST to a ruleset and back) and `foulwaf-engine` (compiler and evaluator). Today the compiler reads the parser's AST, in `foulwaf-engine`.
- **Shadow evaluation (D78).** A route's shadow applications evaluate its requests off the reply path.
- **Captures, cases and replay (D80, D88, D89).** The audit record gains a capture form, and the conformance and replay tools read cases.
- **The `foulwaf` tool (D90).** `apps/cli`: `rules`, `cases`, `replay`, `check`; it replaces D80's `foulwaf-replay`.

The ruleset is the one part that changes the shape of the engine:

```
  foulwaf-seclang: SecLang files ─► parser ─► AST ─► translation ─► Ruleset ─► foulwaf-engine: compiler ─► Program ─► Transaction
                   ruleset JSON lines (foulwaf-format) ────────────────┘
```

## Layout

The workspace layout is D25; where each document lives is D26.
