# Decisions

Each decision has three parts: the choice (**Decision**), its reasons (**Because**) and the condition for reopening it (**Revisit when**); it may add what it costs (**Cost**), what was **Measured** and what is **Out of scope**. A new decision goes in its topic's file under the number after the highest below, and gets a line below. Numbers are never reused, and gaps stay unfilled.

- **Replacing a decision:** mark the old one `superseded by Dn` in its header.
- **Amending a decision:** name the amendment in both headers (`amends Dn` in the new one, `amended by Dn` in the old one).
- **Index line:** each line below gives the topic file, a gist, and the same header note.

Open questions: [`docs/TODECIDE.md`](../TODECIDE.md).

- D1 [engine](engine.md): our own engine from scratch; no fork of zentinel-modsec or parapet, no Coraza or libmodsecurity bindings
- D2 [engine](engine.md): scope is a CRS profile plus the exclusion surface; anything else fails at load; `initcol` compiles and errors only if reached
- D3 [engine](engine.md): custom rules use the same subset, as general SecLang semantics
- D4 [engine](engine.md) (amended by D58): request side only; phase 3–4 rules load, warn and never run; response phases addable without breaking the API
- D5 [engine](engine.md): the stock `coraza.conf-recommended` loads unmodified; we ship a trimmed one too
- D6 [engine](engine.md): paranoia level is a deployment setting (PL1–2); the engine implements PL4
- D7 [engine](engine.md) (amended by D57): `&[u8]` values (borrowed in phase 1, owned from the body), typed variables, `TX` as bytes
- D8 [engine](engine.md) (amended by D36, D45): `regex::bytes` in byte mode with the `\x{HH}` rewrite
- D9 [engine](engine.md) (amended by D54): flat per-phase program, partially evaluated against the CRS setup
- D10 [engine](engine.md) (amended by D46, D55, D56, D58): interpreter, per-match actions, transformation cache, regex prefilter; no I/O, threads, global state, `unsafe` or panics in the engine
- D11 [engine](engine.md): `barbacane-libinjection` pinned and audited behind a two-function seam
- D12 [engine](engine.md) (amended by D39, D43, D51): a closed list of engine dependencies; WASM not a goal but kept possible
- D13 [operations](operations.md) (amended by D31): JSON-lines audit log, written by the runtime
- D14 [integration](integration.md): HAProxy SPOE agent, the first integration
- D15 [integration](integration.md): coraza-spoa's wire contract
- D16 [integration](integration.md): HAProxy 3.2 and later only
- D17 [integration](integration.md): the SPOE agent on tokio and `spop`, evaluation through the runtime's pool
- D18 [integration](integration.md): HAProxy-side rules: capped and buffered body, truncation signals, one deny per status
- D19 [integration](integration.md): first rollout through n42-gateway v0.17 with an external HAProxy 3.2, in detect mode, A/B against coraza-spoa
- D20 [integration](integration.md): upstream n42-gateway template fixes: per-path `waf-mode` in Coraza mode, the `modsecurity-on-error` key built on it, no bare `master-worker` (rejected by 3.5)
- D21 [conformance](conformance.md) (amended by D52): CRS regression suite at PL4 and the newest CRS v4 tag gates CI, in-process and over HTTP
- D22 [conformance](conformance.md) (amended by D42): Coraza and C libinjection differentials, and fuzzing, before the code
- D23 [conformance](conformance.md) (amended by D42, D49): e2e on HAProxy 3.2 and the newest release, including n42-gateway's rendered templates
- D24 [build](build.md): Rust 2024, Apache-2.0, ported code credited in `NOTICE`
- D25 [build](build.md): `crates/` and `apps/` workspace layout
- D26 [build](build.md): where each kind of document lives
- D27 [build](build.md) (amended by D49): CI grows with the code; shared workflows first
- D28 [build](build.md): how agent-written changes are scoped and reviewed
- D29 [integration](integration.md) (amended by D40, D41): integration-neutral engine, shared `foulwaf-runtime`, one thin app per integration
- D30 [operations](operations.md) (amended by D40, D41): one YAML file, a superset of coraza-spoa's, parsed into typed values; pinned CRS embedded
- D31 [operations](operations.md) (amends D13): reload on SIGHUP or when the content SHA-256 changes; atomic swap, old program kept on failure; every audit line carries the hash
- D32 [operations](operations.md) (amended by D40, D41): metrics through `metrics` (Prometheus exporter in the apps), logs through `tracing`; nothing in the engine
- D33 [conformance](conformance.md) (amended by D42, D49): performance targets relative to coraza-spoa, measured by `bench/`
- D34 [conformance](conformance.md) (amended by D52): compatible means the engine check, the HAProxy check and score parity with Coraza
- D35 [engine](engine.md): a truncated body is inspected as far as it goes, sets `INBOUND_DATA_ERROR`, never trips 200002/200003
- D36 [engine](engine.md) (amends D8): `@rx` adds `(?sm)`, like Coraza
- D37 [integration](integration.md): fail closed in deny mode (the `modsecurity-on-error` key through n42-gateway), open in detect mode
- D38 [integration](integration.md): 403 by default, 400 for rules 200002–200009, one HAProxy rule per status
- D39 [build](build.md) (amends D12): Rust conventions: MSRV, `thiserror`/`anyhow` split, workspace lints, `#[expect]` only
- D40 [integration](integration.md) (amends D29, D30, D32): panic isolation, expired-job drop, bounded audit channel, `oneshot` replies
- D41 [integration](integration.md) (amends D29, D30, D32): `foulwaf-crowdsec` pulls the CrowdSec ban list and denies banned `src-ip` before CRS runs
- D42 [conformance](conformance.md) (amends D22, D23, D33): no waf-checker in CI; its four ideas (benign near-misses, encoding mutations, placement matrix, payload past the cap) built into D22, D23 and D33
- D43 [engine](engine.md) (amends D12): `quick-xml` for XML bodies, a hand-written streaming JSON tokenizer
- D44 [operations](operations.md): `serde-saphyr` reads the YAML config
- D45 [engine](engine.md) (amends D8): the `regex` default lazy-DFA cache limit until `bench/` measures memory
- D46 [engine](engine.md) (amends D10): `SecRxPreFilter Off` accepted and ignored
- D47 [build](build.md): fat LTO, one codegen unit, stripped, `panic = "unwind"`; plain mimalloc on musl, no transparent huge pages
- D48 [build](build.md): lld until mold measures 10% faster on our builds
- D49 [build](build.md) (amends D23, D27, D33): targets are `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` only; no glibc build ships
- D50 [engine](engine.md) (amended by D53): SecLang is the only rule input; the compiled program stays internal, unstable and never serialized; the frontend seam stays pluggable
- D51 [engine](engine.md) (amends D12): borrow, don't copy, on the request path; `zerocopy` byte views where a copy disappears; optimisation only against a profile
- D52 [conformance](conformance.md) (amends D21, D34): what passes in the in-process runner: ids logged, `status`-only tests pending, Coraza's overrides applied, passes split into confirmed and vacuous, a checked-in skip list (what transport made true) and an exact baseline of passing tests that only ratchets up
- D53 [engine](engine.md) (amends D50): the parser's shape: a private owned typed AST, `CompileError` with `Unsupported`, `Syntax` and `Unresolved`, and a two-method `Resolver`
- D54 [engine](engine.md) (amends D9): the compile model: one op per rule per phase, chains folded, `skipAfter` an op index, interned chains, templates and regexes, `SecDefaultAction` merged, exclusions applied as loaded, the constant `SecAction` prefix of phase 1 run once into a `TX` snapshot
- D55 [engine](engine.md) (amends D10): the ten core transformations ported byte for byte from Coraza; `Transformed { value: Cow, changed }`, Coraza's flag kept as is
- D56 [engine](engine.md) (amends D10): the core operators: Go `Atoi` and `strings` semantics, `Matcher::evaluate` on bytes, `@rx` captures as ranges (groups 0 to 8), per-value negation, operand expanded per link, the `MacroSource` seam
- D57 [engine](engine.md) (amends D7; amended by D59): the transaction state: ordered keyed lists with a lowercased lookup key, a fresh value identity per write for the transform cache, `select` as Coraza's `GetField` with a copy only on a match (the snapshot-on-match borrow contract), `Transaction<'p, 'r>`, body values owned, `TX` as bytes in a map cloned from the setup snapshot, Go's `ParseRequestURI` for the target
- D58 [engine](engine.md) (amends D4, D10; amended by D59): the evaluator: actions once per matched value, effects per link and the disruptive part once per chain, DetectionOnly records the first interruption and stops nothing, scoring only through `setvar` and 949110's `@ge`, a verdict of matched rules and scores, phase order enforced (stricter than Coraza's silent skip)
- D59 [engine](engine.md) (amends D57, D58): body intake: an owned buffer under `SecRequestBodyLimit` (`Reject` interrupts 413 without a rule, `ProcessPartial` keeps what fits), truncation sets `INBOUND_DATA_ERROR` only, processor by `Content-Type` or `ctl`, `urlencoded` as the query parse and never failing, every argument kept where Coraza drops case-colliding names, `ARGS_POST` not selectable
- D60 [conformance](conformance.md): M0 ends at 72.4% (3773 of 5214, 2677 confirmed); the 80% bar moves into M1 and lands somewhere in it, at no named step
