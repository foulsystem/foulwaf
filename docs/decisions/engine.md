# Decisions: engine

Scope, data model, compile model and evaluation of the `foulwaf` engine crate. Evidence: `docs/research/crs-inventory.md`, `docs/research/regex.md`, `docs/research/prior-art.md`, `docs/research/libinjection.md`.

## D1: Our own engine, from scratch

- **Decision:** write a new engine. Do not fork zentinel-modsec or parapet, and do not bind Coraza (`coraza-sys`) or libmodsecurity. Lift ideas only: zentinel's regex prefilter (`zentinel-modsec v0.19.0:src/operators/requirements.rs`), the in-process FTW runner, the setup-TX snapshot (`zentinel-modsec v0.19.0:src/engine/transaction/initial.rs`), and zentinel's README fix-history table as a list of CRS gotchas.
- **Because:**
  - zentinel-modsec targets libmodsecurity v3 quirk-for-quirk: per-phase `SecDefaultAction` merging, a `&str` data model with a U+F700 byte stand-in (`zentinel-modsec v0.19.0:src/bytes.rs`), `Mutex::lock().unwrap()` on the hot path, about 17k lines. The opposite of minimal.
  - parapet is close in philosophy but cannot load current CRS (no `SecRuleUpdateTargetById`, no `@beginsWith`), runs actions once per rule instead of once per match, and uses Unicode-mode regex without `(?s)`. Fixing that is close to rewriting its 5k lines.
  - Bindings embed Go and its garbage collector, or C++ plus PCRE: not small, not simple.
- **Revisit when:** never for the bindings. Reconsider lifting a whole module (multipart) if writing ours costs more than reviewing theirs.

## D2: Scope is a CRS profile, and loading is fail-closed

- **Decision:** implement exactly what CRS v4 uses (inventory and counts in `docs/research/crs-inventory.md`), plus the exclusion surface users write (`SecRuleRemoveById`, `SecRuleRemoveByTag`, `SecRuleUpdateTargetById`/`ByTag`, `SecRuleUpdateActionById`, `SecDefaultAction`, `ctl:ruleRemoveById`, `ctl:ruleRemoveByTag`, `ctl:ruleRemoveByMsg`, `ctl:ruleRemoveTargetById`, `ctl:ruleRemoveTargetByTag`, `ctl:ruleEngine`), `Include` with globs for CRS plugins, and the engine knobs of D5. Anything else is a load-time error naming the directive, operator, action or variable. `initcol` is the one exception: it is parsed and compiled, and a transaction that reaches it ends with an error.
- **Out of scope:** persistent collections (`IP:`, `GLOBAL:`, `SESSION:`, and so `initcol` at run time); `exec`, Lua, `@rbl`, `@geoLookup`, `@inspectFile`; real XPath (`XML` only ever takes `XML:/*` and `XML://@*`); `SecUnicodeMapFile` (hard-code ModSecurity's default code page if a test needs it).
- **Because:** a security product that silently ignores a rule is worse than one that refuses to start. Fail-closed loading also surfaces CRS drift immediately (CRS 4.9 → 4.31 broke parapet). `initcol` appears only in rule 901320 (`coreruleset v4.31.0:rules/REQUEST-901-INITIALIZATION.conf:453-454`), which CRS gates off with `TX:ENABLE_DEFAULT_COLLECTIONS`: a load error would make stock CRS fail to load (D4, D5), while no persistent collections are needed at run time.
- **Revisit when:** a CRS release uses a feature outside the list. Each addition is a new decision; "for completeness" is not a reason.

## D3: Custom rules use the same subset

- **Decision:** the subset is implemented as general SecLang semantics (any of the 33 variables with any of the 19 operators, and so on), never as CRS-specific hard-coding. A custom rule outside the subset fails at load with the error of D2.
- **Because:** the user wants their own rules in the same syntax.
- **Revisit when:** a custom rule needs a feature outside D2.

## D4: Request side only

- **Decision:** phases 1 and 2 run. Rules in phases 3 and 4 load and never run; a startup warning lists them, so stock CRS loads unmodified. Phase 5 runs for logging. The engine API is shaped so response-phase methods can be added without breaking callers: phases are an enum, and a verdict names the phase that produced it.
- **Because:** response inspection is not needed in the first releases. It saves response-body buffering, MIME gating and the request/response correlation cache coraza-spoa needs (its error codes 1001–1004 and its #411 OOM). It costs 114 of the 5,328 regression tests (950–956, 959, 980).
- **Revisit when:** response inspection is requested, or an integration that sees responses lands (D29). Over SPOE it needs a second message and a correlation design.

## D5: Engine config accepts the stock `coraza.conf-recommended`

- **Decision:** load `coraza.conf-recommended` unmodified: `SecRuleEngine`, `SecRequestBodyAccess`, the `SecRequestBody*` limits and limit actions, `SecArgumentsLimit`, `SecRequestBodyJsonDepthLimit`, `SecRxPreFilter`, `SecAuditLog*`, and rules 200000–200009 (which need `ctl:requestBodyProcessor`, `REQBODY_ERROR`, `MULTIPART_STRICT_ERROR`, `URI_PARSE_ERROR`, `ARGUMENTS_LIMIT_REACHED`). `SecResponse*` and `SecDataDir` are accepted as no-ops. We also ship our own trimmed `foulwaf.conf-recommended`.
- **Because:** the user would like the stock file to work; its rules need features we implement anyway.
- **Revisit when:** a Coraza release adds directives to the file.

## D6: Paranoia level is a deployment setting

- **Decision:** deployments run PL1 or PL2. The engine still implements everything PL3–4 rules use, and CI runs the suite at PL4 (D21). A PL below 4 only enables the compile-time folding of D9.
- **Because:** CRS's own CI runs `BLOCKING_PARANOIA: 4` (`coreruleset v4.31.0:tests/docker-compose.yml:8`); the regression tests assume it.
- **Revisit when:** never; PL is CRS config, not engine scope.

## D7: Bytes, not strings

- **Decision:** every value is `&[u8]` borrowed from the request buffer; transformations return `Cow<[u8]>`. Variables are a typed enum of the 33, with selectors parsed at load (all, exact key, regex key, exclusion, count). Keys are lowercased at load where the collection is case-insensitive (headers, ARGS, TX). TX maps an interned key to a value ADT (int or bytes) that keeps ModSecurity's "a string that parses as an int" semantics for `=+`; TX ints are `i64` with saturating arithmetic. Domain values are newtypes: `RuleId(u32)`, `Paranoia` as an enum of PL1–PL4, and a status type over `NonZeroU16`.
- **Because:** requests are not UTF-8. A `&str` model needs zentinel's stand-in hack, and Unicode-aware matching opens a bypass class (D8).
- **Revisit when:** never without a measured reason.

## D8: Regexes on the `regex` crate in byte mode (amended by D36, D45)

- **Decision:** `regex::bytes` with `unicode(false)` and `dot_matches_new_line(true)`, after rewriting `\x{HH}` to `\xHH`. Patterns are compiled eagerly and deduplicated. The lazy-DFA cache limit is D45's.
- **Because:**
  - CRS forbids lookaround, backreferences, possessive quantifiers and atomic groups for RE2 compatibility; all 335 `@rx` operators of CRS v4.31.0's `rules/*.conf` compile on the `regex` crate.
  - ModSecurity, the reference, uses PCRE without UTF: byte semantics. Go's `regexp` (Coraza) has ASCII-only `\w\d\s\b`, which byte mode matches too.
  - In Unicode mode `\d` matches Arabic digits, and `.`/`[^x]` don't match invalid UTF-8, so a `0xFF` byte breaks `.{0,100}`: a bypass risk.
  - **Measured:** one pass of the 336 patterns of the 4.32.0-dev snapshot `5623d6e4c` is far faster than on Go `regexp` (`docs/research/regex.md`), measured without multi-line mode; re-measure with D36's `m`.
- **Cost:** nine rules write `\x{HH}` with `HH` of 0x80 or more; D54 records how Coraza reads them and the one difference left.
- **Revisit when:** a regression test fails only because of byte semantics. Multi-line mode is D36.

## D9: A flat compiled program, partially evaluated against the config (amended by D54)

- **Decision:** parse SecLang into an AST, then lower it to one flat `Vec<Op>` per phase:
  - chains folded into their starter;
  - `skipAfter` resolved to an index, rejecting unknown or backward markers;
  - `block` resolved against `SecDefaultAction`;
  - `SecRuleRemove*` and `SecRuleUpdate*` applied at load;
  - macros pre-parsed into template pieces;
  - transformation chains interned (CRS has 50 distinct ones).

  Then run CRS's constant phase-1 `setvar`s once at load and snapshot TX. If no rule writes `tx.detection_paranoia_level` after initialisation, fold the PL-gating `skipAfter`s: at PL1 about 130 PL2–4 detection rules leave the program. The internal IR keeps CRSLang's ideas open: typed fields, conditions, effects, phase as derived data.
- **Because:** compile-time work is free per request. The parser stays a thin front end, so a future CRSLang input is a second front end, not a rewrite.
- **Revisit when:** CRSLang's target language is accepted upstream (today only its ADR-0008 and ADR-0009 are).

## D10: A plain interpreter, with a transformation cache and a regex prefilter (amended by D46, D55)

- **Decision:**
  - an interpreter over the flat program; no JIT and no `RegexSet` merging (rules differ in targets, transformations and side effects);
  - actions run **per matched value**, not per rule;
  - a per-transaction transformation cache keyed by (value id, chain-prefix id);
  - a regex prefilter from `regex-syntax` (required literals, minimum length), as zentinel's `requirements.rs` and Coraza's `SecRxPreFilter` (`SecRxPreFilter Off` is ignored, D46);
  - `@pm`/`@pmFromFile` on `aho-corasick`, built once and shared;
  - buffer reuse per transaction. The program is `Send + Sync` behind an `Arc`; a transaction is owned by one thread;
  - the engine does no I/O, spawns no threads, holds no global mutable state, has `#![forbid(unsafe_code)]`, and never panics on request data or rule files. The runtime and the integrations own all I/O and threads (D29).
- **Because:** with 50 chains mostly prefixed `t:none,t:urlDecodeUni`, the cache is the biggest algorithmic win; Coraza has it, neither Rust engine does. Per-rule actions under-score whenever several values match (parapet, `docs/research/prior-art.md`).
- **Revisit when:** a profile shows a different bottleneck.

## D11: libinjection from `barbacane-libinjection`, behind a two-function seam

- **Decision:** depend on `barbacane-libinjection` (pure Rust, BSD-3, library name `libinjectionrs`; dependencies `bitflags` and `smallvec` (default feature), and an offline build script with a `serde_json` build-dependency) through

  ```rust
  fn detect_sqli(input: &[u8]) -> Option<Fingerprint>; // Fingerprint::as_bytes() -> &[u8]
  fn detect_xss(input: &[u8]) -> bool;
  ```

  Keep a differential test against C libinjection at a pinned tag in CI (D22). Upstream the keyword-lookup allocation fix (`barbacane-libinjection 0.1.4:src/generated_data.rs:9642`).

  **Exception to dependency vetting:** the crate has a single maintainer and is at 0.1.x. It is pinned `=0.1.4`, audited with cargo-vet in `supply-chain/`, and used with `default-features = false, features = ["std"]` unless `smallvec` is measured to help.
- **Because:**
  - **Measured:** 0 differences against C v4.0.3 in SQLi verdict, fingerprint and XSS verdict over 2,319,447 inputs (`docs/research/libinjection.md`).
  - Writing our own is porting about 4.5k lines of byte-exact C for no gain. The FFI crates run git, make, bindgen or python at build time.
  - **Cost:** SQLi is about 4x slower than C (3x with the patch). SQLi plus XSS on 20 values costs about 86 µs (65 µs patched) against about 25 µs in C (`docs/research/libinjection.md`).
- **Revisit when:** libinjection still dominates the profile after the patch, or the crate goes unmaintained: fix or fork the Rust crate. Binding C libinjection would need its own `-sys` crate outside the engine's `forbid(unsafe_code)` (D10), and a new decision.

## D12: A closed list of engine dependencies (amended by D39, D43, D51)

- **Decision:** the engine depends on `regex`, `regex-syntax`, `aho-corasick`, `memchr`, `barbacane-libinjection` and `sha1`, plus `quick-xml` for XML bodies (D43) and `thiserror` for its error types (D39). Any other crate needs a decision. It has no HTTP, async or file-watching dependency, and follows D10's no-I/O, no-threads, no-`unsafe` rule; integrations are separate crates (D29). WASM and `no_std` are not goals, but those constraints keep a WASM build (proxy-wasm) possible.
- **Because:** the user asked for small, simple and fast, and "easiest, simplest, most efficient" over WASM.
- **Revisit when:** a dependency would replace more of our code than it adds review burden, or a proxy-wasm integration is requested.

## D35: A truncated body is inspected as far as it goes

- **Decision:** the engine's request carries a truncation flag (D29), set when the integration knows the body was cut; over SPOE, when `body-len` is less than `body-size`, or when a chunked body fills the buffer (D18). With the flag set:
  - the engine sets `INBOUND_DATA_ERROR=1`, as Coraza does when the body reaches `SecRequestBodyLimit` with `ProcessPartial` (`internal/corazawaf/transaction.go:992-1012`);
  - every body processor parses what it received and accepts a cut tail without setting `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR`, so rules 200002/200003 do not deny the request. JSON is included, unlike Coraza.

  The engine does not deny on truncation itself. Once enforcing, a deployment either denies on `INBOUND_DATA_ERROR` with a rule of its own, or raises HAProxy's `tune.bufsize` to fit its bodies.
- **Because:** a SPOE message holds at most one HAProxy buffer (16 KB by default), against CRS's 13 MB body limit. Measured (`docs/research/haproxy-spoe.md`, "Truncated bodies in Coraza and coraza-spoa"):
  - Coraza already tolerates a cut multipart, urlencoded or XML body at its limit;
  - it denies every cut JSON body with 400, which would block every JSON request over the message cap (8 KB with the default 16 KB buffer, D18);
  - coraza-spoa never sets the flag, so it also denies cut multipart uploads.
- **Cost:** a documented difference from Coraza on truncated JSON: the score differential (D22) leaves those requests out. The bytes past the cut are never inspected, so padding hides an attack there unless the deployment denies on `INBOUND_DATA_ERROR`.
- **Revisit when:** Coraza tolerates truncated JSON (then the difference disappears), or large bodies must be fully inspected (D14).

## D36: `@rx` adds `(?sm)`, like Coraza (amends D8)

- **Decision:** every `@rx` pattern is compiled with dot-matches-newline and multi-line mode, the equivalent of Coraza's default `(?sm)` prefix (`internal/operators/rx.go:66-78`). In multi-line mode, `^` and `$` match at each `\n`, as in Go's `regexp`. The byte mode of D8 is unchanged.
- **Because:** we follow Coraza rather than ModSecurity (no `m`) here. Coraza is the engine production runs today and the oracle of D22, so verdicts and scores stay comparable with a default Coraza build and with coraza-spoa during the A/B (D19). CRS passes both ways: Coraza's CI also runs it with the `coraza.rule.no_regex_multiline` tag.
- **Cost:** `m` is a Coraza legacy with a TODO to drop it in Coraza v4: it costs some speed, and `$` can match before a newline inside a value, which can cause false positives.
- **Revisit when:** Coraza drops the default `m`: follow it.


## D43: `quick-xml` for XML bodies, our own JSON tokenizer (amends D12)

- **Decision:** the XML body processor uses `quick-xml` (0.42) with entity expansion off, for the two pseudo-XPaths CRS uses. The JSON body processor is a hand-written streaming tokenizer that flattens to `json.a.b`, enforces a depth limit and stops at a cut tail (D35).
- **Because:** an XML tokenizer that never expands entities is hard to write safely by hand, and `quick-xml` has no dependencies. A JSON tokenizer is small, and owning it lets the engine flatten without building a tree and decide exactly what a truncated body does.
- **Cost:** one more engine dependency, MSRV 1.86. The JSON tokenizer needs its own fuzz target and Coraza differential (D22).
- **Revisit when:** `quick-xml` goes unmaintained, or the JSON tokenizer's bug count exceeds what a crate would cost.

## D45: The `regex` crate's default lazy-DFA cache limit, until measured (amends D8)

- **Decision:** each compiled regex keeps the `regex` crate's default `dfa_size_limit` (2 MiB per regex, `regex-automata 0.4.16:src/meta/regex.rs:3160`) until `bench/` measures resident memory (D33). Then the limit becomes the smallest that keeps the CRS pass time.
- **Because:** `docs/research/regex.md` measured no limit, so any other number is a guess. The cache fills lazily, per regex and per thread.
- **Cost:** the worst case is 326 regexes (D54: 306 distinct `@rx` patterns and 20 selector patterns) times 2 MiB per evaluation thread, and the measured 16 MB heap (D33) already threatens the memory target.
- **Revisit when:** the first `bench/` run.

## D46: `SecRxPreFilter Off` is accepted and ignored (amends D10)

- **Decision:** the engine accepts `SecRxPreFilter`, which the stock `coraza.conf-recommended` sets to `Off` (D5), and ignores its value: D10's prefilter always runs.
- **Because:** in Coraza the prefilter only answers "definitely no match" or "maybe", and every "maybe" falls through to the full regex (`coraza v3.8.1+50:docs/adr/0049-rx-literal-prefilter.md:22-24`, `internal/seclang/directives.go:1818-1823`). Switching it off changes no rule match.
- **Revisit when:** a prefilter bug makes a user want to switch it off: then `Off` disables it.

## D50: SecLang is the only rule input; the compiled program stays internal (amended by D53)

- **Decision:** rules enter the engine only as SecLang in the CRS profile (D2). The compiled program (D9) is the single internal representation: unstable across versions, never serialized, never authored directly. The parser → AST → compiler seam stays explicit, so a second frontend (CRSLang, or a native format) can be added later without touching the compiler or the evaluator.
- **Because:** CRS ships as SecLang, and every oracle (D21, D22, D34) judges SecLang in, verdict out, so the SecLang frontend must exist regardless; a program compiles once per load, and D33 only asks to load no slower than coraza-spoa, so an ahead-of-time or cached format solves no measured problem; a stable serialized format would add a version contract, one more parser of outside data with its fuzz target (D22), and a drift risk between frontends.
- **Revisit when:** CRSLang replaces SecLang upstream (a new frontend at the seam), or load or reload time misses D33's target.

## D51: Borrow, don't copy, on the request path; `zerocopy` for byte views (amends D12)

- **Decision:** on the request path, memory is borrowed, not allocated: a value is a `&[u8]` slice of the request buffer (D7), a transformation allocates only when it changes the value and its result is cached per transaction (D10), per-transaction buffers are reused (D10), and a copy is paid only where ownership must cross the evaluation-pool boundary (D40). Where a fixed byte layout lets a parser view bytes in place instead of copying them into fields, it uses `zerocopy` through its derives (`FromBytes`, `IntoBytes`, `KnownLayout`, `Unaligned`): the derives keep `#![forbid(unsafe_code)]` intact, so D10 stands. `zerocopy` joins D12's closed list, for the engine and the other crates alike — but only where a measured or structural copy disappears, not as a style.
- **Optimising further:** any optimisation beyond this discipline needs a profile first — `bench/` (D33) for the numbers, a sampling profiler on the hot path for the where — and records what the profile showed as a **Measured** note in the decision it changes. D10's "revisit when a profile shows a different bottleneck" is the template.
- **Because:** the user asked for minimum allocation and copying on the hot path. Allocation pressure is the main per-request cost the engine controls (D33's targets are relative to coraza-spoa, which allocates freely), and `zerocopy` wraps the transmutes we must never hand-write (D10) behind audited derives.
- **Cost:** `zerocopy` is a sizeable dependency (a core crate plus a proc-macro) for what a plain slice read often does; guarding its use behind "a real copy disappears" keeps it from spreading. Profile-gated optimisation means some known-slower code ships first; that is intended (D28's small increments).
- **Revisit when:** a profile shows the discipline misses the actual bottleneck, or `zerocopy`'s MSRV or audit status conflicts with D39.

## D53: The parser's shape: a private owned AST, three error kinds, a two-method resolver (amends D50)

- **Decision:** `engine/src/seclang` is the SecLang frontend of D50. `parse(sources, resolver)` returns the directives of every source in load order, `Include` expanded in place, each as a `Node` with its source name and the line its logical line starts on. The AST is crate-private and unstable (D50); only `CompileError`, `Resolver` and `Source` are public. Its nodes own their data: loading is not the request path (D51), and an owned tree is the simpler contract for the compiler. It is typed, so a state the profile excludes cannot be written: a `Variable`, an `Operator`, an `Action`, a `Transformation` and a `Ctl` are enums of exactly what CRS, its exclusion mechanisms and `coraza.conf-recommended` use (`docs/research/crs-inventory.md`); regex and selector keys stay text, and `%{...}` macros become segments, literal or variable (D46).
  - The parser is total and dumb: it compiles no regex and resolves no `skipAfter`, `chain`, `SecMarker`, `SecDefaultAction` or exclusion directive, which stay as written for the compiler (M0.5). Anything outside the profile is a value of `CompileError::Unsupported`, never a panic: an unknown directive, operator, action, variable, `ctl` form, `setvar` collection, transformation or XML path.
  - `CompileError` is public and `#[non_exhaustive]`, with three kinds, each carrying its source name and 1-based line: `Unsupported { feature }` (D2: it names the feature, such as `operator @rbl`), `Syntax { reason }` (bad quotes, a bad number, a missing argument, bytes that are not UTF-8) and `Unresolved { path }` (an `Include` that matches no file). Its `Display` reads `file:line: message`, derived with `thiserror` (D12, D39); the field naming the source is `file`, so that it is not mistaken for `thiserror`'s `source`. `BodyError` is derived the same way.
  - `Resolver` has two methods. `expand(from, pattern)` returns the names an `Include` argument stands for, and defaults to the pattern itself; `resolve(name)` returns the file's bytes, owned (loading allocates freely, D51). Globs and relative paths are the resolver's; the parser never touches the file system (D10). At most 100 `Include` directives run in one load, counted over all sources and nesting levels, not as a depth: the 101st is a `Syntax` error naming its file and line. Coraza counts the same (`coraza 4e7f9751:internal/seclang/parser.go:21,186-189`); the count also ends cycles.
  - **Deviations from Coraza's parser** (`coraza 4e7f9751:internal/seclang/`), each pinned by a test:
    - A logical line (continuations joined) is reported at its first physical line; Coraza reports its last (`parser.go:200`).
    - A `\` that ends the last line of a source still yields its logical line; Coraza drops the unflushed buffer (`parser.go:161-163`).
    - An unclosed quote in an action list is a `Syntax` error, where Coraza warns and goes on (`rule_parser.go:557-561`): fail-closed (D2).
    - Action splitting tracks an escape flag, so a backslash escapes the next character only once; Coraza tests the previous byte (`rule_parser.go:581`), which reads `\\'` as an escaped quote. CRS uses neither `\\'` nor `\\,`; the two readings agree on every CRS file.
    - A source must be UTF-8: the loader checks it at the `Source` boundary and a violation is a `Syntax` error naming the file and the line of the first bad byte. Coraza accepts any bytes because Go strings hold them. CRS v4.31.0, `crs-setup.conf.example` and `coraza.conf-recommended` are ASCII, so a configuration that is not UTF-8 is a mistake, and it fails loud at load. The fuzz target feeds the bytes through `String::from_utf8_lossy`, so mutated seeds still reach the parser (D22).
    - `XML` is recognised without regard to case before its `XPath` selector, which ends at the next `|` or space; Coraza compares the name as written (`rule_parser.go:127-130`). An empty entry in a variable list (`ARGS||ARGS`, a trailing `|`) is a `Syntax` error.
  - `ARCHITECTURE.md` § Engine API is the stub's API, which this reconciles: `Source`, `Resolver`, `Connection`, `Interruption`, `MatchedRule`, `Verdict`, `Phase`, `BodyError` and `CompileError` are public; every request part is `&[u8]` (D7).
- **Because:** D50 keeps the parser → AST → compiler seam explicit; a typed AST makes the compiler's `match`es exhaustive, so a feature added to the profile is a compile error until it is handled; the error kinds are what an operator fixes (a feature to remove, a typo, a missing file); the corpus is the oracle: every CRS file and `coraza.conf-recommended` parse with counts checked against an independent `grep` snapshot (`crates/engine/src/seclang/corpus.snapshot`), and the fuzz target of D22 replays them.
- **Cost:** two representations of a rule (AST, then program) while M0.5 lands; an owned AST costs memory at load, and is dropped after compilation.
- **Revisit when:** a second frontend needs a different AST (D50), or the load time of D33 shows the parse in a profile.

## D54: The compile model: one op per rule, interned tables, a setup snapshot (amends D9)

- **Decision:** `engine/src/compile` turns the parser's nodes (D53) into a `Program`: five `Vec<Op>`, one per phase, plus the tables the ops index into. A program is plain owned data, immutable, `Send + Sync`, and built once per rule set; the runtime shares it behind an `Arc` (D10).
  - **Op.** One op is one rule with its `chain` folded: `links` (the starter first, all must match), the rule's `disposition` (`pass` or `deny`), `status`, log flags, metadata (`id`, `severity`, `msg`, `logdata`, `tag`, `ver`) and `skip_to`. A link holds its targets (variable, `&` count, key or regex selector, `!` exceptions), its negation, its `Matcher`, its transformation chain id, `multiMatch`, `capture` and its non-disruptive effects (`setvar`, `ctl`, `initcol`). A chain link's metadata and log flags (`msg`, `logdata`, `tag`, `severity`, `ver`, `log`, `nolog`, `auditlog`, `noauditlog`) are dropped without an error, and `check_link` rejects `status` and `skipAfter` on a link, which Coraza accepts: CRS's 77 links carry none of them, and rejecting the metadata too would cost more code than this line. `SecMarker` leaves no op. `skipAfter:NAME` becomes `skip_to`, the index in the same phase's list of the op after the first `SecMarker NAME` that follows the rule; an index equal to the list length ends the phase. A name no later marker defines is a `CompileError::Invalid` that names the rule (D2). `initcol` compiles to an effect that fails the transaction when reached (D2).
  - **Phases.** Phases 1, 2 and 5 are evaluated (D4). Phases 3 and 4 compile too, and `Program::warnings()` lists each such rule (file, line, id, phase), so the runtime logs one startup warning that names exactly the rules that never run. Over CRS v4.31.0, `crs-setup.conf.example`, `coraza.conf-recommended` at PL4 that is 148 rules: 43 in phase 3 and 105 in phase 4, all in the `RESPONSE-*` files; the 114 response-side regression cases of `docs/research/crs-inventory.md` are the 36 test files whose rules these are, bar the phase 5 correlation rule 980170.
  - **Interning.** Names that repeat are indexes into the program's tables, never copies: transformation chains (`TransformationChainId`: the `t:` list with `t:none` applied, the empty list a chain like any other), macro templates (`%{...}` segments, literal text too) and regexes. M0.10's per-transaction cache keys on `(TransformationChainId, value)`. Over the same inputs: 38 chains, 488 templates, 338 `@rx` operators (335 in CRS's `rules/*.conf`, 3 in `coraza.conf-recommended`) on 306 distinct patterns, and 20 selector patterns.
  - **Regexes** compile eagerly, at load, once per distinct pattern and flavor (D8, D36, D45). An `@rx` is `regex::bytes` with Unicode off, `dot_matches_new_line(true)` and `multi_line(true)`, the `(?sm)` of Coraza, after the `\x{HH}` rewrite; the case of a match is the pattern's (`(?i)`), never a flag we add. A regex selector (`ARGS:/^id$/`) is its own flavor: without `s`, and case-insensitive where keys are lowercased. A pattern the crate rejects is a `CompileError::Invalid` at the rule's file and line. Each `@rx` carries `required_literal: Option<..>`, always `None` today: the seam of D10's prefilter, so an op already knows what it will need.
  - **`SecDefaultAction`.** Merged at compile time per phase, as Coraza does (`coraza 4e7f9751:internal/seclang/rule_parser.go:723-768`): the defaults' non-disruptive actions come first so the rule's own override them, and the default disruptive action stands in when the rule has none or says `block`. A phase 2 default of `phase:2,log,auditlog,pass` applies when none is written (`rule_parser.go:21,383`). `block` therefore never reaches run time.
  - **Exclusions** (`SecRuleRemoveById`, `SecRuleRemoveByTag`, `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`, `SecRuleUpdateActionById`) are applied as loaded, as Coraza does (D36): each directive acts on the rules read before it, in source order. A removal written before its targets has no effect (`coraza 4e7f9751:internal/seclang/directives.go:465-466,494-495,519-521`); a removed rule's id is free for a later rule (`internal/corazawaf/rulegroup.go:26-47`); an update of a single rule id that no rule loaded so far has, a removed rule included, is an error (`directives.go:1536-1538,1651-1654`); a removal of one, and any range or tag that matches nothing, is not (`directives.go:1508-1523,1701-1722`). `ModSecurity` reads the whole configuration first; CRS compiles to the same program either way, because its exclusion files stand where Coraza reads them. `UpdateTarget*` adds targets and `!` exceptions to the starter only (Coraza and `ModSecurity` agree); `UpdateActionById` replaces the disruptive action when it gives one, adds the rest, and refuses `id`, `phase` and `chain`. The effect is on the rules before they are lowered (`compile/exclusions.rs`), so a test sees it in the program: a removed rule has no op, an updated one has the new targets.
  - **Setup pre-evaluation** (D9). The constant prefix of phase 1 runs once at compile time, at the configured paranoia level, against an empty `TX`, and leaves a snapshot of the `TX` collection (`Compiled::initial_tx`) that every transaction starts from (M0.6). A phase 1 rule is run, and then removed from the program, when it needs nothing from the request: no variable but `TX`, operands that are literal or read `TX`, effects that are `setvar` only, `pass`, no `log`, no jump. A rule whose operator does not match is removed too: it would not match for any request. The scan goes in order and stops at the first rule it cannot run, bar one that is harmless to leave in place (it does not touch `TX`, does not jump, has no `ctl` that changes which rules run; it may `deny`): setup rules after it run first, so a request that rule interrupts reaches phase 5 with the setup values in `TX` rather than without them, which changes no verdict. At PL4 that removes 34 rules: `crs-setup.conf.example`'s `SecAction`s and the `REQUEST-901` defaults and `tx.detection_paranoia_level` fallback. CI compiles at PL4 (D6, D21); a deployment compiles at its own level. The idea is the per-site initial transaction of zentinel-modsec (`v0.19.0:src/engine/transaction/initial.rs`); the code is ours (D1).
  - **`SecRxPreFilter`** is accepted and ignored (D46). `@pmFromFile` keeps the bytes the `Resolver` returned, shared by the rules that name the same file; a missing file is `CompileError::Unresolved`.
- **Because:** one flat list per phase is what the interpreter of D10 walks; folding `block`, `chain`, markers and the setup rules at compile time leaves the run-time loop with nothing to look up (D9). Interned ids make the transformation cache and the macro expansion cheap and testable by identity. Exclusions applied as loaded keep Coraza's results for any file order, which D36 makes the bar. A pre-evaluated setup removes 34 of the 188 phase 1 ops from every request.
- **Measured:** CRS v4.31.0 with `crs-setup.conf.example` and `coraza.conf-recommended` compiles at PL1 to PL4 without error; at PL4 the golden counts are `[154, 297, 43, 105, 13]` ops per phase, 34 rules pre-evaluated, 338 `@rx` operators on 306 distinct patterns (335 operators in `rules/*.conf` and 3 in `coraza.conf-recommended`), 20 selector patterns, 38 chains, 488 templates (`compile/tests.rs`); the exclusion order changes none of them. `docs/research/regex.md` has the regex timings.
- **Cost:** compiling takes the time of 326 regexes (about 150 ms) at load, and a `Program` holds every one of them; D33's memory risk is the lazy-DFA caches at run time, not this. Two readers of the same ops (the evaluator, the warning) must agree on which phases run.
- **Cost, a deviation from Coraza:** nine rules write `\x{HH}` with `HH` of 0x80 or more: 933180, 934120, 941310, 941350, 942420, 942421, 942430, 942431 and 942432 (for example `\x{c2}\x{b4}|\x{e2}\x80[\x98\x99]` at `REQUEST-942-APPLICATION-ATTACK-SQLI.conf:1318,1762,1796,1959,1993`). Coraza sends such a pattern, whose decoded bytes are not UTF-8, to `rsc.io/binaryregexp` (`coraza 4e7f9751:internal/operators/rx.go:80-86,220-260`), where `\x{c2}` is the byte `c2`: the D8 rewrite to `\xc2` agrees with it. The binary matcher is built from the bare pattern, without the `(?sm)` of the other path (`rx.go:186-194`). That changes a result only for a `.` (`^`, `$` and `\b` appear in none of the nine): 934120 has two and 933180 one, which match `\n` here and do not in Coraza; ours is the stricter side. No `@rx` differential covers these nine rules yet (`docs/TODECIDE.md`).
- **Revisit when:** `ctl:ruleRemove*` lands (M1, D2); a deployment needs to change the paranoia level without a reload; the evaluator shows an op shape it cannot use.

## D55: The ten core transformations: ported byte for byte, a `changed` flag beside the value (amends D10)

- **Decision:** `engine/src/transform` ports ten of Coraza's transformations (`internal/transformations/` at `4e7f9751`): `lowercase`, `urlDecodeUni`, `urlDecode`, `removeNulls`, `replaceNulls`, `compressWhitespace`, `removeWhitespace`, `normalizePath`, `normalizePathWin` and `htmlEntityDecode`. Each is a function from `&[u8]` to `Transformed { value: Cow<[u8]>, changed: bool }`.
  - `value` borrows the input, whole or as a prefix, until a byte changes, and allocates only then (D7, D51).
  - `changed` is Coraza's flag, computed the way each Go function computes it, not "the bytes differ": `urlDecode` sets it whenever the input holds a `%` or a `+`; `htmlEntityDecode` compares lengths; `removeWhitespace` leaves it unset when it only turns an invalid byte into `U+FFFD`; the others compare `data != transformedData`. `multiMatch` (M1) reads it, so it is kept as Coraza has it. A struct, not a tuple or an enum: the two fields are independent, so no combination is excluded, and a caller that ignores the flag takes `.value`.
  - A port copies the Go, edge cases included; a difference is a bug (D22). Where the Go depends on a library, so does the port: `lowercase` carries Go 1.26.1's case ranges (Unicode 15.0.0) because Rust's tables are newer (`U+1C89` lowers in Rust and not in Go); `normalizePath` ports `path.Clean`; `htmlEntityDecode` ports `html.UnescapeString` of `golang.org/x/net` v0.64.0 with its entity tables. The tables are generated by `tables.nu` from the Go sources, never edited by hand.
  - `Transformation` dispatches by Coraza's name (`from_name`, case-insensitive, with both spellings of `normalizePath`) and from the parser's `seclang::Transformation`; `t:none` has no dispatch.
  - `TransformCache` is the seam of D10's per-transaction transformation cache: a map from (`TransformationChainId`, value identity) to the transformed bytes, filled on first use. It keys on the whole chain, which D54 interns, where D10 says chain prefix: two chains that share a `t:none,t:urlDecodeUni` prefix transform the value twice, until a profile shows the prefix is worth a key of its own. Its two steps, `ensure(&mut self, ..)` returning a `CacheIdx` and `get(&self, ..)` reading it, let a rule with several targets hold every transformed value at once (M0.8); one `&mut self` call returning the bytes would keep the cache borrowed. `ValueId` is a placeholder until M0.6 gives each stored value an identity.
  - The module is `pub` and `#[doc(hidden)]`, only so that the integration tests and the fuzz target reach it; it is not the engine API.
- **Because:** the CRS conformance gate (D21) and the Coraza oracle (D22) compare bytes, so a "cleaner" Rust behaviour is a regression; the ten are the ones the CRS rules use most (`docs/research/crs-inventory.md`). They need no dependency: the parts of `unicode`, `path` and `html` they use are small enough to port (D12).
- **Measured:** the oracle compares bytes only: the `changed` flag is checked by reading each port against its Go function, not by the oracle. Each port is byte-identical to Coraza over the 16 277 distinct values of the CRS regression suite, 20 000 seeded random inputs and 1 044 hand seeds; `urlDecodeUni` over every `%uXXXX`; `htmlEntityDecode` over every named reference and 62 340 numeric ones; the three that read characters over every Unicode scalar value.
- **Cost:** about 3 000 table lines generated from Go; a bump of Go, `golang.org/x/net` or Coraza reruns `tables.nu` and reviews the diff.
- **Revisit when:** the oracle's Go moves to another Unicode version, or a profile (D51) shows the cache, its whole-chain key or a port on the hot path.
