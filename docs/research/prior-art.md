# Research: prior art


- **zentinel-modsec vs libmodsecurity 3.0.16**, full CRS, M4, single thread:
  - GET with a query: 106 µs vs 345 µs.
  - JSON POST: 146 µs vs 446 µs.
- **parapet**, CRS PL1 (591 rules), p50:
  - GET with no query: 52 µs.
  - GET with 10 parameters: 268 µs.
  - 4 KB JSON: 463 µs.
  - Neither a transformation cache nor a regex prefilter is implemented yet,
    so there is headroom.

## Prior art

| | Coraza (Go) | zentinel-modsec (Rust) | parapet / barbacane-waf (Rust) |
| --- | --- | --- | --- |
| Code size | about 25k lines of non-test Go (with doc comments) | about 17k lines of engine plus 12.8k libinjection (9.4k of it data) | about 5.1k lines of logic plus libinjection crate |
| CRS result | 100% (CRS 4.30) | 97.7%: 5,063/5,184, CRS 4.31-dev, reproduced locally | 96.4%: 3,716/3,874, **CRS 4.9 only** |
| Harness | go-ftw over HTTP plus albedo | in-process YAML runner; phases 1–2 only | YAML→JSON plus in-process runner; empty responses |
| Regex | Go `regexp` plus binaryregexp | `regex::bytes`, Unicode off, prefilter from `regex-syntax` | `regex::bytes`, Unicode on, no `(?s)` |
| libinjection | libinjection-go (pure Go) | own pure-Rust port of v4.0.2 | `barbacane-libinjection` (AI-generated fork, claims 0 C-divergences over 163k inputs) |
| Dependencies | — | 24 | 8 |
| History | years, many contributors | 222 commits, Jan–Dec 2026, about 2 core devs, AI-assisted (inferred) | 29 commits, Sep–Dec 2026, 1 dev, AI-assisted (8k lines on day one) |
| License | Apache-2.0 | Apache-2.0 | MIT/Apache-2.0 (libinjection BSD-3) |

**Why not fork either**

- **zentinel-modsec** aims at v3 quirk-for-quirk parity. That means per-phase
  `SecDefaultAction` merging, many emulated quirks, and a `&str` data model
  with a U+F700 byte-stand-in hack for non-UTF-8 input (`src/bytes.rs`).
  - It also has `Mutex::lock().unwrap()` on the hot path.
  - It is the opposite of minimal.
  - Worth lifting:
    - the libinjection port;
    - `src/operators/requirements.rs` (regex prefilter);
    - the multipart port;
    - `tests/crs_conformance.rs`;
    - the README's fix-history table, which is a ready-made list of CRS
      gotchas: `+` decoding, form parameters without `=`, TX key case,
      `multiMatch`, DOTALL on bytes, multipart strictness.
- **parapet** is close to our "minimal" philosophy: fail-closed, 5 directives,
  flat compiled program, compile-time `skipAfter` resolution, `forbid(unsafe)`,
  no unwraps. But:
  - It cannot load current CRS: no `SecRuleUpdateTargetById`, no `@beginsWith`.
  - Actions run once per rule instead of once per match.
  - Unicode-mode regex without `(?s)`.
  - Weak `ctl:ruleRemoveTarget*`.
  - No limits, no `Include`, stale docs.
  - Fixing all that is close to a rewrite of its 5k lines.

**Other options considered**

- **Bind to Coraza** (crates `coraza`, `coraza-sys`) or to **libmodsecurity**
  (`libmodsecurity3-rs`): 100% or 96–98% compatibility today, but you embed a Go
  runtime or C++ plus PCRE. That fails "small and simple".
- **Consume CRSLang instead of SecLang**
  (`crslang/docs/README.md`, ADRs 0001–0016):
  - Today CRSLang is a lossless YAML serialisation of the SecLang AST.
  - The target language (typed fields, boolean algebra instead of chains,
    phase inference, first-class scoring) is still almost entirely
    `Status: Proposed`. Only ADR-0008 (engine config out of scope) and ADR-0009
    (custom parser) are accepted.
  - Too early to bet on. However, an internal IR shaped like CRSLang's ideas
    keeps that door open: typed field enum, conditions, effects, and phase as
    derived data.
