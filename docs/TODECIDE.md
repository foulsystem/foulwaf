# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## XML and JSON parsers

- **Question:** which parsers the engine's XML and JSON body processors use (D12).
- **Proposed default:** XML through `quick-xml` (0.42, MSRV 1.86) with entity expansion off, for the two pseudo-XPaths CRS uses. JSON through a hand-written streaming tokenizer that flattens to `json.a.b`, enforces a depth limit and stops at a cut tail (D35).
- **Why:** an XML tokenizer that never expands entities is hard to write safely by hand and `quick-xml` has no dependencies. A JSON tokenizer is small, and writing it lets the engine flatten without building a tree and decide exactly what a truncated body does. That is one crate added to D12's list.

## YAML crate for the runtime

- **Question:** which serde YAML crate reads the config (D30).
- **Proposed default:** `serde-saphyr` 3.1.0 (MSRV 1.89).
- **Why:** `serde_yaml` is archived. `serde-saphyr` is maintained, pure Rust, and deserialises straight into serde types, which D30's typed parse needs.

## `dfa_size_limit`

- **Question:** what lazy-DFA cache limit each compiled regex gets (D8).
- **Proposed default:** keep the `regex` default (2 MiB per regex, `regex-automata 0.4.16:src/meta/regex.rs:3160`) until `bench/` measures resident memory (D33), then set the smallest limit that keeps the CRS pass time.
- **Why:** `docs/research/regex.md` measured no limit. The cache is filled lazily, per regex and per thread, so the worst case is 336 regexes times the limit per evaluation thread; the measured 16 MB heap (D33) says the default is already a risk.

## `SecRxPreFilter Off`

- **Question:** what the engine does with `SecRxPreFilter Off`, which the stock `coraza.conf-recommended` sets (D5).
- **Proposed default:** accept and ignore it; the prefilter of D10 always runs.
- **Why:** in Coraza the prefilter only answers "definitely no match" or "maybe", and every "maybe" falls through to the full regex (`coraza v3.8.1+50:docs/adr/0049-rx-literal-prefilter.md:22-24`, `internal/seclang/directives.go:1818-1823`). It is an optimisation with no effect on which rules match, so switching it off changes nothing a user can observe.

## Release profile

- **Question:** the `[profile.release]` settings, decided before D33's first measurement (D39).
- **Proposed default:** `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "unwind"`, and the system allocator until a measurement shows another one helps.
- **Why:** fat LTO and one codegen unit give the smallest, fastest binary at the cost of build time. `panic = "unwind"` is required by D40's `catch_unwind`. An allocator choice without a measurement is a guess.
