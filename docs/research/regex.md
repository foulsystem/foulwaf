# Research: CRS regexes on the Rust `regex` crate

Status: decided in D8, D36, D45; D122 drops D36's `m`.

The CRS contribution guidelines forbid lookaround, backreferences, possessive
quantifiers and atomic groups, "to ensure compatibility with non-backtracking
regular expression engines, such as RE2"
(`documentation/content/6-development/6-1-contribution-guidelines.md:316-340`).

Rust's `regex` crate is RE2-family. Results on the 335 `@rx` operators of the `rules/*.conf` of CRS v4.31.0
(`experiments/rxcheck`, patterns from `experiments/crs_inventory.py`), using
`regex::bytes::RegexBuilder` with `dot_matches_new_line(true)` and
`multi_line(true)`, the `(?sm)` of D36. The first measurement, on 336 patterns of
`5623d6e4c` without `m`, is superseded by this one.

| Mode | Compiles | Compile time (all) |
| --- | --- | --- |
| Unicode on (default) | 335/335 | about 300 ms |
| Unicode off (byte semantics, like PCRE without UTF), as is | 335/335 | about 140–160 ms |
| Unicode off, after rewriting `\x{HH}` to `\xHH` | 335/335 | about 140–160 ms |

`m` changes no compile result. The rewrite is a matter of meaning, not of syntax:
9 patterns write `\x{HH}` with `HH` of 0x80 or more (`\x{ff}`, `\x{e2}`, `\x{bf}`,
`\x{a9}`, ...). With Unicode off the crate accepts `\x{ff}` outside a class but
reads it as U+00FF, the two bytes `c3 bf`, and does not match the raw byte `ff`
(`\xFF` does); inside a class it refuses with "Unicode not allowed here".
The compiler rewrites them (`compile/regexes.rs`, D8). The earlier "332/336 as
is" counted the class refusals, which the pinned v4.31.0 no longer contains.

Coraza agrees with the rewrite on these nine. `matchesArbitraryBytes` decodes `\x{HH}` to a byte and, when the
result is not UTF-8, hands the pattern to `rsc.io/binaryregexp`, where `\x{c2}` is the byte `c2` (`rx.go:80-86,
220-260`); a Go program running that function over the nine (933180, 934120, 941310, 941350, 942420, 942421,
942430, 942431, 942432) sends all of them there. That matcher is built from the bare pattern, without the
`(?sm)` (`rx.go:186-194`), which matters only for a `.`: 934120 has two and 933180 one (D54).

The compiler (M0.5, D54) deduplicates before compiling: the 338 `@rx` operators of
CRS v4.31.0 with `coraza.conf-recommended` give 306 distinct operator patterns,
plus 20 selector patterns (`ARGS:/regex/` keys, a flavor of their own, without
`s`). Every one compiles at every paranoia level.

The remaining question is semantics, not syntax:

- **ModSecurity** compiles PCRE without UTF, i.e. byte semantics.
- **Coraza** uses Go `regexp`, which is UTF-8 aware but has ASCII-only
  `\w\d\s\b`. It switches to `rsc.io/binaryregexp` when a pattern matches
  arbitrary bytes (`coraza/internal/operators/rx.go:80-86`).
- **Coraza** also prepends `(?sm)` by default. CRS docs say `s` is required;
  `m` is a Coraza legacy (`rx.go:66-78`, see the TODO about Coraza v4).
- Decided in D8: byte mode plus the `\x{HH}` rewrite. parapet left Unicode
  on; zentinel uses byte mode.
- `(?m)`: ModSecurity does not set it; Coraza does. Decided in D36: follow
  Coraza. Coraza v3.9.0 drops it (ADR-0076), and D122 follows.

## Raw regex throughput: Rust vs Go

The same 336 patterns of `5623d6e4c` were matched over the same 3.8 KB benign payload, with
one `is_match` per pattern per pass, on an Apple Silicon laptop.

| | Compile (all 336) | One pass over all patterns | Hits |
| --- | --- | --- | --- |
| Rust `regex` 1.x (bytes, `(?sm)`) | 140–160 ms | **about 0.9 ms** (Unicode on: 0.76 ms) | 44 |
| Go 1.26 `regexp`, with `(?sm)` | 30–36 ms | **about 36–64 ms** | 44 |

- Both engines report the same 44 hits, which is a weak sign of semantic
  agreement on this input.
- Caveats:
  - This is a micro-benchmark. Real CRS evaluation applies each pattern to
    many small values, not one big string.
  - Coraza adds prefilters and memoization on top of `regexp`.
  - It is a signal, not an end-to-end claim.
- Memory: the Rust heap after compiling and one match pass was about 16 MB,
  which includes the lazy-DFA caches. The Go heap after compile was about
  4.7 MB. This is a known risk in D33; the cache limit stays the
  crate's default until `bench/` measures it (D45).
- Binary: the test program linked against `regex` alone is 2.2 MB unstripped.
