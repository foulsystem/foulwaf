# Research: CRS regexes on the Rust `regex` crate


The CRS contribution guidelines forbid lookaround, backreferences, possessive
quantifiers and atomic groups, "to ensure compatibility with non-backtracking
regular expression engines, such as RE2"
(`documentation/content/6-development/6-1-contribution-guidelines.md:316-340`).

Rust's `regex` crate is RE2-family. Results on all 336 CRS `@rx` patterns,
using `regex::bytes::RegexBuilder` with `dot_matches_new_line(true)`:

| Mode | Compiles | Compile time (all) |
| --- | --- | --- |
| Unicode on (default) | 336/336 | about 120 ms |
| Unicode off (byte semantics, like PCRE without UTF) | 332/336 as is; 336/336 after rewriting `\x{HH}` to `\xHH` | about 70 ms |

The remaining question is semantics, not syntax:

- **ModSecurity** compiles PCRE without UTF, i.e. byte semantics.
- **Coraza** uses Go `regexp`, which is UTF-8 aware but has ASCII-only
  `\w\d\s\b`. It switches to `rsc.io/binaryregexp` when a pattern matches
  arbitrary bytes (`coraza/internal/operators/rx.go:80-86`).
- **Coraza** also prepends `(?sm)` by default. CRS docs say `s` is required;
  `m` is a Coraza legacy (`rx.go:66-78`, see the TODO about Coraza v4).
- **Recommendation:** use byte mode (`unicode(false)`) plus the `\x{HH}`
  rewrite. That is the closest match to ModSecurity, the reference, and also
  to Go's ASCII-only classes.
  - Unicode mode makes `\d` match Arabic digits.
  - In Unicode mode, `.` and `[^x]` do not match invalid UTF-8. A `0xFF`
    padding byte would then break patterns like `.{0,100}`, which is a bypass
    risk.
  - parapet left Unicode on; zentinel uses byte mode.
- Decide `(?m)`: ModSecurity does not set it; Coraza does. Byte mode without
  `m` matches the reference engine. Verify against the suite.

## Raw regex throughput: Rust vs Go

The same 336 patterns were matched over the same 3.8 KB benign payload, with
one `is_match` per pattern per pass, on an Apple Silicon laptop.

| | Compile (all 336) | One pass over all patterns | Hits |
| --- | --- | --- | --- |
| Rust `regex` 1.x (bytes) | 70–120 ms | **about 0.55–0.9 ms** | 44 |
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
  4.7 MB. Watch per-thread DFA cache growth; the `regex` crate pools caches.
- Binary: the test program linked against `regex` alone is 2.2 MB unstripped.
