# Research: libinjection


Four CRS rules use it: 942100 `@detectSQLi` and 941100 `@detectXSS`, each on
`REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:User-Agent|ARGS_NAMES|ARGS|XML:/*|XML://@*`
(942100 adds `Referer`), plus the two `REQUEST_FILENAME`/`REQUEST_BASENAME`
variants (942101, 941101). They are the flagship PL1 rules, so libinjection
runs once per argument, cookie and selected header on every request.

## What exists

| Implementation | Logic | Data tables | Notes |
| --- | --- | --- | --- |
| C libinjection v4.0.3 (reference) | about 4.5k lines (`libinjection_sqli.c` 2,383, `libinjection_xss.c` 1,236, `libinjection_html5.c` 835) | `libinjection_sqli_data.h`, 9,659 lines: a sorted table of 9,359 keywords and fingerprints | BSD-3. Maintained again: last commit 2026-11-23, 103 commits since 2025. The changelog has many past `security` entries. |
| `barbacane-libinjection` 0.1.4 (pure Rust; crate name `libinjectionrs`) | about 4.7k lines (SQLi tokenizer and folding about 2.7k, HTML5 tokenizer 770, XSS about 1k) | 9,698 generated lines | BSD-3. Only dependency `bitflags`. `unsafe` is forbidden; `unwrap`, `expect` and `panic` are denied by lints. Fork of `saarw/libinjectionrs`, which claims differential testing against C. Single maintainer, version 0.1.x. |
| zentinel-modsec's internal port (v4.0.2) | about 3.4k lines | 9.4k lines | Not published as a crate, and tied to zentinel. |
| `libinjection` 0.3.8 and `libinjection-rs` 0.2.8 crates | FFI | none | Their `build.rs` git-clones libinjection and runs make, bindgen or python at build time. Unacceptable. |

Complexity: libinjection is a hand-written SQL tokenizer, a token "folding"
pass and a fingerprint lookup against the table, plus an HTML5 tokenizer
state machine for XSS. It is self-contained with no I/O, but it is full of
byte-exact quirks. Writing our own would mean porting about 4.5k lines of C
and matching it bit for bit: weeks of work, for no benefit over an existing
port that already matches.

## Our differential test (`experiments/linj/`)

- **Setup:** the vendored C v4.0.3, built with `cc` at `-O3`, against
  `barbacane-libinjection` 0.1.4, on the same inputs.
- **Corpus:** 319,447 unique inputs:
  - every CRS regression payload: URI, query args and form fields raw and
    decoded, plus header values;
  - libinjection's own `tests/*.txt` and `data/*.txt` attack corpora, raw and
    URL-decoded.
- **Mutations:** 2,000,000 random ones (insert, delete or replace with SQL,
  HTML and quote characters, NUL and `0xFF`).
- **Result: 0 differences** in the SQLi verdict, the SQLi fingerprint or the
  XSS verdict, across 2,319,447 inputs. 451k of them were SQLi-positive and
  492k XSS-positive in C.
- **Speed** (average input 129 bytes, per call; Apple Silicon, release
  build):

| | SQLi | XSS |
| --- | --- | --- |
| C v4.0.3 | about 0.9 µs | about 0.35 µs |
| `barbacane-libinjection` 0.1.4 | about 3.6 µs | about 0.6–0.8 µs |
| same crate, with one patch (case-insensitive binary search instead of allocating an uppercase `String` per keyword lookup, `generated_data.rs:9642`) | about 2.7 µs | about 0.55 µs |

- **Impact:** a request with 20 values to inspect costs about 65 µs of
  libinjection in Rust today (about 55 µs patched), against about 25 µs in C.
  That is noticeable next to a total CRS budget of roughly 100–300 µs. The
  remaining gap looks like ordinary unoptimised code *(not profiled yet)*:
  `Token::clear` zeroes 32 bytes per token, tokens are cloned during folding,
  and `&[u8]` is converted to `&str` before every lookup.

## Conclusion (recorded as D11)

- **Use `barbacane-libinjection`, behind a seam of two functions** in our
  engine:

  ```rust
  fn detect_sqli(input: &[u8]) -> Option<[u8; 8]>;
  fn detect_xss(input: &[u8]) -> bool;
  ```

- Keep the differential harness in our CI, pinned to a C libinjection tag. It
  is about 150 lines; C is needed only in that test, not in the product.
- Upstream the allocation fix and profile the rest. If libinjection still
  dominates the profile after that, switching to the vendored C through `cc`
  (about 4.5k lines of C, two `extern` functions) is a one-file change behind
  the seam. That is allowed since WASM isn't required, at the price of C in
  the trust boundary.
- The transformation cache (D10) reduces the number of calls. The four
  rules share the `t:none,t:utf8toUnicode,t:urlDecodeUni` prefix and often
  see unchanged values.
