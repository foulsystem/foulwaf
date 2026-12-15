# Decisions: conformance and testing

Index: `docs/decisions/README.md`. What proves foulwaf is CRS-compatible, and the oracles the code is checked against. Evidence: `docs/research/crs-inventory.md`, `docs/research/prior-art.md`. The bar itself is open in `docs/TODECIDE.md`.

## D21: The CRS regression suite gates CI from the first commit of code

- **Decision:** run CRS's regression suite (`coreruleset/tests/regression/tests`, 5,352 tests) at a pinned CRS tag, at `BLOCKING_PARANOIA: 4`, in two modes:
  - **in-process** (`conformance/`): a Rust runner that feeds the YAML stages to the engine and compares the matched rule ids with the test's expectations, on every pull request; request-side tests only (5,238, D4); the pass count may never go down;
  - **over HTTP**: go-ftw through HAProxy and the agent (D23), nightly.

  Every skipped test is listed in a reviewed skip list with its reason.
- **Because:** it is the one objective definition of "CRS-compatible", and the oracle that makes agent-written code converge (D28). zentinel runs the in-process mode in about 0.9 s.
- **Revisit when:** CRS changes its test format, or CRSLang replaces SecLang upstream.

## D22: Oracles exist before the code they check

- **Decision:** before each component lands, its oracle does:
  - **Coraza differential** (`oracle/`, Go, test-only): transformations, body processors (urlencoded, multipart, JSON, XML) and the inbound anomaly score of every regression request; any difference is a bug until explained;
  - **libinjection differential**: `barbacane-libinjection` against C libinjection at a pinned tag, C built only in the test (D11);
  - **fuzzing**: one `cargo fuzz` target per parser of outside data (SecLang, transformations, body processors, SPOP frames), seeds replayed on stable in `just check`.
- **Because:** go-ftw only checks which rule ids fire, not scores: parapet passes tests while under-scoring. Decoders are where bypasses hide, and Coraza already found and fixed their edge cases (parapet's differential test found 2 Coraza bugs).
- **Revisit when:** a check stops finding anything for a year and costs CI time.

## D23: HAProxy integration tests on 3.2 and the newest release

- **Decision:** `e2e/` runs go-ftw through the agent and HAProxy 3.2 (D16's floor) and the newest HAProxy release (3.5 today), in containers. At least one configuration is n42-gateway v0.17's *rendered* SPOE and backend templates with our D19 settings, on HAProxy 3.2, not only our hand-written config. HAProxy-side rejections (HTTP/0.9, invalid request lines, duplicate `Content-Length`; coraza-spoa skips about 13 for this in `ftw/ftw.yml`) go in a second skip list.
- **Because:** the template is what production runs, and only its SPOE part is checked on 3.2 so far (D19). The floor and the newest release bound the versions in between. A request HAProxy rejects is not a security gap; it only fails the test because the WAF never logs the rule id.
- **Revisit when:** D16's floor moves, or a second integration lands: it gets its own e2e target.
