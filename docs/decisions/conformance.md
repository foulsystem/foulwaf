# Decisions: conformance and testing

What proves foulwaf is CRS-compatible, the oracles the code is checked against, and the performance bar. Evidence: `docs/research/crs-inventory.md`, `docs/research/prior-art.md`. The bar itself is D34.

## D21: The CRS regression suite gates CI from the first commit of code

- **Decision:** run CRS's regression suite (`coreruleset/tests/regression/tests`, 5,328 tests at v4.31.0) at `BLOCKING_PARANOIA: 4` and at the pinned CRS tag: the newest CRS v4 release, today v4.31.0. A bump to a newer tag is a pull request that passes D34's checks. Two modes:
  - **in-process** (`conformance/`): a Rust runner that feeds the YAML stages to the engine and compares the matched rule ids with the test's expectations, on every pull request; request-side tests only (5,214, D4);
  - **over HTTP**: go-ftw through HAProxy and the agent (D23), nightly.

  Skip lists and the pass-count rule are D34's.
- **Because:** it is the one objective definition of "CRS-compatible", and the oracle that makes agent-written code converge (D28). zentinel runs the in-process mode in about 0.9 s.
- **Revisit when:** CRS changes its test format, or CRSLang replaces SecLang upstream.

## D22: Oracles exist before the code they check (amended by D42)

- **Decision:** before each component lands, its oracle does:
  - **Coraza differential** (`oracle/`, Go, test-only): transformations, body processors (urlencoded, multipart, JSON, XML) and the inbound anomaly score of every regression request, also under D42's encoding mutations and placement matrix; any difference is a bug until explained;
  - **libinjection differential**: `barbacane-libinjection` against C libinjection at a pinned tag, C built only in the test (D11);
  - **fuzzing**: one `cargo fuzz` target per parser of outside data (SecLang, transformations, body processors, SPOP frames), seeds replayed on stable in `just check`. The SPOP target fuzzes the `spop` crate's decoder together with our argument decoding.
- **Because:** go-ftw only checks which rule ids fire, not scores (parapet passes tests while under-scoring, `docs/research/prior-art.md`). Decoders are where bypasses hide, and Coraza already found and fixed their edge cases (parapet's differential test found 2 Coraza bugs).
- **Revisit when:** a check stops finding anything for a year and costs CI time.

## D23: HAProxy integration tests on 3.2 and the newest release (amended by D42, D49)

- **Decision:** `e2e/` runs go-ftw through the agent and HAProxy 3.2 (D16's floor) and the newest HAProxy release, in containers, on both architectures of D49. It also sends a payload past the body cap (D42). At least one configuration is n42-gateway v0.17's *rendered* SPOE and backend templates with our D19 settings, on HAProxy 3.2, not only our hand-written config; `docs/research/experiments/n42-haproxy32/run.sh` already renders them. HAProxy-side rejections (HTTP/0.9, invalid request lines, duplicate `Content-Length`) go in the HAProxy check's skip list (D34).
- **Because:** the template is what production runs. The full config has passed `haproxy -c` and a smoke test on 3.2, but no real SPOP exchange has been tested yet (D19). The floor and the newest release bound the versions in between. A request HAProxy rejects is not a security gap; it only fails the test because the WAF never logs the rule id.
- **Revisit when:** D16's floor moves, or a second integration lands: it gets its own e2e target.

## D33: Performance targets are relative to coraza-spoa (amended by D42, D49)

- **Decision:** `bench/` measures foulwaf and coraza-spoa on the same host, with the same CRS tag, the same HAProxy (3.2) and the same load, at PL1 (the production setting) and PL4 (the worst case), on both architectures of D49. It runs two corpora: a benign one (realistic requests including D42's near-misses, no rule should fire) and the CRS regression requests (mostly attacks). The targets apply to the benign corpus at PL1; the rest is reported.

  | Metric | Target |
  |---|---|
  | added latency at HAProxy, p50 and p99 (with the WAF minus without), at a fixed request rate | at most half of coraza-spoa's |
  | requests per second per evaluation core, at saturation | at least twice coraza-spoa's |
  | resident memory after loading one application with CRS, idle | at most half of coraza-spoa's |
  | stripped release binary, CRS embedded (D30) | at most half of coraza-spoa's |
  | time to load and compile CRS (startup and D31 reloads) | no more than coraza-spoa's |

  The first `bench/` run records coraza-spoa's absolute numbers in `docs/research/`. From then on, every release runs `bench/`, and a regression of more than 10% on any target blocks it.
- **Because:** the user asked for small and fast, and coraza-spoa is what foulwaf replaces in production (D19). A target relative to it is meaningful before either is measured; absolute numbers would be guesses. The ratios were chosen before measuring: they state the ambition, not a prediction.
- **Cost:** a known risk on memory: the regex experiment measured a 16 MB Rust heap after compiling CRS's patterns and one match pass, against 4.7 MB for Go after compiling (`docs/research/regex.md`). That already threatens the resident-memory target.
- **Revisit when:** the first baseline exists: confirm or adjust the ratios once, then replace them with absolute numbers.

## D34: "Compatible" means three checks at a pinned CRS tag

- **Decision:** foulwaf is CRS-compatible when three checks pass, each at D21's pinned CRS tag, which the binary embeds (D30), each with a reviewed skip list where every entry gives its reason:
  1. **Engine check** (every pull request, in-process, about 1 s, D21): the 5,214 request-side regression tests at PL4 pass, minus the tests the in-process runner cannot express (about 10). The pass count never goes down.
  2. **HAProxy check** (nightly, go-ftw through HAProxy and the agent, D23): the same tests, minus the requests HAProxy rejects or normalises first (coraza-spoa skips about 13 in `ftw/ftw.yml`).
  3. **Score parity** (D22): no unexplained difference from Coraza's inbound anomaly score over every regression request, with Coraza in its default build (D36). Truncated JSON bodies are left out (D35).
- **Because:** each check covers a blind spot of the others. The engine check is fast enough to gate every change. The HAProxy check proves the agent and HAProxy's own parsing do not change the result. Score parity catches what go-ftw misses (D22).
- **Revisit when:** a CRS release adds tests the runner cannot express, or the skip lists grow past a few dozen entries.


## D42: waf-checker's ideas, not waf-checker (amends D22, D23, D33)

- **Decision:** waf-checker (SecH0us3/waf-checker) runs in no CI job and its payloads are not copied. Four of its ideas are built into checks we already plan, with our own data under Apache-2.0:
  1. **Benign near-miss corpus,** part of D33's benign corpus: inputs that look like attacks but are not (`John O'Connor`, prose with `SELECT * FROM products`, `${user.name}`). At PL1, no rule fires, or each rule that fires is listed with a reason, and the score matches Coraza's.
  2. **Encoding mutations** in the Coraza differential (D22): fixed, seeded transforms of every CRS regression payload (double URL encoding, overlong UTF-8, full-width, HTML entities, `\u` escapes, keyword case, SQL comments and whitespace), compared on the inbound anomaly score.
  3. **Placement matrix** in the same differential: each payload as query arg, urlencoded body, JSON, multipart field, cookie, header and path.
  4. **Payload past the body cap** in `e2e/` (D23): a payload after more than 8 KB of padding sets `INBOUND_DATA_ERROR=1` in detect mode, and a deny-mode config that denies on it blocks the request (D35).

  An outside corpus is borrowed only after its licence is checked: GoTestWAF is MIT (checked at v0.5.11), waf-checker is BSL 1.1.
- **Because:** waf-checker judges only by status code and body phrases, so it cannot tell under-scoring from a match, counts D38's 400 and D37's 504 as bypasses, and changes its corpus every release. The same ideas against Coraza's score are a stronger oracle, inside checks we already run. Its GitHub Action cannot reach a local target and builds from `main` (`docs/research/waf-checker.md`).
- **Revisit when:** the four checks are in place and production still finds bypasses they missed: then add waf-checker as a nightly, non-blocking `--compare` report against coraza-spoa.
