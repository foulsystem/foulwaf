# Decisions: conformance and testing

What proves foulwaf is CRS-compatible, the oracles the code is checked against, and the performance bar. Evidence: `docs/research/crs-inventory.md`, `docs/research/prior-art.md`. The bar itself is D34.

## D21: The CRS regression suite gates CI from the first commit of code (amended by D52)

- **Decision:** run CRS's regression suite (`coreruleset/tests/regression/tests`, 5,328 tests at v4.31.0) at `BLOCKING_PARANOIA: 4` and at the pinned CRS tag: the newest CRS v4 release, today v4.31.0. A bump to a newer tag is a pull request that passes D34's checks. Two modes:
  - **in-process** (`conformance/`): a Rust runner that feeds the YAML stages to the engine and compares the matched rule ids with the test's expectations, on every pull request; request-side tests only (5,214, D4);
  - **over HTTP**: go-ftw through HAProxy and the agent (D23), nightly.

  Skip lists and the pass-count rule are D34's.
- **Because:** it is the one objective definition of "CRS-compatible", and the oracle that makes agent-written code converge (D28). zentinel runs the in-process mode in about 0.9 s.
- **Revisit when:** CRS changes its test format, or CRSLang replaces SecLang upstream.

## D22: Oracles exist before the code they check (amended by D42, D62)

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

## D34: "Compatible" means three checks at a pinned CRS tag (amended by D52)

- **Decision:** foulwaf is CRS-compatible when three checks pass, each at D21's pinned CRS tag, which the binary embeds (D30), each with a reviewed skip list where every entry gives its reason:
  1. **Engine check** (every pull request, in-process, about 1 s, D21): the 5,214 request-side regression tests at PL4 pass, minus the tests the in-process runner cannot express (D52 lists them), with Coraza's own expectations where CRS records that Coraza differs (D52). The pass count never goes down. A *skip* is a test the runner cannot judge in process; an *override* is a Coraza expectation the runner does judge (D52 draws the line).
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

## D52: What passes in the in-process runner (amends D21, D34)

- **Decision:** the runner (`conformance/`) builds the request of a stage as go-ftw v2.8.0 does (defaults, header completion, form encoding, `encoded_request`; `conformance/src/request.rs`) and feeds the engine API as bytes. The runner shares no request type with the engine. It parses the test files and the override file strictly: an unknown key fails the parse, so a CRS bump that changes the format is caught.
  - **Rule mode.** The profile sets `SecRuleEngine DetectionOnly` explicitly (`conformance/src/profile.rs`), the mode of CRS's own rig (`third_party/coreruleset/tests/docker-compose.yml:16,60`) and the default of `coraza.conf-recommended:11`. Interruptions do not stop the evaluation, so the runner feeds every phase. M0.8 keeps this mode: the rig's ids are those of a run that was never interrupted (D58).
  - **Ids.** A stage passes when every rule of `expect_ids` matched and none of `no_expect_ids` did; a test passes when every stage does and at least one expectation was compared. A pass is *confirmed* when a stage expected a rule (`expect_ids`) and the engine matched it, and *vacuous* when it only satisfies absences (`no_expect_ids`, no rule logged): an engine that matches nothing passes those too. The report counts both, in the summary and the JSON (`total.confirmed`, `total.vacuous`), and the baseline gates the passes together. "Matched" means what go-ftw reads: the rules CRS would *log*, as `Verdict::matched_rules` documents (`crates/engine/src/transaction.rs`): a `nolog` rule never appears, and a chain appears once, through its starter. The `no_match_regex` of `999999.yml` (`\[id "\d+"\]`) means that no rule was logged.
  - **Regexes are ignored.** `log.match_regex` and any other `log.no_match_regex` search the text of Coraza's audit log, which the engine does not write. The runner compares the ids the same test lists and ignores the regex, so a test whose only log expectation is a regex is pending, and one with ids passes on the ids alone; whether the logged text holds is for the HAProxy check (D34).
  - **Status.** A test whose only expectation is a `status` is *pending*, neither a pass nor a failure. In CRS's own rig the status comes from the HTTP server or proxy in front of the engine, under DetectionOnly, not from an engine interruption. M0.8 (D58) does not compare it: the corpus expects 400 (the server rejecting a request), 200 or 301, and comparing a status below 400 with the recorded interruption failed tests that pass on ids. The runner reports how many tests expect one; the HAProxy check (D34) is where a status is judged.
  - **Coraza's expectations.** D34 defines compatible as parity with Coraza, so where CRS records that Coraza expects something else, Coraza's expectation is the one. The runner applies `third_party/coreruleset/tests/regression/coraza-overrides.yaml`: each override replaces the whole `output` of the stages it names, the last matching override wins (`go-ftw v2.8.0:test/types.go:39-69`; schema `ftw-tests-schema v3.0.1:types/overrides/types.go:13-94`), and an override that names a test the run does not select fails the run. The report counts the tests judged by an override.
  - **Skip list.** `conformance/skip.yaml` lists what the runner cannot express, each with its reason: `expect_error` (asserts a transport failure) and `transport:` tests whose expectation holds only because of what the rig's proxy or Go server did to the request before Coraza (a dropped header, a rewritten target, a rejected request). A skipped test is neither a pass nor a failure; an entry that names a test the run does not select fails the run. 20 entries at v4.31.0 (D34 guessed about 10): 1 `expect_error`, 19 `transport`.
  - **Skip versus override.** An override changes what a test expects, and the engine is judged against it; a skip is for a test whose expectation, overridden or not, the engine cannot meet in process. 17 of the 19 `transport` entries have an override, and each expects an absence (`no_expect_ids`) that only the rig's transport produces: the engine sees the header or target the rig dropped, matches the rule, and the test fails. Without the skip, the M0.8 run fails all 17 with `rule <id> matched`. The other 2 (920181-1, 921140-1) have no override; their citations are in `skip.yaml`, the Go ones against go1.26.1 because the Go version of the rig's Caddy image is not pinned in the checkout.
  - **Baseline.** `conformance/baseline.json` holds the passes in total, per test file, and the sorted ids of the passing tests. A run fails when the total or a file is below it, or when a test of the baseline no longer passes, and the report names those tests; a swap inside a file fails. A run above it fails too, until `--update-baseline` writes the new baseline in the same change as the code that raised it. `--update-baseline` only raises. To lower the baseline on purpose (a CRS bump that removes tests, a fix that trades one pass for several), edit `baseline.json` by hand and give the reason in the pull request description.
  - `just conformance` and `just check` run the runner in release: D21 budgets about 1 s for the full run, a budget for optimised code once the engine does work.
- **Because:** the pass count only ratchets if it is exact: a rise left unrecorded is a drop waiting to happen. Per-file counts catch what a total hides (one file losing while another gains), and ids catch what a count hides (a swap inside a file); a test the runner cannot judge must not count either way, so it is pending, not a pass or a failure: a status-only test would pass vacuously on an engine that never interrupts, and failing it would hide real failures behind a comparison that does not exist yet. The overrides make the target the one D34 names: what Coraza does.
- **Measured:**
  - *Historical, M0.3 stub engine* that compiles nothing and matches nothing: 1,118 passes, 4,069 failures, 26 pending, 1 skipped, of 5,214; 31 tests judged by an override and 31 expecting a status the runner does not compare. Every one of those passes was vacuous.
  - *M0.8, the evaluator:* 2,603 passes of 5,214, of which 1,506 confirmed and 1,097 vacuous; 2,565 failures, 26 pending, 20 skipped; 14 tests judged by an override (17 more have one and are skipped) and 26 expecting a status the runner does not compare. The 1,097 vacuous passes do not show the engine matches anything, only the 1,506 confirmed ones do.
- **Revisit when:** M0.8 lands status comparison, or a CRS release adds a test key the schema lacks.


## D60: M0 ends at 72.4%; the 80% bar moves into M1

- **Decision:** M0 is closed at **3773 of 5214 request-side tests (72.4%), 2677 of them confirmed** (`conformance/baseline.json`, D52). The roadmap's "about 80%" for M0 (`docs/roadmap.md`) moves into M1, and **lands somewhere in M1, at no named step**. M1's list is unchanged apart from the figure it now carries: it already holds `@pm*`, the transformations, JSON, XML, libinjection and `multiMatch`. D34's bar is the three checks, not a percentage, and is unchanged: the 80% was a milestone figure in the roadmap and the plan, not a part of "compatible".
- **Because:** every one of the 1394 failures waits on something the roadmap already puts in M1 or M2: a JSON or XML body processor (810 by their first cause, with `multipart` in M2), `@pm` (360), a transformation not yet ported (170), libinjection (38), `multiMatch` (2), a few deferred operators (14). M0's scope as the roadmap wrote it, without `@pm` or JSON and XML, reaches 72.4%; the 80% was written for a scope M0 did not have. The bar of the milestone follows the scope, instead of the scope being stretched to the bar.
- **Cost, and the caveat that stays:** the review's words: "360 (`@pm`) + 38 (libinjection) = 398 is exactly the gap, with no slack, and a test counted under its first cause may fail on a second one." The method is in `docs/research/m0-exit.md`, with the one miss it already had. So the 80% is not at the end of any one M1 item; it is reached somewhere in M1, and the baseline (D52) is what shows where.
- **Measured:** `docs/research/m0-exit.md`: the exit report, per family and per cause.
- **Revisit when:** M1 ends below 80%, or a CRS release changes the count of request-side tests.