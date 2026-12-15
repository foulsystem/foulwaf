# Roadmap

## Where the effort actually goes, hardest first

1. **Transformation fidelity.**
   - `urlDecodeUni`, `htmlEntityDecode`, `jsDecode`, `cssDecode`,
     `utf8toUnicode`, `cmdLine`, `replaceComments`, `escapeSeqDecode` and
     `normalizePath(Win)` each have ModSecurity-specific edge cases (`%u`
     encoding, partial entities, invalid sequences).
   - Port them line by line from Coraza (`internal/transformations`, about
     2.2k lines with docs). Diff-test them against Coraza; parapet did that and
     found 2 Coraza bugs.
2. **Body processors.**
   - urlencoded with ModSec semantics: `+`, a parameter without `=`, duplicate
     keys, `%` errors setting `URLENCODED_ERROR`.
   - **multipart**: strict-error flags (`MULTIPART_STRICT_ERROR` and friends,
     used by `coraza.conf-recommended` rules 200002/200003), `FILES`,
     `FILES_NAMES`, `MULTIPART_PART_HEADERS`. This is consistently the
     biggest long-tail item in both Rust projects.
   - JSON: flatten to `json.a.b` keys and enforce a depth limit.
   - XML: two pseudo-XPaths only. Use quick-xml with no entity expansion.
3. **Collection semantics.**
   - Case-insensitive keys for headers, ARGS and TX.
   - Regex key selectors, exclusions and `&count`.
   - `MATCHED_VAR(S)` and `MATCHED_VAR_NAME` across chain links.
   - `capture` into `TX:0..9`.
   - Actions executed **per matched value**, not per rule.
4. **Flow.**
   - Phases 1–5 and `SecDefaultAction` resolving `block`.
   - `skipAfter`/`SecMarker`, chains, `multiMatch`.
   - DetectionOnly vs On.
   - Interruption semantics.
5. **Exclusions and tuning.** This is the user-facing surface that makes CRS
   usable in production.
   - Config time: `SecRuleRemoveById`, `SecRuleRemoveByTag` and
     `SecRuleUpdateTargetById`/`ByTag`.
   - Runtime: `ctl:ruleRemove*` and `ctl:ruleEngine`.
   - CRS plugins (`Include` of `plugins/*-before.conf`, `*-config.conf`,
     `*-after.conf`).
6. **libinjection** (`@detectSQLi`, `@detectXSS`).
   - Only 4 rules use it, but they are the flagship PL1 SQLi/XSS rules (942100,
     941100 family).
   - Decided: reuse `barbacane-libinjection` behind a two-function seam.
     `research/libinjection.md` has the measurements.
7. **HTTP edge cases** around the WAF: HTTP/0.9, CONNECT, raw fragments,
   duplicate headers. These depend on the integration, not the engine. Budget a
   documented overrides list like Coraza's.
8. **Response phases** (950–956, 959, 980). These need response body buffering,
   MIME-type gating and limits. Both Rust projects mostly skipped them in their
   harness. **Deferred**: they are out of scope for the first releases (114 of
   the 5,352 tests).

Items 1–4 get you to about 90%. Items 2, 5, 7 and 8 are where the months go.

## Effort estimate (rough)

The table below assumes one experienced Rust developer writing the code by
hand, without coding agents. The agent-assisted estimate follows it.

The anchors: parapet reached about 94% on CRS 4.9 within days of the first
commit (heavily AI-assisted), and stalled around 96%. zentinel took about
11 months to reach 97.7%. Coraza's 100% took years.

| Milestone | Scope | Rough effort |
| --- | --- | --- |
| M0 | parser subset, flat compile, phases 1–2, TX, `setvar`, macros, `@rx`, numeric operators, 10 core transformations, urlencoded, in-process FTW runner | 2–3 weeks → about 80% |
| M1 | all 20 transformations (ported plus diff-tested), JSON, XML, cookies, `@pm*`, libinjection, chains, `multiMatch`, `capture`, exclusions | 3–4 weeks → about 93–95% |
| M2 | multipart with strict flags, limits and limit actions (including truncated SPOE bodies), `SecDefaultAction`, plugins, JSON audit log, SPOA agent and HAProxy config | 3–5 weeks → about 98% of request-side tests |
| M3 | long tail to about 100% of request-side tests, go-ftw through HAProxy, skip lists, fuzzing, benchmarks, docs | 3–6 weeks |

Dropping response phases saves about 1–2 weeks; the SPOA adds about 1. That
is roughly 3–4 months to something we would put in front of production
traffic. A first prototype behind HAProxy comes in about 5–6 weeks. The code target is
6–9k lines of engine (excluding libinjection data). That is about a third of
Coraza, mainly because we skip general SecLang, the audit-log subsystem,
persistent collections and the plugin registries.

### With coding agents

Both prior-art projects were AI-assisted, which gives two data points:
- parapet got to about 94% in days and then stalled;
- zentinel needed about 11 months for 97.7%.

Agents compress the work that has an oracle and a clear spec, and do little
for work whose difficulty is discovering what the right behaviour is.

| Work | Why agents help (or don't) | Speed-up |
| --- | --- | --- |
| SecLang parser, compile model, operators, TX/macros | well specified; the CRS suite is the oracle | large: about 3–5x |
| Porting the 20 transformations from Coraza | mechanical port, checked by a differential test against Coraza | large |
| In-process FTW runner, SPOA codec glue, JSON audit log, HAProxy configs | boilerplate with existing references | large |
| Multipart strictness, truncated-body semantics, decoding edge cases | the spec is "whatever ModSecurity and Coraza do"; needs investigation per failing test, and agents produce plausible but wrong fixes | small: about 1.5x |
| Reviewing security-critical code | a human must read every decoder and parser; this is the bottleneck agents create | none; it grows with output volume |
| Production validation: detect mode on real traffic, A/B with coraza-spoa, false-positive triage | calendar time, not typing | none |
| Upstream n42-gateway change | review latency outside our control | none |

Rough agent-assisted plan, for one developer driving agents and reviewing:

| Milestone | Effort |
| --- | --- |
| M0 + M1 (about 93–95% in-process) | 1.5–2.5 weeks |
| M2 (about 98% of request-side tests, SPOA working on HAProxy 3.2+) | 2–3 weeks |
| M3 (long tail, go-ftw through HAProxy, fuzzing, benchmarks) | 3–5 weeks; the least compressible part |
| Detect-mode rollout and A/B on production traffic until we trust it enough to enforce | 2–4 weeks of calendar time, in parallel with M3 |

That is roughly **2–3 weeks to a prototype behind HAProxy in detect mode**
(M0 + M1, plus a basic SPOA pulled forward from M2) and **2–3 months to
enforcing in production** (6.5–10.5 weeks of milestones, with the rollout
overlapping M3), instead of 5–6 weeks and
3–4 months. The total shrinks less than the coding phases because review,
the long tail and validation don't compress.

Conditions for this to hold:
- **The oracles exist before the code:**
  - the CRS regression runner;
  - the transformation and body-processor differential tests against
    Coraza;
  - the score-parity check;
  - the libinjection differential test.

  Agents converge fast against a machine-checkable target and drift without
  one.
- **Small reviewed increments,** each tied to tests that now pass. This
  avoids a 17k-line codebase nobody fully understands, which is the zentinel
  failure mode.
- **The fail-closed scope list** (D2) is the boundary agents must not
  cross. Agents tend to add features "for completeness".

## Risks

- **Silent semantic divergence.** FTW passes but scores differ, or a decoding
  edge case becomes a bypass. Mitigate with differential testing against
  Coraza and ModSecurity plus fuzzing.
- **CRS drift.** CRS evolves (CRS 4.9 → 4.31 broke parapet). Fail-closed
  loading surfaces this immediately. Pin the CRS version and track upstream
  in CI.
- **libinjection quality.** All Rust ports are young and partly AI-generated.
  We re-ran the differential test ourselves (`research/libinjection.md`): no differences on
  2.3M inputs. The crate has a single maintainer and is at version 0.1.x, so
  keep the differential test in our CI and keep a swap seam.
- **SPOE body cap.** HAProxy sends at most `tune.bufsize` worth of body, and
  a NOTIFY that is too big fails open. D18 and `TODECIDE.md` cover the handling.
- **"Minimal" erosion.** Every user request ("support `@rbl`", "support
  `SESSION`") pushes toward full SecLang. The fail-closed scope list is the
  defence, so write it down as an ADR.
- **Regex memory.** Lazy-DFA caches per thread across about 330 regexes can
  grow under load. Measure, and set `dfa_size_limit`.
- **CRSLang may replace SecLang** as the CRS source format in a few years.
  Keep the parser a thin front end over our own IR.
