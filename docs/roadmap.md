# Roadmap

## Where the effort actually goes, hardest first

1. **Transformation fidelity.**
   - `urlDecodeUni`, `htmlEntityDecode`, `jsDecode`, `cssDecode`,
     `utf8toUnicode`, `cmdLine`, `replaceComments`, `escapeSeqDecode` and
     `normalizePath(Win)` each have ModSecurity-specific edge cases (`%u`
     encoding, partial entities, invalid sequences).
   - Port them line by line from Coraza (`internal/transformations`, about
     2.2k lines with docs). Diff-test them against Coraza (D22).
2. **Body processors.**
   - urlencoded with ModSec semantics: `+`, a parameter without `=`, duplicate
     keys, `%` errors setting `URLENCODED_ERROR`.
   - **multipart**: strict-error flags (`MULTIPART_STRICT_ERROR` and friends,
     used by `coraza.conf-recommended` rules 200002/200003), `FILES`,
     `FILES_NAMES`, `MULTIPART_PART_HEADERS`. This is consistently the
     biggest long-tail item in both Rust projects.
   - JSON: a hand-written tokenizer that flattens to `json.a.b` keys and
     enforces a depth limit (D43).
   - XML: a port of Go's `encoding/xml` decoder, two pseudo-XPaths only, no entity expansion (D65).
3. **Collection semantics.**
   - Case-insensitive keys for headers, ARGS and TX.
   - Regex key selectors, exclusions and `&count`.
   - `MATCHED_VAR(S)` and `MATCHED_VAR_NAME` across chain links.
   - `capture` into `TX:0..9`.
   - Actions executed **per matched value**, not per rule.
4. **Flow.**
   - Phases 1, 2 and 5, and `SecDefaultAction` resolving `block`.
   - `skipAfter`/`SecMarker`, chains, `multiMatch`.
   - DetectionOnly vs On.
   - Interruption semantics.
5. **Exclusions and tuning.** This is the user-facing surface that makes CRS
   usable in production.
   - Config time: `SecRuleRemoveById`, `SecRuleRemoveByTag`,
     `SecRuleUpdateTargetById`/`ByTag` and `SecRuleUpdateActionById`.
   - Per-request (`ctl:`): `ctl:ruleRemove*` and `ctl:ruleEngine`.
   - CRS plugins (`Include` of `plugins/*-before.conf`, `*-config.conf`,
     `*-after.conf`).
6. **libinjection** (`@detectSQLi`, `@detectXSS`).
   - Only 4 rules use it, but they are the flagship PL1 SQLi/XSS rules (942100,
     941100 family).
   - Decided in D11; `research/libinjection.md` has the measurements.
7. **HTTP edge cases** around the WAF: HTTP/0.9, CONNECT, raw fragments,
   duplicate headers. These depend on the integration, not the engine. Budget a
   documented overrides list like Coraza's.
8. **Response phases** (950–956, 959, 980). These need response body buffering,
   MIME-type gating and limits. Both Rust projects mostly skipped them in their
   harness. **Deferred** (D4).

Items 1–4 get you to about 90%. Items 2, 5, 7 and 8 are where the months go.

## Effort estimate (rough)

The table below assumes one experienced Rust developer writing the code by
hand, without coding agents. The agent-assisted estimate follows it.

The anchors: parapet reached about 94% on CRS 4.9 within days of the first
commit (heavily AI-assisted), and stalled around 96%. zentinel took about
11 months to reach 97.7%. Coraza's 100% took years.

| Milestone | Scope | Rough effort |
| --- | --- | --- |
| M0 | parser subset, flat compile, phases 1–2, TX, `setvar`, macros, `@rx`, numeric operators, 10 core transformations, urlencoded, in-process FTW runner | 2–3 weeks → 72.4% measured (D60); the 80% moves into M1 |
| M1 | all 20 transformations (ported plus diff-tested), JSON, XML, cookies, `@pm*`, libinjection, chains, `multiMatch`, `capture`, exclusions | 3–4 weeks → 80% somewhere in it (D60), about 93–95% at the end |
| M2 | multipart with strict flags, limits and limit actions (including truncated SPOE bodies), `SecDefaultAction`, plugins, JSON audit log, SPOA agent and HAProxy config; runtime: YAML config, reload, metrics, panic isolation (D30–D32, D40) | 3–5 weeks → about 98% of request-side tests |
| M3 | long tail to about 100% of request-side tests, go-ftw through HAProxy, skip lists, fuzzing, benchmarks, docs; D42's mutation, placement and near-miss corpora; release builds for both musl targets (D47, D49) | 3–6 weeks |

Dropping response phases saves about 1–2 weeks; the SPOA adds about 1. That
is roughly 3–4 months to something we would put in front of production
traffic. A first prototype behind HAProxy comes in about 5–6 weeks. The code
target is 6–9k lines of engine (excluding libinjection data). That is about a
third of Coraza, mainly because we skip general SecLang, the ModSecurity
audit-log formats, persistent collections and the plugin registries.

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
| CrowdSec ban list (D41) | 4–6 days, after M2 |

That is roughly **2–3 weeks to a prototype behind HAProxy in detect mode**
(M0 + M1, plus a basic SPOA pulled forward from M2) and **2–3 months to
enforcing in production** (6.5–10.5 weeks of milestones, with the rollout
overlapping M3), instead of 5–6 weeks and
3–4 months. The total shrinks less than the coding phases because review,
the long tail and validation don't compress.

Conditions for this to hold are D28's: the oracles exist before the code
(D22), changes come in small reviewed increments, and D2's scope list is the
boundary.

## Risks

- **Silent semantic divergence.** FTW passes but scores differ, or a decoding
  edge case becomes a bypass. Mitigate with differential testing against
  Coraza (D22) plus fuzzing.
- **CRS drift.** CRS evolves (CRS 4.9 → 4.31 broke parapet). Fail-closed
  loading surfaces this immediately (D2). The CRS tag is pinned and bumped
  through D34's checks (D21).
- **libinjection quality.** All Rust ports are young and partly AI-generated.
  The crate has a single maintainer and is at version 0.1.x: D11 pins and
  audits it behind a seam, and D22 keeps the differential test in CI.
- **SPOE body cut.** HAProxy sends at most its buffer (`tune.bufsize` less
  `tune.maxrewrite`) of headers and body, and a NOTIFY that is too big fails
  the message; D37 makes that a reject. D18, D35 and D108 cover the rest.
- **"Minimal" erosion.** Every user request ("support `@rbl`", "support
  `SESSION`") pushes toward full SecLang. The fail-closed scope list (D2) is
  the defence.
- **Regex memory.** Lazy-DFA caches per thread across 326 regexes (D54) can grow
  under load (D33; the limit stays the default until measured, D45). The regex
  numbers predate D36's `m` and must be re-measured (`research/regex.md`).
- **CRSLang may replace SecLang** as the CRS source format in a few years
  (D9).
