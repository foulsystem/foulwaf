# Research: what CRS uses, and what "compatible" means

Status: decided in D2, D3, D21, D34.

There is one objective contract: the **CRS regression suite**.

- It contains **5,516 test cases** at v4.32.0 (5,342 at `5623d6e4c`), counted
  as the entries of each file's `tests:` list, under
  `coreruleset/tests/regression/tests`; 114 of them are response-side.
- go-ftw runs it by sending HTTP requests and grepping the engine's error log
  for `[id "NNNNNN"]`.
- The backend is `albedo`, a CRS test server that can echo controlled response
  bodies, needed for phase 3 and 4 tests.

Where existing engines stand, according to the CRS docs
(`documentation/content/1-getting-started/1-4-engine_integration_options.md`):

- ModSecurity v2: 100%. This is the reference implementation.
- libmodsecurity v3: fails 2–4%.
- Coraza: 100%. Its harness is `coraza/testing/coreruleset/coreruleset_test.go`.
  It wraps the WAF in an `httptest` server in front of albedo, writes a
  ModSec-format error log, and runs go-ftw in-process.
  - It keeps about 12 per-platform expectation overrides in `.ftw-overrides.yml`.
  - All of them come from Go's `net/http` rejecting or normalising odd requests
    (HTTP/0.9, CONNECT, `#` in the path) before the WAF sees them.
  - Expect the same class of overrides for any Rust HTTP stack.

FTW checks **rule IDs fired**, not anomaly scores, so an engine can pass it
and still score differently (parapet does, [`prior-art.md`](prior-art.md)). Coraza serves as
the score oracle (D22). The definition foulwaf adopts is D34.

## What CRS actually uses

Measured on CRS `5623d6e4c` (4.32.0-dev), `rules/*.conf` only, with
[`experiments/crs_inventory.py`](experiments/crs_inventory.py). The counts are uses.
At the pin, v4.32.0, the features are the same and a few counts differ (D113, D145).

**Size**
- 707 `SecRule`, 7 `SecAction`, 79 chained links, 637 rule ids.
- 348 detection rules: PL1 216, PL2 89, PL3 34, PL4 9.

**Directives**

| Directive | Uses |
| --- | --- |
| `SecRule` | 707 |
| `SecRuleUpdateTargetById` | 55 |
| `SecMarker` | 31 |
| `SecAction` | 7 |
| `SecComponentSignature` | 1 |

- `crs-setup.conf.example` adds `SecDefaultAction` and `SecRuleUpdateActionById`.
- `coraza.conf-recommended` / `modsecurity.conf-recommended` add the engine
  knobs: `SecRuleEngine`, `SecRequestBodyAccess`, body limits and their limit
  actions, `SecResponseBodyAccess`, `SecResponseBodyMimeType`,
  `SecArgumentsLimit` and the audit-log directives.

**Operators (19)**

| Operator | Uses |
| --- | --- |
| `rx` | 336 |
| `lt` | 190 |
| `eq` | 54 |
| `ge` | 42 |
| `pmFromFile` | 18 |
| `gt` | 16 |
| `streq` | 9 |
| `within` | 9 |
| `endsWith` | 6 |
| `validateByteRange` | 6 |
| `pm` | 6 |
| `contains` | 4 |
| `unconditionalMatch` | 2 |
| `ipMatch` | 2 |
| `detectXSS` | 2 |
| `detectSQLi` | 2 |
| `validateUtf8Encoding` | 1 |
| `validateUrlEncoding` | 1 |
| `beginsWith` | 1 |

- 41 operators are negated (`!@`).
- 30 operator arguments contain macros, e.g. `@within %{tx.allowed_methods}`.

**Transformations (20)**

| Transformation | Uses |
| --- | --- |
| `none` | 450 |
| `urlDecodeUni` | 142 |
| `jsDecode` | 37 |
| `htmlEntityDecode` | 35 |
| `utf8toUnicode` | 32 |
| `removeNulls` | 27 |
| `cssDecode` | 23 |
| `lowercase` | 14 |
| `cmdLine` | 13 |
| `removeWhitespace` | 11 |
| `replaceComments` | 9 |
| `normalizePath` | 8 |
| `escapeSeqDecode` | 7 |
| `compressWhitespace` | 5 |
| `normalizePathWin` | 4 |
| `hexEncode` | 3 |
| `length` | 3 |
| `base64Decode` | 3 |
| `sha1` | 2 |
| `removeCommentsChar` | 1 |

There are only **50 distinct transformation chains**. That makes
transformation caching very effective.

**Variables (33)**

| Variable | Uses |
| --- | --- |
| `XML` | 353 |
| `TX` | 300 |
| `ARGS` | 193 |
| `ARGS_NAMES` | 190 |
| `REQUEST_HEADERS` | 168 |
| `REQUEST_COOKIES` | 167 |
| `REQUEST_COOKIES_NAMES` | 166 |
| `REQUEST_FILENAME` | 91 |
| `RESPONSE_BODY` | 60 |
| `REQUEST_BODY` | 19 |
| `MATCHED_VARS` | 13 |
| `FILES` | 9 |
| `REQUEST_METHOD` | 8 |
| `REQUEST_LINE` | 7 |
| `REQUEST_URI_RAW` | 7 |
| `MULTIPART_PART_HEADERS` | 6 |
| `REQBODY_PROCESSOR` | 5 |
| `REQUEST_BASENAME` | 5 |
| `FILES_NAMES` | 4 |
| `REQUEST_URI` | 3 |
| `REQUEST_HEADERS_NAMES` | 3 |
| `MATCHED_VAR` | 3 |
| `REMOTE_ADDR` | 2 |
| `REQUEST_PROTOCOL` | 2 |
| `ARGS_GET` | 2 |
| `RESPONSE_STATUS` | 2 |
| `UNIQUE_ID` | 1 |
| `ARGS_COMBINED_SIZE` | 1 |
| `FILES_COMBINED_SIZE` | 1 |
| `REQUEST_BODY_LENGTH` | 1 |
| `ARGS_GET_NAMES` | 1 |
| `QUERY_STRING` | 1 |
| `RESPONSE_HEADERS` | 1 |

- `XML` is only ever `XML:/*` (178) or `XML://@*` (177). No real XPath is
  needed; Coraza fills exactly these two keys
  (`coraza/internal/bodyprocessors/xml.go:23-24`).
- Selector modifiers: 369 regex keys (`ARGS:/^foo/`), 51 counts (`&VAR`) and
  28 exclusions (`!VAR:key`).

**Actions**

| Action | Uses |
| --- | --- |
| `tag` | 3114 |
| `t` | 829 |
| `setvar` | 702 |
| `id` | 637 |
| `phase` | 637 |
| `ver` | 637 |
| `msg` | 360 |
| `severity` | 349 |
| `block` | 348 |
| `logdata` | 334 |
| `pass` | 283 |
| `capture` | 283 |
| `nolog` | 281 |
| `skipAfter` | 201 |
| `chain` | 77 |
| `ctl` | 12 |
| `log` | 8 |
| `multiMatch` | 8 |
| `noauditlog` | 7 |
| `deny` | 6 |
| `status` | 2 |
| `initcol` | 2 |
| `auditlog` | 1 |

- All 702 `setvar` uses target **TX**: 617 are `=+` and 85 are `=`.
- `initcol` (IP and GLOBAL collections) appears only in rule 901320, which is
  disabled by default (`TX:ENABLE_DEFAULT_COLLECTIONS`). So **no persistent
  collections are needed.** The rule still has to load, so `initcol` compiles
  and fails only a transaction that reaches it (D2).

**`ctl:` forms**

| Form | Uses |
| --- | --- |
| `requestBodyProcessor` | 3 |
| `ruleRemoveByTag` | 3 |
| `forceRequestBodyVariable` | 2 |
| `auditEngine` | 2 |
| `ruleRemoveById` | 1 |
| `ruleRemoveTargetByTag` | 1 |

The CRS docs and plugins also use `ruleRemoveTargetById` and `ruleEngine` for
exclusions. Users write these, so we must support them. They also name
`ruleRemoveByMsg`; no rule uses it, and D64 leaves it out.

**Macros:** `%{tx.*}` (952), `%{MATCHED_VAR_NAME}` (300), `%{MATCHED_VAR}` (280),
and 4 singletons (`REMOTE_ADDR`, `REQUEST_LINE`, `REQUEST_HEADERS.User-Agent`,
`ARGS._method`).

**Important insight: anomaly scoring is not an engine feature.** It is plain
TX arithmetic inside the rules (`setvar:tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}`)
plus threshold checks in 949/959. The engine only needs correct `setvar`,
macros, `skipAfter` and phases.
