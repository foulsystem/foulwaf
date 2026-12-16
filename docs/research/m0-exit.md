# Research: where M0 ends

Status: decided in D60 (the exit), D52 (what a pass is), D59 (the body intake).

Measured at the end of M0.11: the in-process runner (`conformance/`), request side, PL4, `DetectionOnly`, at CRS v4.31.0. Sources: `just conformance`, `target/conformance-report.json`, `conformance/baseline.json`.

## The number

**3773 of 5214 pass: 72.4%.** The roadmap's M0 line said "about 80%" (4171 tests); M0 ends 398 tests short of it. Nothing is padded: the baseline is exactly the passing set, and the one test that left it is skipped with a reason (below), not left to fail silently.

| | tests |
|---|---|
| pass | 3773 |
| of which confirmed (a stage expected a rule and the engine matched it) | 2677 |
| of which vacuous (only satisfy absences) | 1096 |
| fail | 1394 |
| pending (`status`-only, D52) | 26 |
| skipped (`conformance/skip.yaml`, `transport:`) | 21 |
| total | 5214 |

History: M0.8 1118 (all vacuous), M0.10 2603 (1506 confirmed, 1097 vacuous), M0.11 3773 (2677 confirmed, 1096 vacuous). M0.11 added 1170 passes, 1171 of them confirmed: the body was what the rules were waiting for.

## Per rule family

Pass, M0.10 to M0.11; then the M0.11 vacuous passes, failures, pending and skips.

| family | M0.10 | M0.11 | vacuous | fail | pending | skip |
|---|---|---|---|---|---|---|
| 901 initialization | 38 | 38 | 20 | 4 | 0 | 0 |
| 911 method | 13 | 13 | 4 | 0 | 0 | 0 |
| 913 scanner | 12 | 12 | 3 | 0 | 0 | 0 |
| 920 protocol enforcement | 356 | 367 | 195 | 41 | 17 | 6 |
| 921 protocol attack | 100 | 113 | 42 | 5 | 0 | 1 |
| 922 multipart attack | 17 | 17 | 17 | 26 | 4 | 0 |
| 930 LFI | 25 | 26 | 16 | 57 | 0 | 0 |
| 931 RFI | 39 | 39 | 5 | 2 | 1 | 0 |
| 932 RCE | 697 | 936 | 342 | 197 | 2 | 0 |
| 933 PHP | 321 | 371 | 116 | 59 | 1 | 12 |
| 934 generic | 217 | 222 | 42 | 60 | 0 | 0 |
| 941 XSS | 140 | 206 | 54 | 57 | 0 | 0 |
| 942 SQLi | 328 | 934 | 162 | 100 | 0 | 0 |
| 943 session fixation | 44 | 45 | 5 | 3 | 0 | 0 |
| 944 Java | 215 | 393 | 34 | 782 | 0 | 2 |
| 949 blocking evaluation | 4 | 4 | 2 | 0 | 1 | 0 |
| 999 exceptions | 37 | 37 | 37 | 1 | 0 | 0 |
| **total** | **2603** | **3773** | **1096** | **1394** | **26** | **21** |

The rises are where POST bodies carry the payload: 942 (+606), 932 (+239), 944 (+178), 941 (+66), 933 (+50).

## Skip list

21 entries, all `transport:` (what CRS's rig made true: Caddy or HAProxy rewrote the request, Go answered first, or the rig cannot send it). One is new: **`920640-5`**. Its description says the rig cannot send a body without a `Content-Length`; before M0.11 the engine saw no body, so "rule 920640 does not match" held vacuously, and now it sees `REQUEST_BODY_LENGTH` above 0 and matches. The other 20 are unchanged (for example the `X_Filename` headers of 933 and 944, which never reach Coraza on Caddy).

## The gap: 1394 failures, by cause

**Method, and what it hides.** Each failing test is counted once, under the **first cause found**, in this order: the `Content-Type` of its request (a body processor this engine lacks), then the operators and transformations of the rule that did not match. This is classification by inspection, not by experiment: no cause was fixed to see what the test does next. A test with several stages or several causes is counted under the first one only, so **the buckets say what a test waits on first, not that it will pass once that is done**. The method has already missed once: `934120-43`, a multi-stage test, was filed under "not investigated" and is an XML body (its first cause by this method). Others of the same kind may remain.

| cause | tests | milestone | detail |
|---|---|---|---|
| a body processor this engine does not have | 810 | M1 (JSON, XML), M2 (multipart) | 444 `application/xml` (the 443 first counted, and `934120-43`), 255 `application/json`, 111 `multipart/form-data`; the 944 family alone has 550 of them |
| `@pm` and `@pmFromFile` | 360 | M1 | `Matcher::Deferred` (D56); 930 (52), 932 (24), 933 (26), 934 (23), 944 (228) |
| a transformation that is not ported | 170 | M1 | `cmdLine` 123 (932140 alone: 122 tests), `jsDecode` 26 with `base64Decode` and `replaceComments`, `replaceComments` 10, `escapeSeqDecode` 6, `length` 2, `utf8toUnicode` and `cssDecode` 2, `removeCommentsChar` 1 |
| libinjection (`@detectSQLi`, `@detectXSS`) | 38 | M1 | 942 (25), 941 (9), 901 (4) |
| `multiMatch` | 2 | M1 | `942500-3` and `942500-4`, below |
| other | 14 | M1 mostly | `@validateUrlEncoding` (920240) and `@validateUtf8Encoding` (920250) are deferred operators; 920280, 920290-4, 920300-1 and 920310 chain a `!@pm`; 922130-1, -2 and -7 need rule 200003's multipart strictness (M2) |
| **total** | **1394** | | 810 + 360 + 170 + 38 + 2 + 14 |

**`942500-3` and `942500-4` need `multiMatch`.** Rule 942500 (`REQUEST-942-APPLICATION-ATTACK-SQLI.conf:521-541`, at `5623d6e4c`) has `t:urlDecodeUni` and `multiMatch`, and its pattern needs `/*` followed by `!` or `+` (`/\*[\s\x0b]*?[!\+]...\*/`). The payload of `942500-3` is `test=9999+or+%2F*%2Boptimizer+hint+*%2F+true`: `t:urlDecodeUni` turns every `+` into a space, so `/*+` becomes `/* ` and the pattern no longer matches. `multiMatch` also tests the value before the transformation, where `/*+` is still there. D58 left `multiMatch` to M1: the engine tests the transformed value only. Without `t:urlDecodeUni`, both tests pass in a scratch copy of the rule, and `942500-6` then fails, which shows the transformation is needed too. The two tests were first filed as "not investigated".

## What M0.11 added

D59: the body intake, the limits, the processor selection, `urlencoded`, `ARGS_POST` filled, the `body` op of the oracle, a differential (2968 regression requests and 4000 seeded random ones; no difference in the engine, two in Coraza), a fuzz target, the runner feeding bodies.

**Coraza loses arguments** (D59): its `urlencoded` processor keeps one of the names that differ only in case, at random, so `a=1&A=2` hides an argument from every rule; names that differ only in invalid UTF-8 bytes collide the same way. foulwaf keeps all of them. `docs/TODECIDE.md` asks whether to report it upstream.

## Where this leaves M1

Every cause above is on the M1 or M2 roadmap (`docs/roadmap.md`: M1 is "all 20 transformations, JSON, XML, cookies, `@pm*`, libinjection, chains, `multiMatch`, `capture`, exclusions"). The roadmap put `@pm`, JSON and XML after M0 and still wrote about 80% for M0; the two did not fit. With urlencoded done, M0's scope gives 72.4%.

The gap is 398 tests, and `@pm` (360) plus libinjection (38) is 398: **exactly the gap, with no slack**. By first-cause counting a test may fail on a second cause once its first is fixed, so those 398 may not all pass; and the corrected buckets do not widen the margin, they narrow it: `934120-43` moved into the XML bucket and `multiMatch` adds 2. 80% lands somewhere in M1, not at a named step. D60 records it.
