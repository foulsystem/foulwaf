# Research: waf-checker

Question: is [SecH0us3/waf-checker](https://github.com/SecH0us3/waf-checker)
useful for testing foulwaf, as a GitHub Actions step or as a source of ideas?
Read at HEAD `a293ce6` (2026-12-12, release 1.10.0). Paths below are in that
repository unless they start with `docs/` (ours) or name another project.

Short answer: not as a gate. At most a nightly, non-blocking differential
report against coraza-spoa, run from the pinned Docker image. Its real value
is four ideas we should build ourselves, under our own license.

## What it is

- A TypeScript monorepo: `packages/core` (payloads, request engine, verdict),
  `packages/cli` (the `waf-checker` command, reports), `packages/worker` (a
  Cloudflare Worker web UI). Runtime dependencies of the CLI: `commander`,
  `undici`.
- It sends a fixed list of attack strings at a URL and counts how many were
  blocked. It also does WAF vendor fingerprinting, origin-IP discovery, a
  "reverse engineering" probe (31 hand-picked CRS rule ids in
  `packages/core/src/reverse-engineering/crs-rules.ts`, body limit, rate
  limit) and generates "virtual patches" for 11 WAF dialects. None of that
  matters to us.
- **License: Business Source License 1.1** (`LICENSE:1`), licensor SecH0us3
  (`LICENSE:9`). Non-production use, copying and modifying are allowed
  (`LICENSE:28-31`). Production use is limited by the Additional Use Grant
  (`LICENSE:12-17`). Each version turns AGPL-3.0 four years after release
  (`LICENSE:18-20`). Derivatives stay under the same license
  (`LICENSE:44-45`). Running it in our CI against a test stack is
  non-production use. **Copying its payloads into foulwaf (Apache-2.0, D24)
  is not allowed.**
- **Maintenance:** 337 commits since 2025-05-28, 167 since 2026-06-01, tags
  v1.1.0 to v1.10.0. Effectively one maintainer: the two top human authors
  ("Alex P", 148; "SecH0us3", 94) share one e-mail address. The rest is
  dependabot (56) and `google-labs-jules[bot]` (39). Very active, so the
  payload list changes often.

### Payloads

Counted by loading the data files with Node:

| Set | Categories | Attack payloads | Benign payloads | Notes |
| --- | --- | --- | --- | --- |
| base (`payloads-data/base.ts`) | 28 | 322 | 215 | plus 7 path probes |
| advanced (`payloads-data/advanced.ts`) | 17 | 208 | 77 | vendor "evasion" sets, NFKC, padding, JWT, GraphQL, cache poisoning |
| default = both merged (`payloads-data/base.ts:712-715`) | 45 | 530 | 292 | |

- The payloads are hand-written. No file says where they come from, and no
  payload has a source or license of its own.
- Each category has a type: `ParamCheck` (a parameter value), `FileCheck` (a
  path such as `/.env`), or `Header` (raw `Name: value` lines).
- `--encoding-variations` expands every `ParamCheck` payload with fixed
  transforms (`encoding.ts:391-427`): double URL encoding, `\u` escapes, HTML
  entities (decimal and hex), keyword case mixing, hex and URL encoding,
  overlong UTF-8 (`encoding.ts:189-200`), full-width Unicode
  (`encoding.ts:216`), plus SQL tricks (comments, whitespace, `/*!UNION*/`,
  `OR(1)=(1)`, `1E0=1`; `encoding.ts:286-330`) and XSS tricks (case, tag
  separators, `javascript:` variants; `encoding.ts:335-388`). The 209 base
  `ParamCheck` payloads become 1,740.

### Where the payload goes

`sendRequest` (`packages/core/src/check.ts:266-360`):

- GET and DELETE: `?test=<encodeURIComponent(payload)>`, or substituted into
  a `{PAYLOAD}` placeholder in the URL.
- POST and PUT: a urlencoded body `test=...`, or JSON with
  `--payload-template`.
- `Header` payloads are parsed into headers (`check.ts:1651-1664`);
  `FileCheck` payloads become the path (`check.ts:1635-1648`).
- One parameter name, one placement per payload. No cookies, no multipart, no
  XML.

## How it judges

`evaluateWAFVerdict` (`check.ts:777-945`) looks at the status, a few headers
and the body:

- **Blocked:** status 403, 406 or 429 (`check.ts:802-812`), a
  `cf-mitigated` header, or a block-page phrase in the body ("request
  blocked", "web application firewall", ...; `check.ts:847-880`).
- **Baseline:** one benign request first (token `waf_baseline_check_9a7c`,
  `check.ts:960`). It tells an origin 403 from a WAF 403, and spots custom
  block pages served with 200 or 400 (`check.ts:908-930`).
- **Everything else is "passed"** (or "exposed" when a 2xx body looks like
  the probed file). So a **400 is not a block**: foulwaf answers 400 for
  rules 200002–200009 (D38), and a D37 fail-closed reject may be a 5xx.
  Both would count as bypasses unless our test HAProxy config denies with
  403 only.
- **Score:** `blocked / total` (`packages/cli/src/index.ts:1033-1053`).

It never sees which rule fired or the anomaly score. Its oracle is "did
something say no".

### Extra requests

Every 403/406 is replayed with 27 "legitimate" User-Agents
(`payloads-data/legit-user-agents.ts`, `probeUserAgentBypass` at
`check.ts:47-83`), 10 spoofed client-IP headers
(`payloads-data/trusted-ip-headers.ts:20-30`) and a `Host: name:port`
variant. Against CRS nearly everything is a 403 and none of those replays
gets through, so each blocked payload costs about 38 more requests. The
`--no-spoof-user-agent`, `--no-spoof-ip` and `--no-host-port-bypass` flags
turn this off.

## Running it in CI

- **GitHub Action** (`action.yml`): a composite action. It installs Node 20
  (`action.yml:78`, end of life since April 2026), runs `npm ci` and builds
  from source inside the action (`action.yml:84-86`), then calls the CLI.
  It never passes `--allow-local` (`action.yml:107-172`), and the CLI refuses
  `localhost` and private addresses without it
  (`packages/cli/src/index.ts:850-855`, `utils/security.ts:80-97`). So **the
  action cannot scan a local HAProxy**. The README uses
  `SecH0us3/waf-checker@main` (`README.md:368`), unpinned.
  - Inputs: `target-url` or `batch-file`, `methods`, `categories`,
    `threshold`, `fail-on-bypass`, `enhanced`, `advanced`, `auto-detect`,
    `encoding`, `http-manipulation`, `padding`, `sarif-output`,
    `html-output`, `summary-output`. No input for benign payloads.
  - Outputs: `sarif-file`, `summary-file`; the Markdown summary goes to
    `$GITHUB_STEP_SUMMARY` (`action.yml:177-178`).
- **Docker image** `ghcr.io/sech0us3/waf-checker-cli`, built on tags
  (`.github/workflows/docker-build.yml:55`), `node:22-alpine` pinned by
  digest, runs as UID 10001 (`Dockerfile`). With `--allow-local` and
  `--network host` it can scan a local stack with no outside network after
  the pull. **This is the only usable path for us.**
- **CLI flags that matter** (`packages/cli/src/index.ts:797-846`):
  `--false-positives`, `--encoding-variations`, `--padding <8kb|16kb|64kb|128kb>`,
  `--http-manipulation`, `--concurrency` (default 5), `-f/-o` with `json`,
  `csv`, `html`, `sarif`, `markdown`, `junit`, `--compare <report.json>` and
  `--fail-on-regression`, `--threshold`, `--fail-on-bypass`, `--limit`.
- **Exit codes:** 1 when the score is under `--threshold`, on any bypass with
  `--fail-on-bypass`, on a regression with `--fail-on-regression`, or on any
  error (`packages/cli/src/index.ts:1228-1273`). Otherwise 0.
  - Trap: `--json` prints and returns before those checks
    (`packages/cli/src/index.ts:1012-1027`), so it always exits 0. Use
    `-f json -o file` instead.
  - `--false-positives` reuses the same score. A blocked benign payload fails
    nothing; a gate on false positives needs our own check of the JSON.
- **`--compare`** matches results on (category, method, technique, payload)
  (`packages/core/src/reports/diff.ts:99-106`). A regression is "blocked
  before, passed now" (`diff.ts:152-153`); the other direction is reported as
  an "improvement". Errors are "inconclusive", not regressions
  (`diff.ts:70-71`). This is the one feature that fits our differential
  approach.
- **Determinism:** payloads and encodings are fixed lists. `--case-sensitive`
  is seeded for parameters (`check.ts:1270`) but uses `Math.random` for path
  and header payloads (`check.ts:1638`, `check.ts:1654`). Randomness is
  otherwise only in retry backoff (`http-manipulation.ts:492,510`). Pinned to
  one image digest, a run is repeatable. A network error counts as "not
  blocked" in the score, so a slow agent would read as bypasses.
- **Speed:** not measured (it would need `npm ci`). Estimate: about 530
  requests by default and about 1,800 per method with encodings. With the
  replays on, about 38 more per blocked payload, so tens of thousands.
  Against a local stack at concurrency 8 that is seconds to a few minutes.
- **Its own CI** runs only unit tests on Node 22
  (`.github/workflows/tests.yml:55-86`). The Docker end-to-end script
  (`scripts/e2e-test-wafs.sh:140`, `docker/docker-compose.e2e.yml`) is manual.
  `docs/LOCAL_WAF_TESTING.md` claims a Coraza container on port 8093, but the
  compose file puts Envoy there and has no Coraza service. Its claimed
  ModSecurity CRS PL1 score is 86% (43/50).

## Compared with what we already plan

| | CRS regression suite + go-ftw (D21, D23) | Coraza score differential (D22) | waf-checker |
| --- | --- | --- | --- |
| Oracle | exact rule ids per test, via log markers | anomaly score per request | status code and body phrases |
| Corpus | 5,352 tests written by CRS maintainers, versioned with the CRS tag | same requests | 530 hand-written payloads, changes every release |
| Placements | anything the YAML can express: args, cookies, headers, bodies, raw requests | same | one query or body parameter, headers, paths |
| Benign traffic | some negative tests (`no_expect_ids`), not a realistic corpus | none | 292 near-miss strings |
| License | Apache-2.0 | ours / Apache-2.0 | BSL 1.1 |

- Coraza runs go-ftw in-process: `httptest` plus the albedo backend, CRS at
  `blocking_paranoia_level=4` in DetectionOnly, rule ids read from the error
  log (`testing/coreruleset/coreruleset_test.go:517-657`), in CI under
  several build tags (`.github/workflows/regression.yml:123-127`).
  coraza-spoa runs go-ftw through HAProxy 2.8, 3.0 and 3.2 in Docker
  (`coraza-spoa/.github/workflows/ftw.yaml`, `ftw/docker-compose.yml`,
  `ftw/tests.sh`). Neither project uses waf-checker or any payload scanner.
- waf-checker's score mixes two things: gaps in CRS (open redirect, JWT,
  cache poisoning, business logic: CRS does not try) and the paranoia level
  plus anomaly threshold. Neither is a foulwaf bug. Only "foulwaf and Coraza
  disagree on the same request, behind the same HAProxy" is a foulwaf bug.
  D34 already defines compatible that way.

### Comparable tool: GoTestWAF

Checked at `wallarm/gotestwaf` v0.5.11 (`5daeba0`, 2026-10-28): a Go tool
under MIT (`LICENSE`). Its test cases are YAML files in four sets
(`testcases/owasp`, `owasp-api`, `community`, `false-pos`). It places each
payload in many spots (`internal/payload/placeholder/`: URL parameter, URL
path, header, User-Agent, HTML form, multipart, JSON body and request, XML,
SOAP, raw request, gRPC, GraphQL) and encodes it
(`internal/payload/encoder/`: Base64, URL, JS Unicode, XML entity, plain).
It judges by configurable block and pass status codes and regexes
(`cmd/gotestwaf/flags.go:136-143`: `-blockStatusCodes` defaults to 403,
`-passStatusCodes` to 200 and 404), so a 400 can count as a block. It is the
better source of the two: broader placements, a separate benign set, a
license that allows reuse. Its oracle has the same limit: status codes, no
rule ids, no score.

## Fit for foulwaf CI

- **As a gate: no.** Its oracle is weaker than go-ftw's. Its corpus changes
  every release and has no provenance. Its absolute score measures CRS and
  the paranoia level, not our engine. A gate on it would fail on CRS's design
  choices and pass while we under-score (the parapet failure mode, D22).
- **As a nightly, non-blocking report: optional.** Scan coraza-spoa and
  foulwaf behind the same HAProxy, then `--compare`. A difference in either
  direction is a lead for the D22 differential, nothing more. Its encoded
  variants are inputs the CRS suite does not contain. Cost: one more job and
  a third-party image to pin and review.
- **Never: the GitHub Action.** It cannot reach a local target, builds from
  `main` with `npm ci` on an end-of-life Node, and would add a supply-chain
  surface that speculaire's hardening rules (D27) would reject anyway.

## Ideas worth taking

We should build these ourselves, in Rust or as data we write, not copy them.

1. **A benign near-miss corpus.** For each attack class, inputs that look
   like attacks but are not: `John O'Connor`, prose containing
   `SELECT * FROM products`, `${user.name}`, `{{handlebars}}`. D33 needs a
   benign corpus anyway. Check it at PL1: no rule fires, or each rule that
   fires is listed with a reason, and foulwaf's score matches Coraza's. It is
   the only check here that catches false positives before production
   (roadmap: false-positive triage is calendar time, `docs/roadmap.md:94`).
2. **Encoding and evasion mutations for the Coraza differential.** Apply
   fixed, seeded transforms to every CRS regression payload: double URL
   encoding, overlong UTF-8, full-width, HTML entities, `\u` escapes, keyword
   case, SQL comments and whitespace, XSS tag separators. Compare the inbound
   anomaly score with Coraza's (D22). This aims straight at the top risk,
   "a decoding edge case becomes a bypass" (`docs/roadmap.md:131-132`). The
   transform list is a well-known technique, not their code.
3. **Placement matrix.** Send the same payload as a query arg, urlencoded
   body, JSON, multipart field, cookie, header and path. This exercises our
   body processors and what HAProxy hands to the agent over SPOE, where we
   can drift from Coraza without any regression test noticing.
4. **Padding past the SPOE buffer.** waf-checker's `--padding` puts 8–128 KB
   of junk before the payload (`http-manipulation.ts:73-75`); with POST it
   becomes the body. Over SPOE the body is cut at one buffer (16 KB), and D35
   says the bytes past the cut are never inspected. A test should prove that
   a deny-mode config that denies on `INBOUND_DATA_ERROR` blocks it, and that
   detect mode records `INBOUND_DATA_ERROR=1`.

Smaller ones: replay a blocked request with spoofed `X-Forwarded-For`,
`X-Real-IP` and bot User-Agents to make sure no allow-list in our or
n42-gateway's config turns them into a pass. Key differential results on a
stable test id and report regressions in both directions as JUnit plus a
Markdown step summary, as `--compare` does.

## GitHub Actions sketch (nightly, report only)

This assumes the D23 `e2e/` compose file exists, with an albedo backend,
HAProxy plus foulwaf on port 8080, and the same HAProxy config plus
coraza-spoa on port 8081 (the D33 bench needs that pair too). Our test
HAProxy must deny with 403 only, or 400s read as bypasses. Pin every SHA and
the image digest; Renovate bumps them.

```yaml
name: waf-checker differential (nightly, report only)

on:
  schedule:
    - cron: "40 3 * * *"
  workflow_dispatch:

permissions: {}

env:
  WAF_CHECKER: ghcr.io/sech0us3/waf-checker-cli@sha256:<digest> # v1.10.0

jobs:
  waf-checker:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    continue-on-error: true
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<sha> # vX
        with:
          persist-credentials: false

      - name: Start foulwaf and coraza-spoa behind HAProxy 3.2
        run: docker compose -f e2e/docker-compose.yml --profile differential up -d --wait

      - name: Scan coraza-spoa (reference)
        run: |
          mkdir -p build && chmod 777 build
          docker run --rm --network host -v "$PWD/build:/out" "$WAF_CHECKER" \
            check http://127.0.0.1:8081/ --allow-local -q \
            --methods GET,POST --encoding-variations \
            --no-spoof-user-agent --no-spoof-ip --no-host-port-bypass \
            --concurrency 8 -f json -o /out/coraza.json

      - name: Scan foulwaf and diff against coraza-spoa
        run: |
          docker run --rm --network host -v "$PWD/build:/out" "$WAF_CHECKER" \
            check http://127.0.0.1:8080/ --allow-local -q \
            --methods GET,POST --encoding-variations \
            --no-spoof-user-agent --no-spoof-ip --no-host-port-bypass \
            --concurrency 8 -f json -o /out/foulwaf.json \
            --markdown-output /out/foulwaf.md \
            --compare /out/coraza.json --fail-on-regression

      - name: Step summary
        if: always()
        run: cat build/foulwaf.md >> "$GITHUB_STEP_SUMMARY"

      - uses: actions/upload-artifact@<sha> # vX
        if: always()
        with:
          name: waf-checker-reports
          path: build/*.json
```

`--fail-on-regression` only marks the job red (it is non-blocking). It covers
"Coraza blocked, foulwaf did not". The other direction shows up as
"improvements" in the summary and needs a human look. A second pair of runs
with `--false-positives` would compare the benign set the same way.

## Risks

- **License.** BSL 1.1: fine to run in CI, not fine to vendor or copy
  payloads into an Apache-2.0 repository. The grant could change in a later
  version; pinning a digest freezes the terms we accepted.
- **Supply chain.** A single-maintainer image with AI-bot commits, pulled
  into CI. Pin by digest, give the job no secrets and no write permissions.
- **Wrong oracle.** Status codes cannot tell under-scoring from a match.
  Treating its score as a quality bar would reward blocking more than Coraza,
  which is a false-positive bug for a drop-in replacement.
- **Noise.** 400s, 5xx fail-closed rejects and timeouts count as bypasses.
  Payload lists change every release, so a digest bump changes the baseline.
- **Cost.** Another job to keep green and read. Ideas 1–4 give the same
  signal with a stronger oracle, inside checks we already plan.

## Proposed decisions

The human decides; nothing below is recorded yet.

- Do not use waf-checker or its GitHub Action as a CI gate.
- Optionally run it nightly, non-blocking, from a digest-pinned image, as a
  foulwaf versus coraza-spoa `--compare` report behind the D23 stack. Drop it
  if it finds nothing in three months.
- Add a benign near-miss corpus that we write ourselves, under Apache-2.0, to
  D33's benign corpus, checked at PL1 for no rule firing and for score parity
  with Coraza.
- Extend the D22 Coraza differential with deterministic encoding mutations of
  every CRS regression payload and a placement matrix (query, urlencoded,
  JSON, multipart, cookie, header, path).
- Add a D23 end-to-end case for a payload placed past the SPOE buffer,
  checking D35's `INBOUND_DATA_ERROR` behaviour in detect and deny mode.
- Before borrowing any outside corpus, verify its license: GoTestWAF (MIT,
  checked at v0.5.11) and similar MIT corpora are usable; waf-checker's BSL
  payloads are not.
