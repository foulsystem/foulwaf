# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## What "compatible" means

**Proposed:** three checks, each with a reviewed skip list where every entry states a reason, all at a pinned CRS tag:

1. **Engine gate** (every pull request, in-process, about 1 s): the 5,238 request-side regression tests at PL4 pass, minus the tests the in-process runner cannot express (expect about 10). The pass count never goes down.
2. **HAProxy gate** (nightly, go-ftw through HAProxy and the agent, D23): the same tests, minus requests HAProxy rejects or normalises first (coraza-spoa skips about 13).
3. **Score parity:** zero unexplained differences from Coraza's inbound anomaly score over every regression request (D22).

## Bodies larger than one HAProxy buffer

The body that fits in a SPOE message is bounded by `tune.bufsize` (16 KB by default); CRS's default `SecRequestBodyLimit` is 13 MB.

**Measured** (`docs/research/haproxy-spoe.md`, "Truncated bodies in Coraza and coraza-spoa"): at its own limit with `ProcessPartial`, Coraza tolerates a truncated multipart, urlencoded or XML body but denies every truncated JSON body (rule 200002). coraza-spoa never tells Coraza the body was cut, so it also denies truncated multipart uploads (200003).

**Proposed:** inspect partially, with `SecRequestBodyLimitAction ProcessPartial` semantics:
- the request carries a truncation flag (D29), and the engine sets `INBOUND_DATA_ERROR=1`, as Coraza does at the limit (`internal/corazawaf/transaction.go:992-1012`);
- with the flag set, every parser accepts a truncated tail without raising `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR`. JSON included: this is a deliberate deviation from Coraza, which would deny every JSON body over about 16 KB. The score differential (D22) leaves truncated JSON out.

Per deployment, raise `tune.bufsize` to 64 KB (memory on every HAProxy buffer), or deny on `INBOUND_DATA_ERROR` once enforcing: the tail past the cut is never inspected, so padding hides an attack in it.

## Fail mode once enforcing

HAProxy fails open by default; D19 accepts it in detect mode.

**Proposed:** in deny mode, fail closed: `option set-on-error error`, `deny if { var(txn.coraza.error) -m int gt 0 }`, `timeout processing 200ms`. Needs D20 on n42-gateway.

## Regex multiline flag

ModSecurity does not set `(?m)`; Coraza prepends `(?sm)` by default as a legacy (`internal/operators/rx.go:66-78`).

**Proposed:** no `m`, like ModSecurity; confirm against the regression suite and the Coraza score differential.

## Status codes of the deny rules

The status cannot come from a variable (D14), so each supported status needs its own HAProxy rule.

**Proposed:** 403 (n42-gateway's template), plus 400 for rules 200002–200009 and every `status:` value in CRS, once our own SPOE config replaces the template.
