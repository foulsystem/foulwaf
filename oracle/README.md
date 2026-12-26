# oracle

The Coraza differential oracle (D22). A Go process that answers five kinds of
question with what Coraza (and, for `injection`, C libinjection) answers, so foulwaf's Rust code can be compared
against it. `injection` needs a C compiler, because cgo builds libinjection (D62):

- `transform`: what Coraza's transformation `<name>` returns for these bytes.
- `score`: the inbound anomaly score and the matched rule ids Coraza gives
  a request, with CRS at paranoia level 4.
- `body`: what Coraza's request body intake and processors make of a body
  (`ARGS_POST`, the error and limit variables), without CRS.
- `injection`: what Coraza's `@detectSQLi` and `@detectXSS`, and C libinjection v4.0.3, say of these bytes.
- `ipmatch`: whether Coraza's `[!]@ipMatch <argument>` matches each of these values, or refuses to load the argument.

The oracle is test-only. It never ships and no crate depends on it at build
time (D22).

## Run

```sh
go build -o oracle .                       # in oracle/
FOULWAF_CRS_DIR=/path/to/crs ./oracle      # reads stdin, writes stdout
```

`FOULWAF_CRS_DIR` holds `crs-setup.conf.example` and `rules/*.conf`: a CRS
checkout or a release (`third_party/coreruleset` in the repo). Only `score`
needs it. The process loads CRS on the first `score` request (about 1 s) and
exits 0 at end of input on stdin. It writes diagnostics, never protocol
output, to stderr.

```sh
go test ./...   # CRS comes from FOULWAF_CRS_DIR, else third_party/coreruleset,
                # else a download of CRS v4.32.0 into .crs-cache/ (git-ignored),
                # checked against a pinned sha256
```

When no CRS is available, score tests skip, unless the `CI` environment
variable is set: then they fail.

## Protocol

One JSON object per line, in both directions. A line ends with `\n`. The last
request line needs no trailing `\n`.

The protocol is **lockstep**: every request line, a blank one included, gets
exactly one response line, flushed before the next request line is read.
There is no pipelining: a client sends one line, reads one line, and only then
sends the next. A blank (or whitespace-only) line is a `bad_request`
(`empty request line`), so the pairing never shifts. Only the end of the input
ends the stream. A line is read whole into memory: there is no limit on its
size, a 4 MiB body is fine.

Every field that can carry arbitrary bytes is **standard base64 with padding**
(RFC 4648 §4): `input`, `output`, `method`, `uri`, each header name and each
header value, and `body`. So a request can hold overlong UTF-8, a byte above
0x7f in a header or a NUL, and reaches Coraza unchanged (D42). Only `op`,
`name` and `kind` are plain JSON strings.

Validation:

- An unknown field, a wrong type, a base64 string that is not valid, or text
  after the JSON object is a `bad_request`.
- A required field that is missing or `null` is a `bad_request` whose message
  names the field. Required: `name` (also non-empty) and `input` for
  `transform`; `method`, `uri`, `headers` and `body` for `score`; `headers` and
  `body` for `body`; `inputs` for `injection`; `argument` and `inputs` for `ipmatch`. An empty
  value (`""`, `[]`) is valid.

What the oracle does not enforce, because Go's `encoding/json` decides:

- Keys match case-insensitively: `"URI"` is read as `uri`.
- A key given twice takes its last value.
- Base64 text may contain `\r` and `\n`, which the decoder skips.

### `transform`

```json
{"op":"transform","name":"lowercase","input":"QUJD"}
```

Response: `{"output":"YWJj"}`, the bytes a rule sees after `t:lowercase`.

- `name`: a Coraza transformation name, matched case-insensitively, `[A-Za-z0-9]+`
  (`none` included). Coraza's list is `internal/transformations/transformations.go:31-64`.
- Empty `input` is valid.
- A transformation that fails leaves the value unchanged, as a rule does
  (`internal/corazawaf/rule.go:922-923`); the oracle reports the unchanged value.
- Coraza's `lowercase` and `uppercase` change ASCII letters only and keep every other byte, invalid UTF-8
  included (`coraza v3.9.0:internal/transformations/lowercase.go:8-22`, `uppercase.go:8-22`).

### `score`

```json
{"op":"score","method":"UE9TVA==","uri":"L3Bvc3Q/YT0x",
 "headers":[["SG9zdA==","bG9jYWxob3N0"],
            ["Q29udGVudC1UeXBl","YXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVk"]],
 "body":"dmFyPTEyMzQgT1IgMT0x"}
```

(`POST /post?a=1`, headers `Host: localhost` and
`Content-Type: application/x-www-form-urlencoded`, body `var=1234 OR 1=1`.)

Response:

```json
{"inbound_score":30,"matched_rules":[920180,942100,949110],
 "interruption":{"rule_id":949110,"action":"deny","status":403}}
```

Request fields:

| Field | Type | Meaning |
|---|---|---|
| `method` | base64 | HTTP method |
| `uri` | base64 | request target, with query string |
| `headers` | `[[name, value], ...]`, both base64 | in wire order; every pair has exactly 2 elements; duplicates allowed |
| `body` | base64 | request body; empty for none |
| `truncated` | bool, optional | `true` when the body is cut (D35) |
| `id` | base64, optional | the transaction's id, which `UNIQUE_ID` holds (D228); absent or empty, Coraza draws one at random |
| `sampling_percentage` | integer from 1 to 99, optional | CRS's `tx.sampling_percentage`; absent or 0, the CRS default (100) |

The oracle fixes the rest: HTTP/1.1, client `127.0.0.1:40000`, server
`127.0.0.1:80`. It does not add `Content-Length`; send it in `headers` when
the case needs it. `Host` (matched case-insensitively) also sets Coraza's
server name.

Response fields:

- `inbound_score`: CRS `tx.blocking_inbound_anomaly_score` after phase 2
  (`coraza-spoa` `internal/application.go:709`), the sum of all paranoia levels; `0` when no
  rule scored.
- `matched_rules`: ids of matched rules that log, in match order, duplicates
  kept. Rules marked `nolog` are left out.
- `interruption`: present only when Coraza interrupted the transaction.
  `action` is Coraza's (`deny`, ...), `status` the HTTP status.

State is never shared between `score` requests: each runs in its own
transaction.

With an `id`, the transaction is opened as coraza-spoa opens it,
`NewTransactionWithID` (`coraza-spoa` `internal/application.go:169`). Coraza
trims the spaces at the ends of the id (`waf.go:180-187`) and replaces an id
that holds `/`, `\`, a control byte or DEL with a random one
(`internal/corazawaf/waf.go:200-206`, `:219-226`); foulwaf keeps the id as it is
(D228), so only ids free of those compare.

**Excluded by design (D35):** a request with `"truncated":true` is answered
`{"error":"...","kind":"excluded"}` without running Coraza when the body
is JSON. Coraza denies every cut JSON body with 400; foulwaf inspects it as
far as it goes, so the scores differ on purpose. A body is JSON when a
`Content-Type` header (name matched case-insensitively, value lowercased)
matches `^[^a-z]*application/json` or `^[^a-z]*application/[^\s;,]*[+]json`, the
patterns of rules 200001 and 200006. A truncated urlencoded, multipart or XML
body is not excluded: Coraza tolerates it at its limit, so it is scored and
compared. A client skips `excluded` cases and does not count them as
failures.

### `body`

```json
{"op":"body","headers":[["Q29udGVudC1UeXBl","YXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVk"]],
 "body":"YT0xJmI9JTQxJmI9Mg==","limit":16,"action":"ProcessPartial"}
```

(`POST /` with `Content-Type: application/x-www-form-urlencoded`, body `a=1&b=%41&b=2`, `SecRequestBodyLimit 16`,
`SecRequestBodyLimitAction ProcessPartial`.)

What Coraza's body intake and processors make of a request body, with the request side of `coraza.conf-recommended`
and no CRS. A fresh WAF answers each request: the limit and the action are part of it.

| Request field | Type | Meaning |
|---|---|---|
| `headers` | `[[name, value], ...]`, both base64 | in wire order; `Content-Type` picks the processor |
| `body` | base64 | the request body, written in one chunk unless `split` says two |
| `limit` | int, optional | `SecRequestBodyLimit` in bytes, also set as `SecRequestBodyInMemoryLimit`, which may not exceed it (`internal/corazawaf/waf.go:476-484`); omitted keeps 13107200 |
| `action` | string, optional | `Reject` (default) or `ProcessPartial` |
| `split` | int, optional | the body goes in two `WriteRequestBody` calls, the first of `split` bytes; omitted, or not inside the body, one call; the run stops at the first interruption a write returns |
| `arguments_limit` | int, optional | `SecArgumentsLimit`; omitted keeps 1000 |
| `json_depth_limit` | int, optional | `SecRequestBodyJsonDepthLimit`; omitted keeps 1024 |
| `detection_only` | bool, optional | `SecRuleEngine DetectionOnly`, which makes both limit actions `ProcessPartial` (`waf.go:120-133`); omitted keeps `On` |

Response fields: `processor` (`REQBODY_PROCESSOR`), `args_post` (`[[name, value], ...]`, base64: Coraza groups the
values by lower-cased name, the names in the order they were first added and the values of one name in the order added,
each value under its name as sent, `internal/collections/map.go:34-35`, `:192-215`, `:234-251`; the `json` processor
adds them in Go's map order, which is random, `internal/bodyprocessors/json.go:45-49`, so a client compares
accordingly), `xml_attributes` and `xml_content` (lists of base64: the values of `XML://@*` and `XML:/*` in order, filled by
the `xml` processor, `internal/bodyprocessors/xml.go:34-36`), `files` (`[["", name], ...]`, base64: `FILES`), `files_names`
(list of base64: `FILES_NAMES`), `files_combined_size` (base64: `FILES_COMBINED_SIZE`), `multipart_part_headers`
(`[[part name, "Key: value"], ...]`, base64: a part's headers in Go's map order, which is random, so a client compares them as a
set) and `multipart_strict_error`, `multipart_duplicate_part_header` and `multipart_invalid_quoting` (the `MULTIPART_*` flags that are
`1`), all filled by the `multipart` processor, `internal/bodyprocessors/multipart.go:27-351`, `request_body`, `request_body_length`, `reqbody_error`, `reqbody_error_msg`, `reqbody_processor_error`,
`reqbody_processor_error_msg` (the two other variables `generateRequestBodyError` sets, `transaction.go:2169-2173`;
the message is the bare error, without the processor's name), `urlencoded_error`,
`arguments_limit_reached`, `inbound_data_error`, `matched_rules` (the logged rule ids, e.g. 200002) and, when the
transaction was interrupted, `interruption`.

Not reachable here: the `invalid body processor` error (`internal/corazawaf/transaction.go:1424-1428`), because the
oracle picks processors only through the `Content-Type` rules. There is no `truncated`: Coraza has no notion of a
body the proxy cut (D35).

### `injection`

```json
{"op":"injection","inputs":["MScgb3IgMT0xLS0=","PHNjcmlwdD4="]}
```

What each implementation of libinjection says of each input, with no CRS: `inputs` is a list of base64 values (an
empty list and empty values are valid; `null` is a `bad_request`). Response, one entry per input, in order:

```json
{"coraza":[{"sqli":true,"fingerprint":"czEmMWM=","xss":false}, ...],"c":[{"sqli":true,"fingerprint":"czEmMWM=","xss":false}, ...]}
```

- `coraza`: two rules, `@detectXSS` and a capturing `@detectSQLi`, run on the value as a `GET` argument, and what they
  leave in `TX` (`harness/injection.go`). `fingerprint` is `TX:0`, empty unless `sqli`. Coraza calls
  `corazawaf/libinjection-go` v0.3.7, a Go port.
- `c`: `libinjection_sqli` and `libinjection_xss` of C libinjection v4.0.3 (`third_party/libinjection/`), built by
  cgo (`internal/clibinjection/`), on the same bytes.

The two differ on some attribute names (D62). The Rust client's `Oracle::injection` batches the inputs.

### `ipmatch`

```json
{"op":"ipmatch","argument":"MTAuMC4wLjAvOA==","negated":false,"inputs":["MTAuMS4yLjM="]}
```

Whether `SecRule ARGS_GET:x "[!]@ipMatch <argument>"` matches each input, with no CRS: `argument` is the text after
the operator name, `negated` adds the `!`, `inputs` are base64 values. A WAF is compiled for each request, so the
argument is what `ParseOperator` makes of it (`harness/ipmatch.go`). The reply is `{"matches":[true,false]}`, one
verdict per input in order. An argument Coraza refuses to load is a `load` error; one holding a quote, a backslash, a
line break or a NUL is a `bad_request`, because SecLang would read it. The Rust client's `Oracle::ip_match` sends it.

### Errors

```json
{"error":"unknown op \"x\"","kind":"bad_request"}
```

An error answers that line only; the process keeps serving. `kind`:

| `kind` | Meaning |
|---|---|
| `bad_request` | the line is blank, is not valid JSON, has no known `op`, or fails validation (see Protocol) |
| `unknown_transformation` | Coraza has no transformation `name` |
| `excluded` | left out of the comparison by design (`truncated`) |
| `not_configured` | `score` without a usable `FOULWAF_CRS_DIR` |
| `coraza` | Coraza failed (CRS load error, body processing error; for `body`, the WAF or a phase failed) |
| `load` | Coraza refused to load the rule `ipmatch` describes (an argument it rejects) |
| `internal` | oracle bug, including a recovered panic |

## What `score` loads

Directives, in order (`harness/score.go`):

1. A subset of `coraza.conf-recommended`, copied: the request side (body
   access, body limits and its request rules, 200000-200007, 200009-200011,
   200013 and 200016). The response rule 200012 and the response, audit and
   data-dir directives are left out; they cannot change a request's score.
   The body runner removes 200013, so that the processor chosen among several
   `Content-Type` headers stays compared.
   `SecRuleEngine On` replaces `DetectionOnly`, as coraza-spoa does after its
   include (`example/coraza-spoa.yaml:24`).
2. CRS's regression-test overrides (rule 900005 of
   `tests/regression/README.md:48-61`, CRS v4.31.0), without its
   `DetectionOnly` and `ruleRemoveById=910000` lines: PL4 and the test limits.
3. For a request with a `sampling_percentage`, rule 900400 of
   `crs-setup.conf.example` (`:881-888`, CRS v4.32.0) with that percentage.
   CRS is compiled once per percentage asked for.
4. `crs-setup.conf.example`, then `rules/*.conf`.

Phases run as coraza-spoa runs them (`internal/application.go:214-248`):
connection, URI, headers, body, then phase 2.

## Source

| What | Where |
|---|---|
| Coraza | `github.com/corazawaf/coraza/v3` at v3.9.0 (`c2d25b48`, `go.mod`), default build (D36) |
| Transformations | run through Coraza's public operator registry (`experimental/plugins/operators.go:13`): the harness compiles a rule `t:<name>` + a capturing operator, so Coraza's own code transforms the bytes. Nothing of `internal/` is copied. The `coraza.conf-recommended` subset and CRS's rule 900005 are, and are credited in `score.go` and `NOTICE` (D24) |
| CRS | v4.32.0 (D21) |

## Layout

| Path | Role |
|---|---|
| `main.go` | stdin/stdout loop |
| `protocol/` | the wire types above, in Go |
| `harness/` | `transform`, `score`, `body`, `injection` and `ipmatch` implementations |
| `internal/clibinjection/` | cgo build of C libinjection v4.0.3 from `third_party/libinjection/` (D62) |
| `corpus/` | D42 mutation x placement matrix; generators are M1 work, stubs return `ErrNotImplemented` |
| `internal/crsfetch/` | test helper: finds or downloads CRS |
