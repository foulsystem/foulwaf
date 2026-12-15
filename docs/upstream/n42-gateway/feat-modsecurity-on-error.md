# feat: add modsecurity-on-error global config key

Branch: `feat/modsecurity-on-error` (base `fix/coraza-waf-per-path` 096a478b,
on `upstream/master` c2cd6303)

Depends on `fix/coraza-waf-per-path`: merge this PR after it. The 504 rule
that this key activates only carries the path condition once that fix is in.

## What this PR does / why we need it

The SPOE agent in `spoe-modsecurity.conf` has no `option set-on-error`. When
HAProxy cannot get an answer from the agent (agent unreachable, `timeout
processing` reached, request bigger than the SPOE frame), no variable is set,
and the request goes to the backend. With Coraza this means that the existing
deny rule never fires for these errors:

```
http-request deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 }
```

So the WAF fails open even with `waf-mode: deny`. The coraza-spoa example
configuration (`example/haproxy/coraza.cfg`) uses `option set-on-error error`
for this reason.

This PR adds the global key `modsecurity-on-error`:

* `pass` (default): current behavior, the request goes to the backend when
  the agent fails.
* `deny`: the Coraza SPOE agent gets `option set-on-error error`. HAProxy then
  sets `txn.coraza.error` to the SPOE error code (HAProxy `doc/SPOE.txt`: 1
  timeout, 2 resource allocation, 3 frame too big, 4 fragmentation aborted, 5
  interrupted, 255 unknown, 256+ SPOP error), and the existing 504 rule
  rejects requests to paths with `waf-mode: deny`. The backend config does not
  change. Paths with `waf-mode: detect` have no deny rules, so they are not
  affected.

An unknown value logs a warning and falls back to `pass`, like `forwardfor`.
An empty value means unset and gives `pass` without a warning, like
`modsecurity-use-coraza`.

### Coraza only

The key only applies when `modsecurity-use-coraza` is `true`. With
ModSecurity, `deny` is ignored and a warning is logged:

* the ModSecurity config has no rule on its error variable (`txn.modsec.error`);
* #954 added a similar `waf-fail-closed` for ModSecurity, denying when
  `txn.modsec.code` was not 0. It was reverted in #963 because the ModSecurity
  agent reports some of its internal errors as allowed requests (#962).

### Rendered config

Coraza, `/sub` in `deny` mode and `/` in `detect` mode. SPOE agent, default
(`pass`, unchanged):

```
[modsecurity]
spoe-agent modsecurity-agent
    messages     coraza-req
    option       var-prefix  coraza
    timeout      hello       100ms
    ...
```

With `modsecurity-on-error: deny`:

```
[modsecurity]
spoe-agent modsecurity-agent
    messages     coraza-req
    option       var-prefix  coraza
    option       set-on-error error
    timeout      hello       100ms
    ...
```

The backend is the same in both cases; the 504 rules carry the path condition
added by `fix/coraza-waf-per-path`:

```
backend d1_app_8080
    ...
    filter spoe engine modsecurity config /etc/haproxy/spoe-modsecurity.conf
    ...
    http-request deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
    http-response deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
```

### Why a global key

`set-on-error` is an agent option and there is one agent for the whole
instance, so the key is global, next to the other `modsecurity-*` keys.

### Manual verification

HAProxy started with a SPOE filter pointing to a closed port and a
`deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 }` rule:

| HAProxy | without `set-on-error` | with `set-on-error error` |
|---------|------------------------|---------------------------|
| 3.0     | 200 (passed)           | 504                       |
| 3.2     | 200 (passed)           | 504                       |
| 3.5     | 200 (passed)           | 504                       |

`option set-on-error` exists with the same meaning in `doc/SPOE.txt` of
HAProxy 2.6, 3.0 and 3.2.

## Which issue(s) this PR fixes

Fixes N/A. Related: #954, #962, #963. Depends on the
`fix/coraza-waf-per-path` PR.

## Release note

* [x] User-visible change, described below

Add the `modsecurity-on-error` global config key, `pass` (default) or `deny`.
With `deny` and `modsecurity-use-coraza: "true"`, requests to paths with
`waf-mode: deny` are denied with status 504 if HAProxy cannot get a response
from the Coraza agent. The key is ignored, with a warning, when Coraza is not
used.

## Tests

* `TestModSecurity` in `pkg/converters/ingress/annotations/global_test.go`:
  rows for `modsecurity-on-error` unset (`pass`), `pass`, `deny`, an invalid
  value (`pass` and a warning) and `deny` without Coraza (`pass` and a warning
  that the key is ignored).
* `TestModSecurity` in `pkg/haproxy/instance_test.go`: new Coraza case with
  `deny` (`set-on-error` present, 504 rules with the path ACL); the existing
  Coraza case now checks that `set-on-error` is absent by default.
* Each new test fails without the change: no parsing, no Coraza check,
  invalid value accepted, template option never or always rendered, and the
  `deny` case also fails without `fix/coraza-waf-per-path`.
* `go test ./pkg/...`: pass, except `TestHAProxyProcsLoop` in
  `pkg/haproxy/socket`, a timing assertion (`elapsed ... should not be lower
  than min '31ms'`) that failed in two of three full runs and passes when the
  package runs alone. It does not touch this code.
* `go vet ./pkg/...`: clean.
* `gofmt -l pkg`: only `pkg/acme/x/acme/integration_test.go`, which is already
  reported on `upstream/master` and not touched here.
