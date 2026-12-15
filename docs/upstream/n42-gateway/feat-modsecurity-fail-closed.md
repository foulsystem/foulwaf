# feat: add modsecurity-fail-closed global config key

Branch: `feat/modsecurity-fail-closed` (base `upstream/master` c2cd6303)

## What this PR does / why we need it

The SPOE agent in `spoe-modsecurity.conf` has no `option set-on-error`. When
HAProxy cannot get an answer from the agent (agent unreachable, `timeout
processing` reached, request bigger than the SPOE frame), no variable is set,
and the request goes to the backend. With Coraza this also means that the
existing deny rule never fires for these errors:

```
http-request deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 }
```

So the WAF fails open even with `waf-mode: deny`. The coraza-spoa example
configuration (`example/haproxy/coraza.cfg`) uses `option set-on-error error`
for this reason.

This PR adds the global key `modsecurity-fail-closed` (default `false`). When
`true`, the SPOE agent gets `option set-on-error error`. HAProxy then sets
`txn.<var-prefix>.error` to the SPOE error code (HAProxy `doc/SPOE.txt`: 1
timeout, 2 resource allocation, 3 frame too big, 4 fragmentation aborted, 5
interrupted, 255 unknown, 256+ SPOP error). Paths with `waf-mode: deny` then
reject the request with status 504:

* Coraza (`var-prefix coraza`): the existing rule on `txn.coraza.error` is
  used, the backend config does not change.
* ModSecurity (`var-prefix modsec`): there was no rule for errors, so a rule
  on `txn.modsec.error` is added, only when the key is `true`.

Paths with `waf-mode: detect` have no deny rules, so they are not affected.

Rendered config with `modsecurity-fail-closed: "true"`, ModSecurity, `/sub`
in `deny` mode:

```
[modsecurity]
spoe-agent modsecurity-agent
    messages     check-request
    option       var-prefix  modsec
    option       set-on-error error
    timeout      hello       100ms
    ...

backend d1_app_8080
    ...
    filter spoe engine modsecurity config /etc/haproxy/spoe-modsecurity.conf
    http-request deny deny_status 504 if { var(txn.modsec.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
    http-request deny if { var(txn.modsec.code) -m int gt 0 } { var(txn.pathID) -m str path01 }
```

With Coraza, only the `option set-on-error error` line is added to the SPOE
agent.

### Why a global boolean, and how this differs from #954

* `set-on-error` is an agent option and there is one agent for the whole
  instance, so the key is global, next to the other `modsecurity-*` keys.
* A boolean matches `modsecurity-use-coraza` and the `waf-fail-closed` name
  used by #954. An enum such as `modsecurity-on-error: pass|deny` would only
  have two values today.
* #954 added a per-path `waf-fail-closed` that denied when `txn.modsec.code`
  was not 0. It was reverted in #963 because spoa-modsecurity returns -1 for
  allowed requests and for some of its own errors (#962). This PR does not
  rely on the code returned by the agent. It only uses the variable that
  HAProxy sets when the SPOE exchange itself fails, so allowed requests are
  not affected. Errors handled inside the ModSecurity agent are still
  reported as allowed requests. The docs say so.

### Manual verification

HAProxy started with a SPOE filter pointing to a closed port and a
`deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 }` rule:

| HAProxy | without `set-on-error` | with `set-on-error error` |
|---------|------------------------|---------------------------|
| 3.0     | 200 (passed)           | 504                       |
| 3.2     | 200 (passed)           | 504                       |
| 3.5     | 200 (passed)           | 504                       |

Same result on 3.2 with `var-prefix modsec` and the new `txn.modsec.error`
rule. `option set-on-error` exists with the same meaning in `doc/SPOE.txt`
of HAProxy 2.6, 3.0 and 3.2.

## Which issue(s) this PR fixes

Fixes N/A. Related: #954, #962, #963.

## Release note

* [x] User-visible change, described below

Add the `modsecurity-fail-closed` global config key. When `true`, requests to
paths with `waf-mode: deny` are denied with status 504 if HAProxy cannot get
a response from the ModSecurity or Coraza agent. The default `false` keeps
the current behavior: the request is allowed.

## Tests

* `TestModSecurity` in `pkg/converters/ingress/annotations/global_test.go`:
  rows for `modsecurity-fail-closed` unset, `"true"` and `"false"`.
* `TestModSecurity` in `pkg/haproxy/instance_test.go`: new cases for
  ModSecurity `deny` (504 rule and `set-on-error`), ModSecurity `detect`
  (`set-on-error` only, no rule) and Coraza `deny` (`set-on-error`, backend
  unchanged). Existing cases now also check that `set-on-error` is absent by
  default. The tests fail without the template and parsing changes.
* `go test ./pkg/...`: pass.
* `go vet ./pkg/...`: clean.
* `gofmt -l pkg`: only `pkg/acme/x/acme/integration_test.go`, which is already
  reported on `upstream/master` and not touched here.

Note: this conflicts textually with `fix/coraza-waf-per-path`, which edits
the same template block. The conflict is trivial to resolve. Once that fix is
merged, the new ModSecurity rule should use the shared path ACL variable.
