# fix: apply waf path condition to all coraza rules

Branch: `fix/coraza-waf-per-path` (base `upstream/master` c2cd6303)

## What this PR does / why we need it

With `modsecurity-use-coraza: "true"`, every path with `waf-mode: deny` gets
eight `http-request`/`http-response` rules: redirect, deny 403, silent-drop
and deny 504. The path condition `{ var(txn.pathID) -m str ... }` was written
once after the whole block, so only the last rule got it. In a backend where
one path is `deny` and another is `detect`, requests to the `detect` path were
still redirected, denied (403) or dropped when Coraza returned an action.

Reproduction: one backend, `/sub` with `waf-mode: deny`, `/` with
`waf-mode: detect`, Coraza enabled.

Before:

```
backend d1_app_8080
    mode http
    # path02 = d1.local/
    # path01 = d1.local/sub
    http-request set-var(txn.pathID) var(req.base),lower,map_beg(/etc/haproxy/maps/_back_d1_app_8080_front_http_req__begin.map)
    filter spoe engine modsecurity config /etc/haproxy/spoe-modsecurity.conf
    http-request redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect }
    http-response redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect }
    http-request deny deny_status 403 hdr waf-block "request"  if { var(txn.coraza.action) -m str deny }
    http-response deny deny_status 403 hdr waf-block "response" if { var(txn.coraza.action) -m str deny }
    http-request silent-drop if { var(txn.coraza.action) -m str drop }
    http-response silent-drop if { var(txn.coraza.action) -m str drop }
    http-request deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 }
    http-response deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
```

After:

```
    http-request redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect } { var(txn.pathID) -m str path01 }
    http-response redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect } { var(txn.pathID) -m str path01 }
    http-request deny deny_status 403 hdr waf-block "request"  if { var(txn.coraza.action) -m str deny } { var(txn.pathID) -m str path01 }
    http-response deny deny_status 403 hdr waf-block "response" if { var(txn.coraza.action) -m str deny } { var(txn.pathID) -m str path01 }
    http-request silent-drop if { var(txn.coraza.action) -m str drop } { var(txn.pathID) -m str path01 }
    http-response silent-drop if { var(txn.coraza.action) -m str drop } { var(txn.pathID) -m str path01 }
    http-request deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
    http-response deny deny_status 504 if { var(txn.coraza.error) -m int gt 0 } { var(txn.pathID) -m str path01 }
```

The fix builds the path ACL once per path ID list, in the same way as the
`authExternal` call in the same template, and appends it to every rule. ACLs
on one line are ANDed, so each rule now applies to the `deny` paths only.

The ModSecurity (non Coraza) output does not change: it is one rule, which
already had the condition. Backends where all paths share the same WAF
config do not change either, since no path ACL is needed there.

## Which issue(s) this PR fixes

Fixes N/A. No existing issue or PR found (`gh issue list` / `gh pr list`
searches for `coraza`, `waf`, `modsecurity`). Related history: #964 (Coraza
support), #1094 (use the action variable).

## Release note

* [x] User-visible change, described below

Fix Coraza WAF rules being applied to paths configured with `waf-mode: detect`
when another path of the same backend uses `waf-mode: deny`.

## Tests

* `TestModSecurity` in `pkg/haproxy/instance_test.go`: new `rootWafmode` field
  to configure a second path; two new cases with `/sub` in `deny` and `/` in
  `detect`, one for ModSecurity (output unchanged) and one for Coraza (all
  eight rules carry the path ACL). The Coraza case fails without the template
  change.
* `go test ./pkg/...`: pass.
* `go vet ./pkg/...`: clean.
* `gofmt -l pkg`: only `pkg/acme/x/acme/integration_test.go`, which is already
  reported on `upstream/master` and not touched here.

Note: this conflicts textually with `feat/modsecurity-fail-closed`, which
edits the same template block. The conflict is trivial to resolve.
