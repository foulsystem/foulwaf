# fix: don't configure master-worker keyword without options

Branch: `fix/master-worker-haproxy-3.5` (base `upstream/master` c2cd6303)

## What this PR does / why we need it

In master-worker mode (embedded with `--master-worker`, or external with
`--master-socket`), the global section always has:

```
global
    master-worker
```

or `master-worker no-exit-on-failure` when `master-exit-on-failure` is
`false`. HAProxy 3.3 deprecated the keyword without options (631233e9e) and
HAProxy 3.5.0 removed it (5a6ce0481). An external HAProxy 3.5 refuses the
configuration:

```
[ALERT] config : parsing [/etc/haproxy/haproxy.cfg:2] : support for 'master-worker' was removed in version 3.5. Use -W or -Ws in the startup script instead.
```

The keyword is redundant on every supported start path:

* Embedded: `pkg/haproxy/instance.go` starts `haproxy -W -S <socket> -f <dir>`.
* External with the Helm chart: `n42-gateway/charts`, `_podtemplate.yaml`
  starts the haproxy container with `-W -S /var/run/haproxy/master.sock,mode,600 -f /etc/haproxy`.
* External with the official HAProxy image: its `docker-entrypoint.sh` adds
  `-W -db` when the command starts with `haproxy`.
* External started without `-W`: HAProxy cannot even load the configuration
  written by `--init`, because `-S` needs master-worker mode
  ("a master CLI socket was defined, but master-worker mode (-W) is not
  enabled"). So such a deployment does not work today either.

The fix stops writing `master-worker` alone, and writes
`master-worker no-exit-on-failure` only when `master-exit-on-failure` is
`false`:

Before (`master-exit-on-failure: "true"`, the default):

```
global
    master-worker
    user external
```

After:

```
global
    user external
```

With `master-exit-on-failure: "false"`, the output does not change:
`master-worker no-exit-on-failure`. HAProxy 3.5 still accepts this, but only
when started with `-W`/`-Ws`.

The command-line docs (`--master-socket`) and the external HAProxy example
now list `-W` as mandatory, next to `-S` and `-f`.

### Compatibility

`-W` exists since HAProxy 1.8 and `-Ws` since 1.9. The oldest external
HAProxy supported by v0.17 is 2.6. Checked by starting HAProxy with
`--entrypoint haproxy` (so the image does not add flags):

| HAProxy | `-W` | config                              | result                         |
|---------|------|-------------------------------------|--------------------------------|
| 2.6     | yes  | no `master-worker`                  | starts, master socket created  |
| 2.6     | yes  | `master-worker no-exit-on-failure`  | starts, master socket created  |
| 2.6     | no   | `--init` config                     | exits, `-S` needs `-W`         |
| 3.0     | no   | `--init` config                     | exits, `-S` needs `-W`         |
| 3.5     | yes  | `master-worker`                     | refused (error above)          |
| 3.5     | yes  | `master-worker no-exit-on-failure`  | starts, master socket created  |
| 3.5     | yes  | no `master-worker`                  | starts, master socket created  |
| 3.5     | no   | `master-worker no-exit-on-failure`  | refused, needs `-W`/`-Ws`      |

One edge case changes: an external HAProxy started without `-W` that never
loads the `--init` configuration (for example a volume that keeps a config
already written by the controller). It got master-worker mode from the
keyword before, and will not after this change. This setup is not documented,
and HAProxy 3.5 refuses it anyway.

The embedded HAProxy (3.0) is not affected, since it is always started with
`-W`.

## Which issue(s) this PR fixes

Fixes N/A. No existing issue or PR found (searches for `master-worker`).
Related history: #880, #1134.

## Release note

* [x] User-visible change, described below

Support external HAProxy 3.5: the controller no longer writes the
`master-worker` keyword alone, which HAProxy 3.5 removed. An external HAProxy
must be started with `-W` or `-Ws`. The Helm chart and the official HAProxy
image already do this.

## Tests

* `TestInstanceEmptyExternal` in `pkg/haproxy/instance_test.go` is now a table
  test with `t.Run`: with `master-exit-on-failure` `true`, no `master-worker`
  line; with `false`, `master-worker no-exit-on-failure`. The `true` case fails
  without the template change. The embedded daemon output (`daemon`) is
  covered by the shared `<<global>>` fixture.
* `go test ./pkg/...`: pass.
* `go vet ./pkg/...`: clean.
* `gofmt -l pkg`: only `pkg/acme/x/acme/integration_test.go`, which is already
  reported on `upstream/master` and not touched here.
