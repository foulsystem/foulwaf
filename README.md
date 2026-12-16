# foulwaf

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/foulsystem/foulwaf/badge)](https://scorecard.dev/viewer/?uri=github.com/foulsystem/foulwaf)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18263/badge)](https://www.bestpractices.dev/projects/18263)

A small, fast web application firewall in Rust that runs the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) v4 behind a proxy: first HAProxy 3.2+, as an SPOE agent; other proxies later, on the same engine.

- **Small:** it implements only the slice of SecLang that CRS uses, and rejects anything else at load (D2), apart from the documented no-ops (D4, D5, D13, D46).
- **Fast:** byte-mode regexes on the Rust `regex` crate, a flat compiled program, a per-request transformation cache.
- **Compatible:** the CRS regression suite gates every change.
- **Drop-in:** it speaks the wire contract of [coraza-spoa](https://github.com/corazawaf/coraza-spoa), so an existing Coraza SPOE configuration works with the HAProxy-side settings of D18, on HAProxy 3.2+.
- **CrowdSec:** optionally, the same agent enforces the CrowdSec ban list (D41).
- **Linux only:** static musl binaries for x86_64 and aarch64 (D49).

**Status:** not usable behind a proxy yet. The engine runs CRS in process and passes most of the CRS regression suite; `conformance/baseline.json` holds the exact count, which CI never lets fall. The runtime (configuration, reload, evaluation pool, audit log) exists; the SPOA agent and the CrowdSec ban list are stubs. [`docs/roadmap.md`](docs/roadmap.md) has the milestones.

## Development

```sh
git clone --recurse-submodules https://github.com/foulsystem/foulwaf
just check   # everything CI's required job runs
```

An existing clone gets the CRS submodule with `git submodule update --init`.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md): scope, vocabulary, components, flows.
- [`docs/research/summary.md`](docs/research/summary.md): is it feasible, and what is hard.
- [`docs/decisions/`](docs/decisions/README.md): every design choice and its reason; D26 says where every other document lives.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): reporting a bug, contributing a change.
- [`SECURITY.md`](SECURITY.md): reporting a vulnerability.

## License

[Apache-2.0](LICENSE).
