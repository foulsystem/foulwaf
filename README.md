# foulwaf

[![CI](https://github.com/foulsystem/foulwaf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/foulsystem/foulwaf/actions/workflows/ci.yml?query=branch%3Amain)
[![Fuzz](https://github.com/foulsystem/foulwaf/actions/workflows/fuzz.yml/badge.svg)](https://github.com/foulsystem/foulwaf/actions/workflows/fuzz.yml)
[![Mutants caught](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffoulsystem%2Ffoulwaf%2Fbadges%2Fmutants.json)](https://github.com/foulsystem/foulwaf/actions/workflows/mutants-nightly.yml)
[![CRS tests passed](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffoulsystem%2Ffoulwaf%2Fmain%2Fconformance%2Fbaseline.json&query=%24.passed&label=CRS%20tests%20passed&color=informational)](conformance/baseline.json)
[![MSRV](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffoulsystem%2Ffoulwaf%2Fmain%2FCargo.toml&query=%24.workspace.package%5B%27rust-version%27%5D&label=MSRV&color=informational)](Cargo.toml)
[![License](https://img.shields.io/github/license/foulsystem/foulwaf)](LICENSE)
![Platforms: Linux x86_64 | aarch64 (musl)](https://img.shields.io/badge/platforms-Linux%20x86__64%20%7C%20aarch64%20(musl)-informational)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/foulsystem/foulwaf/badge)](https://scorecard.dev/viewer/?uri=github.com/foulsystem/foulwaf)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18263/badge)](https://www.bestpractices.dev/projects/18263)

A small, fast web application firewall in Rust that runs the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) v4 behind a proxy: first HAProxy 3.2+, as an SPOE agent; other proxies later, on the same engine.

- **Small:** it implements only the slice of SecLang that CRS uses, and rejects anything else at load (D2), apart from the documented no-ops (D4, D5, D13, D46).
- **Fast:** byte-mode regexes on the Rust `regex` crate, a flat compiled program, a per-request transformation cache.
- **Compatible:** the CRS regression suite gates every change.
- **Drop-in:** it speaks the wire contract of [coraza-spoa](https://github.com/corazawaf/coraza-spoa), so an existing Coraza SPOE configuration works with the HAProxy-side settings of D18 and the body guard of D224, on HAProxy 3.2+.
- **Access control:** allow and deny clients by address list, country or AS number, and choose the rules of a request by route (D234, D239, D242).
- **CrowdSec:** the bans of a CrowdSec LAPI can fill an address list, which `deny` then blocks (D41, D256), and CrowdSec can ban who attacks repeatedly from the audit log: [`crowdsec/`](crowdsec/README.md) installs its parser and scenario (D258).
- **Linux only:** static musl binaries for x86_64 and aarch64 (D49).

**Status:** pre-1.0. The engine runs CRS in process and passes most of the CRS regression suite; `conformance/baseline.json` holds the exact count, which CI never lets fall. The runtime and the SPOE agent (`apps/spoa`) are built and tagged; the first rollout is in detect mode (D139). The planned parts are listed in [`ARCHITECTURE.md`](ARCHITECTURE.md). [`docs/roadmap.md`](docs/roadmap.md) has the milestones.

## Development

```sh
git clone --recurse-submodules https://github.com/foulsystem/foulwaf
just check   # everything CI's check job runs
```

An existing clone gets the CRS submodule with `git submodule update --init`.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md): scope, vocabulary, components, flows.
- [`docs/research/summary.md`](docs/research/summary.md): is it feasible, and what is hard.
- [`docs/decisions/`](docs/decisions/README.md): every design choice and its reason; D26 says where every other document lives.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): reporting a bug, contributing a change.
- [`SECURITY.md`](SECURITY.md): reporting a vulnerability.

## License

[MPL-2.0](LICENSE). The parts ported from other projects stay under their own licences, which [`NOTICE`](NOTICE) names.
