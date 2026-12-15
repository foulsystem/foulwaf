# foulwaf

A small, fast web application firewall in Rust that runs the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) v4 behind a proxy: first HAProxy 3.2+, as an SPOE agent; other proxies later, on the same engine.

- **Small:** it implements only the slice of SecLang that CRS uses, and refuses to load anything else.
- **Fast:** byte-mode regexes on the Rust `regex` crate, a flat compiled program, a per-request transformation cache.
- **Compatible:** the CRS regression suite gates every change.
- **Drop-in:** it speaks the wire contract of [coraza-spoa](https://github.com/corazawaf/coraza-spoa), so an existing Coraza SPOE configuration works unchanged.

**Status:** design only, no code yet. The research and decisions are in `docs/`.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md): scope, vocabulary, components, flows, layout.
- [`docs/research/summary.md`](docs/research/summary.md): is it feasible, and what is hard.
- [`docs/decisions/`](docs/decisions/README.md): every design choice and its reason.
- [`docs/TODECIDE.md`](docs/TODECIDE.md): open questions.
- [`docs/roadmap.md`](docs/roadmap.md): effort, estimates and risks.
- [`REFERENCES.md`](REFERENCES.md): research notes and upstream sources.
- [`SECURITY.md`](SECURITY.md): reporting a vulnerability.

## License

[Apache-2.0](LICENSE).
