# References

Upstream source is the source of truth. A path written `~/src/<host>/<owner>/<repo>/…` in these docs points to a local clone: make it with `git clone https://<host>/<owner>/<repo> ~/src/<host>/<owner>/<repo>` (or a `git_clone` tool that clones to the same place), then `git -C ~/src/<host>/<owner>/<repo> checkout <version read>` from the table below. A citation written `v2.8.0:src/flt_spoe.c:803` is a file and line at that tag of the repository the note names; `zentinel-modsec v0.19.0:src/bytes.rs` names the project too; a bare path such as `internal/operators/rx.go:66` is in Coraza. When a research note and upstream code disagree, the code wins: fix the note.

## Research notes

Notes with file:line citations into upstream code, taken at the versions below. Read the matching note before working in its area.

- [`docs/research/summary.md`](docs/research/summary.md): the question, the short answer and where each part is argued. **Read first.**
- [`docs/research/crs-inventory.md`](docs/research/crs-inventory.md): what "compatible" means, the regression suite, and every directive, operator, transformation, variable, action and `ctl:` CRS uses, with counts. **Read before** adding to the CRS profile or revisiting D2.
- [`docs/research/regex.md`](docs/research/regex.md): CRS's RE2 policy, all 336 `@rx` patterns on `regex::bytes`, byte vs Unicode mode, `(?m)`, throughput against Go `regexp`. **Read before** touching `@rx`, the prefilter, or revisiting D8.
- [`docs/research/prior-art.md`](docs/research/prior-art.md): Coraza's design, zentinel-modsec, parapet, their scores, line counts, shortcuts and stalls; the reasons not to fork. **Read before** revisiting D1 or borrowing their code.
- [`docs/research/libinjection.md`](docs/research/libinjection.md): Rust ports, our differential test against C v4.0.3 on 2.3M inputs, speed. **Read before** touching `@detectSQLi`/`@detectXSS` or revisiting D11.
- [`docs/research/haproxy-spoe.md`](docs/research/haproxy-spoe.md): HAProxy integration options, SPOE on HAProxy 3.1+, the body limit, the agent. **Read before** working on the agent or revisiting D14–D18.
- [`docs/research/haproxy-2.8-n42.md`](docs/research/haproxy-2.8-n42.md): n42-gateway's Coraza SPOE hook, running it with an external HAProxy 3.2, and why 2.8/3.0 were dropped. **Read before** working on the agent's handshake, the configs, or revisiting D16, D19, D20.
- [`docs/research/experiments/`](docs/research/experiments/README.md): the programs behind the measurements, and how to rerun them.

## Upstream

| Repo | Version read | Use for |
|---|---|---|
| `coreruleset/coreruleset` | `5623d6e4c` (4.32.0-dev, after v4.31.0) | the rules, `crs-setup.conf.example`, the regression suite (`tests/regression/tests`) |
| `coreruleset/documentation` | `8f688ca` | contribution rules (RE2 policy), exclusion mechanisms, paranoia levels, plugins |
| `coreruleset/crslang` | v0.2.0+17 (`05a7523`) | CRS's planned YAML rule language; not used yet |
| `coreruleset/website` | `8a2e3d3` | project context only |
| `corazawaf/coraza` | v3.8.1+50 (`4e7f9751`) | reference semantics: transformations, body processors, operators, `coraza.conf-recommended`; the differential oracle (D22) |
| `corazawaf/coraza.io` | `d2ffe17` | Coraza's documentation |
| `corazawaf/coraza-spoa` | v0.9.1+15 (`381ab07`) | the SPOE wire contract (D15), its go-ftw skip list (`ftw/ftw.yml`), config keys (`example/coraza-spoa.yaml`, D30), SIGHUP reload (`main.go:180-198`, D31), metric names (`internal/metrics.go`, D32), the D33 baseline |
| `haproxy/haproxy` | v3.2.0, v3.5.0 | SPOE and SPOP on 3.1+ (`src/flt_spoe.c`, `src/mux_spop.c`, `doc/SPOE.txt`, `doc/configuration.txt`) |
| `git.haproxy.org/git/haproxy-2.8` | v2.8.0, v2.8.32 | SPOE on 2.8, evidence for D16 only (`src/flt_spoe.c`, `include/haproxy/channel-t.h`) |
| `n42-gateway/n42-gateway` | v0.16.4 (production), v0.17.0 | the Coraza SPOE templates (`rootfs/etc/templates/modsecurity/`), WAF annotations, HAProxy version per release, external HAProxy mode (D19) |
| `zentinelproxy/zentinel-modsec` | v0.19.0 | prior art: in-process FTW runner, regex requirements, TX snapshot |
| `barbacane-dev/parapet` | v0.1.2 | prior art: Coraza differential test, `barbacane-libinjection` |
| `libinjection/libinjection` | v4.0.3 (`40946c5`) | the C reference for the libinjection differential (D11, D22) |
| crate `barbacane-libinjection` | 0.1.4 | the libinjection port we use (D11) |
| crate `spop` | 0.14.0 | SPOP framing for the agent (D17) |
| crate `regex` / `regex-syntax` | 1.13.2 / 0.8.12 | byte-mode matching and the prefilter's literal extraction (D8, D10) |
