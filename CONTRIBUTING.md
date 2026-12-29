# Contributing

## Reporting a bug or asking for a feature

Open a [GitHub issue](https://github.com/foulsystem/foulwaf/issues), which keeps every report and its answer public. For a bug, include the version or commit, the configuration, and the request or rule file that triggers it.

A vulnerability is reported privately instead, as [`SECURITY.md`](SECURITY.md) says, which also says what counts as one.

## Contributing a change

Changes reach `main` through pull requests only (D72, D76). Before you open one:

- Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and the decisions the change touches, through their index, [`docs/decisions/README.md`](docs/decisions/README.md). A change that makes or changes a choice records it there, in the same pull request.
- Follow the rules of [`AGENTS.md`](AGENTS.md): they bind every contributor, agent or human. Among them: SecLang features and engine dependencies come only through a decision; the engine has no I/O, threads, `unsafe` or panics; the Rust conventions are D39's.
- Add tests with every change of behaviour: a test that fails without the change and passes with it, against an existing oracle where there is one (D28). CI requires 90% line coverage and fails a pull request that lowers it by more than one point.
- Run `just check`, which runs everything CI's `check` job runs.
- Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope)!: description`); CI checks them.

## Profiling

The benchmarks count instructions (`just gungraun`, D112; in CI on `main`, and on a branch with `gh workflow run gungraun.yml --ref <branch>`, D209); to see where the time goes, record a CPU profile (D195):

- `just profile` builds the `profiling` profile, the release's code with symbols, line tables and frame pointers, and records `just conformance`'s workload, CRS compiled and its regression tests evaluated, about a second. It uses [samply](https://github.com/mstange/samply) where installed (macOS: run `samply setup` once), else `perf` (Linux). `samply load target/profile/conformance.json.gz` opens the profile in the Firefox Profiler; `perf report -i target/profile/conformance.perf.data` reads perf's.
- For a load against a running agent, build it the same way, `RUSTFLAGS="-C force-frame-pointers=yes" cargo build --profile profiling -p foulwaf-spoa`, and run `samply record target/profiling/foulwaf-spoa --config <file>` or `perf record --call-graph fp` while sending the requests.
- A release binary is stripped; its debug info is `foulwaf-spoa.debug` beside it in `just musl`'s output, with the same GNU build ID (`readelf -n`). Placed at `/usr/lib/debug/.build-id/<first two hex digits>/<the rest>.debug`, or served by a debuginfod server, it gives gdb, perf and eBPF profilers the symbols and lines of a production profile.

By contributing, you agree that your contribution is licensed under [MPL-2.0](LICENSE), the project's license. A new source file starts with its notice, which `just licence-headers` checks (D262).
