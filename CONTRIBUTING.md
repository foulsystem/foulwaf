# Contributing

## Reporting a bug or asking for a feature

Open a [GitHub issue](https://github.com/foulsystem/foulwaf/issues), which keeps every report and its answer public. For a bug, include the version or commit, the configuration, and the request or rule file that triggers it.

A vulnerability is reported privately instead, as [`SECURITY.md`](SECURITY.md) says, which also says what counts as one.

## Contributing a change

Changes reach `main` through pull requests only (D72, D76). Before you open one:

- Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and the decisions the change touches, through their index, [`docs/decisions/README.md`](docs/decisions/README.md). A change that makes or changes a choice records it there, in the same pull request.
- Follow the rules of [`AGENTS.md`](AGENTS.md): they bind every contributor, agent or human. Among them: SecLang features and engine dependencies come only through a decision; the engine has no I/O, threads, `unsafe` or panics; the Rust conventions are D39's.
- Add tests with every change of behaviour: a test that fails without the change and passes with it, against an existing oracle where there is one (D28). CI requires 90% line coverage and fails a pull request that lowers it by more than one point.
- Run `just check`, which runs everything CI's required job runs.
- Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope)!: description`); CI checks them.

By contributing, you agree that your contribution is licensed under [Apache-2.0](LICENSE), the project's license.
