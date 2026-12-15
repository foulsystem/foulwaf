# Decisions: repository, build and CI

Index: `docs/decisions/README.md`. Repository conventions, ported from spnngl/speculaire, and how the work is done.

## D24: Rust, Apache-2.0, ported code credited

- **Decision:** Rust edition 2024, a pinned stable toolchain in `rust-toolchain.toml`, Apache-2.0. Code ported from another project (Coraza's transformations and body processors first) starts with a comment naming the upstream file and tag; the first port from a project adds its copyright to `NOTICE`.
- **Because:** CRS, Coraza and ModSecurity are Apache-2.0; `barbacane-libinjection` is BSD-3, used as a dependency.
- **Revisit when:** a dependency's licence conflicts.

## D25: Workspace layout

- **Decision:** libraries in `crates/<name>` as package `foulwaf-<name>`; binaries in `apps/<name>`, one per integration, holding its wire contract and its `main` and nothing else (D29). Planned:

  | Path | Package | Role |
  |---|---|---|
  | `crates/engine` | `foulwaf-engine` | SecLang subset parser, compiler, evaluator (D2–D13) |
  | `crates/runtime` | `foulwaf-runtime` | config, rule loading and reload, evaluation pool, audit-log writer, verdict summary, metrics and logs (D29–D32) |
  | `apps/spoa` | `foulwaf-spoa` | the SPOE agent (D14–D18) |
  | `conformance/` | — | in-process CRS regression runner and skip list (D21) |
  | `oracle/` | — | Go module running Coraza for differential tests, never shipped (D22) |
  | `fuzz/` | `foulwaf-fuzz` | its own workspace, one target per parser (D22) |
  | `e2e/` | — | go-ftw through HAProxy 3.2 and the newest release (D23) |
  | `bench/` | — | latency, throughput, memory and size against coraza-spoa (D33) |

- **Because:** the same split as speculaire's D62; it keeps the engine free of I/O (D12).
- **Revisit when:** an integration needs code that fits neither its app nor `foulwaf-runtime`.

## D26: Documentation conventions

- **Decision:** as in speculaire:
  - `ARCHITECTURE.md`: scope, vocabulary, components, flows, layout;
  - `docs/decisions/`: numbered decisions by topic, with this index; a changed decision changes in the same change as the code;
  - `docs/TODECIDE.md`: open questions with proposed defaults;
  - `docs/research/`: notes with file:line citations at named versions; `REFERENCES.md` lists them and the upstream clones;
  - `docs/roadmap.md`: milestones, estimates and risks;
  - `plan/` is local and git-ignored;
  - each `AGENTS.md` has a `CLAUDE.md` symlink.
- **Because:** one source of truth per fact, readable by humans and coding agents.
- **Revisit when:** the decisions outgrow one file per topic.

## D27: CI grows with the code

- **Decision:** the docs-only repository runs the shared workflows of `spnngl/.github` at `@main`: Conventional Commits (`commit.yml`), actionlint and zizmor (`lint.yml`), betterleaks (`betterleaks.yml`), Renovate config validation (`renovate.yml`), with speculaire's hardening rules (`.github/AGENTS.md`). The first crate brings the Cargo tooling and workflows from speculaire, adapted: `justfile` with `just check`, `ci.yml` with a single `required` job, `rustfmt.toml`, `clippy.toml`, `[workspace.lints]`, `deny.toml`, `taplo.toml`, `_typos.toml`, `.config/nextest.toml`, `advisories.yml`, cargo-vet; `fuzz.yml` comes with the first fuzz target, `mutants.yml` and `deep.yml` (cargo-careful) after that, and a musl release workflow with the first release.
- **Because:** those workflows fail without a workspace, `Cargo.lock`, `fuzz/` or `supply-chain/`.
- **Cost:** until `ci.yml` exists, no check is required, so Renovate's automerge only waits for the shared checks.
- **Revisit when:** the first crate lands.

## D28: Working with coding agents

- **Decision:** agents write code only against an existing oracle (D21, D22), in small reviewed increments, each tied to tests that now pass. A human reads every decoder and parser. The scope list of D2 is the boundary: no feature lands "for completeness".
- **Because:** agents converge fast against a machine-checkable target and drift without one. Both prior-art engines were AI-assisted: parapet reached about 94% in days and stalled; zentinel needed about 11 months and 17k lines for 97.7%. Review, not typing, is the bottleneck (`docs/roadmap.md`).
- **Revisit when:** the long tail is done.
