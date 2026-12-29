# Decisions: repository, build and CI

Repository conventions, Rust conventions, and how the work is done.

## D24: Rust, Apache-2.0, ported code credited (amended by D246, D262)

- **Decision:** Rust edition 2024, a pinned stable toolchain in `rust-toolchain.toml`, Apache-2.0. Code ported from another project (Coraza's transformations and body processors first) starts with a comment naming the upstream file and tag; the first port from a project adds its copyright to `NOTICE`.
- **Because:** CRS, Coraza and ModSecurity are Apache-2.0; `barbacane-libinjection` is BSD-3, used as a dependency.
- **Revisit when:** a dependency's licence conflicts.

## D25: Workspace layout (amended by D80, D90, D258)

- **Decision:** libraries in `crates/<name>` as package `foulwaf-<name>`; binaries in `apps/<name>`, one per integration, holding its wire contract and its `main` and nothing else (D29). Planned:

  | Path | Package | Role |
  |---|---|---|
  | `crates/engine` | `foulwaf-engine` | compiler and evaluator of a ruleset (D2–D12, D35, D36, D43, D45, D46, D87) |
  | `crates/runtime` | `foulwaf-runtime` | config, rule loading and reload, evaluation pool, audit-log writer, verdict summary, metrics and logs (D13, D29–D32, D40) |
  | `crates/crowdsec` | `foulwaf-crowdsec` | CrowdSec ban list, behind the runtime's `crowdsec` feature (D41) |
  | `crates/oracle-client` | `foulwaf-oracle-client` | test support: the Rust client of `oracle/` for the parity tests; a dev-dependency only, never a dependency of the engine (D22) |
  | `apps/spoa` | `foulwaf-spoa` | the SPOE agent (D14–D18) |
  | `crates/format` | `foulwaf-format` | our formats: the ruleset, the test case, the record, the connection, and their JSON lines (D87–D89) |
  | `crates/seclang` | `foulwaf-seclang` | the SecLang frontend: parser, translation into a ruleset, normalised SecLang writer (D53, D87) |
  | `crates/ftw` | `foulwaf-ftw` | go-ftw YAML tests read as cases and written from them (D52, D88) |
  | `apps/cli` | `foulwaf-cli` | the `foulwaf` tool: `rules`, `cases`, `replay`, `check`; the one app that is not an integration (D80, D90) |
  | `crates/conformance` | `foulwaf-conformance` | in-process CRS regression runner and skip list (D21); moved from `conformance/` (D88) |
  | `oracle/` | — | Go module running Coraza, and C libinjection through cgo (D62), for differential tests, never shipped (D22) |
  | `fuzz/` | `foulwaf-fuzz` | its own workspace, one target per parser (D22) |
  | `e2e/` | — | go-ftw through HAProxy 3.2 and the newest release (D23) |
  | `bench/` | — | latency, throughput, memory and size against coraza-spoa (D33) |

- **Because:** it keeps the engine free of I/O (D10) and each integration thin (D29).
- **Revisit when:** an integration needs code that fits neither its app nor `foulwaf-runtime`.

## D26: Documentation conventions (amended by D76)

- **Decision:**
  - `ARCHITECTURE.md`: scope, vocabulary, components, flows (the layout is D25);
  - `docs/decisions/`: numbered decisions by topic, with an index (`docs/decisions/README.md`);
  - `docs/TODECIDE.md`: open questions with proposed defaults;
  - `docs/research/`: notes with file:line citations at named versions; `REFERENCES.md` lists them and the upstream clones;
  - `docs/research/experiments/`: the throwaway programs behind the measurements;
  - `docs/upstream/<project>/`: drafts of upstream pull requests, one file per branch;
  - `SECURITY.md`: the reporting policy and what counts as a vulnerability;
  - `CONTRIBUTING.md`: how to report a bug and contribute a change (D76);
  - `docs/roadmap.md`: milestones, estimates and risks;
  - `plan/` is local and git-ignored;
  - each `AGENTS.md` has a `CLAUDE.md` symlink.
- **Because:** one source of truth per fact, readable by humans and coding agents.
- **Revisit when:** the decisions outgrow one file per topic.

## D27: CI grows with the code (amended by D49, D72, D74, D75, D94, D138)

- **Decision:** CI is added in this order:
  1. now: the shared workflows of `spnngl/.github` at `@main` (commits, workflow lint, secrets, Renovate config), with the hardening rules of `.github/AGENTS.md`;
  2. with the first crate: the Cargo tooling and workflows of spnngl/speculaire, adapted, behind `just check` and a single required `ci.yml` job;
  3. with the first fuzz target: the fuzz workflow;
  4. after that: mutation testing and cargo-careful;
  5. with the first release: a musl release workflow.
- **Because:** those workflows fail without a workspace, `Cargo.lock`, `fuzz/` or `supply-chain/`.
- **Cost:** until `ci.yml` exists, no check is required, so Renovate's automerge only waits for the shared checks.
- **Revisit when:** the first crate lands.

## D28: Working with coding agents

- **Decision:** agents write code only against an existing oracle (D21, D22), in small reviewed increments, each tied to tests that now pass. A human reads every decoder and parser. The scope list of D2 is the boundary.
- **Because:** agents converge fast against a machine-checkable target and drift without one. Both prior-art engines were AI-assisted: parapet reached about 94% in days and stalled; zentinel needed about 11 months and 17k lines for 97.7%. Review, not typing, is the bottleneck (`docs/roadmap.md`).
- **Revisit when:** the long tail is done.

## D39: Rust conventions (amends D12; amended by D72, D104, D241)

- **Decision:** following the rs-coding skill (`spnngl/agent-skills:skills/rust/rs-coding`):
  - **Toolchain:** edition 2024 and the `rust-toolchain.toml` pin of D24; a virtual workspace root with `resolver = "3"`.
  - **MSRV:** `rust-version` in `[workspace.package]`, inherited by every crate, set to the minor version of the pinned stable (`1.100`, not `1.100.1`, D72) when the first crate lands. It is at least the highest MSRV of the dependencies (today 1.89, for `serde-saphyr` 3.2.0; `sha2` 0.11 needs 1.88). CI checks it with `cargo +<msrv> check`.
  - **Errors:** the engine and the runtime return `thiserror` enums, one per operation; a load error carries the file path and line. Only `apps/` use `anyhow`, with `.context()` at each boundary. An error is returned or logged, never both.
  - **Lints:** `[workspace.lints]` warns on `clippy::pedantic` and denies `unwrap_used`, `panic` and `allow_attributes_without_reason`. Parser, transformation and body-processor modules also deny `indexing_slicing` and `arithmetic_side_effects`. A lint is suppressed only with `#[expect(lint, reason = "...")]`.
  - **Release profile:** D47.
- **Because:** these code paths read attacker-controlled bytes, and D10 forbids panics on them: the lints turn a panic path into a compile error. Typed errors let the runtime report a bad rule file with its location; `anyhow` belongs where an error is only shown.
- **Cost:** pedantic lints and checked indexing make parser code longer. The MSRV follows the newest dependency rather than the users' toolchains.
- **Revisit when:** a dependency raises its MSRV past the pin, or a lint costs more than it catches.

## D47: Release profile and allocator (amended by D195, D202)

- **Decision:**
  - `[profile.release]`: `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "unwind"`.
  - The binaries for D49's targets use plain mimalloc, without the crate's `secure` feature, as `#[global_allocator]` in each app's `main.rs`, through a `[target.'cfg(target_env = "musl")'.dependencies]` entry. Tool builds (Miri, fuzz, mutants), which run on the host's toolchain target, keep the system allocator. The release build sets `SOURCE_DATE_EPOCH=0`.
  - On Linux, first thing in `main`, each app sets `PR_SET_THP_DISABLE` unless `MIMALLOC_ALLOW_THP` is in its environment.
  - All of it as spnngl/speculaire does (speculaire's D46, D203 and D217; `speculaire 397c06bd:Cargo.toml:229-232`).
- **Because:**
  - fat LTO and one codegen unit give the smallest, fastest binary, for D33's size and speed targets. `panic = "unwind"` is required by D40's `catch_unwind`.
  - musl's own allocator is slow: dedens measured mimalloc at 0.89 of the fastest allocator, against 0.68 for musl's mallocng (speculaire's D46). The secure feature multiplied speculaire's anonymous memory by 3 to 4 at the same speed, against D33's memory target.
  - mimalloc embeds `__DATE__` and `__TIME__`, so a reproducible build needs `SOURCE_DATE_EPOCH`. mimalloc v3 asks for transparent huge pages on its arenas, and speculaire measured the extra resident memory.
- **Cost:**
  - slower release builds;
  - about 16k lines of C built by `cc` in the apps (the engine stays free of it, D10, D12), and `nix` for the `prctl` call;
  - plain mimalloc has no guard pages or free-list encoding, so a heap bug in a dependency's `unsafe` or in mimalloc's C is easier to exploit; fuzzing (D22) and cargo-vet are the mitigation.
- **Revisit when:** `bench/` (D33) shows mimalloc costing memory or time against the system allocator, or a memory-safety advisory hits mimalloc.

## D48: mold links the musl targets

- **Decision:** builds for D49's musl targets link with mold (Alpine's, in the container of `just musl`) through `.cargo/mold-cc`, speculaire's `.cargo/lld-cc` with `-fuse-ld=mold` and without its rust-lld branch, since the musl targets build only in that container. Until 2026-12-16 they linked with lld, as spnngl/speculaire does, while mold waited for a measurement on the workspace's first crates: 10% faster on a one-binary relink, without slowing a full test build.
- **Because:** the user asked for mold, but speculaire tried it on 2026-12-13 and kept lld (`speculaire 397c06bd:docs/research/checkers.md:41`): one test binary relinked in 0.7–0.8 s against 1.2–1.5 s, but 68 binaries at once in 33.5 s against 23.8 s. foulwaf has far fewer binaries, which favours mold, so it is measured here rather than assumed. The linker changes build time, not the release binary's speed (D47).
- **Measured (2026-12-16, `docs/research/linker.md`, aarch64 musl):** a test binary relinks 21–29% faster (about 45 ms); the full test build of 25 binaries does not change beyond its noise. `just musl` passes its release checks with mold on aarch64, and CI's `musl` jobs on both targets.
- **Revisit when:** a full test build gets slower with mold than lld would be, as on speculaire's 68 binaries (`experiments/linker/bench.sh` measures both), or an Alpine bump breaks mold's aarch64 static-pie.

## D49: Linux on x86_64 and aarch64 only (amends D23, D27, D33; amended by D138, D209)

- **Decision:** foulwaf targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, nothing else: no glibc build ships. Releases ship static binaries for both (D27, D47), CI builds and tests both targets on runners of each architecture, and `e2e/` and `bench/` (D23, D33) run on both. Code may use Linux-only APIs without a fallback (D47's `prctl`). Other operating systems and architectures are neither tested nor supported.
- **Because:** HAProxy and n42-gateway run on Linux, on amd64 and arm64 nodes (D14, D19). A static musl binary runs on any Linux distribution and in a `scratch` or distroless image. Each extra target is a CI leg and a release artifact to keep green for no user.
- **Revisit when:** an integration needs another target, such as a proxy-wasm build (D12).

## D72: CI stages 3 and 4 (amends D27, D39; amended by D75, D76, D94, D96, D105, D109, D144, D200, D209, D221)

- **Decision:** with twelve fuzz targets in the tree, stages 3 and 4 of D27 land together, each a `just` recipe and a workflow outside `required`, ported from spnngl/speculaire at 397c06bd:
  - `fuzz.yml`, every night: libFuzzer on each target of `fuzz/fuzz_targets/` in a job of its own, five minutes on every core, the corpus kept in the Actions cache and shrunk (`just fuzz`, `just fuzz-cmin`), the crashing inputs uploaded. `seclang` is also seeded with the CRS rules.
  - `mutants.yml`, on each pull request: cargo-mutants on the diff only (`just mutants-diff`), in up to four shards, each mutant first against its own package's tests, then the survivors against the workspace's, under D96's memory cap. Whole-tree runs stay local (`just mutants`).
  - `deep.yml`, on each pull request that changes Rust: cargo-careful under AddressSanitizer (`just careful`), in three shards (the engine's unit tests, its integration tests, the other packages) since the run took 17 minutes; the property tests at 4096 cases (D73); the runtime's pool and audit writer under Shuttle's random schedules (`just shuttle`, `--cfg shuttle`, through `crates/runtime/src/sync.rs`); Kani's proofs of the engine's byte-level decoders (`just kani`, `--cfg kani`, starting with `urlDecode` and `hex_nibble`); the conformance run and the runtime's CRS test under Valgrind's memcheck, and the conformance run under DHAT (`just valgrind`).
  - `rapx.yml`, weekly and on each pull request: RAPx's memory-safety and optimisation checks, into the job summary.
  - `oracle.yml`, every night: the differentials at full size, `just score-full` and `just libinjection-full` on the `data/` of libinjection v4.0.3 (`40946c5c`).
  - Toolchains: one pinned nightly for cargo-fuzz and cargo-careful (`nightly-2026-11-17`), RAPx's own (`nightly-2026-10-26`, RAPx `8d9d0a2f`), speculaire's pins; Kani brings its own. `shuttle` is a dev-dependency of `foulwaf-runtime` under `cfg(shuttle)`; no build ships it, so D12 does not apply.
  - Every job, the existing ones included, runs on `ubuntu-26.04`, or `ubuntu-26.04-arm` for aarch64.
  - `alert.yml` keeps one issue open per scheduled workflow (`fuzz`, `oracle`, `rapx`, `advisories`) whose last scheduled run failed or timed out, and closes it on the next pass: GitHub mails only whoever last edited a schedule.
  - Changes reach `main` through pull requests, merged by their author if need be: `deep.yml`, `mutants.yml`, `betterleaks.yml` and `commit.yml` run on pull requests only, so a direct push skips them. The ruleset's admin bypass stays for emergencies.
  - `rust-version` is the pinned stable's minor version: Kani's nightly reports `1.100.0`, which a `1.100.1` MSRV refuses. `rustup` resolves `1.100` to the newest patch release, so `just msrv` checks the same compiler.
  - Stage 5, the release workflow, waits for a real `apps/spoa`; `e2e.yml`, `e2e-nightly.yml` and `bench.yml` wait for M2 and M3.
- **Because:** the parsers of outside data (D22) and the runtime's threads (D40) are where a bug is a crash or a hang in production, and each of these tools finds a class the tests do not: libFuzzer the inputs nobody wrote, cargo-mutants the tests that assert nothing, careful and Valgrind undefined behaviour and leaks under the tests, Shuttle the interleavings a test run never hits, Kani every input of a bounded decoder. Diff-only mutants keep a pull request's run in minutes. None is required, because each is slow or depends on a nightly that can break on its own.
- **Cost:** about an hour of runner time per pull request that changes Rust, and two nightly toolchains to bump by hand.
- **Revisit when:** a tool's run on a pull request passes 30 minutes, a nightly pin stops building, or `apps/spoa` ships its first release (stage 5).


## D73: Property tests with proptest (amended by D207)

- **Decision:** proptest 1.12 (`default-features = false`, `std`) is a dev-dependency of `foulwaf-engine` and `foulwaf-runtime`, as in spnngl/speculaire's D290 at 397c06bd. Each crate keeps its property tests in modules named `properties`, beside the examples they generalise:
  - transformations (`transform/tests.rs`): a borrowed output is a prefix of the input; a chain is its steps one after another; the decoders Go runs in place never grow; `urlDecode`'s flag; the normalisations are idempotent; percent-encoded and base64-encoded bytes decode to themselves; the digests;
  - body processors (`state/body/tests.rs`): a body built from parts gives back those parts, in any chunking: urlencoded pairs (and `REQUEST_BODY`), multipart fields, files, part headers and `FILES_COMBINED_SIZE`, the flattened paths of any JSON document, the attribute values and text runs of any XML document;
  - the config (`config.rs`): any typed config written as YAML parses back to itself, ignored keys included; an interval is its count of its unit;
  - the pool (`pool.rs`): for any workers, queue, audit channel and mix of passing, logged, failing and panicking evaluations, every request gets one answer, its evaluation's or `QueueFull`, and the counters and audit lines account for each. Shuttle (D72) explores the interleavings of one shape; this explores the shapes.
  - `just check` runs them at proptest's 256 cases, `deep.yml` on each pull request at 4096 (`just properties 4096`), and `fuzz.yml`'s `properties` job every night at 65536 (`just properties`). A failure's seed goes into the test's `proptest-regressions/` file, committed.
  - No build ships proptest, so D12 does not apply.
- **Because:** the examples and the oracle's corpora hold for the inputs someone chose; a property holds for those a generator builds, at any length, and proptest shrinks a failure to a minimal case. Round trips (encode then parse) check the parsers against their own spec without the Go oracle, in `cargo test`.
- **Measured:** `just properties` takes 7 min 42 s on an Apple M-series laptop, 444 s of it the engine's.
- **Revisit when:** the nightly job passes 30 minutes, or a parser gains a generator the fuzz targets could share.

## D74: Line coverage gates pull requests (amends D27; amended by D75, D94)

- **Decision:**
  - `just cov` runs the workspace's tests under `cargo llvm-cov` (0.9.4), prints a summary, fails under 90 % of lines, and writes the report its arguments ask for. `rust-toolchain.toml` lists `llvm-tools`.
  - `ci.yml`'s `coverage` job writes `just cov --cobertura --output-path target/cobertura.xml` and uploads it with `actions/upload-code-coverage` (label `code-coverage/llvm-cov`) to GitHub Code Quality. It runs on pull requests, checked out at their head commit, and on pushes to `main`, which give the baseline. It is the only job with `code-quality: write`, and `required` needs it.
  - The `main` ruleset's `code_coverage` rule blocks a pull request under 90 % of lines or more than 1 point below `main`.
  - Code Quality is enabled on the repository (`gh api -X PATCH repos/foulsystem/foulwaf/code-quality/setup -f state=configured`); without it the upload answers `HTTP 403: Code quality is not enabled for this repository`, as it did on PR #3's first runs.
- **Because:**
  - Each guards what the other misses: the floor a slow slide, the rule a pull request that drops coverage in one go while staying above the floor.
  - The rule does not wait for an upload: unless `required` waits for `coverage`, a pull request could merge before its coverage is known.
  - The rule compares the pull request's head with `main`, so the report's lines must be the head's, not the merge commit's.
  - A job of its own keeps `code-quality: write` away from the tools `check` installs. spnngl/speculaire's D72 and D289 at 397c06bd do the same; its uploads get a 404 on a personal account's repository.
- **Measured (2026-12-16, macOS arm64, at `7835cb5`):** 95.56 % of lines and 94.14 % of regions. Below 90 % of lines: `crates/oracle-client/src/lib.rs` (71.6 %), `oracle.rs` (75.7 %), `crates/engine/src/seclang/ctl.rs` (85.7 %), `crates/engine/src/program.rs` (84.8 %), `crates/runtime/src/runtime.rs` (85.9 %), `crates/engine/src/eval/setvar.rs` (86.5 %).
- **Cost:** the job runs every test a second time, instrumented.
- **Revisit when:** the upload fails, or coverage comes within 2 points of 90 %.

## D75: cargo-nextest runs the tests; cargo-shear checks the dependencies (amends D27, D72, D74; amended by D266)

- **Decision:**
  - cargo-nextest (0.9.154) runs the workspace's tests: `just test`, so `just check`; `just cov`, through `cargo llvm-cov nextest`; `just properties`; cargo-mutants (`test_tool = "nextest"` in `.cargo/mutants.toml`). `.config/nextest.toml` fails a test still running after 5 minutes (20 under `just properties`'s profile), and one whose child holds its stdout or stderr 500 ms after it ends. Ported from spnngl/speculaire's D72 at 397c06bd.
  - `just shear`, in `just check`, runs cargo-shear (1.14.1) with `--deny-warnings` on the workspace and on `fuzz/`: a dependency declared and not used fails.
  - `cargo test` stays where nextest would add nothing or does not run: `just fuzz-smoke`, `just careful`, `just shuttle`, the musl container of `just musl` (no nextest in the image), the full-size differentials `just score-full` and `just libinjection-full`, and `oracle.yml`'s client tests.
- **Because:**
  - nextest runs each test in a process of its own and the tests of every binary in one pool, where `cargo test` runs the binaries one after another: the run takes less than half the time. A hung test fails with its name instead of running into the job's timeout.
  - The workspace has no doctest, which nextest does not run.
  - cargo-machete, the other unused-dependency check, reports `barbacane-libinjection` unused because the engine imports it as `libinjection`; cargo-shear matches the library name a package exports and reports nothing.
  - `docs/research/checkers.md` weighs the alternatives (loom, Miri, cargo-hack).
- **Measured (2026-12-16, macOS arm64, warm build):** `cargo test --workspace` 165 s, `cargo nextest run --workspace` 71 s, 692 tests passing under both; the instrumented run of `just cov` 177 s under `cargo llvm-cov`, 74 s under `cargo llvm-cov nextest`, at 95.56 % of lines both times. The slowest test, a multipart parity test, takes 37 s.
- **Cost:** two more tools to install in CI, pinned and bumped by Renovate.
- **Revisit when:** a doctest appears (`just test` then runs `cargo test --doc` too), or a test needs the shared process of `cargo test`.

## D76: OpenSSF Scorecard and Best Practices badges, `main` without bypass (amends D26, D72; amended by D93, D94)

- **Decision:**
  - `scorecard.yml` runs ossf/scorecard-action (v2.6.0) after each push to `main`, every Monday and when a branch protection rule changes, publishes the results to api.scorecard.dev and uploads them to code scanning. The README shows the published score.
  - The workflow follows the restrictions the Scorecard API sets on a publishing workflow, which its header lists; `actionlint.yaml` lets through the `cache-mode: none` it sets. `alert.yml` opens an issue when its scheduled run fails.
  - Its alerts are not part of the `main` ruleset's `code_scanning` rule: most are findings about the repository's settings and history, not about a pull request's change.
  - The project is [18263](https://www.bestpractices.dev/projects/18263) on the OpenSSF Best Practices site, aiming at its Passing level; the README shows its badge. `CONTRIBUTING.md` says how to contribute and report a bug, which Passing requires.
  - The `main` ruleset has no bypass, admins included, requires its status checks on a branch up to date with `main`, and blocks the branch's deletion. D72's admin bypass for emergencies is gone: an emergency fix is a pull request too.
  - Repository settings: private vulnerability reporting, which `SECURITY.md` names, on; secret scanning and push protection on; Dependabot alerts on, its update pull requests off (Renovate's job); rebase merges only, as the ruleset requires linear history; `.github/CODEOWNERS` names the maintainer. The `foulsystem` organisation requires two-factor authentication.
- **Because:**
  - Its checks overlap the ones CI already runs but read them from outside, as a user evaluating the project does: pinned actions, token permissions, SAST, fuzzing, dependency updates, security policy, branch protection.
  - The weekly run keeps the Maintained check current when nothing is pushed.
  - Passing asks for nothing CI does not already do, apart from the contribution guide. Silver and Gold wait: Gold's bus factor, contributors from two organisations and two-person review need a second maintainer, and its copyright and license header in every file is churn for one criterion.
  - Without a bypass, no push skips the workflows that run on pull requests only (D72); up to date, the required checks ran on what `main` becomes.
  - Push protection stops a secret before it reaches GitHub, where betterleaks finds it after; Dependabot alerts also cover the Go oracle and the workflows, which `cargo deny` does not read.
- **Cost:** a pull request behind `main` is rebased and its checks rerun before it merges.
- **Measured (2026-12-16, ossf/scorecard at `315fcf48` (v5.7.0+) run locally on `4eb9612`, before the ruleset change):** 7.1 of 10. At 10: Binary-Artifacts, CI-Tests, Dangerous-Workflow, Dependency-Update-Tool, Fuzzing, License, SAST, Security-Policy, Token-Permissions, Vulnerabilities. Below:
  - Pinned-Dependencies 9: the four `spnngl/.github` workflows called at `@main`, which D27 chose.
  - Branch-Protection 1, Code-Review 0, Contributors 3: one maintainer, so no required approval and no second organisation. Branch-Protection also counts the ruleset's missing `deletion` rule, its admin bypass (D72) and its status checks not required up to date.
  - Maintained 0: the repository is under 90 days old.
  - CII-Best-Practices 0: no OpenSSF Best Practices badge.
  - Packaging and Signed-Releases: not scored until the first release (D72's stage 5).
- **Revisit when:** the first release, for Packaging and Signed-Releases; a second maintainer, for the review checks and Silver.

## D90: The `foulwaf` tool and its subcommands (amends D25, D80, D83)

- **Decision:** `apps/cli` (package `foulwaf-cli`) builds one binary, `foulwaf`, for everything that is not an integration; it replaces `apps/replay` and `foulwaf-replay` (D80). Subcommands:
  - `foulwaf rules (--config <file> --application <name> | <file>…) [--to ruleset|seclang]`: loads an application's rules as the runtime does (embedded `@` includes, D30), or files (`.jsonl` read as a ruleset, anything else as SecLang), and writes them to stdout as ruleset JSON lines (the default) or normalised SecLang (D87).
  - `foulwaf cases <input>… [--to jsonl|ftw] [--out <dir>]`: reads cases in any format of D88 (JSON lines of cases or records, go-ftw YAML files or directories) and writes JSON lines to stdout (the default), or go-ftw files into `--out`.
  - `foulwaf replay --config <file> <input>… [--against <config>] [--update]`: D80's replay over any input of D88. `--update` rewrites the `expect` of cases and the `verdict` of records in JSON-lines files; go-ftw files are read-only, convert them first.
  - `foulwaf check --config <file>`: D83's check (`Runtime::check`), with its output and exit codes.

  Arguments are parsed by hand, as `conformance/`'s are; no CLI crate. Exit codes: 0 done, 1 a difference (replay) or a failed check, 2 an error. Each integration keeps its `--check` flag (D83), so an image holding only the agent can check its config.
- **Because:** the user asked for a subcommand to translate between rule formats. One tool keeps the integrations' binaries to their wire contract (D29), and rules, cases and replay share the loading code. A few subcommands with a few flags do not justify a dependency.
- **Cost:** a hand-written parser to keep, with its tests. The tool links the whole runtime, without the integrations' features.
- **Revisit when:** the subcommands outgrow a hand-written parser.

## D93: No CODEOWNERS (amends D76)

- **Decision:** the repository has no `.github/CODEOWNERS`; D76's file naming the maintainer is gone.
- **Because:** the `foulsystem` organisation has one member and the `main` ruleset requires neither an approval nor a code owner's review (D76), so the file enforced nothing. It only made GitHub request the maintainer's review on every pull request someone else opens, Renovate's included. An outside contributor's pull request still notifies the maintainer, who administers and watches the repository.
- **Revisit when:** a second maintainer, and with it a ruleset that requires a code owner's review.

## D94: CI on the reusable workflows of `foulsystem/.github` (amends D27, D72, D74, D76; amended by D138, D201, D209, D221, D255)

- **Decision:**
  - The shared workflows come from `foulsystem/.github` at `@main`, no longer from `spnngl/.github` (D27's stage 1). `commit-check.yml`, `lint-workflows.yml`, `betterleaks.yml` and `renovate-config.yml` call the reusable workflow of their name; the first, second and fourth were `commit.yml`, `lint.yml` and `renovate.yml`. `.github/zizmor.yml` lets `foulsystem/*` through at a branch ref.
  - `ci.yml` calls `rust-ci.yml` in place of its `check`, `coverage`, `msrv` and `musl` jobs (D27's stage 2), with the same recipes: `just toolchains`, then `just check` with the CRS submodule, Go from `oracle/go.mod`, the `fuzz/` workspace cached and `target/conformance-report.json` uploaded as `conformance-report`; `just cov --cobertura --output-path <file>`; `just msrv`; `just musl <target>` for both targets on a runner of each architecture (D49). The tool versions are one-line `tool@version` lists in the `tools` and `coverage-tools` inputs, which the shared Renovate preset bumps. The `required` job stays, the one status the `main` ruleset requires: it needs the call and fails unless it succeeded.
  - Amends D74: `rust-ci.yml`'s `coverage` job runs `just cov` at the pull request's head, and its upload job, the only one with `code-quality: write` and running none of this repository's code, uploads the report with the label `code-coverage/llvm-cov`. `required` waits for both through the call.
  - New scans, none required: `trivy-fs.yml`, Trivy on the lockfiles and the configuration on pull requests and pushes to `main`, failing on a High or Critical vulnerability with a fixed version; `dependency-review.yml`, the dependencies a pull request adds; `betterleaks-github.yml`, the secrets in pull requests, issues and comments, daily, under its own code scanning tool, `betterleaks-github`, which the ruleset's `code_scanning` rule does not require. Under `betterleaks`, the tool the rule requires, its analysis on `main` had a configuration no pull request has, so code scanning left `betterleaks.yml`'s check neutral and the rule blocked every pull request (#28, 2026-12-20); `security-insights.yml`, the root `security-insights.yml` (OpenSSF Security Insights 2.2.0) checked against its schema.
  - Amends D72: `alert.yml` also follows `betterleaks-github` and `lint-workflows`. The workflows that run on pull requests only are `deep.yml`, `mutants.yml`, `commit-check.yml`, `dependency-review.yml` and `security-insights.yml`; `betterleaks.yml` now runs on pushes to `main` too.
  - Renovate extends `github>foulsystem/.github:renovate.default.json5` and takes its automerge policy: patch, digest and pin updates from 1.0.0, and non-major updates of the workflows. The rule that automerged every minor update and every 0.x update, and the one that kept majors from automerging, which the preset never does, are gone. The weekly `crates` group and the `barbacane-libinjection` rule (D11) stay.
  - `step-security/harden-runner` (v2.24.1) is the first step of every job of this repository's workflows, with `egress-policy: block` and the job's endpoints in `allowed-endpoints`, `host:443` in alphabetical order; a job that makes no request lists none. `ci.yml` sets `allowed-endpoints` (Alpine's packages, cargo-vet's imports and crates.io's API), so `rust-ci.yml`'s recipe jobs block too, to its own lists and these. The lists come from what each job runs, its steps, actions and recipes, and from the URLs of its audited runs' logs (apt's HTTP mirror and `archive.ubuntu.com`, its fallback on runners with another regional mirror, the Valgrind image on ghcr.io, Kani's bundle and cargo-binstall from GitHub's releases): StepSecurity's insights of a run need a StepSecurity login. A job that fails on a blocked call gets the endpoint after a run shows it: a blocked host does not resolve, so the job's log has the DNS error and the host. Amends D76: harden-runner is one of the steps the Scorecard API allows in a publishing workflow, so `scorecard.yml` publishes as before.
  - Amends D69: its **Reload** bullet says a reload runs on the caller's thread and not on a thread of its own. The caller still waits for the reload, but the compile runs on the thread of `foulwaf-compile`.
  - Amends D83: `--check` loads without "starting a thread" no longer holds. It starts no worker, poller or audit writer, and the compile runs on the thread of `foulwaf-compile`, as at a start.
  - `lint-workflows.yml` also runs weekly on `main`: zizmor looks the pinned actions up in GitHub's advisories and poutine in its built-in data, so an advisory published after a workflow's last edit fails a run, and `alert.yml`, which follows it too, opens an issue.
- **Because:**
  - One repository maintains the Rust CI, the scans and the Renovate preset of every `foulsystem` repository, foulwaf's home; a fix or a hardening there (blocked egress, `install-action` without fallback) reaches this one without a copy.
  - A 0.x or minor update may change behaviour: a person reads it before it merges.
  - Audit mode only logged the egress; blocked, a compromised step or dependency cannot send the checkout, the token or a build elsewhere than the job's endpoints.
- **Cost:**
  - A change to `foulsystem/.github` changes this repository's required check without a pull request here. D76's Pinned-Dependencies finding grows from four to nine workflows called at `@main`.
  - Minor and 0.x updates wait for a person.
  - Every new endpoint of a job (a new tool, image or mirror) fails it until listed.
- **Revisit when:** a change in `foulsystem/.github` breaks `required` here (pin it to a commit).

## D95: Dependencies vetted by cargo-vet, exempted until audited (amends D11; amended by D209)

- **Decision:**
  - `supply-chain/` holds cargo-vet's state, and `just vet` (part of `just check`, so of `ci.yml`'s required job) fails on any dependency that meets none of its criteria: `safe-to-deploy` for what a binary ships, `safe-to-run` for what only builds or tests use.
  - The audits of `bytecode-alliance`, `embark-studios`, `google`, `isrg`, `mozilla` and `zcash` are imported. A dependency none of them covers is exempted at its version: `just vet-exempt` regenerates the exemptions and prunes the stale ones, in the change that adds or moves the dependency.
  - A publisher is trusted only through a decision, for named crates, `safe-to-deploy`, for one year (cargo-vet's default end). Trusted: Dan Gohman (sunfishcode) for `rustix` and `linux-raw-sys`, until 2027-12-19.
  - Amends D11: `barbacane-libinjection` is exempted at `0.1.4`, not audited.
- **Because:** a new or newly shipped dependency then fails CI until someone records why it is accepted, so it cannot enter unnoticed. Exemptions cost nothing to start with and list what is not audited. Bytecode Alliance, Mozilla and ISRG trust Dan Gohman's releases; an entry that expires is reconsidered rather than kept by inertia.
- **Cost:** most of the tree is exempted, not audited (`just vet` on 2026-12-19: 27 crates fully audited, 6 partially, 78 exempted), so the check records consent more than review.
- **Revisit when:** a trust entry reaches its end (renew it or exempt the crates); a dependency is to be audited by us, `barbacane-libinjection` first (D11).

## D96: The whole tree's mutants, a seventh each night (amends D72; amended by D200)

- **Decision:**
  - `mutants-nightly.yml`, at 00:30 UTC and on demand: cargo-mutants splits the tree's mutants in 56 shards (`--shard k/56`, contiguous slices), and the night of weekday d (Monday 0) runs shards 8d to 8d + 7, eight jobs, so the whole tree once a week. Amends D72, whose whole-tree runs were local only.
  - Each shard runs `just mutants-twice`: every mutant against its own package's tests, then the missed and timed-out ones against the workspace's. `--iterate` drops the caught mutants before `--shard` splits the rest, so the second pass counts every other mutant of the tree as caught and takes no filter. `mutants.yml`'s shards and `just mutants-diff` run the same two passes, as D72 described them.
  - A missed mutant or a timeout fails nothing; an error does, and `alert.yml` keeps an issue open.
  - Each shard runs in a cgroup capped at 12 GB without swap (`systemd-run --scope`, `OOMPolicy=continue`), below the runner's 16 GB: a mutant that allocates without end has its test killed, which catches it, instead of the runner or the whole shard.
  - The last job, the only one with `contents: write`, which checks out no code, commits each seventh's counts and lists (`mutants/seventh-<d>.json`, `-missed.txt`, `-timeout.txt`) to the orphan branch `badges`, and `mutants.json`, a shields endpoint: caught over caught, missed and timed out in the last result of every seventh, green from 90 %, yellow from 75 %, red below. README's `mutants caught` badge reads it.
- **Because:** the tree has 2993 mutants (2026-12-19) and a pull request's shards took 1.4 to 2.1 minutes a mutant against the workspace's tests: 70 to 105 runner-hours a full run, beyond a night of the organisation's 20 concurrent jobs and their 6-hour limit. A seventh is about 430 mutants, near two hours on eight jobs before the first pass's savings. The first full runs miss many mutants, so failing on them would only keep an issue open; the score shows the trend.
- **Measured:** the first run, by hand on 2026-12-20 at `1046f6c`, seventh 4: the first pass took 74 minutes for a shard's 54 mutants and missed 14 there, so it saves little on the engine, whose own tests are most of the workspace's. The second pass compared coloured names (`CARGO_TERM_COLOR=always`) and retested the whole tree until the 350-minute limit; in shard 38, `squash` mutated to return `(0, Vec::leak(vec![0]))` looped, leaking, until the runner shut down.
- **Cost:** a seventh is cut from the list of the night it runs, so a week's commits can move a mutant out of every seventh, or into two. The badge mixes up to seven commits. `badges` is outside the `main` ruleset.
- **Revisit when:** a seventh takes more than four hours (more shards a night); the score has settled (fail on a missed mutant in what a night tests).

## D104: Scanning loops that no mutant can stall (amends D39)

- **Decision:** a loop over bytes advances by a `NonZeroUsize` step (`crates/engine/src/step.rs`), by consuming a suffix of its slice (slice patterns, `split_first`, `strip_prefix`) or by an iterator, never by an index that a helper computes. Amends D39's conventions.
- **Because:** the first nightly runs (D96) timed out on 17 mutants, each a helper that returned a position or a length turned into a constant, so that the loop reading it never advanced; each one cost a shard 300 seconds, twice. A step that cannot be 0, or a slice that only shrinks, leaves a mutant nothing to stall: it changes the output, which the tests see.
- **Cost:** a port reads less like its Go source where Go steps an index by hand.
- **Revisit when:** cargo-mutants skips a timed-out mutant cheaply, or a loop cannot be written this way without an allocation (D7).

## D105: Valgrind from a pinned image (amends D72; amended by D112)

- **Decision:**
  - `deep.yml`'s `valgrind` job takes Valgrind from `ghcr.io/spnngl/images/valgrind`, its glibc flavor, pinned by tag and digest, which Renovate bumps. The job extracts the launcher, `vgdb` and `/usr/libexec/valgrind/` onto the runner, at those paths (the image's contract: `--prefix=/usr` is baked into the launcher), and installs Ubuntu's `libc6-dbg`, without which Valgrind exits at startup.
  - The gungraun benchmarks take Valgrind the same way.
- **Because:** the image is the latest upstream release, built from its tag and smoke-tested, the same version on every runner and every machine; Ubuntu's package is whatever the runner's release ships. The image is not run as the job's container: it is `scratch`, with no shell and no `ld.so`, and our test binaries link glibc dynamically. A static client would run there, but Valgrind's preloads load through `ld.so`, so memcheck and DHAT would see none of its heap.
- **Cost:** the flavor's `default.supp` is made for Debian trixie's glibc, and the runner's is newer: an error inside `ld.so` or libc would need a `--suppressions` file.
- **Revisit when:** such errors appear (run the job in a `debian:trixie-slim` container instead), or the tests run musl binaries (D49), which take the `-musl` flavor.

## D138: A `v` tag releases the musl binaries and a `scratch` image through the shared workflows (amends D27, D49, D94; amended by D195, D209, D244, D246)

- **Decision:** `.github/workflows/release.yml` is D27's stage 5, two calls to `foulsystem/.github` at `@main` (D94):
  - **Trigger:** a pushed `v<version>` tag. The organisation's rulesets (`foulsystem/meta` `rulesets.tf`) let only the maintainer create one and nobody move or delete it. A pull request that changes the workflow, the Containerfile, the justfile or the Cargo files runs both calls without publishing. The first release is `v0.1.0`, the `version` of `[workspace.package]`.
  - **Binaries:** `release-rust.yml` runs `just musl-build <target>` on a runner of each architecture (D49), with no cross-compiler and no emulator, and publishes the GitHub release: one archive per target with the binary, LICENSE, NOTICE and README, each with an SPDX SBOM read from the binary's `cargo auditable` list, a cosign keyless signature and SLSA build provenance, and `SHA256SUMS`. `just musl` builds with `cargo auditable` and fails unless the binary carries the list.
  - **Image:** `build-image.yml` builds `ghcr.io/foulsystem/foulwaf:<tag>`, one index for linux/amd64 and linux/arm64, from `apps/spoa/Containerfile` and the binaries `release-rust.yml` built in the same run (its `artifacts` input): `FROM scratch`, the binary alone at `/usr/bin/foulwaf-spoa`, run as `65534:65534`; no shell, no CA certificates. It attests provenance and an SBOM per platform, signs with cosign, and tags only when its scan finds no fixable Critical vulnerability. The tag is the git tag: no `latest`, no `<major>.<minor>`. `e2e/compose.yaml` builds its agent from the same Containerfile.
  - **Egress:** both builds block to the shared workflows' endpoints and those `release.yml` lists.
- **Because:**
  - D139's rollout deploys an image; publishing one saves each deployment its own build and gives it a digest to pin.
  - D27 takes the shared workflows first: their signer is the shared workflow (SLSA Build Level 3), and their verification commands are the organisation's.
  - The image holds the archives' binaries: a release is one build per architecture, run on its own architecture, where an emulator would hide a wrong build.
  - A static-PIE binary needs nothing else in its image (D49), and the agent opens no TLS connection, so `scratch` has no package to flag and no shell for an attacker.
  - A version tag never moves, so a tag and its digest always agree.
- **Cost:** a release needs both runner architectures and Sigstore up. Deployments bump the version by hand. Installing cargo-auditable adds a build of it to a cold `just musl`. Nothing checks that the binary's version is the tag's.
- **Measured (2026-12-22, aarch64, Docker Desktop):** `just musl aarch64-unknown-linux-musl build` passes its checks with the `cargo auditable` list; syft 1.58.0 reads 207 packages from it; the image runs `--version` as `65534:65534` and has no `/bin/sh`.
- **Revisit when:** the agent makes an outbound TLS call (CA certificates), another target ships, or the shared workflows change their contract.

## D144: `careful` and `mutants` are required (amends D72; amended by D209, D218)

- **Decision:** the `main` ruleset requires two more statuses besides `required`, each from a job of its own workflow that runs on every pull request, with no path filter, and fails unless what it needs succeeded:
  - `careful`, from `careful.yml`: D72's `careful` job, moved out of `deep.yml`, whose other jobs stay informational and path-filtered.
  - `mutants`, from `mutants.yml`, which loses its path filter: its plan must succeed, and its shards too unless the diff has no mutant, when they are skipped.
  A missed mutant or a timeout in a pull request's diff blocks its merge, until a test catches the mutant or the code changes. A direct push still skips both (D72).
- **Because:** the user chose it on 2026-12-23. An informational check can be merged past: a surviving mutant is a test that asserts nothing, and an AddressSanitizer finding is undefined behaviour. A required check must report on every pull request, or one that skips it never merges; a skipped job counts as passed, so each gate runs `always()` and reads the results itself.
- **Cost:** a pull request waits for the slowest of careful's three shards, the engine's unit tests: 12.5 and 18 minutes on this change's two runs, where the other two took 5.5 to 9; and for its mutants: 1.4 to 2.1 minutes each against the workspace's tests (D96), in up to four shards, up to their 350-minute limit. A pull request with no Rust change pays a careful run and a mutant listing. An equivalent mutant has no test to catch it: the code is rewritten so the mutant no longer exists, as `crates/engine/src/state/entries.rs` lost its redundant early return on 2026-12-23. The pinned nightly can break careful on its own.
- **Revisit when:** mutant runs keep pull requests waiting for hours (fewer mutants per diff, or more shards); an equivalent mutant cannot be written away (an exclusion in `.cargo/mutants.toml`, through a decision); careful finds nothing the stable tests miss for long.

## D195: Profiling builds, and each release's debug info (amends D47, D138)

- **Decision:**
  - `[profile.profiling]` inherits `release` with `strip = "none"` and `debug = "line-tables-only"`: the release's code, with its symbols and line tables. `[profile.release]` keeps `strip = true`.
  - `just musl` builds the agent with it, then splits the result: `objcopy --only-keep-debug --compress-debug-sections=zlib` writes `foulwaf-spoa.debug`, `objcopy --strip-all` the binary. It fails unless both carry the same GNU build ID (mold writes a SHA-1 one), the debug file has a line table and the binary no `.debug_info` or `.debug_line`.
  - The release publishes, for each target, `foulwaf-<tag>-<target>.debug.tar.gz`, holding `foulwaf-spoa.debug`, signed and attested like the archive, through `release-rust.yml`'s `debug-info` input (foulsystem/.github#49).
  - `just profile` builds `foulwaf-conformance` with the `profiling` profile and `-C force-frame-pointers=yes`, and records `just conformance`'s workload: CRS compiled and its 5,402 request-side regression tests evaluated. It uses samply where installed (macOS, Linux), else perf, and writes the profile to `target/profile`. CONTRIBUTING.md says how to profile a running agent under load instead.
  - No continuous profiling backend, and the release keeps no frame pointers.
- **Because:**
  - D51 optimises only against a profile, and a profile of a stripped binary shows addresses. eBPF profilers (Parca's, OpenTelemetry's) unwind through `.eh_frame`, which the release keeps, and name frames from a debug file found by build ID. A file published with each release lets a deployed binary be profiled later without rebuilding it.
  - One build split in two, not two builds: the debug file describes the released binary exactly, and the shared build ID proves it.
  - Releases are immutable once published (the organisation's setting), so the file must be published by the workflow that publishes the release; a later job in this repository could not add it.
  - Line tables give what a profile shows: functions, inlined frames and lines. Full debug info adds types and variables, for a debugger, at several times the size.
  - The conformance workload runs the real compile and evaluation, from the repository alone, in about a second. The benchmarks (D112) run one request each under Valgrind. A load through HAProxy needs the e2e setup and a load generator.
  - Frame pointers serve samply and `perf --call-graph fp`, not `.eh_frame` unwinders, and cost a register.
- **Cost:** each release carries two more files of about 7 MB, and its build emits line tables under fat LTO. `just profile` records about 1,000 samples at samply's default 1 kHz: enough to rank the costliest functions, not enough for a rare path. The debug file keeps the build container's paths of mimalloc's C sources (`/usr/local/cargo/registry/...`), which `cc` does not remap; they are paths of the container, not of the machine. `release.yml` calls `release-rust.yml` at `@main` (D94), so foulsystem/.github#49 merges first.
- **Measured (2026-12-23, aarch64, Docker Desktop):** with `strip = true` the binary is 7,070,688 bytes; built this way, 7,071,608. The extra 920 bytes are rustc's 34-byte `.debug_gdb_scripts` section in the loaded image, plus alignment. `.text` is 176 bytes smaller: line tables shift codegen slightly. `foulwaf-spoa.debug` is 7,471,024 bytes. `addr2line -i` on the debug file resolves an address in `Transaction::evaluate` to its inlined frames down to `foulwaf/crates/engine/src/state/entries.rs:251`.
- **Revisit when:** a continuous profiler is deployed (frame pointers in the release, a debuginfod server), or the debug files' size matters.

## D200: The second mutants pass tests only the packages that reach its mutants (amends D72, D96)

- **Decision:** `just mutants-twice`'s second pass, in `mutants.yml`, `mutants-nightly.yml` and `just mutants-diff`, runs each missed or timed-out mutant of the first pass against the tests of the workspace members that can run its code, not the whole workspace's (`--test-package`): the packages of those mutants, read from the first pass's `outcomes.json`; every member that depends on one of them through normal or build dependencies, at any depth; and every member whose tests take one of those as a dev-dependency. `cargo metadata --no-deps` gives the graph. On today's graph, a mutant in `foulwaf-engine` runs the tests of the engine, `foulwaf-runtime`, `foulwaf-spoa` and `foulwaf-conformance`, as before; one in `foulwaf-runtime` those of the runtime and `foulwaf-spoa`; one in `foulwaf-conformance` or `foulwaf-oracle-client` its own and the engine's (whose tests take both); one in `foulwaf-crowdsec` or `foulwaf-spoa` only its own. `just mutants` alone still tests the workspace (`.cargo/mutants.toml`). Amends D72 and D96, whose second pass ran every package's tests.
- **Because:** a test can catch a mutant only if it runs the mutated code, so the tests of a package that cannot reach it are time with no possible catch. The engine's tests alone, its Coraza parity tests first, run past the 300-second test timeout under the runner's load, so every mutant of another package that the first pass missed came back as a timeout instead of a missed mutant: on #96's first run (`51414127501`, 2026-12-23), the two missed `foulwaf-runtime` mutants each took 300 seconds and stopped at 639 of 1213 tests, with the engine's parity tests the slowest running. A dev-dependency of a member does not make the code reach that member's dependents, so the closure follows normal and build edges only and adds the dev edges once.
- **Cost:** one test set for the whole second pass of a shard: the union over its mutants' packages, so a shard mixing an engine mutant and a `foulwaf-crowdsec` one tests both sets for each. A mutant in the engine, or one whose dependents' tests are slow, can still time out: that is D104's and D144's to handle.
- **Revisit when:** a mutant is caught only by a package outside its dependents (a test that runs a binary or reads files instead of linking the code), or cargo-mutants chooses the tests per mutant from the dependency graph itself.

## D201: An endpoint a registry redirects to at random goes to every job using that registry (amends D94)

- **Decision:** once one run shows a job blocked on a host that a registry or its CDN redirects some downloads to, not every one, the host joins the `allowed-endpoints` of every job that pulls from that registry, not only the job that failed. Docker Hub's `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443` is so listed in `e2e.yml`, `gungraun.yml`, `haproxy.yml` and `release.yml`'s `release` job, beside `auth.docker.io`, `production.cloudfront.docker.com` and `registry-1.docker.io`. Amends D94, under which a job got an endpoint only after a run of that job showed it blocked.
- **Because:** Docker Hub sends a blob download to that S3 host instead of its CloudFront host at random: e2e passed with the CloudFront host alone until a run of pull request #104 failed with exit 125 on it (fixed by `cae66e3`). Every other job pulling from Docker Hub fails the same way on some run, a release included, so waiting for each to fail only spreads the same failure over time. The host is the registry's own, already trusted through it.
- **Cost:** a job may list a host it does not reach on a given run.
- **Revisit when:** Docker Hub stops redirecting to that host, or the jobs stop pulling from Docker Hub.

## D202: The agent sets mimalloc's purge delay to 0 (amends D47; amended by D213)

- **Decision:**
  - On the musl builds, at the start of `main`, before D47's `prctl` and before the agent starts a thread, `apps/spoa/src/purge.rs` calls `mi_option_set_default(mi_option_purge_delay, 0)` through `libmimalloc-sys`: freed memory goes back to the kernel at once, where mimalloc waits 1000 ms. The release tarballs and the image behave the same, and the `Containerfile` is unchanged.
  - A valid `MIMALLOC_PURGE_DELAY` in the environment still wins (an invalid one, `10ms` for example, does not set the option, so the agent's 0 applies; mimalloc's warning for it is off by default): `mi_option_set_default` leaves an option the environment initialised alone (`options.c:314-321`; mimalloc reads the environment in `_mi_options_init`, before `main`, so the call comes after and only a default can be set).
  - `libmimalloc-sys` is a direct dependency of `apps/spoa` on the musl targets, at the version `mimalloc` 0.1.52 resolves to (0.1.49), with its `extended` feature, which exports the option API and adds `cty` 0.2.2, audited by embark-studios (imported in `supply-chain/imports.lock`). `mi_option_purge_delay` has no constant in that crate's v3 build: `purge.rs` holds its index (15), and a test reads the option back, so a bump that moves it fails.
  - The workspace's `unsafe_code = "deny"` stays. `purge_at_once` is an `unsafe fn` whose `# Safety` section says no other thread may run, and its one call, the first statement of `main`, carries the argument in a `// SAFETY:` comment: mimalloc's constructor starts no thread, and tokio, the evaluation pool and the logs start after the command line is parsed. Both sites have `#[expect(unsafe_code, reason = …)]`; the engine, the runtime and the libraries are unchanged (D10).
  - `MIMALLOC_ALLOW_THP=0` is not set: mimalloc applies it before it maps its first arena, so no code in `main` can. D47's `prctl` stays the only switch, and what it leaves is accepted: about 1.9 MB at idle and 2 MB under load (an earlier route that set `ALLOW_THP=0` too, through a second start of the agent, measured 51.1 MB at idle and 69–70 MB after load).
  - Tests: `purge::tests` runs the probe test again in a process of its own, because mimalloc reads its options before `main` and a test cannot set the environment (`set_var` is `unsafe`): the delay is 0 without a variable, and 1000 and 777 with `MIMALLOC_PURGE_DELAY` at those values (777 shows the index is the purge delay's). `just musl` runs them. `just musl` also runs `cargo clippy -p foulwaf-spoa --all-targets -- -D warnings` in its test mode, because `just clippy` runs on the host, where the module is not compiled: the lints of `unsafe` (`undocumented_unsafe_blocks`) apply to it, and a deleted call in `main` leaves `purge_at_once` unused, which fails as dead code. cargo-mutants runs on the host too, so `.cargo/mutants.toml` excludes the file (`exclude_globs`); with the call emptied, the first test fails (`left: "1000"`).
- **Because:**
  - `MIMALLOC_PURGE_DELAY=0` takes 10 MB off the idle memory and about 20 MB off the memory under load, for about 2% more CPU (Measured, below).
  - `libmimalloc-sys` 0.1.49 (mimalloc 3.3.2) has no build-time default for it: `src/options.c:140` holds the literal 1000, and only some options have a `MI_DEFAULT_*` macro. The `mimalloc` crate has no option API. An `ENV` in the `Containerfile` does not reach a binary run outside the image.
- **Rejected:**
  - the agent running `/proc/self/exe` again with the variables set: no `unsafe`, but a second start (+2–3 ms), the variables in `/proc/<pid>/environ`, a failure under a seccomp profile that kills `execve`, and a process that behaves differently from the one that was started;
  - a `build.rs` that compiles a C constructor setting the default: `cc` as a direct dependency, and C of our own to audit;
  - a patched `libmimalloc-sys` (`[patch]`): a fork of a vendored C library to rebase at each bump.
- **Cost:**
  - one `unsafe` call, of a C function that does not lock: it is sound only because `main` is single-threaded at that point;
  - a new crate, `cty`, in the dependency tree of the musl builds (a tiny crate of C type aliases), and a feature of `libmimalloc-sys` to keep in step with `mimalloc`;
  - about 2% more CPU under load, from the page faults of memory mimalloc gives back and takes again (the last rows of the table);
  - `MIMALLOC_VERBOSE=1` lists `purge_delay` as 1000 even though the agent sets 0: mimalloc prints its options before `main`. The tests show the value in use.
- **Measured (2026-12-24, aarch64 musl, Docker Desktop on a machine shared with other jobs, `--cpus 2`, `workers: 2`; v0.4.0 against this change, no environment variable set):**

  | | v0.4.0 | this change |
  |---|---|---|
  | idle `VmHWM`, median of 4 starts | 63.6 MB | 53.0 MB |
  | idle, `MIMALLOC_PURGE_DELAY=1000` | 63.6 MB | 63.5 MB |
  | idle, `MIMALLOC_PURGE_DELAY=0` | 53.1 MB | 52.9 MB |
  | `VmHWM` after 3 rounds of 5,900 mixed requests, 4 runs | 88.9–93.7 MB | 71.1–72.3 MB |
  | `VmRSS` after the 3 rounds | 86.5–93.7 MB | 65.8–66.0 MB |
  | CPU (user + sys) of the 3 rounds, 4 pairs run side by side | 140.6 s | 143.8 s (+2.2%; +1.9% to +2.7% by pair) |
  | system CPU per round | 0.30–0.41 s | 0.49–0.85 s |
  | minor page faults per round | 5k–15k | 226k–386k |

  - The pairs ran side by side because the machine's load made an unpaired round vary from 7 to 15 s of CPU for the same requests.
- **Revisit when:** `libmimalloc-sys` gets a build-time default for `purge_delay` (a define in `.cargo/config.toml` replaces the `unsafe` call), or mimalloc applies `allow_thp` after `main` (then it can join), or `libmimalloc-sys` exports the purge delay's constant.

## D207: `removeWhitespace` leaves the idempotence property (amends D73)

- **Decision:** the property "the normalisations are idempotent" (`transform/tests.rs`) covers `lowercase`, `removeNulls`, `replaceNulls`, `compressWhitespace`, `normalizePath`, `cmdLine` and `replaceComments`, not `removeWhitespace`. A unit test pins what Coraza returns for the inputs that broke it, and the parity corpus gains every multi-byte whitespace character split by a filler.
- **Because:** Coraza reads the input once and never its own output (`coraza v3.9.0:internal/transformations/remove_whitespace.go:24-35`), so dropping a byte can join its neighbours into a whitespace character that stays: `C2 20 85` gives `C2 85` (U+0085), and a second pass gives nothing. foulwaf returns the same bytes, so the property was wrong, not the port.
- **Revisit when:** Coraza's `removeWhitespace` reads its own output.

## D209: A pull request runs what its change can break, on x86_64 (amends D49, D72, D94, D95, D109, D112, D138, D144)

- **Decision:**
  - **`main` only, or at night:** `gungraun.yml` runs on `main`, and by hand on a branch against the commit where it left `main`; `deep.yml`'s `valgrind` runs every night, with `shuttle` and `kani`, which stay on pull requests; `rapx.yml` runs weekly.
  - **aarch64:** a pull request builds and tests `x86_64-unknown-linux-musl` alone, and `e2e.yml` runs on x86_64. Both run both architectures on `main`, where `alert.yml` opens an issue when `ci` or `e2e` fails.
  - **Without Rust:** `.github/changes-rust.sh` reads the paths a pull request changes; when none can reach the workspace's build or tests, `ci.yml` leaves out `msrv` and `musl`, and `careful.yml` its shards. A path it does not name counts as Rust. The required statuses still report on every pull request, and `careful` accepts skipped shards only when `changes` succeeded and found no Rust. `just check` and the coverage always run: the first covers more than Rust, and the ruleset's `code_coverage` rule compares reports.
  - **Duplicates:** `oracle.yml` leaves pull requests, where `just check` runs the oracle and its client's tests; the dry run of `release.yml` runs for the workflow and the Containerfile alone, since `musl` builds the same binary with the same recipe.
  - **Caches:** a pull request restores `main`'s and saves no Rust build cache. `careful.yml`, which never runs on `main`, has none.
  - **`just vet`** runs `cargo vet --locked` first, then without it: a failed download no longer fails a check that needs none, and a trusted publisher's new release (D95) still passes without a commit.
- **Because:** the user chose it on 2026-12-25. A pull request that changes the shipped code took about 119 runner-minutes, 39 of them in `gungraun`, `valgrind` and `rapx`, which block nothing. In the last 80 to 150 runs of each on pull requests, `gungraun` could not fail, `rapx` did not, and `valgrind` failed once, on its own installation. Of the last 80 merged pull requests, 13 changed only files the script leaves out, and still ran `careful`, `msrv` and both musl builds. The caches held 9.7 GiB of GitHub's 10 GB, 6.1 GiB of it saved by pull requests, which no other branch can restore.
- **Cost:** a break on aarch64 or a rise of the instruction counts shows after the merge, a leak only Valgrind sees the next day, a RAPx finding within the week. A change made for speed starts `gungraun.yml` by hand. `careful`'s shard of the other packages takes about 2.5 minutes more on a second push.
- **Revisit when:** `main` breaks on aarch64 more than once in a month (test it on pull requests again); or a file outside Rust that `.github/changes-rust.sh` leaves out breaks a skipped job.

## D213: Each load compiles on a thread that ends with the compile (amends D69, D83, D202; amended by D215)

- **Decision:**
  - `loader::load` runs the compile in `std::thread::scope`, on a thread named `foulwaf-compile` that ends when the compile does, for the first load and for every reload. The OS refusing the thread (`thread::Builder::spawn_scoped`) is a `LoadError::Thread`, so a failed reload keeps the old rules (D31, D69) and a failed start fails with that error. A panic in the compile resumes on the caller with its payload (`resume_unwind`), as before.
- **Because:** a reload compiled on a tokio blocking thread, which stays alive and idle for a while, and `RssAnon` climbed to a plateau of about 60 MB; with a thread of its own it plateaus 14 to 17 MB lower (Measured). The supposed mechanism is that mimalloc returns the pages of a thread that ended and keeps those of an idle one; the effect is measured, the mechanism is not.
- **Cost:** one thread spawned for each load, which lasts as long as the compile; 0.75 MB more `RssAnon` at start (28,680 against 27,932 kB). The binary has one more error variant.
- **Measured (2026-12-25, `rust:1.100.1-alpine`, aarch64 musl release, one container of 2 CPUs, `workers: 2`, `staging.yaml` of the audit, a reload by SIGHUP, `RssAnon` in kB from `/proc/1/status` after the reload; main at 9e52261 against this change):**
  - No traffic, 0 / 1 / 5 / 10 reloads: 27,932 / 45,368 / 60,036 / 63,328 before (a second run: 27,912 / 45,344 / 59,932 / 63,352); 28,680 / 41,364 / 47,728 / 49,172 after (28,676 / 41,384 / 47,752 / 49,628). Peak (`VmHWM`) after 10 reloads: 75.1 MB before, 65.1 MB after.
  - With `ab` running through 25 reloads (4 connections, `/search` and a 14 KB JSON `POST`, through HAProxy 3.2), 0 / 1 / 5 / 10 / 15 / 20 / 25: 38,344 / 57,668 / 71,676 / 73,564 / 72,932 / 75,844 / 71,360 before; 34,264 / 44,012 / 52,192 / 54,376 / 54,596 / 54,944 / 54,028 after. Peak after 25 reloads: 92.5 MB before, 76.9 MB after.
  - It levels off: after the fifth reload the figure moves by under 3 MB in either direction, 20 more reloads with traffic included; it sits 14 MB (no traffic) and 17 MB (traffic) under the figure without the thread.
- **Revisit when:** a reload's memory rises again after the fifth, or a compile on a thread of its own costs more than the memory it saves.

## D218: A mutant that a rewrite removes still needs a test (amends D144)

- **Decision:** when a pull request rewrites code so that a missed or timed-out mutant of its diff no longer exists, it adds or names a test that fails when the behaviour that mutant changed is changed. Only an equivalent mutant, one whose change no input can observe, is exempt, and the pull request says why it is equivalent. The review makes the mutant's change by hand, where the new code still allows it, and sees the test fail.
- **Because:** the user chose it on 2026-12-26. D144's gate reports on the mutants that exist, so a rewrite passes it whether or not the behaviour is tested. In #136, three timed-out mutants of `next_changed` (`crates/engine/src/transform/mod.rs:285` at f878ea9) went away when the function was inlined and its test deleted. The reviewer's hand-made mutant, a multiMatch step tried even when it leaves the value alone, then passed every test, until `multi_match_does_not_try_the_value_a_step_left_alone` was added.
- **Cost:** one more test for such a rewrite. No check enforces it: the review does.
- **Revisit when:** a rewrite merges with the behaviour untested (a check that compares a pull request's mutant lists across its pushes), or the equivalence claims are often wrong.

## D221: `alert.yml` calls the shared workflow (amends D72, D94)

- **Decision:** `alert.yml` calls `foulsystem/.github`'s `alert.yml` at `@main` in place of its own job, with `push: '["ci", "e2e"]'`. It follows the same workflows and writes the same titles, `Scheduled NAME fails` and `Pushed NAME fails`, so the issues already open keep matching. Three things change:
  - it triggers on the runs of `main` only (`branches: [main]`), where it started and skipped a run for each run of a pull request;
  - the concurrency group is the called job's, `alert-NAME`;
  - the step runs under `pipefail`, so a failed search of the open issues stops it, where it read as "no open issue" and opened a second one.
- **Because:** speculaire had the same job and fok needed a third. D94 calls the shared workflows at `@main` so that a change reaches every repository at once, and the search under `pipefail` is one such change. The called job starts with harden-runner, blocking all but `api.github.com`, as D94 asks of every job.
- **Cost:** a change to the shared workflow changes this repository's alerts with no commit here.
- **Revisit when:** foulwaf needs an alert the shared workflow's `push` input cannot say, such as a workflow followed on its pull requests.

## D241: Named lifetimes, no `expect`, and `just lint` for agents (amends D39)

- **Decision:**
  - The workspace also denies `clippy::single_char_lifetime_names` and `clippy::expect_used`. A lifetime is named by a word for what is borrowed (`'program`, `'request`, `'config`), the same word for the same thing across modules; serde's `'de` stays. A file of test helpers or a benchmark that uses `expect` says so with one `#![expect]` at its top; `clippy.toml` already allows it in test functions.
  - `just lint` runs the clippy of `just clippy` and prints one line per distinct diagnostic, `file:line:col lint message`. `just clippy` and CI are unchanged.
  - `pattern_type_mismatch` and `default_numeric_fallback` stay off.
- **Because:**
  - `Transaction<'program, 'request>` says at each use what is borrowed, where `<'p, 'a>` sends the reader to the declaration. `expect` panics as `unwrap` does, which D39 denies.
  - A probe of the two lints left out found 356 and 260 hits. The first asks for `&` and `ref` in patterns where match ergonomics already give the type, the second for a suffix on literals whose type is the default `i32` or `f64`: both make the code longer and stop no panic.
  - Agents pay for each byte of output they read. Over the probe's 2,318 diagnostics, cargo's JSON took 1,956 bytes each, the rendered text 433 and one line 111.
- **Cost:** longer signatures. The recipe leaves out clippy's help and suggested fix, which `just clippy` shows, and needs `jq`. `fuzz/Cargo.toml`, a workspace of its own, copies the lint table, so a lint is added in both files.
- **Revisit when:** cargo or clippy prints one line per diagnostic with the lint's name (`--message-format=short` leaves the name out).

## D244: The released binary downloads lists (amends D138, D243; amended by D246)

- **Decision:** the user chose it on 2026-12-28, with the size in view, and accepted `ring`, no proxy, and that a secret in the path of a URL shows in logs and metrics.
  - `lists-http` is a default feature of `foulwaf-spoa`, so `just musl` builds, tests and releases it with no option of its own: on x86_64 for a pull request, on both targets on `main` (D209), and in the image of `just e2e`.
  - The feature stays: `--no-default-features` gives the agent without TLS. `just clippy` and `just lint` check that build, and `just test` runs the tests of the runtime and the agent in it.
  - The fuzz crate takes the agent without it.
  - The image stays `FROM scratch` with the binary alone: the public roots are in the binary (D243).
- **Because:** a feature left out of the release is one that its users must build themselves. A default feature needs no change in the workflows, and what CI tests is what ships.
- **Cost:** the size D243 measured. `ring` compiles C and assembly in each build of the agent. `just test` builds the two crates once more. A fix in rustls, `ring` or the roots now asks for a release.
- **Measured (2026-12-28, aarch64, Docker Desktop):** `just musl aarch64-unknown-linux-musl` passes and gives a binary of 9,556,456 bytes. In the image, it downloads `https://www.spamhaus.org/drop/drop_v4.json` with the built-in roots: 1,768 ranges.
- **Amends:** D138, whose agent opened no TLS connection: it opens one for each `http` source. D243, for the default features and the release.
- **Revisit when:** a deployment asks for the smaller binary, which would be a second artifact, or nobody builds without the feature, which could then go.

## D246: The archives and the image hold the licence texts of what is in the binary (amends D24, D138, D244; amended by D262)

- **Decision:** the user chose to ship the texts. `just musl` writes them beside the binary, in `target/musl/<target>/`, and fails if one is missing or empty; `release-rust.yml`'s `extra-files` input puts them in the archive and in the artifact the image is built from, which has them in `/usr/share/licenses/foulwaf-spoa/`.
  - **`THIRD-PARTY-LICENSES.txt`:** the crates' texts, by `cargo about` for the target, without build and dev dependencies; then those of `third_party/` for what is no crate: musl, and the Go standard library, golang.org/x/net (the same text) and gjson, whose code is ported.
  - **`COPYRIGHT-library.html`:** the Rust standard library's, as the toolchain ships it.
  - **`LICENSE` and `NOTICE`:** copied there for the image, whose context is `target/musl`.
  - The accepted licences are the `allow` line of `deny.toml`, which the recipe puts before `apps/spoa/about.toml`.
  - A crate without its text, or whose manifest leaves a licence out, gets a `clarify` in `about.toml`, with a checksum: `barbacane-libinjection`, whose text is its repository's, vendored in `third_party/libinjectionrs/`, and `regex-syntax`, for its Unicode tables.
  - The build fails on a warning of `cargo about`, on a template's unfilled placeholder, and when Rust's musl is not the version whose text is vendored.
  - Code ported from a project under another licence than Apache-2.0 adds that licence's text to `third_party/` and to the recipe, besides D24's `NOTICE`.
- **Because:** MIT, BSD, ISC and CDLA-Permissive-2.0 ask to pass their text on with a binary. Generated by the build, the texts follow each dependency update, where a committed copy would be stale after the first.
  - No NOTICE file is owed (Apache-2.0, section 4(d)): no crate of the graph ships one, nor do Coraza, coraza-spoa and the CRS.
  - GCC's `crtbeginS.o` and `crtendS.o`, LLVM's libunwind and compiler-rt's port are linked in, and libgcc is not. The GCC Runtime Library Exception and the LLVM exception ask for no text with a compiled program.
- **Cost:** `cargo about` is one more tool to build and to bump by hand. A new version of a crate with a `clarify` may need its checksum updated, and a Rust release with another musl its text.
- **Measured (2026-12-28, aarch64, Docker Desktop):** `THIRD-PARTY-LICENSES.txt` is 320,358 bytes and `COPYRIGHT-library.html` 1,512,515. The archive goes from 4,189,418 to 4,246,100 bytes; the image grows by the files' 1.85 MB, uncompressed. `just musl-build` takes 8 s instead of 2.4 with nothing to compile, and about 90 s more on empty caches (4 jobs), most of it building `cargo about`.
- **Revisit when:** the toolchain or cargo writes these texts itself, or the image's size matters: the HTML is most of what they add.

## D255: Renovate moves the toolchain and the justfile's `rust` images together (amends D94)

- **Decision:**
  - The justfile names its two `rust` images by tag and digest, `alpine_image` (`just musl`) and `trixie_image` (`just gungraun`), and a regex manager of `renovate.json5` reads them.
  - Renovate moves them and the channel of `rust-toolchain.toml` in one pull request, group `rust`, which `minimumGroupSize: 3` holds back until each of the three has an update. An image rebuilt under the same tag gives none: its digest alone would count as one of the three.
  - Both recipes stop at once, naming the two versions, when the image's Rust is not the channel's.
- **Because:** the images were pinned by digest alone, out of Renovate's sight, so its pull request for Rust 1.101.0 (#115) moved the channel and left the images at 1.100.1. rustup in the container then tried to download the channel's toolchain, and the runner's egress policy blocked `static.rust-lang.org`. That host stays out of `allowed-endpoints`: the pinned image is what builds the release. Docker Hub gets the images days after a Rust release (1.101.0 came out on 2026-12-24 and had none on 2026-12-28), so a pull request for the channel alone cannot pass.
- **Cost:** a new stable waits for its images. `minimumGroupSize` counts updates and does not compare versions: when the images are a release behind the channel's update, the pull request opens and the recipes refuse it. `rust-version` in `Cargo.toml` (D39) is still moved by hand.
- **Measured (2026-12-28, Renovate 45.57.0, `--platform=local --dry-run=lookup`):** at 1.100.1, one update in the group, the channel's. With the three set to 1.99.1, three in one branch: the channel to 1.101.0, and each image to 1.100.1 with its digest.
- **Revisit when:** Renovate can hold a group until its versions agree, or the recipes no longer run in the `rust` images.

## D262: foulwaf is under MPL-2.0, with its notice in each source file (amends D24, D246)

- **Decision:** the user chose the Mozilla Public License, Version 2.0, on 2026-12-29, in place of Apache-2.0. The releases up to v0.6.0 stay under Apache-2.0.
  - **The notice:** each source file of ours (Rust, Go, C, Python, shell, Nushell, jq) starts with the text of the licence's Exhibit A, after the `#!` line if it has one. `just licence-headers`, a part of `just check`, fails on one without it, and `tables.nu` writes it in the files it generates. A config, a workflow, a document or a test's data has none: `LICENSE` covers them.
  - **Ported code** stays under its upstream's licence, which `NOTICE` names with its copyright; the notice of a file that holds some is for our part of it. `third_party/` and the vendored test data get no notice.
  - **The text of Apache-2.0** was foulwaf's own `LICENSE`. For the code ported from Coraza and coraza-spoa it is now `third_party/coraza/LICENSE`, which `just musl` adds to `THIRD-PARTY-LICENSES.txt`, as D246 does for Go and gjson.
  - **Exhibit B is not used,** so the code may be combined with code under the GPL family (section 3.3).
  - `cargo deny` ignores the licence of our own crates, as `cargo about` does, so that MPL-2.0 does not become an accepted licence for a dependency.
- **Because:** the user, who holds the copyright of all that is not ported, wants it. Who distributes a changed foulwaf must offer the source of the files they changed, and the rest of a work that holds foulwaf may be under other terms.
- **Cost:** a new file needs the notice. A company that refuses any copyleft may refuse foulwaf. Code of foulwaf offered to a project under Apache-2.0, such as Coraza, must be offered under that licence by its author.
- **Revisit when:** a project that wants to use foulwaf cannot because of the licence.
