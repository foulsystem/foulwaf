# Research: checkers proposed for CI

Status: background, no decision; read on 2026-12-16. The checkers CI runs are D27, D72, D73 and D74's.

| Checker | Verdict | Why |
|---|---|---|
| RustSec advisories | have | `advisories.yml` runs `just deny advisories`, cargo-deny's check of `Cargo.lock` against the RustSec database, every day and when a change touches `Cargo.lock`; `alert.yml` opens an issue when the scheduled run fails. `just check` leaves it out so that a new advisory does not fail an unrelated pull request. `cargo audit` reads the same database. |
| `cargo fmt --check` | have | `just fmt-check`, for the workspace and `fuzz/`, is part of `just check`, which `ci.yml`'s required `check` job runs. |
| rustqual 1.8.3 | skip | Scores structure in seven dimensions and fails on any finding (`saschaontour/rustqual` at `0dc1e18`). On the workspace at `04ea467`: 434 findings, score 67.5 %. Most are noise here: 213 magic numbers, where ported code keeps Go's and Coraza's constants; dead code that is Kani proofs (`crates/engine/src/transform/url_decode.rs:53,68`), test and oracle helpers (`crates/oracle-client/src/lib.rs:61`, `crates/runtime/src/runtime.rs:210`) and the `#[global_allocator]` of `apps/spoa/src/main.rs:12`; its two `unsafe` findings are in `experiments/linj`. 47 IOSP findings enforce a function style (orchestration or logic, never both) that no decision takes. What it would catch beyond clippy, coverage (D74) and cargo-mutants (D72) does not repay the suppressions it asks for. |
| GCC `-fanalyzer` | skip | Analyses C only. The workspace's C is libinjection v4.0.3 in the oracle (`oracle/internal/clibinjection`, cgo, a test reference that never ships) and mimalloc through `libmimalloc-sys`, which ships: upstream code, pinned, that we do not change. A finding would be a report to upstream, not a fix here; Valgrind (D72) and the fuzz targets (D22) already run both. |

Revisit rustqual if a decision adopts a structural rule it checks (its layer rules, for example) and its false positives can be configured away; `-fanalyzer` if the workspace gains C of its own.
