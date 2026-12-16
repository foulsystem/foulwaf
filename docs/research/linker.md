# Research: mold against lld on the musl targets

Status: decided in D48 (mold), 2026-12-16.

D48 linked the musl targets with lld through `.cargo/lld-cc` and asked for mold to be measured once the workspace has
crates: mold replaces lld if it is 10% faster on a one-binary relink without slowing a full test build.

## Setup

`experiments/linker/bench.sh`, in the `rust:1.100.1-alpine` image of `just musl` (Docker Desktop on an Apple
M-series laptop, 10 CPUs, `aarch64-unknown-linux-musl`), mold 2.39.1 and LLD 23.1.6 from Alpine, at `a974bc4`. Each
linker has its own target directory and a copy of `.cargo/lld-cc` with `-fuse-ld` changed, nothing else; the test
profile, with its debug info. hyperfine, warm caches; the script first checks that each command compiles and links.

## Results

Two sessions, mean ± σ:

| What | lld | mold | Change |
|---|---|---|---|
| `apps/spoa` touched: one crate, one binary | 84.1 ± 3.4 ms; 84.5 ± 2.3 ms | 77.3 ± 1.8 ms; 87.2 ± 22.8 ms | −8.1%; +3.1% |
| `crates/engine/tests/api.rs` touched: one test binary | 170.1 ± 7.9 ms; 163.9 ± 5.3 ms | 120.4 ± 10.3 ms; 129.2 ± 39.2 ms | −29.2%; −21.2% |
| The workspace's crates cleaned: 25 crates and test binaries rebuilt, three runs | 7.50 ± 0.26 s; 8.00 ± 0.47 s | 7.83 ± 0.40 s; 8.00 ± 0.38 s | +4.5%; +0.1% |

- A test binary links in about 45 ms less with mold, a fifth to a third of the relink. `foulwaf-spoa` is still a stub:
  its link is too small to tell the linkers apart.
- The full test build does not change beyond its noise: compiling is most of it, and with 25 binaries mold's threads
  do not crowd out each other as they did on speculaire's 68 (`speculaire 397c06bd:docs/research/checkers.md:41`).

## What it is worth

- The linker of `.cargo/config.toml` serves only the musl targets: `just musl` and CI's two `musl` jobs. The local loop
  (macOS, Apple's ld) and CI's glibc jobs (rustc's own rust-lld on x86_64) do not use it. The 45 ms are saved per
  test binary on those builds only, about 1 s of a `musl` job's three minutes.
- Switching replaces `lld` by `mold` in the container's `apk add`. With mold, `just musl aarch64-unknown-linux-musl`
  passes its tests and its release checks (static-pie, no `INTERP`, no `NEEDED`, mimalloc, no build path); CI's
  `musl` jobs run the same on x86_64 and aarch64.
- x86_64 relinks are not timed: only the CI runner has it.
