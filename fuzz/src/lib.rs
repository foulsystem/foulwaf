//! Fuzz entry points: one function per parser of outside data, each fed arbitrary bytes and required never to panic
//! (D22).
//!
//! There is none yet. A target adds a function here, a shim in `fuzz_targets/`, a `[[bin]]` in `Cargo.toml` and seeds
//! in `seeds/<target>/`; `cargo test --lib` replays the seeds (`just fuzz-smoke`).

#![forbid(unsafe_code)]
