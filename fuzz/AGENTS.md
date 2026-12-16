# fuzz

libFuzzer targets, in their own workspace (`src/lib.rs` says how a target is added); `just fuzz-smoke` replays their
seeds on stable, `just fuzz <target>` runs libFuzzer on the pinned nightly and `fuzz.yml` does every night (D72).
Every parser of outside data gets one (D22).
