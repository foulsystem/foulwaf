# fuzz

libFuzzer targets, in their own workspace (`src/lib.rs` says how a target is added); `just fuzz-smoke` replays their
seeds on stable. Every parser of outside data gets one (D22).
