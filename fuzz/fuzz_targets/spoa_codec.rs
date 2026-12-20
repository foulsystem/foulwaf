//! Arbitrary bytes as the stream HAProxy sends, through the agent's codec, must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::spoa_codec(data));
