//! Arbitrary bytes as a urlencoded request body must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::urlencoded(data));
