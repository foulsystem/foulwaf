//! Arbitrary bytes as the `headers` argument of `coraza-req` must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::spoa_headers(data));
