//! Arbitrary bytes as the `Accept` header of a scrape of `/metrics` must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::spoa_accept(data));
