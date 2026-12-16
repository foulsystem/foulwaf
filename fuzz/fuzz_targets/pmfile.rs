//! Arbitrary bytes as a `@pmFromFile` file must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::pmfile(data));
