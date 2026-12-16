//! Arbitrary bytes through `@detectSQLi` must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::detect_sqli(data));
