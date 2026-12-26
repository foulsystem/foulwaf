//! An `@ipMatch` operand and a value, arbitrary bytes, must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::ip_match(data));
