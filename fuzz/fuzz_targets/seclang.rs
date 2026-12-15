//! Arbitrary bytes as a SecLang configuration must never panic, however many includes it chains.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::seclang(data));
