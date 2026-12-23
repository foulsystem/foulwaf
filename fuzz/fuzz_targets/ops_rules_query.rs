//! Arbitrary bytes as the query of `/debug/rules` must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::ops_rules_query(data));
