//! Arbitrary bytes as a duration of Go must never panic, and a sign changes only the sign.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::go_duration(data));
