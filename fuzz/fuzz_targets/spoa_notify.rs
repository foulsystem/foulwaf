//! Arbitrary bytes as a frame from HAProxy, read as a NOTIFY, must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::spoa_notify(data));
