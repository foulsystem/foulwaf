//! Arbitrary bytes as the parts of a request an audit record redacts must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::audit_record(data));
