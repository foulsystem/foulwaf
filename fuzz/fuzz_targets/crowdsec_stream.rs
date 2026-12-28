//! Arbitrary bytes as an answer of the LAPI's decision stream must never panic, and leave the same bans in every store.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::crowdsec_stream(data));
