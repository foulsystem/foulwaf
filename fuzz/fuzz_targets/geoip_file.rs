//! Arbitrary bytes as the file of a GeoIP database must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::geoip_file(data));
