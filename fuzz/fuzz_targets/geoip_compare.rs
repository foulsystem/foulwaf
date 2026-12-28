//! A GeoIP database, arbitrary bytes, must have the fields that the `maxminddb` crate reads in it.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::geoip_compare(data));
