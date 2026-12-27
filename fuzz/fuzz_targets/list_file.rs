//! Arbitrary bytes as a file of a list, `text` and `jsonl`, must never panic, and a line that is an address is held.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| foulwaf_fuzz::list_file(data));
