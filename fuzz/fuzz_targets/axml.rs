//! Arbitrary bytes through the binary XML reader, its string pool, its
//! audit and its text writers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_axml(data));
