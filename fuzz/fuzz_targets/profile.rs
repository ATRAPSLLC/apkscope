//! Arbitrary bytes through the ART profile and profile metadata readers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_profile(data));
