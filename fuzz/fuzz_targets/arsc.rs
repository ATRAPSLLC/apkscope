//! Arbitrary bytes through the resource table reader, its configurations
//! and its value resolution.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_arsc(data));
