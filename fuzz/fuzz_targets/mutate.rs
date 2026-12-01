//! Structure-aware mutations of the clean fixtures, then every reader.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_mutated(data));
