//! Arbitrary bytes through the DEX reader and every accessor and the audit.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_dex(data));
