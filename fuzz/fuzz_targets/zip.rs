//! Arbitrary bytes through the ZIP reader, inflate, the APK facade and the
//! Android rules.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_zip(data));
