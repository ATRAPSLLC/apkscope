//! Arbitrary bytes through the bundle readers: archives of APKs, AABs and
//! the bundle indexes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_bundle(data));
