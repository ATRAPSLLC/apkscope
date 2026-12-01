//! Arbitrary bytes through the manifest view: both parsers' reads, the
//! components, and the refusal on several releases.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_manifest(data));
