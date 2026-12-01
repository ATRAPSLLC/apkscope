//! Arbitrary code units through the decoder, the encoder, payloads and flow.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_dalvik(data));
