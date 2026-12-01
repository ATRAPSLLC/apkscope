//! Arbitrary bytes through the signature readers: the signing block and
//! its schemes, the content digests, v4 files and JAR manifests.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_sign(data));
