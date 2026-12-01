//! Arbitrary bytes through the protobuf wire reader, nested messages
//! included.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_wire(data));
