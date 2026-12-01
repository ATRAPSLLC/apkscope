//! Arbitrary bytes through the assembly store, ELF payload and store
//! manifest readers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| apkscope_fuzz::exercise_store(data));
