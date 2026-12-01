//! Differential tests of apkscope against independent readers.
//!
//! Each test module reads every clean fixture under `../tests/samples/` with
//! apkscope and with one independent crate, and compares what both report. A
//! disagreement is triaged to its mechanism and fixed on one side or pinned
//! here as known, with the reason.

/// Returns the directory of the apkscope fixtures.
pub fn samples() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/samples")
}
