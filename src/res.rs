//! The framing shared by binary XML and the resource table: chunk headers,
//! string pools and typed values.
//!
//! Source: `frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h`
//! and `ResourceTypes.cpp` at `android17-release`, and the same files at every
//! AOSP release tag from `android-5.0.0_r1` to `android-16.0.0_r1` where a
//! check differs by release.

pub mod chunk;
pub mod pool;
pub mod value;

pub use self::{
    chunk::{ChunkFault, ChunkHeader},
    pool::{PoolFault, PoolStr, StringFault, StringPool},
    value::{Complex, ResId, ResValue, Value},
};
