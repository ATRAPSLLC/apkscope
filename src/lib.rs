//! Zero-copy readers for Android formats.
//!
//! `apkscope` reads, with no SDK and no external tool:
//!
//! - **ZIP** archives as Android reads them ([`zip`]): the central directory,
//!   ZIP64, data descriptors, inflate, and per Android release what the
//!   platform refuses or how it reads an entry ([`zip::android`]).
//! - **DEX** files ([`dex`]), versions 035 to 041 and the 041 container:
//!   header, map, id tables, classes and members, code items, try blocks,
//!   debug info, annotations, encoded values, call sites, method handles,
//!   hidden API flags, and a full audit against ART's verifier rules.
//! - **Dalvik** bytecode ([`dalvik`]): every instruction format, payloads,
//!   control flow facts, re-encoding, and `dexdump`-format text.
//! - **APK** packages ([`apk`]): the manifest, the resource table entry, the
//!   DEX files in the order ART loads them, and the native libraries.
//! - **Binary XML** ([`axml`]) over the shared resource framing ([`res`]:
//!   chunks, string pools, typed values): the walk Android performs, per
//!   Android release what it refuses, `aapt2 dump xmltree` text and XML.
//! - **Resource tables** ([`arsc`]): every chunk and entry, per Android
//!   release what the loader refuses, configurations with the platform's
//!   matching rules, and the value chosen for a device.
//! - **Manifests** ([`manifest`]): `AndroidManifest.xml` as the platform's
//!   two package parsers read it (by resource id with the styleables'
//!   ordered lookup, or by name), attribute values as `TypedArray` and the
//!   lite parser convert them, SDK levels, components, intent filters and
//!   export, and per Android release what the package parser refuses.
//! - **Signatures** ([`sign`]): the APK Signing Block as the platform finds
//!   it, APK Signature Schemes v2, v3, v3.1 and v3.2 with their signers and
//!   rotation lineages, the source stamp, v4 signature files and JAR
//!   signing; the content digests (chunked SHA-256 and SHA-512, verity)
//!   computed in one streaming pass, and per Android release the schemes
//!   and algorithms it verifies. Public-key signatures are not verified:
//!   every input a verifier needs is handed out.
//! - **Bundles** ([`bundle`]): APK sets (`toc.pb`), APKM and XAPK archives
//!   with their member APKs and index fields, and Android App Bundles with
//!   their modules; [`wire`] reads the protobuf messages they hold, and
//!   [`package`] reads a module as the APK bundletool builds from it.
//! - **Kotlin metadata** ([`kotlin`]): the `kotlin.Metadata` annotation, its
//!   payload decoded and its class, function and property names resolved
//!   as the Kotlin compiler's reader resolves them.
//! - **JNI names** ([`jni`]): the short and long symbol names under which
//!   the runtime looks up a native method.
//! - **Layouts** ([`layout`]): the view tree of a compiled layout as the
//!   inflater reads it, the common attributes, and references resolved
//!   through the resource table, which also names resources.
//! - **Protobuf resources** ([`proto`]): aapt2's XML and resource table
//!   messages, as Android App Bundles hold them.
//! - **.NET assembly stores** ([`store`]): the assemblies, debug data and
//!   config files of .NET for Android apps (store formats 1 to 3, in their
//!   ELF wrapper or bare), with LZ4 and Zstandard images decompressed.
//! - **ART profiles** ([`profile`]): baseline (010) and device (015, 016)
//!   profiles and their metadata: dex files, classes, hot methods and
//!   method flags.
//!
//! # Design
//!
//! - **Zero-copy.** Every structure is a view that borrows the input. Fixed
//!   structures are validated once when parsed, so their field accessors are
//!   infallible; counted arrays are table views; variable
//!   sequences are iterators that yield one `Result` per item.
//! - **Tolerant.** The readers accept what Android accepts. Where a declared
//!   value disagrees with the bytes, the reader records a note and goes on with
//!   the value Android uses; it fails only where Android fails.
//! - **Isolated.** One unreadable item is an error for that item only; the
//!   walk over its siblings continues.
//! - **Bounded.** Work and memory that could grow beyond the input size are
//!   bounded by limits the caller passes in; the crate sets none of its own.
//! - **Standalone.** Decompression, digests and every format the crate reads
//!   are implemented here or in its small dependencies; no SDK or external
//!   tool is needed at run time.
//!
//! The crate reads; it does not write or repack anything.

// `missing_docs`, `unsafe_code`, and the clippy panic-prevention set
// (`unwrap_used`, `expect_used`, `panic`, `arithmetic_side_effects`,
// `indexing_slicing`) are declared in `Cargo.toml` under `[lints]`, so they
// apply on every build whatever the consuming workspace. Tests may use them.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::missing_docs_in_private_items
    )
)]

#[macro_use]
mod view;

pub mod apk;
pub mod arsc;
pub mod axml;
pub mod bundle;
pub mod dalvik;
pub mod descriptor;
pub mod dex;
pub mod error;
pub mod jni;
pub mod kotlin;
pub mod layout;
pub mod limits;
pub mod manifest;
pub mod note;
pub mod package;
pub mod platform;
pub mod profile;
pub mod proto;
pub mod res;
pub mod sign;
pub mod store;
pub mod table;
pub mod wire;
pub mod zip;

mod base64;
mod blob;
mod cfmt;
mod hash;
mod inflate;
mod json;
mod leb;
mod lossy;
mod reader;
mod sealed;

pub use apk::Apk;
pub use arsc::Arsc;
pub use axml::Axml;
pub use dex::Dex;
pub use error::{Error, Result};
pub use limits::Limits;
pub use manifest::Manifest;
pub use note::{Note, NoteGroup, NoteKind, Notes};
pub use package::Package;
pub use platform::Platform;
pub use sign::Signing;
pub use table::{FixedView, Table, TableIter};
pub use zip::Zip;
