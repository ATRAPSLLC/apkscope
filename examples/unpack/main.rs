//! Unpacks a file into a folder with everything apkscope reads from it, as
//! `apktool d` does for an APK.
//!
//! The input is chosen by its first bytes: an APK or other ZIP (an XAPK,
//! APKS or APKM bundle, an AAB), a DEX file, a binary XML document, a
//! resource table, a .NET assembly store or an ART profile. The folder holds:
//!
//! | Path | Content |
//! |---|---|
//! | `report.txt` | the log: what was read, every note with its meaning, every item that could not be read, and the verdict of each Android release |
//! | `zip.txt`, `files/` | every entry of an archive, with what each release does with it, and its bytes as Android reads them |
//! | `AndroidManifest.xml`, `manifest.txt` | the manifest as XML, and its facts (package, SDK levels, permissions, components) |
//! | `res/`, `resources.txt` | every binary XML document as XML, and every resource of the table with its value per configuration |
//! | `dex/<file>/` | per DEX file: `summary.txt` (header, map, notes), `strings.txt`, and per class its members, disassembly, Kotlin and JNI names |
//! | `signing.txt`, `certificates/` | the signature schemes, signers, digests checked, lineage, source stamp and v1 JAR signature, and the certificates as DER |
//! | `assemblies/`, `profiles.txt` | the assemblies of .NET assembly stores, decompressed, and ART profiles |
//! | `splits/<name>/` | the same for every APK a bundle holds |
//!
//! Nothing in the input is trusted: every read that fails is written to the
//! log and the walk goes on.
//!
//! ```sh
//! cargo run --release --example unpack -- app.apk out/
//! ```

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "an example; it handles every failure of the crate and reports it"
)]

mod archive;
mod dex;
mod out;
mod resources;
mod signing;
mod xml;

use std::{path::PathBuf, process::ExitCode};

use apkscope::Limits;

use self::out::Out;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        eprintln!("usage: unpack <file> <output folder>");
        return ExitCode::FAILURE;
    };
    let data = match std::fs::read(input) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{input}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut out = match Out::new(PathBuf::from(output)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{output}: {e}");
            return ExitCode::FAILURE;
        }
    };
    out.log(format_args!("input: {input} ({} bytes)", data.len()));
    unpack(&data, &mut out, 0);
    let summary = out.finish();
    match summary {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{output}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The limits of every read: generous for real packages, bounded for
/// hostile ones.
pub fn limits() -> Limits {
    Limits::NONE
        .with_zip_entries(1 << 20)
        .with_inflate_bytes(1 << 30)
        .with_inflate_ratio(4096)
        .with_xml_depth(512)
        .with_xml_nodes(1 << 22)
        .with_value_depth(64)
        .with_reference_depth(32)
        .with_notes(1 << 16)
        .with_lineage_nodes(256)
        .with_string_bytes(1 << 20)
        .with_table_items(1 << 20)
        .with_metadata_bytes(1 << 24)
        .with_audit_steps(1 << 26)
}

/// Unpacks `data` into `out`, by its first bytes; `depth` counts the
/// archives around it.
pub fn unpack(data: &[u8], out: &mut Out, depth: u32) {
    match data.get(..4).unwrap_or(&[]) {
        [b'P', b'K', ..] => archive::unpack(data, out, depth),
        [b'd', b'e', b'x', b'\n'] => dex::unpack(data, "classes.dex", out),
        [0x03, 0x00, 0x08, 0x00] => xml::document(data, "document.xml", None, out),
        [0x02, 0x00, 0x0c, 0x00] => resources::table(data, out),
        b"XABA" => archive::store(data, "store", out),
        b"\x7fELF" => archive::elf(data, out),
        b"pro\0" | b"prm\0" => archive::profile(data, "profile", out),
        b"\x02\0\0\0" | b"\x03\0\0\0" => signing::idsig(data, out),
        _ => out.log(format_args!("not a format apkscope reads")),
    }
}
