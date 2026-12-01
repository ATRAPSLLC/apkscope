//! Archives: the entry list, every entry's bytes, and what each entry is.

use std::fmt::Write as _;

use apkscope::{
    Arsc, Platform, Zip,
    bundle::Bundle,
    profile::{Profile, ProfileMetadata},
    store::{AssemblyStore, StoreManifest},
    zip::{AndroidReader, Entry, Method},
};

use crate::{dex, limits, out::Out, resources, signing, xml};

/// The Android releases whose verdicts the report gives.
pub const RELEASES: [u32; 9] = [21, 23, 24, 26, 28, 30, 33, 35, 37];

/// The deepest archive inside archives that is opened.
const MAX_DEPTH: u32 = 4;

/// Unpacks a ZIP archive: an APK, a bundle of APKs, or an AAB.
pub fn unpack(data: &[u8], out: &mut Out, depth: u32) {
    let limits = limits();
    let zip = match Zip::parse(data, &limits) {
        Ok(z) => z,
        Err(e) => return out.error("zip", e),
    };
    out.log(format_args!(
        "zip: {} entries, central directory {:?}, signing block {:?}, prefix {} bytes",
        zip.len(),
        zip.directory(),
        zip.signing_block(),
        zip.prefix().len()
    ));
    out.collected("zip", zip.notes());
    for api in RELEASES {
        if let Some(r) = zip.android_refusal(Platform::api(api)) {
            out.log(format_args!(
                "zip: Android API {api} refuses the archive: {r:?}"
            ));
        }
    }
    listing(&zip, out);

    // Read every entry once; the resource table first, so XML can name
    // resources.
    let mut scratch = Vec::new();
    let mut table_bytes = None;
    if let Some(e) = zip.by_name(b"resources.arsc") {
        match zip.read(&e, &mut scratch, &limits) {
            Ok(r) => table_bytes = Some(r.data.to_vec()),
            Err(err) => out.error("resources.arsc", err),
        }
    }
    let table = table_bytes
        .as_deref()
        .and_then(|b| Arsc::parse(b, &limits).ok());

    for entry in zip.entries() {
        let name = entry.name_str().into_owned();
        if entry.is_dir() {
            continue;
        }
        let mut scratch = Vec::new();
        let read = match zip.read(&entry, &mut scratch, &limits) {
            Ok(r) => r,
            Err(e) => {
                out.error(format_args!("entry {name}"), e);
                continue;
            }
        };
        if !read.crc_matches {
            out.log(format_args!(
                "~ entry {name}: CRC-32 {:#010x} stored, {:#010x} computed",
                entry.crc32(),
                read.computed_crc
            ));
        }
        let bytes: &[u8] = &read.data;
        out.file(&format!("files/{name}"), bytes);
        content(&zip, &entry, &name, bytes, table.as_ref(), out, depth);
    }
    if let Some(b) = table_bytes.as_deref() {
        resources::table(b, out);
    }
    signing::apk(data, &zip, out);
    bundle(&zip, out);
}

/// Unpacks what an entry holds, by its name and first bytes.
fn content(
    zip: &Zip<'_>,
    entry: &Entry<'_>,
    name: &str,
    bytes: &[u8],
    table: Option<&Arsc<'_>>,
    out: &mut Out,
    depth: u32,
) {
    let lower = name.to_ascii_lowercase();
    let head = bytes.get(..4).unwrap_or(&[]);
    if head == [0x03, 0x00, 0x08, 0x00] {
        if name == "AndroidManifest.xml" {
            xml::manifest(bytes, table, out);
            // What each release's resource reader gets from the entry.
            for api in RELEASES {
                let p = Platform::api(api);
                let method = entry.effective_method(p, AndroidReader::Resources);
                let mut scratch = Vec::new();
                match zip.read_as(entry, p, AndroidReader::Resources, &mut scratch, &limits()) {
                    Ok(r) if *r.data == *bytes => {}
                    Ok(r) => out.log(format_args!(
                        "manifest entry: API {api} reads {} other bytes ({method:?})",
                        r.data.len()
                    )),
                    Err(e) => out.log(format_args!(
                        "manifest entry: API {api} cannot read it ({method:?}): {e}"
                    )),
                }
            }
        } else {
            xml::document(bytes, name, table, out);
        }
    } else if head == b"dex\n" {
        dex::unpack(bytes, name, out);
    } else if lower.ends_with("manifest/androidmanifest.xml")
        || (lower.ends_with(".xml") && lower.contains("/res/") && !bytes.starts_with(b"<"))
    {
        // An App Bundle module's protobuf XML.
        xml::proto(bytes, name, out);
    } else if lower.ends_with("resources.pb") {
        resources::proto(bytes, name, out);
    } else if (lower.ends_with(".apk") || lower.ends_with(".zip") || lower.ends_with(".jar"))
        && head.starts_with(b"PK")
    {
        if depth >= MAX_DEPTH {
            out.log(format_args!(
                "{name}: an archive {MAX_DEPTH} deep, not opened"
            ));
            return;
        }
        let Some(mut child) = out.child(&format!("splits/{name}")) else {
            return;
        };
        child.log(format_args!("archive {name} ({} bytes)", bytes.len()));
        unpack(bytes, &mut child, depth + 1);
        out.log(format_args!(
            "{name}: unpacked into {}",
            child.root().display()
        ));
        out.absorb(child);
    } else if head == b"XABA" || (head == b"\x7fELF" && AssemblyStore::parse(bytes).is_ok()) {
        store(bytes, name, out);
    } else if lower.ends_with("assemblies.manifest") {
        store_manifest(bytes, name, out);
    } else if head == b"pro\0" || head == b"prm\0" {
        profile(bytes, name, out);
    } else if lower.ends_with(".dm") && head.starts_with(b"PK") {
        // A dex metadata file: a ZIP holding the device profile.
        let Some(mut child) = out.child(&format!("splits/{name}")) else {
            return;
        };
        unpack(bytes, &mut child, depth + 1);
        out.absorb(child);
    }
}

/// Writes `zip.txt`: every entry, its headers, and what each release does
/// with it.
fn listing(zip: &Zip<'_>, out: &mut Out) {
    let mut t = String::from(
        "ordinal  method  compressed  uncompressed  crc32       local     rank  name\n",
    );
    for e in zip.entries() {
        let _ = writeln!(
            t,
            "{:>7}  {:>6}  {:>10}  {:>12}  {:#010x}  {:#08x}  {:>4}  {}",
            e.ordinal(),
            e.method().raw(),
            e.compressed_size(),
            e.uncompressed_size(),
            e.crc32(),
            e.local_offset(),
            e.duplicate_rank(),
            e.name_str()
        );
        if let Err(err) = e.local() {
            let _ = writeln!(t, "         ! local header: {err}");
        }
        for api in RELEASES {
            let p = Platform::api(api);
            if let Some(r) = e.android_refusal(p) {
                let _ = writeln!(t, "         API {api} refuses it: {r:?}");
            }
        }
        if !matches!(e.method(), Method::Stored | Method::Deflated) {
            for api in RELEASES {
                let p = Platform::api(api);
                let _ = writeln!(
                    t,
                    "         API {api}: resources {:?}, extraction {:?}",
                    e.effective_method(p, AndroidReader::Resources),
                    e.effective_method(p, AndroidReader::Extraction)
                );
            }
        }
    }
    out.text("zip.txt", &t);
}

/// Reports what a bundle's index says.
fn bundle(zip: &Zip<'_>, out: &mut Out) {
    if let Some(b) = Bundle::parse(zip) {
        out.log(format_args!(
            "bundle: {:?}, index {}, {} member APKs",
            b.kind(),
            b.index().name_str(),
            b.members().count()
        ));
    }
    if let Some(aab) = apkscope::bundle::Aab::parse(zip) {
        for m in aab.modules() {
            out.log(format_args!(
                "app bundle module {}: {} DEX files",
                String::from_utf8_lossy(m.name()),
                m.dex().count()
            ));
        }
    }
}

/// Unpacks an ELF library: the assembly store it wraps, if any.
pub fn elf(data: &[u8], out: &mut Out) {
    match apkscope::store::find_in_elf_payload(data) {
        Ok(_) => store(data, "store", out),
        Err(e) => out.log(format_args!("ELF library without an assembly store ({e})")),
    }
}

/// Unpacks a .NET assembly store into `assemblies/<store>/`.
pub fn store(bytes: &[u8], name: &str, out: &mut Out) {
    let s = match AssemblyStore::parse(bytes) {
        Ok(s) => s,
        Err(e) => return out.error(format_args!("assembly store {name}"), e),
    };
    out.log(format_args!(
        "assembly store {name}: format {}, ABI {:?}, 64-bit {}, store id {:?}, index {} entries ({:?})",
        s.format(),
        s.abi(),
        s.is_64bit(),
        s.store_id(),
        s.index().len(),
        s.index().width()
    ));
    let mut scratch = Vec::new();
    for a in s.assemblies() {
        let a = match a {
            Ok(a) => a,
            Err(e) => {
                out.error(format_args!("assembly store {name}"), e);
                break;
            }
        };
        let file = a.name.map_or_else(
            || format!("assembly-{}.dll", a.index),
            |n| String::from_utf8_lossy(n).into_owned(),
        );
        match s.read(&a, &mut scratch, &limits()) {
            Ok(d) => {
                out.log(format_args!(
                    "  {file}: {} bytes stored, {} bytes{}",
                    a.data.size,
                    d.len(),
                    if matches!(d, apkscope::store::AssemblyData::Decompressed(_)) {
                        " decompressed"
                    } else {
                        ""
                    }
                ));
                out.file(&format!("assemblies/{name}/{file}"), &d);
            }
            Err(e) => out.error(format_args!("assembly {file} of {name}"), e),
        }
        for (what, span) in [("pdb", a.debug), ("config", a.config)] {
            if let Some(span) = span {
                match s.span(span, "assembly store data") {
                    Ok(b) => out.file(&format!("assemblies/{name}/{file}.{what}"), b),
                    Err(e) => out.error(format_args!("{what} of {file}"), e),
                }
            }
        }
    }
}

/// Reports a format 1 store manifest.
fn store_manifest(bytes: &[u8], name: &str, out: &mut Out) {
    for e in StoreManifest::new(bytes) {
        match e {
            Ok(e) => out.log(format_args!(
                "store manifest {name}: store {} index {} {}",
                e.store_id,
                e.index,
                String::from_utf8_lossy(e.name)
            )),
            Err(e) => out.error(format_args!("store manifest {name}"), e),
        }
    }
}

/// Reports an ART profile or profile metadata in `profiles.txt`.
pub fn profile(bytes: &[u8], name: &str, out: &mut Out) {
    let mut t = String::new();
    let mut scratch = Vec::new();
    if bytes.starts_with(b"prm\0") {
        match ProfileMetadata::parse(bytes, &mut scratch, &limits()) {
            Ok(m) => {
                let _ = writeln!(t, "{name}: profile metadata");
                for d in m.dex_files() {
                    match d {
                        Ok(d) => {
                            let _ = writeln!(
                                t,
                                "  dex {} {}: {} types, classes {:?}",
                                d.index,
                                String::from_utf8_lossy(d.key),
                                d.type_count,
                                d.classes().collect::<Vec<_>>()
                            );
                        }
                        Err(e) => out.error(format_args!("profile metadata {name}"), e),
                    }
                }
            }
            Err(e) => out.error(format_args!("profile metadata {name}"), e),
        }
    } else {
        match Profile::parse(bytes, &mut scratch, &limits()) {
            Ok(p) => {
                let _ = writeln!(t, "{name}: profile {:?}", p.version());
                for d in p.dex_files() {
                    let d = match d {
                        Ok(d) => d,
                        Err(e) => {
                            out.error(format_args!("profile {name}"), e);
                            break;
                        }
                    };
                    let _ = writeln!(
                        t,
                        "  dex {} {}: checksum {:#010x}, {} methods, {} types",
                        d.index,
                        String::from_utf8_lossy(d.key),
                        d.checksum,
                        d.method_count,
                        d.type_count
                    );
                    match d.classes() {
                        Ok(c) => {
                            let _ = writeln!(t, "    classes {:?}", c.collect::<Vec<_>>());
                        }
                        Err(e) => out.error(format_args!("profile {name} classes"), e),
                    }
                    match d.hot_methods() {
                        Ok(h) => {
                            let hot: Vec<_> = h.filter_map(Result::ok).collect();
                            let _ = writeln!(t, "    hot methods {hot:?}");
                        }
                        Err(e) => out.error(format_args!("profile {name} methods"), e),
                    }
                    let mut flagged = String::new();
                    match d.flagged_methods() {
                        Ok(methods) => {
                            for m in methods {
                                match m {
                                    Ok((m, f)) => {
                                        let _ = write!(flagged, " {m}:{f:#x}");
                                    }
                                    Err(e) => {
                                        out.error(format_args!("profile {name} method flags"), e);
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => out.error(format_args!("profile {name} method flags"), e),
                    }
                    let _ = writeln!(t, "    method flags{flagged}");
                }
            }
            Err(e) => out.error(format_args!("profile {name}"), e),
        }
    }
    out.append("profiles.txt", &t);
}
