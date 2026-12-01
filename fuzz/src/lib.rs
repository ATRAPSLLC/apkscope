//! Shared driver for the apkscope fuzz targets.
//!
//! Each target parses its input with one reader and then calls every public
//! accessor through [`touch`] and [`show`], so a hang, an unbounded allocation
//! or a deep recursion anywhere behind the public API shows up as a libFuzzer
//! crash (timeout, `-rss_limit_mb`, `-malloc_limit_mb` or a stack overflow).
//! The crate's own lints already forbid panics, indexing and unchecked
//! arithmetic, so those are not what the targets look for.

use std::collections::HashSet;
use std::fmt::{self, Debug, Display, Write};
use std::hint::black_box;

/// A formatter target that only counts, so formatting runs in full
/// (`std::io::sink` skips formatting altogether).
struct Count(usize);

impl Write for Count {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 = self.0.wrapping_add(s.len());
        Ok(())
    }
}

/// Formats `value` with `Debug`, so every field is read.
pub fn touch<T: Debug>(value: T) {
    let mut count = Count(0);
    let _ = write!(count, "{value:?}");
    black_box(count.0);
    black_box(value);
}

/// Formats `value` with `Display`.
pub fn show<T: Display>(value: T) {
    let mut count = Count(0);
    let _ = write!(count, "{value}");
    black_box(count.0);
}

use apkscope::{
    Apk, Arsc, Axml, Dex, Limits, Notes, Platform, Zip,
    dalvik::{decode, payload::payload},
    zip::AndroidReader,
    arsc::{Config, PackageChunk},
    axml::{Event, NoNames},
    bundle::{Aab, ApkmInfo, Bundle, Toc, XapkManifest},
    kotlin::KotlinMetadata,
    layout::Layout,
    profile::{Profile, ProfileMetadata},
    store::{AssemblyStore, StoreManifest, find_in_elf_payload},
    proto::{ProtoTable, XmlNode, XmlNodeWalk},
    manifest::{Manifest, NoTable, lite_int, write_lite_string},
    wire::{Fields, Value},
    sign::{
        Scheme, Signing, V4Signature,
        jar::{self, JarManifest},
    },
    dex::{
        annotation::{AnnotationSet, AnnotationSetRefList},
        code::{CodeItem, CodeUnits},
        value::EncodedValue,
    },
};

/// The limits every target runs with: small enough that hostile nesting and
/// note floods are bounded.
pub fn limits() -> Limits {
    Limits::NONE
        .with_value_depth(32)
        .with_notes(256)
        .with_xml_depth(64)
        .with_xml_nodes(100_000)
        .with_reference_depth(16)
        .with_zip_entries(10_000)
        .with_inflate_bytes(16 << 20)
        .with_inflate_ratio(1024)
        .with_lineage_nodes(64)
        .with_string_bytes(1 << 16)
        .with_table_items(4096)
        .with_metadata_bytes(1 << 20)
        .with_audit_steps(1 << 22)
}

/// Work left for the nested walks of one input, and the items already
/// walked. Items shared by many references are read once per reference (the
/// views are lazy and keep no cache), and items that overlap can each be as
/// large as the input, so the harness bounds its own re-walking: every
/// value, annotation set, directory entry and call site it visits costs a
/// unit. The crate's own walks (`audit`) read each item once.
struct Budget(u32, HashSet<(u8, u32)>);

impl Budget {
    /// Returns whether item `off` of kind `kind` is walked for the first time.
    fn first(&mut self, kind: u8, off: u32) -> bool {
        self.1.insert((kind, off))
    }

    /// Spends one unit; returns whether there was one.
    fn spend(&mut self) -> bool {
        if self.0 == 0 {
            return false;
        }
        self.0 -= 1;
        true
    }
}

/// Walks an encoded value and its children.
fn value(v: &EncodedValue<'_>, budget: &mut Budget) {
    if !budget.spend() {
        return;
    }
    match v {
        EncodedValue::Array(a) => {
            touch((a.offset(), a.len()));
            a.iter().flatten().for_each(|x| value(&x, budget));
        }
        EncodedValue::Annotation(a) => {
            touch((a.offset(), a.type_idx(), a.len()));
            a.elements().flatten().for_each(|e| value(&e.value, budget));
        }
        leaf => touch(leaf),
    }
}

/// Walks an annotation set at `off`.
fn set(dex: &Dex<'_>, off: u32, limits: &Limits, budget: &mut Budget) {
    if !budget.spend() || !budget.first(0, off) {
        return;
    }
    if let Ok(s) = AnnotationSet::parse(dex.data(), off as usize, limits) {
        for item in s.iter() {
            // Every entry costs, read or not: a set of failing entries
            // shared by many members is work all the same.
            if !budget.spend() {
                return;
            }
            let Ok(item) = item else {
                continue;
            };
            touch(item.visibility());
            let _ = dex.system_annotation(&item).map(|a| touch(a));
            value(&EncodedValue::Annotation(item.annotation()), budget);
        }
    }
}

/// Parses `data` as a DEX file and calls every accessor on everything in it.
pub fn exercise_dex(data: &[u8]) {
    let limits = limits();
    let Ok((dex, mut notes)) = Dex::parse_with(data, &limits) else {
        return;
    };
    let mut budget = Budget(200_000, HashSet::new());
    dex.audit(&limits, &mut notes);
    exercise_notes(&notes);
    touch(dex.header());
    touch(dex.computed_checksum());
    for t in dex.types() {
        let _ = dex.type_descriptor(t.descriptor_idx().get().into()).map(|s| show(s.to_str_lossy()));
    }
    for i in 0..dex.strings().len().min(100_000) {
        if let Ok(s) = dex.string((i as u32).into()) {
            let _ = s.check();
            touch(s.chars().count());
            let _ = s.to_str().map(|x| touch(x));
        }
    }
    // Prototypes can share one long parameter list: each is read up to a
    // bound, so the walk stays linear in the number of prototypes.
    for i in 0..dex.protos().len() {
        let _ = dex.proto((i as u32).into()).map(|p| touch(p.parameters.iter().take(256).count()));
    }
    for i in 0..dex.fields().len() {
        if let Ok(f) = dex.field((i as u32).into())
            && let Ok(k) = f.key()
        {
            show(k);
        }
    }
    for i in 0..dex.methods().len() {
        if let Ok(m) = dex.method((i as u32).into())
            && let Ok(k) = m.key()
        {
            show(k);
        }
    }
    for h in dex.method_handles() {
        touch(h.target());
    }
    for c in dex.call_sites() {
        if !budget.spend() {
            break;
        }
        if let Ok(a) = c.array(dex.data(), &limits) {
            value(&EncodedValue::Array(a), &mut budget);
        }
    }
    let hidden = dex.hidden_api().ok().flatten();
    let mut roles = vec![apkscope::dex::roles::StringRole::default(); dex.strings().len().min(1 << 20)];
    dex.string_roles(&mut roles);
    let mut bits = Vec::new();
    dex.defined(&mut bits);
    touch(dex.external_types(&bits).count());
    for class in dex.classes() {
        let _ = class.descriptor();
        if budget.first(3, class.def().interfaces_off()) {
            let _ = class.interfaces().map(|l| touch(l.iter().take(256).count()));
        }
        let _ = class.source_file();
        if let Ok(Some(a)) = class.static_values(&limits) {
            value(&EncodedValue::Array(a), &mut budget);
        }
        if budget.first(4, class.def().annotations_off())
            && let Ok(Some(dir)) = class.annotations()
        {
            set(&dex, dir.class_annotations_off(), &limits, &mut budget);
            for m in dir.fields().iter().chain(dir.methods().iter()) {
                if !budget.spend() {
                    break;
                }
                set(&dex, m.annotations_off(), &limits, &mut budget);
            }
            for p in dir.parameters() {
                if !budget.spend() {
                    break;
                }
                if let Ok(list) = AnnotationSetRefList::parse(dex.data(), p.annotations_off() as usize, &limits) {
                    for s in list.iter().flatten().flatten() {
                        set(&dex, s.offset() as u32, &limits, &mut budget);
                    }
                }
            }
        }
        if let Some(h) = hidden.and_then(|h| h.class_flags(class.index().get())) {
            touch(h.take(1000).count());
        }
        if !budget.first(5, class.def().class_data_off()) {
            continue;
        }
        let Ok(Some(data)) = class.data() else {
            continue;
        };
        touch(data.fields().count());
        for m in data.methods().flatten() {
            if m.code_off == 0 || !budget.first(1, m.code_off) {
                continue;
            }
            let Ok(code) = dex.code_at(m.code_off) else {
                continue;
            };
            touch(code.insns().iter().fold(0_u32, |a, u| a.wrapping_add(u32::from(u))));
            // Tries can share one long handler: each is read up to a bound.
            for t in code.tries().iter().take(4096) {
                if let Ok(h) = code.handler_at(t.handler_off()) {
                    touch(h.pairs().take(256).count());
                    let _ = h.catch_all();
                }
            }
            let _ = code.end();
            if budget.first(2, code.debug_info_off())
                && let Ok(info) = dex.debug_info_at(code.debug_info_off())
            {
                touch(info.parameter_names().count());
                touch(info.events().take(1 << 20).count());
            }
        }
    }
    // Kotlin metadata on every class.
    let kotlin_limits = limits.clone();
    let mut scratch = Vec::new();
    for class in dex.classes().take(256) {
        let Ok(Some(dir)) = class.annotations() else { continue };
        if dir.class_annotations_off() == 0 {
            continue;
        }
        let Ok(set) = AnnotationSet::parse(dex.data(), dir.class_annotations_off() as usize, &kotlin_limits) else {
            continue;
        };
        for item in set.iter().take(16) {
            let Ok(item) = item else { break };
            let Ok(Some(meta)) = KotlinMetadata::from_annotation(&dex, item.annotation()) else { continue };
            touch(meta.kind());
            let mut count = Count(0);
            touch(meta.write_version(&mut count));
            for part in meta.facade_parts().into_iter().flatten().take(64) {
                touch(part.map(|p| p.raw().len()));
            }
            let Ok(Some(decoded)) = meta.decode(&mut scratch, &kotlin_limits) else { continue };
            if let Ok(Some(n)) = decoded.class_name() {
                touch(decoded.write_name(n, &mut count));
            }
            if let Ok(fs) = decoded.functions() {
                for f in fs.take(64) {
                    if let Ok(f) = f {
                        touch(decoded.write_name(f, &mut count));
                    }
                }
            }
            black_box(count.0);
        }
    }
}

/// Formats every note.
pub fn exercise_notes(notes: &Notes) {
    for n in notes {
        touch(n);
        show(n.kind.describe());
    }
}

/// Decodes `data` as a method's code units at every offset: the round trip
/// through the encoder must give the units back, and payloads, flow and
/// successors must not fail in any way but an error.
pub fn exercise_dalvik(data: &[u8]) {
    let units = CodeUnits::new(data, 0);
    let mut item = vec![0_u8; 16];
    item[0] = 0xff;
    item[12..16].copy_from_slice(&(units.len() as u32).to_le_bytes());
    item.extend_from_slice(units.as_bytes());
    let Ok(code) = CodeItem::parse(&item, 0) else {
        return;
    };
    for pc in 0..units.len().min(4096) as u32 {
        let Ok(insn) = decode(units, pc) else {
            continue;
        };
        touch(insn);
        touch(insn.flow());
        touch(insn.registers().iter().count());
        touch(insn.index());
        let mut out = [0_u16; 5];
        if let Some(n) = insn.encode(&mut out) {
            for (k, &u) in out[..n].iter().enumerate() {
                assert_eq!(Some(u), units.get(pc as usize + k), "round trip at {pc}: {insn:?}");
            }
        }
        if let Ok(p) = payload(units, &insn) {
            touch(p);
        }
        if let Ok(s) = code.successors(&insn) {
            touch(s.take(1 << 16).count());
        }
        touch(code.handlers_covering(pc).count());
    }
    touch(code.instructions().count());
}

/// Parses `data` as a ZIP archive and an APK, reads every entry within the
/// limits, and asks every Android rule for every release studied.
pub fn exercise_zip(data: &[u8]) {
    let limits = limits();
    let Ok(zip) = Zip::parse(data, &limits) else {
        return;
    };
    exercise_notes(zip.notes());
    touch(zip.prefix().len());
    touch(zip.signing_block());
    let mut scratch = Vec::new();
    for (i, e) in zip.entries().enumerate() {
        if i >= 4096 {
            break;
        }
        touch(e.name_str());
        touch(e.local_sizes());
        touch(e.data_range());
        if let Ok(r) = zip.read(&e, &mut scratch, &limits) {
            touch(r.crc_matches);
        }
        for api in [21, 23, 28, 31, 36] {
            let p = Platform::api(api);
            touch(e.android_refusal(p));
            touch(e.effective_method(p, AndroidReader::Resources));
            touch(e.effective_method(p, AndroidReader::Extraction));
        }
        touch(zip.all_by_name(e.name()).count());
    }
    for api in [21, 23, 28, 31, 36] {
        touch(zip.android_refusal(Platform::api(api)));
    }
    if let Ok(apk) = Apk::parse(data, &limits) {
        touch(apk.dex_entries().count());
        touch(apk.native_libraries().count());
    }
}

/// Counts what a writer produces, refusing past a bound so the harness
/// output stays small.
struct Bounded(usize);

impl Write for Bounded {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0 = self.0.saturating_add(s.len());
        if self.0 > 1 << 20 {
            return Err(core::fmt::Error);
        }
        Ok(())
    }
}

/// Parses `data` as a binary XML document and walks it every way the crate
/// offers: events (lenient and as Android 17), the root and its children,
/// every string and style of the pool, the audit, the refusal per release
/// and both text writers.
pub fn exercise_axml(data: &[u8]) {
    let limits = limits();
    let Ok(doc) = Axml::parse(data, &limits) else {
        return;
    };
    exercise_notes(doc.notes());
    for api in [21, 23, 24, 28, 35, 37] {
        touch(doc.android_refusal(Platform::api(api)));
    }
    let pool = doc.pool();
    touch(pool.faults().count());
    for i in 0..pool.len().min(4096) {
        if let Ok(s) = pool.lookup(i) {
            touch(s.chars().count());
            touch(s.is_well_formed());
        }
        if let Some(spans) = pool.style(i) {
            touch(spans.take(64).count());
        }
    }
    for event in doc.events() {
        let Ok(event) = event else { break };
        touch(event.node().line());
        if let Event::StartElement(e) = event {
            touch(e.name());
            touch(e.flag());
            for a in e.attributes() {
                if let Ok(a) = a {
                    touch(a.name());
                    touch(a.resource_id());
                    touch(a.value());
                    touch(a.raw_value());
                }
            }
        }
    }
    touch(doc.events_for(Platform::LATEST).count());
    // The document as a layout.
    if let Ok(layout) = Layout::new(&doc) {
        let mut stack = vec![layout.root()];
        let mut budget = 4096_u32;
        while let Some(v) = stack.pop() {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                break;
            }
            let mut count = Count(0);
            touch(v.write_class_name(&mut count));
            touch((v.kind(), v.id(), v.style(), v.include_target(), v.is_unqualified()));
            touch(v.width(&NoTable));
            for c in v.children().take(64) {
                let Ok(c) = c else { break };
                if stack.len() < 256 {
                    stack.push(c);
                }
            }
        }
    }
    if let Ok(Some(root)) = doc.root() {
        touch(doc.children(&root).take(1024).count());
    }
    let mut notes = Notes::new(&limits);
    doc.audit(&mut notes);
    exercise_notes(&notes);
    touch(doc.write_xmltree(Platform::LATEST, &mut Bounded(0)));
    touch(doc.write_xml(&NoNames, &mut Bounded(0)));
}

/// Parses `data` as a resource table and reads it every way the crate
/// offers: faults and refusals per release, every chunk of every package,
/// every entry with its value or map, the qualifiers of every type chunk,
/// and the choice of a value for a few device configurations.
pub fn exercise_arsc(data: &[u8]) {
    let limits = limits();
    let Ok(arsc) = Arsc::parse(data, &limits) else {
        return;
    };
    exercise_notes(arsc.notes());
    touch(arsc.faults().count());
    for api in [21, 24, 26, 28, 29, 30, 31, 33, 34, 35, 37] {
        touch(arsc.android_refusal(Platform::api(api)));
    }
    let requests = [
        Config::default(),
        Config::default().with_density(480).with_sdk_version(34).with_bcp47_locale("en-GB"),
        Config::default().with_density(120).with_bcp47_locale("sr-Latn-RS").with_orientation(2),
    ];
    let mut budget = 20_000_u32;
    for package in arsc.packages().take(16) {
        touch(package.name().to_string());
        touch(package.type_strings().map(|p| p.len()));
        for chunk in package.chunks().take(4096) {
            match chunk {
                PackageChunk::TypeSpec(s) => touch(s.flags(0)),
                PackageChunk::Type(t) => {
                    let mut text = Bounded(0);
                    touch(t.config().config().write_qualifiers(&mut text));
                    for (index, entry) in t.entries() {
                        budget = budget.saturating_sub(1);
                        if budget == 0 {
                            return;
                        }
                        let Ok(entry) = entry else { continue };
                        touch(entry.value());
                        if let Some(map) = entry.map() {
                            touch(map.items().take(256).count());
                        }
                        let id = apkscope::res::ResId(
                            (package.id() << 24) | (u32::from(t.id()) << 16) | u32::from(index),
                        );
                        for request in &requests {
                            touch(arsc.resolve_value(id, request).map(|r| r.map(|r| r.value())));
                        }
                    }
                }
                PackageChunk::Library(l) => touch(l.entries().take(64).count()),
                PackageChunk::Overlayable(o) => touch(o.policies().take(64).count()),
                PackageChunk::StagedAlias(a) => touch(a.pairs().take(64).count()),
                other => touch(other),
            }
        }
    }
}

/// Reads a binary XML document as a manifest: the attributes both parsers
/// read, the SDK levels, the components with their names, filters and
/// export, and the refusal on several releases.
pub fn exercise_manifest(data: &[u8]) {
    let limits = limits();
    let Ok(doc) = Axml::parse(data, &limits) else {
        return;
    };
    let Ok(m) = Manifest::new(&doc) else {
        return;
    };
    let mut count = Count(0);
    if let Some(a) = m.package() {
        touch(write_lite_string(&a, &mut count));
    }
    touch(lite_int(m.lite_attribute("versionCode").as_ref()));
    touch(m.item().get(apkscope::manifest::attr::VERSION_CODE, &NoTable).map(|t| t.get_integer()));
    touch(m.sdk(&NoTable));
    for api in [21, 23, 29, 30, 31, 37] {
        let platform = Platform::api(api);
        touch(m.android_refusal(platform, &NoTable));
    }
    for p in m.uses_permissions().take(256) {
        if let Ok(p) = p {
            touch(p.name());
        }
    }
    let Ok(Some(app)) = m.application() else {
        return;
    };
    for c in app.components().take(64) {
        let Ok(c) = c else { break };
        touch(c.write_class_name(&NoTable, &mut count));
        touch(c.exported(Platform::LATEST, &NoTable));
        for f in c.intent_filters().take(16) {
            let Ok(f) = f else { break };
            touch(f.actions().take(64).count());
            touch(f.categories().take(64).count());
            touch(f.action_count(Platform::api(29)));
        }
    }
    black_box(count.0);
}

/// Reads arbitrary bytes as a signed archive (the signing block, every
/// scheme, the stamp, the content digests), as a v4 signature file and as
/// a JAR manifest checked against itself as signature file.
pub fn exercise_sign(data: &[u8]) {
    if let Ok(signing) = Signing::find(data) {
        if let Some(block) = signing.block() {
            touch(block.fault());
            for p in block.pairs().take(64) {
                touch(p);
            }
        }
        for p in signing.other_pairs().take(64) {
            touch(p);
        }
        for scheme in [Scheme::V2, Scheme::V3, Scheme::V31, Scheme::V32] {
            let Ok(Some(b)) = signing.scheme(scheme) else { continue };
            let Ok(signers) = b.signers() else { continue };
            for signer in signers.take(16) {
                let Ok(signer) = signer else { continue };
                touch(signer.signed_data().len());
                for d in signer.digests().take(16) {
                    if let Ok(d) = d {
                        touch(signing.check(&d, Platform::LATEST));
                    }
                }
                touch(signer.certificates().take(16).count());
                touch(signer.attributes().take(16).count());
                touch(signer.signatures().take(16).count());
                touch(signer.best_signature(Platform::api(28)));
                touch((signer.sdk(), signer.signed_sdk(), signer.public_key().len()));
                if let Ok(Some(l)) = signer.lineage() {
                    touch(l.version());
                    for level in l.levels(&limits()).take(16) {
                        touch(level);
                    }
                }
            }
        }
        if let Ok(Some(stamp)) = signing.stamp() {
            touch(stamp.certificate().len());
            for s in stamp.schemes().take(16) {
                if let Ok(s) = s {
                    touch(s.signatures.take(16).count());
                }
            }
            touch(stamp.lineage());
            if let Ok(attrs) = stamp.attributes() {
                touch(attrs.take(16).count());
            }
        }
    }
    if let Ok(v4) = V4Signature::parse(data) {
        touch(v4.version());
        let h = v4.hashing_info();
        let s = v4.signing_info();
        if let (Ok(Some(h)), Ok(Some(s))) = (h, s) {
            let mut n = 0_usize;
            V4Signature::write_signed_data(&h, &s, data.len() as u64, &mut |b| n += b.len());
            touch(n);
        }
        if let Ok(blocks) = v4.blocks() {
            touch(blocks.take(16).count());
        }
    }
    if let Ok(m) = JarManifest::parse(data) {
        for a in m.main_attributes().take(256) {
            if let Ok(a) = a {
                show(a.value);
            }
        }
        for s in m.sections().take(256) {
            if let Ok(s) = s {
                show(s.name);
                touch(jar::check_digest(s.attributes(), "-Digest", s.bytes()));
            }
        }
        touch(jar::check_signature_file(&m, &m));
        touch(jar::android_apk_signed(&m, Platform::LATEST));
    }
}

/// Reads arbitrary bytes as an archive of APKs or an AAB, and as each kind
/// of bundle index (`toc.pb`, `info.json`, `manifest.json`).
pub fn exercise_bundle(data: &[u8]) {
    let limits = limits();
    if let Ok(zip) = Zip::parse(data, &limits) {
        if let Some(b) = Bundle::parse(&zip) {
            touch(b.kind());
            touch(b.members().take(256).count());
            touch(b.expansions().take(256).count());
        }
        if let Some(aab) = Aab::parse(&zip) {
            touch(aab.config().is_some());
            for m in aab.modules().take(64) {
                touch(m.resources().is_some());
                touch(m.dex().take(64).count());
                touch(m.entries().take(256).count());
            }
        }
    }
    let toc = Toc::new(data);
    touch(toc.package_name());
    for v in toc.variants().take(64) {
        let Ok(v) = v else { break };
        touch(v.number());
        for set in v.apk_sets().take(64) {
            let Ok(set) = set else { break };
            touch(set.module_name());
            for apk in set.apks().take(256) {
                touch(apk);
            }
        }
    }
    if let Ok(m) = XapkManifest::parse(data, &limits) {
        touch(m.package_name().map(|v| v.map(|s| s.to_string())));
        touch(m.version_code().map(|v| v.map(|s| s.to_string())));
        if let Ok(splits) = m.split_apks() {
            for s in splits.take(256) {
                touch(s.map(|s| (s.file.map(|f| f.to_string()), s.id.map(|i| i.to_string()))));
            }
        }
    }
    if let Ok(i) = ApkmInfo::parse(data, &limits) {
        touch(i.package_name().map(|v| v.map(|s| s.to_string())));
        touch(i.version_name().map(|v| v.map(|s| s.to_string())));
    }
}

/// Reads arbitrary bytes as a protobuf message, descending into every
/// length-delimited field up to a fixed depth.
pub fn exercise_wire(data: &[u8]) {
    let mut stack = vec![Fields::of(data)];
    let mut budget = 100_000_u32;
    while let Some(top) = stack.last_mut() {
        let Some(field) = top.next() else {
            stack.pop();
            continue;
        };
        budget = budget.saturating_sub(1);
        if budget == 0 {
            break;
        }
        let Ok(field) = field else { continue };
        touch(field.as_u64());
        touch(field.as_str());
        if let (Value::Bytes(..), Some(inner)) = (field.value, field.message()) {
            if stack.len() < 32 {
                stack.push(inner);
            }
        }
    }
    // The same bytes as aapt2's XML and table messages.
    for node in XmlNodeWalk::new(XmlNode::parse(data), 32).take(4096) {
        let Ok((node, _)) = node else { break };
        if let Ok(Some(e)) = node.element() {
            touch(e.name());
            for a in e.attributes().take(64) {
                let Ok(a) = a else { break };
                touch((a.name(), a.value(), a.resource_id(), a.compiled()));
            }
        }
    }
    for p in ProtoTable::parse(data).packages().take(16) {
        let Ok(p) = p else { break };
        touch((p.id(), p.name()));
        for t in p.types().take(64) {
            let Ok(t) = t else { break };
            for e in t.entries().take(256) {
                let Ok(e) = e else { break };
                for v in e.values().take(16) {
                    let Ok(v) = v else { break };
                    touch((v.item(), v.is_compound()));
                }
            }
        }
    }
}

/// Reads arbitrary bytes as an ART profile and as profile metadata: every
/// dex file, its classes, hot methods and method flags.
pub fn exercise_profile(data: &[u8]) {
    let limits = limits();
    let mut scratch = Vec::new();
    if let Ok(p) = Profile::parse(data, &mut scratch, &limits) {
        touch(p.version());
        for d in p.dex_files().take(64) {
            let Ok(d) = d else { break };
            touch((d.key, d.checksum, d.method_count, d.type_count));
            if let Ok(c) = d.classes() {
                touch(c.take(4096).count());
            }
            if let Ok(h) = d.hot_methods() {
                touch(h.take(4096).count());
            }
            for m in 0..d.method_count.min(64) {
                touch(d.method_flags(m));
            }
            if let Ok(all) = d.flagged_methods() {
                touch(all.take(1 << 16).count());
            }
        }
    }
    let mut scratch = Vec::new();
    if let Ok(m) = ProfileMetadata::parse(data, &mut scratch, &limits) {
        for d in m.dex_files().take(64) {
            let Ok(d) = d else { break };
            touch((d.index, d.key, d.type_count, d.classes().take(4096).count()));
        }
    }
}

/// Reads arbitrary bytes as an assembly store (raw or ELF-wrapped), as an
/// ELF library holding one, and as a format 1 manifest: every index entry,
/// assembly and image, decompressed.
pub fn exercise_store(data: &[u8]) {
    let limits = limits();
    touch(find_in_elf_payload(data));
    if let Ok(s) = AssemblyStore::parse(data) {
        touch((s.format(), s.abi(), s.is_64bit(), s.store_id()));
        touch(s.index().iter().take(4096).count());
        let (g32, g64) = s.global_index();
        touch((g32.iter().take(4096).count(), g64.iter().take(4096).count()));
        let mut scratch = Vec::new();
        for a in s.assemblies().take(256) {
            let Ok(a) = a else { break };
            touch(s.compression(&a));
            touch(s.read(&a, &mut scratch, &limits).map(|d| d.len()));
        }
    }
    for e in StoreManifest::new(data).take(256) {
        touch(e);
    }
}

/// The clean fixtures the structure-aware target starts from.
const SEEDS: [&[u8]; 5] = [
    include_bytes!("../../tests/samples/hello/hello.apk"),
    include_bytes!("../../tests/samples/arsc/arsc.apk"),
    include_bytes!("../../tests/samples/hello/classes.dex"),
    include_bytes!("../../tests/samples/dex/d8-api26.dex"),
    include_bytes!("../../tests/samples/container/container.dex"),
];

/// Reads a little-endian `u16` at `at`.
fn get16(d: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?)))
}

/// Reads a little-endian `u32` at `at`.
fn get32(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// Writes the low `width` bytes of `value` at `at`, if they fit.
fn put(d: &mut [u8], at: usize, width: usize, value: u32) {
    if let Some(slot) = at.checked_add(width).and_then(|end| d.get_mut(at..end)) {
        slot.copy_from_slice(&value.to_le_bytes()[..width]);
    }
}

/// The offsets of a ZIP's end record and central records, as APPNOTE lays
/// them out.
fn zip_layout(d: &[u8]) -> Option<(usize, Vec<usize>)> {
    let e = (0..=d.len().checked_sub(22)?)
        .rev()
        .find(|&i| d.get(i..i + 4) == Some(b"PK\x05\x06"))?;
    let mut at = get32(d, e + 16)?;
    let mut records = Vec::new();
    for _ in 0..get16(d, e + 10)?.min(4096) {
        if d.get(at..at + 4) != Some(b"PK\x01\x02") {
            break;
        }
        records.push(at);
        at = at
            .checked_add(46)?
            .checked_add(get16(d, at + 28)?)?
            .checked_add(get16(d, at + 30)?)?
            .checked_add(get16(d, at + 32)?)?;
    }
    Some((e, records))
}

/// Applies one structural mutation `(kind, which, value)` to `d`: a field
/// of a central record, a local header or the end record of a ZIP; a word
/// of a DEX header; a prefix with the ZIP offsets moved; truncation; or a
/// word anywhere.
fn mutate(d: &mut Vec<u8>, kind: u8, which: u8, value: u32) {
    let which = usize::from(which);
    let zip = zip_layout(d);
    match (kind % 7, zip) {
        (0, Some((_, records))) if !records.is_empty() => {
            const FIELDS: [(usize, usize); 9] =
                [(8, 2), (10, 2), (16, 4), (20, 4), (24, 4), (28, 2), (30, 2), (32, 2), (42, 4)];
            let r = records[which % records.len()];
            let (at, w) = FIELDS[(which / 7) % FIELDS.len()];
            put(d, r + at, w, value);
        }
        (1, Some((_, records))) if !records.is_empty() => {
            const FIELDS: [(usize, usize); 7] = [(6, 2), (8, 2), (14, 4), (18, 4), (22, 4), (26, 2), (28, 2)];
            let r = records[which % records.len()];
            if let Some(local) = get32(d, r + 42) {
                let (at, w) = FIELDS[(which / 7) % FIELDS.len()];
                put(d, local + at, w, value);
            }
        }
        (2, Some((e, _))) => {
            const FIELDS: [(usize, usize); 6] = [(4, 2), (6, 2), (8, 2), (10, 2), (12, 4), (16, 4)];
            let (at, w) = FIELDS[which % FIELDS.len()];
            put(d, e + at, w, value);
        }
        (3, zip) => {
            // A prefix: other bytes, or the start of the input itself.
            let len = (value % 4096) as usize;
            let prefix: Vec<u8> = d.iter().copied().cycle().take(len).collect();
            if let Some((e, records)) = zip.filter(|_| which % 2 == 0) {
                for r in records {
                    if let Some(v) = get32(d, r + 42) {
                        put(d, r + 42, 4, (v + len) as u32);
                    }
                }
                if let Some(v) = get32(d, e + 16) {
                    put(d, e + 16, 4, (v + len) as u32);
                }
            }
            d.splice(0..0, prefix);
        }
        (4, _) => {
            if !d.is_empty() {
                let len = value as usize % d.len();
                d.truncate(len);
            }
        }
        (5, _) => {
            // A DEX header word (0x70 bytes, 28 words).
            put(d, (which % 28) * 4, 4, value);
        }
        _ => {
            if !d.is_empty() {
                let at = (value as usize).wrapping_mul(2654435761) % d.len();
                put(d, at & !3, 4, value.rotate_left(u32::from(which as u8 % 32)));
            }
        }
    }
}

/// Picks a fixture by the first byte, applies the mutations the rest of
/// the input encodes (6 bytes each: kind, which, a `u32` value), and runs
/// every reader that applies over the result and over every entry it holds.
pub fn exercise_mutated(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let mut d = SEEDS[usize::from(pick) % SEEDS.len()].to_vec();
    for m in rest.chunks_exact(6).take(16) {
        let value = u32::from_le_bytes([m[2], m[3], m[4], m[5]]);
        mutate(&mut d, m[0], m[1], value);
    }
    exercise_zip(&d);
    exercise_sign(&d);
    exercise_dex(&d);
    let limits = limits();
    if let Ok(zip) = Zip::parse(&d, &limits) {
        let mut scratch = Vec::new();
        for e in zip.entries().take(64) {
            let Ok(read) = zip.read(&e, &mut scratch, &limits) else {
                continue;
            };
            let bytes = read.data.to_vec();
            let name = e.name();
            if name.ends_with(b".dex") {
                exercise_dex(&bytes);
                exercise_dalvik(&bytes);
            } else if name == b"resources.arsc" {
                exercise_arsc(&bytes);
            } else if name.ends_with(b".xml") {
                exercise_axml(&bytes);
                exercise_manifest(&bytes);
            }
        }
    }
}
