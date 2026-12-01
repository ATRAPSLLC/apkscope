//! DEX files: a summary, the strings, and one listing per class with its
//! members, disassembly, Kotlin metadata names and JNI names.

use std::fmt::Write as _;

use apkscope::{
    Dex,
    dex::{
        annotation::AnnotationSet,
        class::{Class, EncodedMethod},
        container::DexContainer,
        flags::FlagsOf,
        value::EncodedValue,
    },
    jni::JniNames,
    kotlin::KotlinMetadata,
};

use crate::{limits, out::Out};

/// Unpacks a DEX file (each entry of a 041 container) into `dex/<name>/`.
pub fn unpack(bytes: &[u8], name: &str, out: &mut Out) {
    let container = match DexContainer::parse_with(bytes, &limits()) {
        Ok((c, notes)) => {
            out.collected(name, &notes);
            c
        }
        Err(e) => return out.error(name, e),
    };
    for (i, d) in container.entries().enumerate() {
        match d {
            Ok(d) => {
                let dir = if i == 0 {
                    format!("dex/{name}")
                } else {
                    format!("dex/{name}@{i}")
                };
                file(&d, &dir, out);
            }
            Err(e) => {
                out.error(format_args!("{name} container entry {i}"), e);
                break;
            }
        }
    }
}

/// Unpacks one DEX file of a container into `dir`.
fn file(dex: &Dex<'_>, dir: &str, out: &mut Out) {
    let mut notes = apkscope::Notes::new(&limits());
    dex.audit(&limits(), &mut notes);
    out.collected(dir, &notes);
    let h = dex.header();
    let mut s = String::new();
    let _ = writeln!(s, "version {:?}", dex.version());
    let _ = writeln!(s, "header {h:#?}");
    let _ = writeln!(s, "checksum computed {:#010x}", dex.computed_checksum());
    if let Some(map) = dex.map() {
        let _ = writeln!(s, "map:");
        for item in map.items().iter() {
            let _ = writeln!(
                s,
                "  {:?} size {} offset {:#x}",
                item.item_type(),
                item.size(),
                item.item_offset()
            );
        }
    }
    let _ = writeln!(
        s,
        "{} strings, {} types, {} protos, {} fields, {} methods, {} classes",
        dex.strings().len(),
        dex.types().len(),
        dex.protos().len(),
        dex.fields().len(),
        dex.methods().len(),
        dex.class_defs().len()
    );
    out.text(&format!("{dir}/summary.txt"), &s);

    let mut strings = String::new();
    for i in 0..dex.strings().len() {
        match dex.string(apkscope::dex::ids::StringIdx(i as u32)) {
            Ok(st) => {
                let _ = writeln!(strings, "{i}: {}", st.to_str_lossy().escape_debug());
            }
            Err(e) => out.error(format_args!("{dir} string {i}"), e),
        }
    }
    out.text(&format!("{dir}/strings.txt"), &strings);

    let (mut classes, mut methods, mut instructions) = (0_usize, 0_usize, 0_usize);
    let mut scratch = Vec::new();
    for class in dex.classes() {
        classes += 1;
        let descriptor = class
            .descriptor()
            .map(|d| d.to_str_lossy().into_owned())
            .unwrap_or_else(|e| {
                out.error(format_args!("{dir} class {}", class.index().get()), e);
                format!("class-{}", class.index().get())
            });
        let mut t = String::new();
        let (m, n) = listing(dex, &class, &descriptor, &mut t, &mut scratch, dir, out);
        methods += m;
        instructions += n;
        let path = descriptor
            .trim_start_matches('L')
            .trim_end_matches(';')
            .to_owned();
        out.text(&format!("{dir}/classes/{path}.txt"), &t);
    }
    out.log(format_args!(
        "{dir}: {:?}, {classes} classes, {methods} methods, {instructions} instructions",
        dex.version()
    ));
}

/// Writes one class: its header, Kotlin metadata, fields and methods.
/// Returns the methods and instructions written.
fn listing(
    dex: &Dex<'_>,
    class: &Class<'_, '_>,
    descriptor: &str,
    t: &mut String,
    scratch: &mut Vec<u8>,
    dir: &str,
    out: &mut Out,
) -> (usize, usize) {
    let at = format!("{dir} {descriptor}");
    let _ = writeln!(t, "class {descriptor}");
    let _ = writeln!(
        t,
        "  flags {}",
        class.access_flags().display(FlagsOf::Class)
    );
    if let Some(s) = class.superclass() {
        match dex.type_descriptor(s) {
            Ok(d) => {
                let _ = writeln!(t, "  extends {}", d.to_str_lossy());
            }
            Err(e) => out.error(&at, e),
        }
    }
    match class.interfaces() {
        Ok(list) => {
            for i in list.iter().take(1024) {
                match dex.type_descriptor(i) {
                    Ok(d) => {
                        let _ = writeln!(t, "  implements {}", d.to_str_lossy());
                    }
                    Err(e) => out.error(&at, e),
                }
            }
        }
        Err(e) => out.error(&at, e),
    }
    match class.source_file() {
        Ok(Some(f)) => {
            let _ = writeln!(t, "  source {}", f.to_str_lossy());
        }
        Ok(None) => {}
        Err(e) => out.error(&at, e),
    }
    kotlin(dex, class, t, scratch, &at, out);
    match class.static_values(&limits()) {
        Ok(Some(values)) => {
            for (i, v) in values.iter().enumerate() {
                match v {
                    Ok(v) => {
                        let _ = writeln!(t, "  static value {i}: {}", short(dex, &v));
                    }
                    Err(e) => out.error(&at, e),
                }
            }
        }
        Ok(None) => {}
        Err(e) => out.error(&at, e),
    }
    let data = match class.data() {
        Ok(Some(d)) => d,
        Ok(None) => return (0, 0),
        Err(e) => {
            out.error(&at, e);
            return (0, 0);
        }
    };
    for f in data.fields() {
        match f.and_then(|f| Ok((f, dex.field(f.index)?.key()?))) {
            Ok((f, key)) => {
                let _ = writeln!(
                    t,
                    "  field {key} [{}]",
                    f.access_flags.display(FlagsOf::Field)
                );
            }
            Err(e) => out.error(&at, e),
        }
    }
    let (mut methods, mut instructions) = (0, 0);
    for m in data.methods() {
        match m {
            Ok(m) => {
                methods += 1;
                instructions += method(dex, &m, t, &at, out);
            }
            Err(e) => out.error(&at, e),
        }
    }
    (methods, instructions)
}

/// A value, short: strings and types by their text, others as stored.
fn short(dex: &Dex<'_>, v: &EncodedValue<'_>) -> String {
    let s = match v {
        EncodedValue::String(i) => dex.string(*i).map_or_else(
            |e| format!("string ({e})"),
            |s| format!("{:?}", s.to_str_lossy()),
        ),
        EncodedValue::Type(i) => dex
            .type_descriptor(*i)
            .map_or_else(|e| format!("type ({e})"), |s| s.to_str_lossy().into_owned()),
        other => format!("{other:?}"),
    };
    if s.len() > 200 {
        let mut end = 200;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    } else {
        s
    }
}

/// Writes a method and its code; returns the instructions written.
fn method(dex: &Dex<'_>, m: &EncodedMethod, t: &mut String, at: &str, out: &mut Out) -> usize {
    let key = match dex.method(m.index).and_then(|r| r.key()) {
        Ok(k) => k.to_string(),
        Err(e) => {
            out.error(at, e);
            format!("method@{}", m.index.get())
        }
    };
    let _ = writeln!(
        t,
        "\n  method {key} [{}]",
        m.access_flags.display(FlagsOf::Method)
    );
    if m.access_flags.0 & 0x0100 != 0 {
        // Native: the JNI symbols the runtime looks up.
        let names = JniNames::new(dex, m.index);
        let mut short = String::new();
        let mut long = String::new();
        if names.write_short(&mut short).is_ok() && names.write_long(&mut long).is_ok() {
            let _ = writeln!(t, "    jni {short} / {long}");
        }
    }
    if m.code_off == 0 {
        return 0;
    }
    let code = match dex.code_at(m.code_off) {
        Ok(c) => c,
        Err(e) => {
            out.error(format_args!("{at} {key}"), e);
            return 0;
        }
    };
    let _ = writeln!(
        t,
        "    registers {}, ins {}, outs {}, {} code units",
        code.registers_size(),
        code.ins_size(),
        code.outs_size(),
        code.insns().len()
    );
    for tr in code.tries().iter() {
        let _ = write!(
            t,
            "    try {:#06x}..{:#06x}",
            tr.start_addr(),
            tr.start_addr() + u32::from(tr.insn_count())
        );
        match code.handler_at(tr.handler_off()) {
            Ok(h) => {
                for p in h.pairs().take(1024) {
                    match p {
                        Ok(p) => {
                            let ty = dex
                                .type_descriptor(p.type_idx)
                                .map(|d| d.to_str_lossy().into_owned())
                                .unwrap_or_else(|_| "?".to_owned());
                            let _ = write!(t, " catch {ty} -> {:#06x}", p.addr);
                        }
                        Err(e) => out.error(format_args!("{at} {key} handler"), e),
                    }
                }
                if let Ok(Some(addr)) = h.catch_all() {
                    let _ = write!(t, " catch-all -> {addr:#06x}");
                }
            }
            Err(e) => out.error(format_args!("{at} {key} handler"), e),
        }
        t.push('\n');
    }
    let mut n = 0;
    for insn in code.instructions() {
        match insn {
            Ok(insn) => {
                t.push_str("    ");
                let _ = insn.write_dexdump(dex, t);
                t.push('\n');
                n += 1;
            }
            Err(e) => {
                out.error(format_args!("{at} {key} code"), e);
                break;
            }
        }
    }
    n
}

/// Writes the names Kotlin metadata gives the class, if it has any.
fn kotlin(
    dex: &Dex<'_>,
    class: &Class<'_, '_>,
    t: &mut String,
    scratch: &mut Vec<u8>,
    at: &str,
    out: &mut Out,
) {
    let Ok(Some(dir)) = class.annotations() else {
        return;
    };
    if dir.class_annotations_off() == 0 {
        return;
    }
    let Ok(set) = AnnotationSet::parse(dex.data(), dir.class_annotations_off() as usize, &limits())
    else {
        return;
    };
    for item in set.iter().flatten() {
        let meta = match KotlinMetadata::from_annotation(dex, item.annotation()) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(e) => {
                out.error(format_args!("{at} kotlin"), e);
                continue;
            }
        };
        let _ = writeln!(t, "  kotlin {:?}", meta.kind());
        match meta.facade_parts() {
            Ok(parts) => {
                for p in parts {
                    match p {
                        Ok(p) => {
                            let _ = writeln!(t, "  kotlin facade part {}", p.to_str_lossy());
                        }
                        Err(e) => out.error(format_args!("{at} kotlin facade part"), e),
                    }
                }
            }
            Err(e) => out.error(format_args!("{at} kotlin facade parts"), e),
        }
        let decoded = match meta.decode(scratch, &limits()) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) => {
                out.error(format_args!("{at} kotlin metadata"), e);
                continue;
            }
        };
        if let Ok(Some(n)) = decoded.class_name() {
            t.push_str("  kotlin class ");
            let _ = decoded.write_name(n, t);
            t.push('\n');
        }
        let mut names = |what: &str,
                         list: apkscope::Result<Vec<apkscope::Result<u32>>>,
                         t: &mut String| match list {
            Ok(list) => {
                for n in list {
                    match n {
                        Ok(n) => {
                            let _ = write!(t, "  kotlin {what} ");
                            let _ = decoded.write_name(n, t);
                            t.push('\n');
                        }
                        Err(e) => {
                            out.error(format_args!("{at} kotlin {what}"), e);
                            break;
                        }
                    }
                }
            }
            Err(e) => out.error(format_args!("{at} kotlin {what}s"), e),
        };
        names(
            "function",
            decoded.functions().map(|i| i.take(4096).collect()),
            t,
        );
        names(
            "property",
            decoded.properties().map(|i| i.take(4096).collect()),
            t,
        );
    }
}
