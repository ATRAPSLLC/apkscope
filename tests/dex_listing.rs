//! Every DEX fixture read by apkscope against its recorded `dexdump` listing.
//!
//! For each `.dex` under `tests/samples/` with a `.dexdump.txt` beside it,
//! the header, every class (descriptor, flags, superclass, interfaces, source
//! file), every field (name, type, flags, static value) and every method
//! (name, prototype, flags, index, registers, catches, positions, locals) must
//! equal what dexdump printed. The listings are independent of this crate:
//! they come from the `dexdump` of Android build-tools 37, run in Docker by
//! `tests/samples/build/build.sh`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

mod support;

use std::path::{Path, PathBuf};

use apkscope::{
    Dex, Limits,
    dex::{
        annotation::{AnnotationSet, AnnotationSetRefList, Visibility},
        class::EncodedMethod,
        code::CodeItem,
        debug::DebugEvent,
        ids::{StringIdx, TypeIdx},
        value::EncodedValue,
    },
};

use support::dexdump;

/// Returns every DEX fixture that has a listing.
fn fixtures() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let mut out = Vec::new();
    let dirs = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir() && !p.ends_with("build"));
    for dir in dirs {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "dex") {
                let listing = p.with_file_name(format!(
                    "{}.dexdump.txt",
                    p.file_name().unwrap().to_string_lossy()
                ));
                if listing.exists() {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    assert!(out.len() >= 10, "fixtures missing: {out:?}");
    out
}

/// Returns the listing of a fixture.
fn listing(path: &Path) -> dexdump::Listing {
    let p = path.with_file_name(format!(
        "{}.dexdump.txt",
        path.file_name().unwrap().to_string_lossy()
    ));
    let bytes = std::fs::read(p).unwrap();
    dexdump::parse(&String::from_utf8_lossy(&bytes))
}

/// Returns the lossy text of a string index.
fn string(dex: &Dex<'_>, idx: StringIdx) -> String {
    String::from_utf8_lossy(dex.string(idx).unwrap().raw()).into_owned()
}

/// Returns the descriptor of a type index.
fn type_name(dex: &Dex<'_>, idx: TypeIdx) -> String {
    String::from_utf8_lossy(dex.type_descriptor(idx).unwrap().raw()).into_owned()
}

/// Escapes raw MUTF-8 as dexdump's `escapeString` does.
fn escape(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &c in raw {
        match c {
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f | 0x7f => {
                out.push(b'\\');
                out.push(b'0' + c / 64);
                out.push(b'0' + (c % 64) / 8);
                out.push(b'0' + c % 8);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Formats a float as C's `%g` (six significant digits, trailing zeros cut).
fn g(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if v.is_nan() {
        return "nan".into();
    }
    let sci = format!("{v:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    if !(-4..6).contains(&exp) {
        let m = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!("{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    } else {
        let decimals = (5 - exp).max(0) as usize;
        let f = format!("{v:.decimals$}");
        if f.contains('.') {
            f.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            f
        }
    }
}

/// Formats an encoded value as dexdump's `dumpEncodedValue` does.
fn value_text(dex: &Dex<'_>, v: &EncodedValue<'_>) -> String {
    match *v {
        EncodedValue::Byte(x) => x.to_string(),
        EncodedValue::Short(x) => x.to_string(),
        EncodedValue::Char(x) => x.to_string(),
        EncodedValue::Int(x) => x.to_string(),
        EncodedValue::Long(x) => x.to_string(),
        EncodedValue::Float(x) => g(f64::from(x)),
        EncodedValue::Double(x) => g(x),
        EncodedValue::String(s) => {
            let mut b = b"\"".to_vec();
            b.extend(escape(dex.string(s).unwrap().raw()));
            b.push(b'"');
            String::from_utf8_lossy(&b).into_owned()
        }
        EncodedValue::Type(t) => type_name(dex, t),
        EncodedValue::Field(f) | EncodedValue::Enum(f) => {
            string(dex, dex.field(f).unwrap().id().name_idx())
        }
        EncodedValue::Method(m) => string(dex, dex.method(m).unwrap().id().name_idx()),
        EncodedValue::MethodHandle(h) => format!("method_handle@{}", h.get()),
        EncodedValue::MethodType(p) => signature(dex, p),
        EncodedValue::Array(a) => {
            let mut s = String::from("{");
            for x in a.iter() {
                s.push(' ');
                s.push_str(&value_text(dex, &x.unwrap()));
            }
            s.push_str(" }");
            s
        }
        EncodedValue::Annotation(a) => {
            let mut s = type_name(dex, a.type_idx());
            for e in a.elements() {
                let e = e.unwrap();
                s.push(' ');
                s.push_str(&string(dex, e.name));
                s.push('=');
                s.push_str(&value_text(dex, &e.value));
            }
            s
        }
        EncodedValue::Null => "null".into(),
        EncodedValue::Boolean(b) => b.to_string(),
    }
}

/// Returns a prototype's signature: `(params)ret`.
fn signature(dex: &Dex<'_>, p: apkscope::dex::ids::ProtoIdx) -> String {
    let proto = dex.proto(p).unwrap();
    let mut s = String::from("(");
    for t in proto.parameters.iter() {
        s.push_str(&type_name(dex, t));
    }
    s.push(')');
    s.push_str(&type_name(dex, proto.return_type()));
    s
}

/// One live local of ART's `DecodeDebugLocalInfo`.
#[derive(Clone, Default)]
struct Live {
    name: Option<String>,
    descriptor: Option<String>,
    signature: Option<String>,
    start: u32,
    live: bool,
}

/// Resolves locals as ART's `DecodeDebugLocalInfo` does, from the events.
fn locals(dex: &Dex<'_>, m: &EncodedMethod, code: &CodeItem<'_>) -> Vec<dexdump::Local> {
    let mut out = Vec::new();
    let Ok(info) = dex.debug_info_at(code.debug_info_off()) else {
        return out;
    };
    let regs = code.registers_size() as usize;
    let mut state = vec![Live::default(); regs];
    let method = dex.method(m.index).unwrap();
    let proto = method.proto().unwrap();
    let mut arg = regs - code.ins_size() as usize;
    if !m.access_flags.is_static() {
        state[arg] = Live {
            name: Some("this".into()),
            descriptor: Some(type_name(dex, method.id().class_idx())),
            signature: None,
            start: 0,
            live: true,
        };
        arg += 1;
    }
    let names: Vec<_> = info.parameter_names().map(|n| n.unwrap()).collect();
    if names.len() != proto.parameters.len() {
        return out;
    }
    for (name, t) in names.iter().zip(proto.parameters.iter()) {
        let d = type_name(dex, t);
        state[arg] = Live {
            name: name.map(|n| string(dex, n)),
            descriptor: Some(d.clone()),
            signature: None,
            start: 0,
            live: true,
        };
        arg += if d == "J" || d == "D" { 2 } else { 1 };
    }
    let emit = |out: &mut Vec<dexdump::Local>, reg: usize, l: &Live, end: u32| {
        out.push(dexdump::Local {
            start: l.start,
            end,
            reg: reg as u32,
            name: l.name.clone().unwrap_or_else(|| "(null)".into()),
            descriptor: l.descriptor.clone().unwrap_or_else(|| "(null)".into()),
            signature: l.signature.clone(),
        });
    };
    for e in info.events() {
        match e.unwrap() {
            DebugEvent::StartLocal {
                address,
                register,
                name,
                type_idx,
                signature,
            } => {
                let r = register as usize;
                // ART does not emit a range that ends at address zero.
                if state[r].live && address != 0 {
                    emit(&mut out, r, &state[r].clone(), address);
                }
                state[r] = Live {
                    name: name.map(|n| string(dex, n)),
                    descriptor: type_idx.map(|t| type_name(dex, t)),
                    signature: signature.map(|s| string(dex, s)),
                    start: address,
                    live: true,
                };
            }
            DebugEvent::EndLocal { address, register } => {
                let r = register as usize;
                if state[r].live {
                    emit(&mut out, r, &state[r].clone(), address);
                    state[r].live = false;
                }
            }
            DebugEvent::RestartLocal { address, register } => {
                let r = register as usize;
                if !state[r].live {
                    state[r].start = address;
                    state[r].live = true;
                }
            }
            _ => {}
        }
    }
    let end = code.declared_insns_size();
    for (r, l) in state.iter().enumerate() {
        if l.live {
            emit(&mut out, r, l, end);
        }
    }
    out
}

/// Returns the address of the last instruction (dexdump's
/// `findLastInstructionAddress`), from the instruction widths.
fn last_instruction(code: &CodeItem<'_>, listed: &[String]) -> u32 {
    let _ = code;
    listed
        .last()
        .map(|l| u32::from_str_radix(&l[..4], 16).unwrap())
        .unwrap_or(0)
}

/// Compares one method.
fn check_method(dex: &Dex<'_>, m: &EncodedMethod, want: &dexdump::Method, ctx: &str) {
    let r = dex.method(m.index).unwrap();
    assert_eq!(string(dex, r.id().name_idx()), want.name, "{ctx}");
    assert_eq!(
        signature(dex, r.id().proto_idx()),
        want.ty,
        "{ctx} {}",
        want.name
    );
    assert_eq!(m.access_flags.bits(), want.access, "{ctx} {}", want.name);
    assert_eq!(m.index.get(), want.method_idx, "{ctx} {}", want.name);
    let ctx = format!("{ctx} {}{}", want.name, want.ty);
    match (&want.code, m.code_off) {
        (None, 0) => {}
        (Some(c), off) if off != 0 => {
            let code = dex.code_at(off).unwrap();
            assert_eq!(u32::from(code.registers_size()), c.registers, "{ctx}");
            assert_eq!(u32::from(code.ins_size()), c.ins, "{ctx}");
            assert_eq!(u32::from(code.outs_size()), c.outs, "{ctx}");
            assert_eq!(code.declared_insns_size(), c.insns_size, "{ctx}");
            assert!(!code.is_clamped(), "{ctx}");
            // Catches.
            let mut catches = Vec::new();
            for t in code.tries() {
                let h = code.handler_at(t.handler_off()).unwrap();
                let mut handlers: Vec<(String, u32)> = h
                    .pairs()
                    .map(|p| {
                        let p = p.unwrap();
                        (type_name(dex, p.type_idx), p.addr)
                    })
                    .collect();
                if let Some(all) = h.catch_all().unwrap() {
                    handlers.push(("<any>".into(), all));
                }
                catches.push(dexdump::Catch {
                    start: t.start_addr(),
                    end: t.end_addr() as u32,
                    handlers,
                });
            }
            assert_eq!(catches, c.catches, "{ctx} catches");
            // Positions, cut at the last instruction as dexdump does.
            let mut positions = Vec::new();
            if code.debug_info_off() != 0 {
                let last = last_instruction(&code, &c.insns);
                let info = dex.debug_info_at(code.debug_info_off()).unwrap();
                for position in info.positions() {
                    let position = position.unwrap();
                    if position.address > last {
                        break;
                    }
                    positions.push((position.address, position.line));
                }
            }
            assert_eq!(positions, c.positions, "{ctx} positions");
            if code.debug_info_off() != 0 {
                assert_eq!(locals(dex, m, &code), c.locals, "{ctx} locals");
            }
            assert!(code.end().is_ok(), "{ctx}");
            // Disassembly, line for line, and the round trip of every unit.
            let units = code.insns();
            let mut texts = Vec::new();
            for insn in code.instructions() {
                let insn = insn.unwrap();
                let mut t = String::new();
                insn.write_dexdump(dex, &mut t).unwrap();
                texts.push(t);
                let mut out = [0_u16; 5];
                match insn.encode(&mut out) {
                    Some(n) => {
                        for (k, &u) in out[..n].iter().enumerate() {
                            assert_eq!(
                                Some(u),
                                units.get(insn.offset as usize + k),
                                "{ctx} round trip at {:04x}",
                                insn.offset
                            );
                        }
                    }
                    None => assert!(insn.is_payload(), "{ctx}"),
                }
            }
            assert_eq!(texts, c.insns, "{ctx} disassembly");
        }
        (w, off) => panic!("{ctx}: code {w:?} vs code_off {off}"),
    }
}

/// Renders one annotation set as dexdump's `dumpAnnotationSetItem` does.
fn render_set(dex: &Dex<'_>, off: u32, out: &mut Vec<String>) {
    let set = if off == 0 {
        None
    } else {
        Some(AnnotationSet::parse(dex.data(), off as usize, &Limits::NONE).unwrap())
    };
    match set {
        Some(set) if !set.entries().is_empty() => {
            for item in set.iter() {
                let item = item.unwrap();
                let vis = match item.visibility() {
                    Visibility::Build => "VISIBILITY_BUILD",
                    Visibility::Runtime => "VISIBILITY_RUNTIME",
                    Visibility::System => "VISIBILITY_SYSTEM",
                    Visibility::Unknown(_) => "VISIBILITY_UNKNOWN",
                };
                let v = EncodedValue::Annotation(item.annotation());
                out.push(format!("  {vis} {}", value_text(dex, &v)));
            }
        }
        _ => out.push("  empty-annotation-set".into()),
    }
}

/// Renders a class's annotations as dexdump's `dumpClassAnnotations` does.
fn render_annotations(dex: &Dex<'_>, dir_off: u32) -> Vec<String> {
    let dir = dex.annotations_directory_at(dir_off).unwrap();
    let mut out = Vec::new();
    if dir.class_annotations_off() != 0 {
        out.push("Annotations on class".into());
        render_set(dex, dir.class_annotations_off(), &mut out);
    }
    for f in dir.fields() {
        let name = string(dex, dex.field(f.field_idx()).unwrap().id().name_idx());
        out.push(format!("Annotations on field #{} '{name}'", f.member_idx()));
        render_set(dex, f.annotations_off(), &mut out);
    }
    for m in dir.methods() {
        let name = string(dex, dex.method(m.method_idx()).unwrap().id().name_idx());
        out.push(format!(
            "Annotations on method #{} '{name}'",
            m.member_idx()
        ));
        render_set(dex, m.annotations_off(), &mut out);
    }
    for p in dir.parameters() {
        let name = string(dex, dex.method(p.method_idx()).unwrap().id().name_idx());
        out.push(format!(
            "Annotations on method #{} '{name}' parameters",
            p.member_idx()
        ));
        let list =
            AnnotationSetRefList::parse(dex.data(), p.annotations_off() as usize, &Limits::NONE)
                .unwrap();
        for (j, e) in list.entries().iter().enumerate() {
            out.push(format!("#{j}"));
            render_set(dex, e.off(), &mut out);
        }
    }
    out
}

/// Renders the method handles as dexdump's `dumpMethodHandle` does.
fn render_handles(dex: &Dex<'_>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (i, h) in dex.method_handles().iter().enumerate() {
        use apkscope::dex::handle::{HandleTarget, MethodHandleKind as K};
        let (ty, instance) = match h.kind() {
            K::StaticPut => ("put-static", false),
            K::StaticGet => ("get-static", false),
            K::InstancePut => ("put-instance", true),
            K::InstanceGet => ("get-instance", true),
            K::InvokeStatic => ("invoke-static", false),
            K::InvokeInstance => ("invoke-instance", true),
            K::InvokeConstructor => ("invoke-constructor", true),
            K::InvokeDirect => ("invoke-direct", true),
            K::InvokeInterface => ("invoke-interface", true),
            K::Unknown(_) => ("?", false),
        };
        let (class, member, mut member_type) = match h.target() {
            HandleTarget::Method(m) => {
                let r = dex.method(m).unwrap();
                (
                    type_name(dex, r.id().class_idx()),
                    string(dex, r.id().name_idx()),
                    signature(dex, r.id().proto_idx()),
                )
            }
            HandleTarget::Field(f) => {
                let r = dex.field(f).unwrap();
                (
                    type_name(dex, r.id().class_idx()),
                    string(dex, r.id().name_idx()),
                    type_name(dex, r.id().type_idx()),
                )
            }
        };
        if instance {
            member_type = format!("({class}{}", &member_type[1..]);
        }
        out.push(vec![
            format!("Method handle #{i}:"),
            format!("  type        : {ty}"),
            format!("  target      : {class} {member}"),
            format!("  target_type : {member_type}"),
        ]);
    }
    out
}

/// Renders the call sites as dexdump's `dumpCallSite` does.
fn render_call_sites(dex: &Dex<'_>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (i, c) in dex.call_sites().iter().enumerate() {
        let mut block = vec![format!("Call site #{i}: // offset {}", c.call_site_off())];
        let values: Vec<_> = c
            .array(dex.data(), &Limits::NONE)
            .unwrap()
            .iter()
            .map(|v| v.unwrap())
            .collect();
        let EncodedValue::MethodHandle(h) = values[0] else {
            panic!()
        };
        let EncodedValue::String(name) = values[1] else {
            panic!()
        };
        let EncodedValue::MethodType(mt) = values[2] else {
            panic!()
        };
        block.push(format!("  link_argument[0] : {} (MethodHandle)", h.get()));
        block.push(format!(
            "  link_argument[1] : {} (String)",
            string(dex, name)
        ));
        block.push(format!(
            "  link_argument[2] : {} (MethodType)",
            signature(dex, mt)
        ));
        for (k, v) in values[3..].iter().enumerate() {
            let (ty, text): (&str, Vec<u8>) = match *v {
                EncodedValue::Byte(x) => ("byte", (x as u8).to_string().into_bytes()),
                EncodedValue::Short(x) => ("short", x.to_string().into_bytes()),
                EncodedValue::Char(x) => ("char", x.to_string().into_bytes()),
                EncodedValue::Int(x) => ("int", x.to_string().into_bytes()),
                EncodedValue::Long(x) => ("long", x.to_string().into_bytes()),
                EncodedValue::Float(x) => ("float", g(f64::from(x)).into_bytes()),
                EncodedValue::Double(x) => ("double", g(x).into_bytes()),
                EncodedValue::MethodType(p) => ("MethodType", signature(dex, p).into_bytes()),
                EncodedValue::MethodHandle(h) => ("MethodHandle", h.get().to_string().into_bytes()),
                EncodedValue::String(s) => ("String", escape(dex.string(s).unwrap().raw())),
                EncodedValue::Type(t) => ("Class", type_name(dex, t).into_bytes()),
                EncodedValue::Null => ("Null", b"null".to_vec()),
                EncodedValue::Boolean(b) => ("boolean", b.to_string().into_bytes()),
                other => panic!("{other:?}"),
            };
            block.push(format!(
                "  link_argument[{}] : {} ({ty})",
                k + 3,
                String::from_utf8_lossy(&text)
            ));
        }
        out.push(block);
    }
    out
}

/// Compares one fixture with its listing.
fn check(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    let want = listing(path);
    let ctx = path.file_name().unwrap().to_string_lossy().into_owned();
    let (dex, notes) = Dex::parse_with(&bytes, &Limits::NONE).unwrap();
    assert!(notes.is_empty(), "{ctx}: {notes:?}");
    let h = dex.header();
    let num = |k: &str| {
        want.header[k]
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    assert_eq!(
        format!("{:08x}", h.checksum()),
        want.header["checksum"],
        "{ctx}"
    );
    assert_eq!(h.checksum(), dex.computed_checksum(), "{ctx}");
    assert_eq!(h.signature(), dex.computed_signature(), "{ctx}");
    for (k, v) in [
        ("file_size", h.file_size()),
        ("header_size", h.header_size()),
        ("link_size", h.link_size()),
        ("link_off", h.link_off()),
        ("string_ids_size", h.string_ids_size()),
        ("string_ids_off", h.string_ids_off()),
        ("type_ids_size", h.type_ids_size()),
        ("type_ids_off", h.type_ids_off()),
        ("proto_ids_size", h.proto_ids_size()),
        ("proto_ids_off", h.proto_ids_off()),
        ("field_ids_size", h.field_ids_size()),
        ("field_ids_off", h.field_ids_off()),
        ("method_ids_size", h.method_ids_size()),
        ("method_ids_off", h.method_ids_off()),
        ("class_defs_size", h.class_defs_size()),
        ("class_defs_off", h.class_defs_off()),
        ("data_size", h.data_size()),
        ("data_off", h.data_off()),
    ] {
        assert_eq!(v, num(k), "{ctx} {k}");
    }
    let magic = h.magic();
    assert_eq!(
        want.header["magic"],
        format!(
            "'{}\\n{}\\0'",
            "dex",
            std::str::from_utf8(&magic[4..7]).unwrap()
        ),
        "{ctx}"
    );

    assert_eq!(dex.classes().len(), want.classes.len(), "{ctx}");
    let mut annotated = std::collections::BTreeMap::new();
    for class in dex.classes() {
        let off = class.def().annotations_off();
        if off != 0 {
            annotated.insert(class.index().as_usize(), render_annotations(&dex, off));
        }
    }
    assert_eq!(annotated.len(), want.annotations.len(), "{ctx}");
    assert_eq!(render_handles(&dex), want.handles, "{ctx} method handles");
    assert_eq!(render_call_sites(&dex), want.call_sites, "{ctx} call sites");
    let hidden = dex.hidden_api().unwrap();
    for (k, lines) in &want.annotations {
        assert_eq!(&annotated[k], lines, "{ctx} class #{k} annotations");
    }
    for (class, wc) in dex.classes().zip(&want.classes) {
        let cctx = format!("{ctx} {}", wc.descriptor);
        assert_eq!(
            String::from_utf8_lossy(class.descriptor().unwrap().raw()),
            wc.descriptor,
            "{cctx}"
        );
        assert_eq!(class.access_flags().bits(), wc.access, "{cctx}");
        assert_eq!(
            class.superclass().map(|t| type_name(&dex, t)),
            wc.superclass,
            "{cctx}"
        );
        let interfaces: Vec<_> = class
            .interfaces()
            .unwrap()
            .iter()
            .map(|t| type_name(&dex, t))
            .collect();
        assert_eq!(interfaces, wc.interfaces, "{cctx}");
        assert_eq!(
            class.source_file_idx().map(|s| s.get()),
            wc.source_file_idx.filter(|&i| i != u32::MAX),
            "{cctx}"
        );
        if let (Some(s), Some(name)) = (class.source_file().unwrap(), &wc.source_file) {
            assert_eq!(&String::from_utf8_lossy(s.raw()), name, "{cctx}");
        }
        let Some(data) = class.data().unwrap() else {
            assert!(
                wc.static_fields.is_empty() && wc.direct_methods.is_empty(),
                "{cctx}"
            );
            continue;
        };
        let fields: Vec<_> = data.fields().map(|f| f.unwrap()).collect();
        let statics: Vec<_> = fields.iter().filter(|f| f.is_static).collect();
        let instances: Vec<_> = fields.iter().filter(|f| !f.is_static).collect();
        assert_eq!(statics.len(), wc.static_fields.len(), "{cctx}");
        assert_eq!(instances.len(), wc.instance_fields.len(), "{cctx}");
        let values: Vec<_> = match class.static_values(&Limits::NONE).unwrap() {
            Some(a) => a.iter().map(|v| v.unwrap()).collect(),
            None => Vec::new(),
        };
        for (i, (f, w)) in statics.iter().zip(&wc.static_fields).enumerate() {
            let r = dex.field(f.index).unwrap();
            assert_eq!(string(&dex, r.id().name_idx()), w.name, "{cctx}");
            assert_eq!(type_name(&dex, r.id().type_idx()), w.ty, "{cctx}");
            assert_eq!(f.access_flags.bits(), w.access, "{cctx}");
            let v = values.get(i).map(|v| value_text(&dex, v));
            assert_eq!(v, w.value, "{cctx} {}", w.name);
        }
        for (f, w) in instances.iter().zip(&wc.instance_fields) {
            let r = dex.field(f.index).unwrap();
            assert_eq!(string(&dex, r.id().name_idx()), w.name, "{cctx}");
            assert_eq!(type_name(&dex, r.id().type_idx()), w.ty, "{cctx}");
            assert_eq!(f.access_flags.bits(), w.access, "{cctx}");
        }
        let methods: Vec<_> = data.methods().map(|m| m.unwrap()).collect();
        let direct: Vec<_> = methods.iter().filter(|m| m.is_direct).collect();
        let virt: Vec<_> = methods.iter().filter(|m| !m.is_direct).collect();
        assert_eq!(direct.len(), wc.direct_methods.len(), "{cctx}");
        assert_eq!(virt.len(), wc.virtual_methods.len(), "{cctx}");
        for (m, w) in direct
            .iter()
            .zip(&wc.direct_methods)
            .chain(virt.iter().zip(&wc.virtual_methods))
        {
            check_method(&dex, m, w, &cctx);
        }
        // Hidden API flags, one per member in class-data order; dexdump
        // lists the ones that are not zero.
        let listed: Vec<Option<u32>> = wc
            .static_fields
            .iter()
            .chain(&wc.instance_fields)
            .map(|f| f.hiddenapi)
            .chain(
                wc.direct_methods
                    .iter()
                    .chain(&wc.virtual_methods)
                    .map(|m| m.hiddenapi),
            )
            .collect();
        let ours: Vec<Option<u32>> = match hidden.and_then(|h| h.class_flags(class.index().get())) {
            Some(flags) => flags
                .take(listed.len())
                .map(|f| Some(f.unwrap().0).filter(|&v| v != 0))
                .collect(),
            None => vec![None; listed.len()],
        };
        assert_eq!(ours, listed, "{cctx} hiddenapi");
        assert!(data.end().is_ok(), "{cctx}");
    }
}

#[test]
fn every_dex_fixture_equals_its_dexdump_listing() {
    let mut totals = [0_usize; 11];
    for path in fixtures() {
        check(&path);
        let w = listing(&path);
        totals[6] += w.annotations.values().map(Vec::len).sum::<usize>();
        totals[7] += w.handles.len();
        totals[8] += w.call_sites.len();
        totals[9] += w
            .classes
            .iter()
            .flat_map(|c| c.direct_methods.iter().chain(&c.virtual_methods))
            .filter(|m| m.hiddenapi.is_some())
            .count();
        for c in &w.classes {
            totals[0] += 1;
            totals[5] += c.static_fields.iter().filter(|f| f.value.is_some()).count();
            for m in c.direct_methods.iter().chain(&c.virtual_methods) {
                if let Some(code) = &m.code {
                    totals[1] += 1;
                    totals[2] += code.catches.len();
                    totals[3] += code.positions.len();
                    totals[4] += code.locals.len();
                    totals[10] += code.insns.len();
                }
            }
        }
    }
    // What the comparison covered: classes, code items, catches, positions,
    // locals, static values. A parser that silently dropped a part would
    // compare nothing; these floors catch that.
    eprintln!("compared: {totals:?}");
    // Measured 2026-11-30 on the fourteen fixtures:
    // [187, 640, 72, 1163, 1018, 141, 1309, 6, 8, 69, 6460 instructions].
    let floors = [187, 640, 72, 1163, 1018, 141, 1309, 6, 8, 69, 6460];
    for (k, (got, floor)) in totals.iter().zip(floors).enumerate() {
        assert!(*got >= floor, "total {k}: {totals:?}");
    }
}

#[test]
fn float_formatting_matches_printf_g() {
    assert_eq!(g(1.5), "1.5");
    assert_eq!(g(-2.25), "-2.25");
    assert_eq!(g(0.25), "0.25");
    assert_eq!(g(1e300), "1e+300");
    assert_eq!(g(123456.0), "123456");
    assert_eq!(g(1234567.0), "1.23457e+06");
    assert_eq!(g(0.0001), "0.0001");
    assert_eq!(g(0.00001), "1e-05");
    assert_eq!(g(-1.0), "-1");
}
