//! apkscope against `ddc-dex` 0.2.6 on every clean DEX fixture (and on the
//! files named by `APKSCOPE_REAL`, when set): strings, types, prototypes,
//! field and method ids, class definitions, class data, and code items with
//! their try blocks and handlers.

use std::path::{Path, PathBuf};

use apkscope::{
    Dex,
    dex::ids::{ProtoIdx, StringIdx, TypeIdx},
};

/// Returns the DEX fixtures, plus the real files of `APKSCOPE_REAL`.
fn files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let root = apkscope_oracle::samples();
    for dir in ["hello", "dex"] {
        for e in std::fs::read_dir(root.join(dir)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "dex") {
                out.push(p);
            }
        }
    }
    if let Ok(real) = std::env::var("APKSCOPE_REAL") {
        collect(Path::new(&real), &mut out);
    }
    out.sort();
    out
}

fn collect(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_dir() {
        for e in std::fs::read_dir(p).unwrap() {
            collect(&e.unwrap().path(), out);
        }
    } else if p.extension().is_some_and(|x| x == "dex") {
        out.push(p.to_path_buf());
    }
}

fn compare(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    let ctx = path.display().to_string();
    let ours = Dex::parse(&bytes).unwrap();
    let theirs = ddc_dex::DexFile::parse(bytes.clone()).unwrap();

    assert_eq!(ours.strings().len(), theirs.string_count(), "{ctx}");
    for i in 0..theirs.string_count() {
        let s = ours.string(StringIdx(i as u32)).unwrap();
        assert_eq!(s.to_str_lossy(), theirs.string(i as u32), "{ctx} string {i}");
    }
    assert_eq!(ours.types().len(), theirs.type_count(), "{ctx}");
    for i in 0..theirs.type_count() {
        let d = ours.type_descriptor(TypeIdx(i as u32)).unwrap();
        assert_eq!(d.to_str_lossy(), theirs.type_name(i as u32), "{ctx} type {i}");
    }
    assert_eq!(ours.protos().len(), theirs.proto_count(), "{ctx}");
    for i in 0..theirs.proto_count() {
        let p = ours.proto(ProtoIdx(i as u32)).unwrap();
        let t = theirs.proto(i as u32);
        assert_eq!(p.id.shorty_idx().get(), t.shorty_idx, "{ctx} proto {i}");
        assert_eq!(p.return_type().get(), t.return_type_idx, "{ctx} proto {i}");
        let params: Vec<u32> = p.parameters.iter().map(|t| t.get()).collect();
        assert_eq!(params, theirs.proto_params(i as u32), "{ctx} proto {i}");
    }
    assert_eq!(ours.fields().len(), theirs.field_count(), "{ctx}");
    for (i, f) in ours.fields().iter().enumerate() {
        let t = theirs.field(i as u32);
        assert_eq!(
            (f.class_idx().get(), f.type_idx().get(), f.name_idx().get()),
            (t.class_idx, t.type_idx, t.name_idx),
            "{ctx} field {i}"
        );
    }
    assert_eq!(ours.methods().len(), theirs.method_count(), "{ctx}");
    for (i, m) in ours.methods().iter().enumerate() {
        let t = theirs.method(i as u32);
        assert_eq!(
            (m.class_idx().get(), m.proto_idx().get(), m.name_idx().get()),
            (t.class_idx, t.proto_idx, t.name_idx),
            "{ctx} method {i}"
        );
    }
    assert_eq!(ours.class_defs().len(), theirs.class_defs.len(), "{ctx}");
    for (class, t) in ours.classes().zip(&theirs.class_defs) {
        let d = class.def();
        assert_eq!(d.class_idx().get(), t.class_idx, "{ctx}");
        assert_eq!(d.access_flags(), t.access_flags, "{ctx}");
        assert_eq!(d.superclass_idx().map_or(ddc_dex::NO_INDEX, |s| s.get()), t.superclass_idx, "{ctx}");
        assert_eq!(d.interfaces_off(), t.interfaces_off, "{ctx}");
        assert_eq!(d.source_file_idx().map_or(ddc_dex::NO_INDEX, |s| s.get()), t.source_file_idx, "{ctx}");
        assert_eq!(d.class_data_off(), t.class_data_off, "{ctx}");
        let interfaces: Vec<u32> = class.interfaces().unwrap().iter().map(|t| t.get()).collect();
        assert_eq!(interfaces, theirs.interfaces_of(t), "{ctx}");
        let Some(data) = class.data().unwrap() else {
            continue;
        };
        let td = theirs.class_data(t);
        let fields: Vec<(u32, u32)> = data
            .fields()
            .map(|f| f.unwrap())
            .map(|f| (f.index.get(), f.access_flags.bits()))
            .collect();
        let tf: Vec<(u32, u32)> = td
            .static_fields
            .iter()
            .chain(&td.instance_fields)
            .map(|f| (f.field_idx, f.access_flags))
            .collect();
        assert_eq!(fields, tf, "{ctx}");
        let methods: Vec<_> = data.methods().map(|m| m.unwrap()).collect();
        let tm: Vec<_> = td.direct_methods.iter().chain(&td.virtual_methods).collect();
        assert_eq!(methods.len(), tm.len(), "{ctx}");
        for (m, t) in methods.iter().zip(tm) {
            assert_eq!((m.index.get(), m.access_flags.bits(), m.code_off), (t.method_idx, t.access_flags, t.code_off), "{ctx}");
            if m.code_off == 0 {
                continue;
            }
            let code = ours.code_at(m.code_off).unwrap();
            let tc = ddc_dex::CodeItem::parse(&bytes, m.code_off as usize).unwrap();
            assert_eq!(
                (code.registers_size(), code.ins_size(), code.outs_size(), code.debug_info_off()),
                (tc.registers_size, tc.ins_size, tc.outs_size, tc.debug_info_off),
                "{ctx}"
            );
            // The instruction stream: offset, size and opcode of every
            // instruction (ddc-dex keeps payloads apart).
            let ours: Vec<(u32, u32, u8)> = code
                .instructions()
                .map(|i| i.unwrap())
                .filter(|i| !i.is_payload())
                .map(|i| (i.offset, i.size, i.opcode.byte()))
                .collect();
            let theirs: Vec<(u32, u32, u8)> = tc.insns.iter().map(|i| (i.pc, i.size, i.op)).collect();
            assert_eq!(ours, theirs, "{ctx} instructions");
            assert_eq!(code.tries().len(), tc.tries.len(), "{ctx}");
            for (try_item, tt) in code.tries().iter().zip(&tc.tries) {
                assert_eq!((try_item.start_addr(), u32::from(try_item.insn_count())), (tt.start_addr, tt.insn_count), "{ctx}");
                let h = code.handler_at(try_item.handler_off()).unwrap();
                let th = tc.handler_of(tt).unwrap();
                let pairs: Vec<(u32, u32)> = h.pairs().map(|p| p.unwrap()).map(|p| (p.type_idx.get(), p.addr)).collect();
                assert_eq!(pairs, th.catches, "{ctx}");
                assert_eq!(h.catch_all().unwrap(), th.catch_all, "{ctx}");
            }
        }
    }
}

#[test]
fn apkscope_agrees_with_ddc_dex() {
    let files = files();
    assert!(files.len() >= 13, "{files:?}");
    for f in files {
        compare(&f);
    }
}
