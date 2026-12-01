//! Resource tables: every resource with its value per configuration.

use std::fmt::{self, Write as _};

use apkscope::{
    Arsc,
    arsc::PackageChunk,
    proto::ProtoTable,
    res::{
        ResId, StringPool,
        value::{StringStyle, write_aapt2},
    },
};

use crate::{limits, out::Out};

/// Writes a resource name, or the id when the table has none for it.
fn name(arsc: &Arsc<'_>, id: u32, t: &mut String) {
    match arsc.write_resource_name(ResId(id), t) {
        Ok(true) => {}
        _ => {
            let _ = write!(t, "{id:#010x}");
        }
    }
}

/// Writes a value as `aapt2 dump resources` prints it.
fn value(t: &mut String, data_type: u8, data: u32, pool: Option<&StringPool<'_>>) -> fmt::Result {
    match pool {
        Some(pool) => write_aapt2(t, data_type, data, pool, StringStyle::Aapt2),
        None => write!(t, "(type {data_type:#04x}) {data:#010x}"),
    }
}

/// Unpacks a resource table into `resources.txt`.
pub fn table(bytes: &[u8], out: &mut Out) {
    let arsc = match Arsc::parse(bytes, &limits()) {
        Ok(a) => a,
        Err(e) => return out.error("resources.arsc", e),
    };
    out.collected("resources.arsc", arsc.notes());
    let pool = arsc.strings();
    let mut t = String::new();
    let mut entries = 0_usize;
    for package in arsc.packages() {
        let pkg = package.id();
        let _ = writeln!(t, "package {} id={pkg:#04x}", package.name());
        for chunk in package.chunks() {
            match chunk {
                PackageChunk::Type(ty) => {
                    let mut q = String::new();
                    let _ = ty.config().config().write_qualifiers(&mut q);
                    let q = if q.is_empty() {
                        "(default)".to_owned()
                    } else {
                        q
                    };
                    let _ = writeln!(t, "  type {} config {q}", ty.id());
                    for (index, entry) in ty.entries() {
                        let id = (pkg << 24) | (u32::from(ty.id()) << 16) | u32::from(index);
                        let entry = match entry {
                            Ok(e) => e,
                            Err(e) => {
                                out.error(format_args!("resource {id:#010x}"), e);
                                continue;
                            }
                        };
                        entries += 1;
                        let _ = write!(t, "    {id:#010x} ");
                        name(&arsc, id, &mut t);
                        if entry.is_public() {
                            t.push_str(" PUBLIC");
                        }
                        if let Some(v) = entry.value() {
                            t.push_str(" = ");
                            let _ = value(&mut t, v.data_type, v.data, pool);
                            t.push('\n');
                        } else if let Some(map) = entry.map() {
                            t.push_str(" (map");
                            if let Some(parent) = map.parent() {
                                t.push_str(" parent ");
                                name(&arsc, parent.0, &mut t);
                            }
                            t.push_str(")\n");
                            for item in map.items() {
                                match item {
                                    Ok(item) => {
                                        t.push_str("      ");
                                        name(&arsc, item.name().0, &mut t);
                                        t.push_str(" = ");
                                        let v = item.value();
                                        let _ = value(&mut t, v.data_type(), v.data(), pool);
                                        t.push('\n');
                                    }
                                    Err(e) => out.error(format_args!("resource {id:#010x} map"), e),
                                }
                            }
                        } else {
                            t.push('\n');
                        }
                    }
                }
                PackageChunk::Library(l) => {
                    for (id, name) in l.entries() {
                        let _ = writeln!(t, "  shared library {id:#04x} {name}");
                    }
                }
                PackageChunk::Overlayable(_) => {
                    let _ = writeln!(t, "  overlayable");
                }
                PackageChunk::StagedAlias(a) => {
                    for (staged, finalized) in a.pairs() {
                        let _ = writeln!(
                            t,
                            "  staged alias {:#010x} -> {:#010x}",
                            staged.0, finalized.0
                        );
                    }
                }
                _ => {}
            }
        }
    }
    out.log(format_args!("resources.arsc: {entries} entries"));
    out.text("resources.txt", &t);
}

/// Unpacks an App Bundle module's protobuf resource table.
pub fn proto(bytes: &[u8], name: &str, out: &mut Out) {
    let mut t = String::new();
    for p in ProtoTable::parse(bytes).packages() {
        let p = match p {
            Ok(p) => p,
            Err(e) => {
                out.error(name, e);
                break;
            }
        };
        let _ = writeln!(t, "package {} id={:?}", p.name().unwrap_or("?"), p.id());
        for ty in p.types() {
            let ty = match ty {
                Ok(ty) => ty,
                Err(e) => {
                    out.error(name, e);
                    break;
                }
            };
            let _ = writeln!(t, "  type {} id={:?}", ty.name().unwrap_or("?"), ty.id());
            for e in ty.entries() {
                match e {
                    Ok(e) => {
                        let _ = writeln!(
                            t,
                            "    {} id={:?} ({} values)",
                            e.name().unwrap_or("?"),
                            e.id(),
                            e.values().count()
                        );
                    }
                    Err(err) => out.error(name, err),
                }
            }
        }
    }
    out.text(&format!("proto/{name}.txt"), &t);
}
