//! Binary `resources.arsc` chunk emission (`TableFlattener`).

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, btree_map};

use crate::{
    arsc::{
        Config,
        entry::{FLAG_COMPLEX, FLAG_PUBLIC, FLAG_WEAK},
        types::{NO_ENTRY, SPEC_PUBLIC, SPEC_STAGED_API},
    },
    error::{Error, Result},
    limits::Limits,
    res::{
        chunk::{
            TABLE, TABLE_LIBRARY, TABLE_OVERLAYABLE, TABLE_OVERLAYABLE_POLICY, TABLE_PACKAGE,
            TABLE_STAGED_ALIAS, TABLE_TYPE, TABLE_TYPE_SPEC,
        },
        pool::{Encoding, StringPool},
    },
};

use super::{
    Body, Entries, Group, Table, Types, Value,
    pool::{Layout, Names},
    unwritten,
};

/// The framework's package id.
const FRAMEWORK: u8 = 0x01;

/// An application's package id.
const APP: u8 = 0x7f;

/// `sizeof(ResTable_header)`.
const TABLE_HEADER: u16 = 12;

/// `sizeof(ResTable_package)`.
const PACKAGE_HEADER: u16 = 288;

/// `sizeof(ResTable_typeSpec)`.
const SPEC_HEADER: u16 = 16;

/// `sizeof(ResTable_type)` with a 64-byte configuration.
const TYPE_HEADER: u16 = 84;

/// `sizeof(ResTable_lib_header)`.
const LIBRARY_HEADER: u16 = 12;

/// `sizeof(ResTable_overlayable_header)`.
const OVERLAYABLE_HEADER: u16 = 1032;

/// `sizeof(ResTable_overlayable_policy_header)`.
const POLICY_HEADER: u16 = 16;

/// `sizeof(ResTable_staged_alias_header)`.
const ALIAS_HEADER: u16 = 12;

/// UTF-16 units of a package name field.
const PACKAGE_NAME_UNITS: usize = 128;

/// UTF-16 units of an overlayable's name and actor fields.
const OVERLAYABLE_UNITS: usize = 256;

/// Policy flags mapped to the overlayable resource ids that carry them.
type Policies = BTreeMap<u32, BTreeSet<u32>>;

/// Orders style keys as aapt2 does (`cmp_ids_dynamic_after_framework`): by
/// id, except that a dynamic id (package 0) goes after a framework one.
fn style_order(a: u32, b: u32) -> Ordering {
    match (a >> 24, b >> 24) {
        (1, 0) | (0, 1) => b.cmp(&a),
        _ => a.cmp(&b),
    }
}

/// Returns `units` of `text` as a NUL-terminated UTF-16 field
/// (`strcpy16_htod`): at most `units - 1` units, the rest zero.
fn utf16_field(text: &str, units: usize) -> Vec<u8> {
    let mut field: Vec<u8> = text
        .encode_utf16()
        .take(units.saturating_sub(1))
        .flat_map(u16::to_le_bytes)
        .collect();
    field.resize(units.saturating_mul(2), 0);
    field
}

/// Checks `bytes` against `limits.inflate_bytes`.
fn check_inflate(bytes: usize, limits: &Limits) -> Result<()> {
    if u64::try_from(bytes).unwrap_or(u64::MAX) > limits.inflate_bytes {
        return Err(Error::LimitExceeded {
            what: "inflate_bytes",
            limit: limits.inflate_bytes,
        });
    }
    Ok(())
}

/// What writing one package's types gathers and reads.
struct Package<'p> {
    /// The key pool.
    keys: Names,
    /// The staged aliases: each staged id's final id.
    aliases: BTreeMap<u32, u32>,
    /// Where the value pool placed its strings.
    layout: &'p Layout,
    /// The bound on the output.
    limits: &'p Limits,
    /// The bytes written before the package's types.
    written: usize,
}

/// The parts of a type chunk being built.
struct Flat<'v> {
    /// The entry's id.
    id: u16,
    /// Its key pool index.
    key: u32,
    /// Whether it is public.
    public: bool,
    /// The value.
    value: &'v Value,
}

impl<'a> Table<'a> {
    /// Writes the table (`TableFlattener::Consume`). Each type chunk and
    /// pool is checked against `limits.inflate_bytes` as it is built; the
    /// whole after.
    pub fn flatten(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let table = Chunk::begin(&mut out, TABLE, TABLE_HEADER);
        word(
            &mut out,
            u32::try_from(self.packages.len()).unwrap_or(u32::MAX),
        );
        let layout = self.pool.finish(&mut out)?;
        check_inflate(out.len(), limits)?;
        let mut libraries = self.libraries.clone();
        for (&(id, name), types) in &self.packages {
            if id != 0 && id != FRAMEWORK && id != APP {
                match libraries.entry(u32::from(id)) {
                    btree_map::Entry::Vacant(slot) => {
                        slot.insert(name);
                    }
                    btree_map::Entry::Occupied(mapped) if *mapped.get() != name => {
                        return Err(Error::Unsupported {
                            what: "package id mapped to two packages",
                            value: u64::from(id),
                        });
                    }
                    btree_map::Entry::Occupied(_) => {}
                }
            }
            self.package(&mut out, (id, name), types, &libraries, &layout, limits)?;
            check_inflate(out.len(), limits)?;
        }
        table.end(&mut out)?;
        check_inflate(out.len(), limits)?;
        Ok(out)
    }

    /// Writes one package (`PackageFlattener::FlattenPackage`).
    fn package(
        &self,
        out: &mut Vec<u8>,
        (id, name): (u8, &str),
        types: &Types<'a>,
        libraries: &BTreeMap<u32, &str>,
        layout: &Layout,
        limits: &Limits,
    ) -> Result<()> {
        let chunk = Chunk::begin(out, TABLE_PACKAGE, PACKAGE_HEADER);
        word(out, u32::from(id));
        out.extend_from_slice(&utf16_field(name, PACKAGE_NAME_UNITS));
        let pools_at = out.len();
        out.extend_from_slice(&[0; 20]);
        let mut type_names = Names::default();
        let mut state = Package {
            keys: Names::default(),
            aliases: BTreeMap::new(),
            layout,
            limits,
            written: out.len(),
        };
        let mut body = Vec::new();
        let mut expected = 1_usize;
        for (&(type_id, type_name), entries) in types {
            if unwritten(type_name) {
                continue;
            }
            if type_id == 0 {
                return Err(Error::NotFound {
                    what: "resource table type id",
                });
            }
            if usize::from(type_id) < expected {
                return Err(Error::Unsupported {
                    what: "duplicate type id in resource table",
                    value: u64::from(type_id),
                });
            }
            while usize::from(type_id) > expected {
                type_names.add(&format!("?{expected}"));
                expected = expected.saturating_add(1);
            }
            expected = expected.saturating_add(1);
            type_names.add(type_name);
            self.kind(&mut body, (id, type_id), entries, &mut state)?;
        }
        let type_strings = chunk.offset(out)?;
        StringPool::write(&type_names.list, &[], Encoding::Utf16, out)?;
        check_inflate(out.len().saturating_add(body.len()), limits)?;
        let key_strings = chunk.offset(out)?;
        StringPool::write(&state.keys.list, &[], Encoding::Utf8, out)?;
        check_inflate(out.len().saturating_add(body.len()), limits)?;
        for (at, value) in [(0, type_strings), (8, key_strings)] {
            if let Some(slot) = out
                .get_mut(pools_at.saturating_add(at)..)
                .and_then(|s| s.get_mut(..4))
            {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        }
        out.append(&mut body);
        if id == 0 || !libraries.is_empty() {
            let library = Chunk::begin(out, TABLE_LIBRARY, LIBRARY_HEADER);
            let own = usize::from(id == 0);
            word(
                out,
                u32::try_from(libraries.len().saturating_add(own)).unwrap_or(u32::MAX),
            );
            if id == 0 {
                word(out, 0);
                out.extend_from_slice(&utf16_field(name, PACKAGE_NAME_UNITS));
            }
            for (&library_id, library_name) in libraries {
                word(out, library_id);
                out.extend_from_slice(&utf16_field(library_name, PACKAGE_NAME_UNITS));
            }
            library.end(out)?;
        }
        self.overlayables(out, id, types)?;
        if !state.aliases.is_empty() {
            let alias = Chunk::begin(out, TABLE_STAGED_ALIAS, ALIAS_HEADER);
            word(out, u32::try_from(state.aliases.len()).unwrap_or(u32::MAX));
            for (staged, finalized) in state.aliases {
                word(out, staged);
                word(out, finalized);
            }
            alias.end(out)?;
        }
        chunk.end(out)
    }

    /// Writes one type: its spec and a chunk per configuration
    /// (`FlattenTypes`).
    fn kind(
        &self,
        out: &mut Vec<u8>,
        (package_id, type_id): (u8, u8),
        entries: &Entries<'a>,
        state: &mut Package<'_>,
    ) -> Result<()> {
        let count = entries
            .keys()
            .next_back()
            .map_or(0, |&(id, _)| usize::from(id).saturating_add(1));
        let spec = Chunk::begin(out, TABLE_TYPE_SPEC, SPEC_HEADER);
        out.extend_from_slice(&[type_id, 0]);
        let types_count_at = out.len();
        out.extend_from_slice(&[0, 0]);
        word(out, u32::try_from(count).unwrap_or(u32::MAX));
        let mut masks = vec![0_u32; count];
        let mut flats: Vec<(Config, Flat<'_>)> = Vec::new();
        for (&(entry_id, _), entry) in entries {
            let values = self.values.get(entry.values).map_or(&[][..], Vec::as_slice);
            if let Some(mask) = masks.get_mut(usize::from(entry_id)) {
                if entry.public {
                    *mask |= SPEC_PUBLIC;
                }
                if entry.staged_api {
                    *mask |= SPEC_STAGED_API;
                }
                // `Config::diff` tests exact field inequalities (transitive),
                // so diffing every value against the first sets the exact
                // union of bits set by all pairs in O(V) instead of O(V^2).
                if let Some((first, rest)) = values.split_first() {
                    for other in rest {
                        *mask |= first.config.diff(&other.config);
                    }
                }
            }
            if let Some(staged) = entry.staged {
                let finalized =
                    u32::from_be_bytes([package_id, type_id, 0, 0]) | u32::from(entry_id);
                state.aliases.entry(staged).or_insert(finalized);
            }
            let key = state.keys.add(entry.name);
            for value in values {
                flats.push((
                    value.config,
                    Flat {
                        id: entry_id,
                        key,
                        public: entry.public,
                        value: &value.value,
                    },
                ));
            }
        }
        out.extend(masks.iter().flat_map(|m| m.to_le_bytes()));
        spec.end(out)?;
        flats.sort_by(|(a, _), (b, _)| a.compare(b));
        let mut configs = 0_usize;
        let mut rest = flats.as_slice();
        while let Some((config, _)) = rest.first() {
            let run = rest
                .iter()
                .take_while(|(c, _)| c.compare(config) == Ordering::Equal)
                .count();
            let (group, tail) = rest.split_at(run);
            rest = tail;
            configs = configs.saturating_add(1);
            let mut offsets = vec![NO_ENTRY; count];
            let mut values = Vec::new();
            for (_, flat) in group {
                let offset = u32::try_from(values.len()).unwrap_or(u32::MAX);
                flat.write(&mut values, state.layout)?;
                if let Some(slot) = offsets.get_mut(usize::from(flat.id)) {
                    *slot = offset;
                }
            }
            let size = count
                .saturating_mul(4)
                .saturating_add(usize::from(TYPE_HEADER))
                .saturating_add(values.len());
            let total = state.written.saturating_add(out.len()).saturating_add(size);
            check_inflate(total, state.limits)?;
            let chunk = Chunk::begin(out, TABLE_TYPE, TYPE_HEADER);
            out.extend_from_slice(&[type_id, 0, 0, 0]);
            word(out, u32::try_from(count).unwrap_or(u32::MAX));
            let entries_start = count
                .checked_mul(4)
                .and_then(|o| o.checked_add(usize::from(TYPE_HEADER)))
                .and_then(|o| u32::try_from(o).ok())
                .ok_or(Error::LimitExceeded {
                    what: "resource table type size",
                    limit: u64::from(u32::MAX),
                })?;
            word(out, entries_start);
            out.extend_from_slice(config.bytes());
            out.extend(offsets.iter().flat_map(|o| o.to_le_bytes()));
            out.append(&mut values);
            chunk.end(out)?;
        }
        let types_count = u16::try_from(configs).unwrap_or(u16::MAX);
        if let Some(slot) = out.get_mut(types_count_at..).and_then(|s| s.get_mut(..2)) {
            slot.copy_from_slice(&types_count.to_le_bytes());
        }
        Ok(())
    }

    /// Writes the overlayable chunks of a package (`FlattenOverlayable`):
    /// one per group name, by name, a policy chunk per set of flags.
    fn overlayables(&self, out: &mut Vec<u8>, package_id: u8, types: &Types<'a>) -> Result<()> {
        let mut seen = BTreeSet::new();
        let mut chunks: BTreeMap<&str, (&Group<'a>, Policies)> = BTreeMap::new();
        for (&(type_id, _), entries) in types {
            for (&(entry_id, _), entry) in entries {
                let Some((group, policies)) = entry.overlayable else {
                    continue;
                };
                let Some(group) = self.groups.get(group) else {
                    continue;
                };
                let id = u32::from_be_bytes([package_id, type_id, 0, 0]) | u32::from(entry_id);
                if !seen.insert(id) {
                    return Err(Error::Unsupported {
                        what: "resource overlayable twice",
                        value: u64::from(id),
                    });
                }
                let (known, ids) = chunks
                    .entry(group.name)
                    .or_insert_with(|| (group, BTreeMap::new()));
                if known.source != group.source || known.actor != group.actor {
                    return Err(Error::Unsupported {
                        what: "duplicate overlayable name",
                        value: u64::from(id),
                    });
                }
                if policies == 0 {
                    return Err(Error::NotFound {
                        what: "overlayable policy",
                    });
                }
                ids.entry(policies).or_default().insert(id);
            }
        }
        for (name, (group, policies)) in chunks {
            for text in [name, group.actor] {
                if text.encode_utf16().count() >= OVERLAYABLE_UNITS {
                    return Err(Error::LimitExceeded {
                        what: "overlayable name length",
                        limit: OVERLAYABLE_UNITS as u64,
                    });
                }
            }
            let chunk = Chunk::begin(out, TABLE_OVERLAYABLE, OVERLAYABLE_HEADER);
            out.extend_from_slice(&utf16_field(name, OVERLAYABLE_UNITS));
            out.extend_from_slice(&utf16_field(group.actor, OVERLAYABLE_UNITS));
            for (flags, ids) in policies {
                let policy = Chunk::begin(out, TABLE_OVERLAYABLE_POLICY, POLICY_HEADER);
                word(out, flags);
                word(out, u32::try_from(ids.len()).unwrap_or(u32::MAX));
                for id in ids {
                    word(out, id);
                }
                policy.end(out)?;
            }
            chunk.end(out)?;
        }
        Ok(())
    }
}

impl Flat<'_> {
    /// Writes the entry and its value (`WriteItemToBuffer`,
    /// `WriteMapToBuffer`).
    fn write(&self, out: &mut Vec<u8>, layout: &Layout) -> Result<()> {
        let mut flags = 0;
        if self.public {
            flags |= FLAG_PUBLIC;
        }
        if self.value.weak {
            flags |= FLAG_WEAK;
        }
        match &self.value.body {
            Body::Item(item) => {
                let (kind, data) = item.res_value(layout)?;
                out.extend_from_slice(&8u16.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                word(out, self.key);
                res_value(out, kind, data);
            }
            Body::Map(map) => {
                let parent = match map.parent {
                    Some(0) => {
                        return Err(Error::NotFound {
                            what: "resource table style parent id",
                        });
                    }
                    Some(id) => id,
                    None => 0,
                };
                let mut entries = map.entries.clone();
                if map.style {
                    entries.sort_by(|(a, _), (b, _)| style_order(*a, *b));
                }
                out.extend_from_slice(&16u16.to_le_bytes());
                out.extend_from_slice(&(flags | FLAG_COMPLEX).to_le_bytes());
                word(out, self.key);
                word(out, parent);
                word(out, u32::try_from(entries.len()).unwrap_or(u32::MAX));
                for (key, item) in entries {
                    if key == 0 {
                        return Err(Error::NotFound {
                            what: "resource table map key id",
                        });
                    }
                    let (kind, data) = item.res_value(layout)?;
                    word(out, key);
                    res_value(out, kind, data);
                }
            }
        }
        Ok(())
    }
}

/// Writes `value`.
fn word(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Writes a `Res_value`.
fn res_value(out: &mut Vec<u8>, kind: u8, data: u32) {
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&[0, kind]);
    word(out, data);
}

/// A chunk being written (`ChunkWriter`).
struct Chunk {
    /// Where it starts.
    start: usize,
}

impl Chunk {
    /// Writes the start of a chunk of `kind` with a header of `header`
    /// bytes, its size to be filled in.
    fn begin(out: &mut Vec<u8>, kind: u16, header: u16) -> Self {
        let start = out.len();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        Chunk { start }
    }

    /// Returns the offset of the end of `out` within the chunk.
    fn offset(&self, out: &[u8]) -> Result<u32> {
        u32::try_from(out.len().saturating_sub(self.start)).map_err(|_| Error::LimitExceeded {
            what: "resource table chunk size",
            limit: u64::from(u32::MAX),
        })
    }

    /// Pads `out` to 4 bytes and fills in the chunk's size.
    fn end(self, out: &mut Vec<u8>) -> Result<()> {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        let size = self.offset(out)?;
        if let Some(slot) = out
            .get_mut(self.start.saturating_add(4)..)
            .and_then(|s| s.get_mut(..4))
        {
            slot.copy_from_slice(&size.to_le_bytes());
        }
        Ok(())
    }
}
