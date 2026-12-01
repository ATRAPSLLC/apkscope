//! Kotlin metadata: the `kotlin.Metadata` annotation the compiler puts on
//! every class it emits, and the names its protobuf payload declares.
//!
//! The annotation holds the kind (`k`: 1 class, 2 file facade, 3 synthetic
//! class, 4 multi-file facade, 5 multi-file part), the metadata version
//! (`mv`), the payload (`d1`, strings whose characters are bytes) and its
//! strings (`d2`), and `xs`, `xi`, `pn`. The payload is either the bytes
//! themselves (after a U+0000 marker) or seven bits per character (after an
//! optional U+FFFF marker, each value offset by 1, packed eight into seven
//! bytes). It holds a length-prefixed string table, then a `Class`
//! (kind 1), `Package` (kinds 2 and 5) or `Function` (kind 3) message. A
//! synthetic class that is not a lambda has an empty payload; a multi-file
//! class facade (kind 4) holds its parts' class names in `d1` instead.
//!
//! Elements left at their default are not stored, and read as the
//! annotation declares them: kind 1, `xi` 0, the others empty.
//!
//! A name is an index into the string table's records (each covering
//! `range` indices): a record's own string, a predefined name, or the `d2`
//! string at the same index; then optionally a substring, a replaced
//! character, and `$` written as `.` (with a descriptor's `L` and `;`
//! dropped first).
//!
//! Source: `kotlin/core/metadata.jvm/src/jvm_metadata.proto`
//! (`StringTableTypes`), `org/jetbrains/kotlin/metadata/jvm/deserialization/`
//! (`BitEncoding`, `utfEncoding.kt`, `JvmProtoBufUtil`, `JvmNameResolver`,
//! `JvmNameResolverBase`) and `kotlin/core/metadata/src/metadata.proto`
//! (`Class`, `Package`, `Function`, `Property`) at commit `d0003874`; the
//! annotation's defaults from `libraries/stdlib/jvm/runtime/kotlin/Metadata.kt`,
//! and what each kind holds from `libraries/kotlinx-metadata/jvm/src/kotlin/
//! metadata/jvm/KotlinClassMetadata.kt` and `internal/JvmReadUtils.kt`
//! (`readMetadataImpl`, `readKmLambda`) at the same commit.

use core::{fmt::Write, str::EncodeUtf16};

use crate::{
    dex::{
        Dex,
        mutf8::{DexStr, Utf16Units},
        value::{EncodedAnnotation, EncodedValue},
    },
    error::{Error, Result},
    limits::Limits,
    wire::{Field, Fields, Value, varint},
};

/// The annotation's type descriptor.
pub const METADATA: &str = "Lkotlin/Metadata;";

/// The most records a string table expands to (`MAX_EXPANDED_RECORDS`).
const MAX_RECORDS: u32 = 65535;

/// The predefined names (`PREDEFINED_STRINGS`).
const PREDEFINED: [&str; 44] = [
    "kotlin/Any",
    "kotlin/Nothing",
    "kotlin/Unit",
    "kotlin/Throwable",
    "kotlin/Number",
    "kotlin/Byte",
    "kotlin/Double",
    "kotlin/Float",
    "kotlin/Int",
    "kotlin/Long",
    "kotlin/Short",
    "kotlin/Boolean",
    "kotlin/Char",
    "kotlin/CharSequence",
    "kotlin/String",
    "kotlin/Comparable",
    "kotlin/Enum",
    "kotlin/Array",
    "kotlin/ByteArray",
    "kotlin/DoubleArray",
    "kotlin/FloatArray",
    "kotlin/IntArray",
    "kotlin/LongArray",
    "kotlin/ShortArray",
    "kotlin/BooleanArray",
    "kotlin/CharArray",
    "kotlin/Cloneable",
    "kotlin/Annotation",
    "kotlin/collections/Iterable",
    "kotlin/collections/MutableIterable",
    "kotlin/collections/Collection",
    "kotlin/collections/MutableCollection",
    "kotlin/collections/List",
    "kotlin/collections/MutableList",
    "kotlin/collections/Set",
    "kotlin/collections/MutableSet",
    "kotlin/collections/Map",
    "kotlin/collections/MutableMap",
    "kotlin/collections/Map.Entry",
    "kotlin/collections/MutableMap.MutableEntry",
    "kotlin/collections/Iterator",
    "kotlin/collections/MutableIterator",
    "kotlin/collections/ListIterator",
    "kotlin/collections/MutableListIterator",
];

/// The kind of a class's metadata (`k`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetadataKind {
    /// A class (1).
    Class,
    /// A file facade (2): a file's top-level declarations.
    FileFacade,
    /// A synthetic class (3): a lambda or other compiler class.
    SyntheticClass,
    /// A multi-file class facade (4).
    MultiFileFacade,
    /// A part of a multi-file class (5).
    MultiFilePart,
}

impl MetadataKind {
    /// Returns the kind of value `k`.
    pub fn of(k: i32) -> Option<Self> {
        match k {
            1 => Some(MetadataKind::Class),
            2 => Some(MetadataKind::FileFacade),
            3 => Some(MetadataKind::SyntheticClass),
            4 => Some(MetadataKind::MultiFileFacade),
            5 => Some(MetadataKind::MultiFilePart),
            _ => None,
        }
    }
}

/// A `kotlin.Metadata` annotation of a DEX file.
#[derive(Debug, Clone, Copy)]
pub struct KotlinMetadata<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The annotation.
    annotation: EncodedAnnotation<'a>,
}

impl<'d, 'a> KotlinMetadata<'d, 'a> {
    /// Returns the metadata `annotation` holds, or `None` if it is not
    /// `kotlin.Metadata`.
    ///
    /// # Errors
    ///
    /// The errors of resolving the annotation's type.
    pub fn from_annotation(
        dex: &'d Dex<'a>,
        annotation: EncodedAnnotation<'a>,
    ) -> Result<Option<Self>> {
        let ty = dex.type_descriptor(annotation.type_idx())?;
        Ok((ty.raw() == METADATA.as_bytes()).then_some(KotlinMetadata { dex, annotation }))
    }

    /// Returns the value of element `name`.
    fn element(&self, name: &str) -> Result<Option<EncodedValue<'a>>> {
        for e in self.annotation.elements() {
            let e = e?;
            if self.dex.string(e.name)?.raw() == name.as_bytes() {
                return Ok(Some(e.value));
            }
        }
        Ok(None)
    }

    /// Returns an integer element.
    fn int(&self, name: &str) -> Result<Option<i32>> {
        Ok(match self.element(name)? {
            Some(EncodedValue::Int(v)) => Some(v),
            _ => None,
        })
    }

    /// Returns a string element.
    fn string(&self, name: &str) -> Result<Option<DexStr<'a>>> {
        match self.element(name)? {
            Some(EncodedValue::String(i)) => Ok(Some(self.dex.string(i)?)),
            _ => Ok(None),
        }
    }

    /// Returns the kind (`k`, 1 when absent), if it is one of the five;
    /// other values mark a class Kotlin does not read.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn kind(&self) -> Result<Option<MetadataKind>> {
        Ok(MetadataKind::of(self.kind_value()?))
    }

    /// Returns the raw kind value (`k`, 1 when absent).
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn kind_value(&self) -> Result<i32> {
        Ok(self.int("k")?.unwrap_or(1))
    }

    /// Writes the metadata version (`mv`) as dot-separated numbers;
    /// returns `false` without one.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation, of `out` as [`Error::Write`].
    pub fn write_version(&self, out: &mut impl Write) -> Result<bool> {
        let Some(EncodedValue::Array(a)) = self.element("mv")? else {
            return Ok(false);
        };
        for (i, v) in a.iter().enumerate() {
            if i > 0 {
                out.write_char('.')?;
            }
            match v? {
                EncodedValue::Int(n) => write!(out, "{n}")?,
                _ => out.write_char('?')?,
            }
        }
        Ok(true)
    }

    /// Returns the extra integer (`xi`, 0 when absent).
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn extra_int(&self) -> Result<i32> {
        Ok(self.int("xi")?.unwrap_or(0))
    }

    /// Returns the extra string (`xs`), `None` when absent (empty).
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn extra_string(&self) -> Result<Option<DexStr<'a>>> {
        self.string("xs")
    }

    /// Returns the package name (`pn`), `None` when absent (empty).
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn package_name(&self) -> Result<Option<DexStr<'a>>> {
        self.string("pn")
    }

    /// Returns string `index` of `d2`.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn d2(&self, index: u32) -> Result<Option<DexStr<'a>>> {
        let Some(EncodedValue::Array(a)) = self.element("d2")? else {
            return Ok(None);
        };
        match a.iter().nth(index as usize) {
            Some(v) => match v? {
                EncodedValue::String(i) => Ok(Some(self.dex.string(i)?)),
                _ => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// Returns the class names of a multi-file class facade's parts (`d1`
    /// of kind 4); none for other kinds.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation; an item is
    /// [`Error::Malformed`] when it is not a string.
    pub fn facade_parts(&self) -> Result<impl Iterator<Item = Result<DexStr<'a>>> + use<'d, 'a>> {
        let parts = match (self.kind()?, self.element("d1")?) {
            (Some(MetadataKind::MultiFileFacade), Some(EncodedValue::Array(a))) => Some(a),
            _ => None,
        };
        let dex = self.dex;
        Ok(parts
            .into_iter()
            .flat_map(|a| a.iter())
            .map(move |v| match v? {
                EncodedValue::String(i) => dex.string(i),
                _ => Err(Error::Malformed {
                    what: "kotlin metadata facade part",
                    offset: 0,
                }),
            }))
    }

    /// Decodes the payload (`d1`) into `scratch` (`BitEncoding.decodeBytes`).
    /// `None` when the kind carries no encoded payload: a multi-file class
    /// facade, a kind Kotlin does not read, or an empty `d1` (a synthetic
    /// class that is not a lambda), as `readKmLambda` and `readMetadataImpl`
    /// read them.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation; [`Error::LimitExceeded`] past
    /// [`Limits::metadata_bytes`]; [`Error::Malformed`] for a string table
    /// that does not read.
    pub fn decode<'s>(
        &self,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<Option<Decoded<'s, 'd, 'a>>> {
        match self.kind()? {
            None | Some(MetadataKind::MultiFileFacade) => return Ok(None),
            Some(_) => {}
        }
        let a = match self.element("d1")? {
            Some(EncodedValue::Array(a)) if !a.is_empty() => a,
            _ => return Ok(None),
        };
        scratch.clear();
        let mut mode = None;
        for v in a.iter() {
            let EncodedValue::String(i) = v? else {
                return Err(Error::Malformed {
                    what: "kotlin metadata d1 item",
                    offset: a.offset(),
                });
            };
            for unit in self.dex.string(i)?.chars() {
                if mode.is_none() {
                    // The first character may mark the encoding.
                    mode = Some(unit == 0);
                    if unit == 0 || unit == 0xffff {
                        continue;
                    }
                }
                if scratch.len() >= limits.metadata_bytes as usize {
                    return Err(Error::LimitExceeded {
                        what: "metadata_bytes",
                        limit: u64::from(limits.metadata_bytes),
                    });
                }
                // `(byte) s.charAt(i)`: the low eight bits.
                scratch.push((unit & 0xff) as u8);
            }
        }
        if mode != Some(true) {
            decode_7to8(scratch);
        }
        let bytes: &'s [u8] = scratch;
        let (table_len, table_start) = varint(bytes, 0, bytes.len())?;
        let table_end = usize::try_from(table_len)
            .ok()
            .and_then(|l| table_start.checked_add(l))
            .filter(|e| *e <= bytes.len())
            .ok_or(Error::Malformed {
                what: "kotlin metadata string table length",
                offset: 0,
            })?;
        Ok(Some(Decoded {
            bytes,
            table: (table_start, table_end),
            metadata: *self,
        }))
    }
}

/// Decodes 7-bit packed bytes in place (`addModuloByte(bytes, 0x7f)`,
/// `decode7to8`).
fn decode_7to8(data: &mut Vec<u8>) {
    for b in data.iter_mut() {
        *b = b.wrapping_add(0x7f) & 0x7f;
    }
    let out_len = data.len().saturating_mul(7) / 8;
    let mut byte_index = 0_usize;
    let mut bit = 0_u32;
    for i in 0..out_len {
        let first = u32::from(data.get(byte_index).copied().unwrap_or(0)) >> bit;
        byte_index = byte_index.saturating_add(1);
        let mask = (1_u32 << bit.saturating_add(1)).saturating_sub(1);
        let second = (u32::from(data.get(byte_index).copied().unwrap_or(0)) & mask)
            << 7_u32.saturating_sub(bit);
        if let Some(slot) = data.get_mut(i) {
            *slot = (first.wrapping_add(second) & 0xff) as u8;
        }
        if bit == 6 {
            byte_index = byte_index.saturating_add(1);
            bit = 0;
        } else {
            bit = bit.saturating_add(1);
        }
    }
    data.truncate(out_len);
}

/// A decoded payload: the string table and the declaration message.
#[derive(Debug, Clone, Copy)]
pub struct Decoded<'s, 'd, 'a> {
    /// The decoded bytes.
    bytes: &'s [u8],
    /// The string table's span.
    table: (usize, usize),
    /// The annotation.
    metadata: KotlinMetadata<'d, 'a>,
}

/// One string table record, as far as names need it.
#[derive(Debug, Clone, Copy, Default)]
struct Record<'s> {
    /// The record's own string.
    string: Option<&'s [u8]>,
    /// The predefined name's index.
    predefined: Option<u64>,
    /// The operation (0 none, 1 `$` to `.`, 2 descriptor to class name).
    operation: u64,
    /// The substring's start and end.
    substring: [Option<u64>; 2],
    /// The replaced and replacing characters.
    replace: [Option<u64>; 2],
}

/// Collects the first two integers of a repeated field (packed or not).
fn two(slot: &mut [Option<u64>; 2], f: &Field<'_>) -> Result<()> {
    let mut push = |v: u64| {
        if let Some(free) = slot.iter_mut().find(|s| s.is_none()) {
            *free = Some(v);
        }
    };
    match f.value {
        // Packed: varints one after the other.
        Value::Bytes(data, _) => {
            let mut pos = 0_usize;
            while pos < data.len() {
                let (v, next) = varint(data, pos, data.len())?;
                push(v);
                pos = next;
            }
        }
        _ => push(f.as_u64().unwrap_or(0)),
    }
    Ok(())
}

impl<'s, 'd, 'a> Decoded<'s, 'd, 'a> {
    /// Returns the declaration message's fields.
    fn message(&self) -> Fields<'s> {
        Fields::new(self.bytes, self.table.1, self.bytes.len())
    }

    /// Returns the record covering name index `index`.
    fn record(&self, index: u32) -> Result<Record<'s>> {
        let mut covered = 0_u32;
        for f in Fields::new(self.bytes, self.table.0, self.table.1) {
            let f = f?;
            if f.number != 1 {
                continue;
            }
            let Some(fields) = f.message() else { continue };
            let mut record = Record::default();
            let mut range = 1_i64;
            for r in fields {
                let r = r?;
                match r.number {
                    1 => range = r.as_u64().map_or(1, |v| i64::from(v as u32 as i32)),
                    2 => record.predefined = r.as_u64(),
                    3 => record.operation = r.as_u64().unwrap_or(0),
                    4 => two(&mut record.substring, &r)?,
                    5 => two(&mut record.replace, &r)?,
                    6 => record.string = r.as_bytes(),
                    _ => {}
                }
            }
            let range = u32::try_from(range.max(0)).unwrap_or(0);
            if range > MAX_RECORDS.saturating_sub(covered) {
                return Err(Error::LimitExceeded {
                    what: "kotlin string table records",
                    limit: u64::from(MAX_RECORDS),
                });
            }
            covered = covered.saturating_add(range);
            if index < covered {
                return Ok(record);
            }
        }
        Err(Error::BadIndex {
            what: "kotlin name index",
            index,
            count: covered,
        })
    }

    /// Writes name `index` as the name resolver gives it
    /// (`JvmNameResolverBase.getString`).
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] past the records; the errors of reading the
    /// table and `d2`; [`Error::Write`] for those of `out`.
    pub fn write_name(&self, index: u32, out: &mut impl Write) -> Result<()> {
        let record = self.record(index)?;
        let d2 = if record.string.is_none()
            && !record
                .predefined
                .is_some_and(|p| (p as usize) < PREDEFINED.len())
        {
            Some(self.metadata.d2(index)?.ok_or(Error::BadIndex {
                what: "kotlin d2 index",
                index,
                count: 0,
            })?)
        } else {
            None
        };
        // The source as UTF-16 units, fetched again for each pass.
        let units = || -> Units<'_> {
            match (
                record.string,
                record.predefined.and_then(|p| PREDEFINED.get(p as usize)),
                &d2,
            ) {
                (Some(s), _, _) => {
                    Units::Text(core::str::from_utf8(s).unwrap_or("\u{fffd}").encode_utf16())
                }
                (None, Some(p), _) => Units::Text(p.encode_utf16()),
                (None, None, Some(d)) => Units::Dex(d.chars()),
                _ => Units::Text("".encode_utf16()),
            }
        };
        let len = units().count();
        let (mut start, mut end) = (0_usize, len);
        if let [Some(b), Some(e)] = record.substring
            && b <= e
            && e <= len as u64
        {
            start = b as usize;
            end = e as usize;
        }
        let replace = match record.replace {
            [Some(f), Some(t)] => Some(((f & 0xffff) as u16, (t & 0xffff) as u16)),
            _ => None,
        };
        let mut take_start = start;
        let mut take_end = end;
        if record.operation == 2 && end.saturating_sub(start) >= 2 {
            take_start = start.saturating_add(1);
            take_end = end.saturating_sub(1);
        }
        let dollar = record.operation == 1 || record.operation == 2;
        let mapped = units()
            .skip(take_start)
            .take(take_end.saturating_sub(take_start))
            .map(|u| match replace {
                Some((f, t)) if u == f => t,
                _ => u,
            })
            .map(|u| {
                if dollar && u == u16::from(b'$') {
                    u16::from(b'.')
                } else {
                    u
                }
            });
        for c in char::decode_utf16(mapped) {
            out.write_char(c.unwrap_or(char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }

    /// Returns the name index of the class (`Class.fq_name`, for kind 1).
    ///
    /// # Errors
    ///
    /// The errors of reading the message.
    pub fn class_name(&self) -> Result<Option<u32>> {
        let mut found = None;
        for f in self.message() {
            let f = f?;
            if f.number == 3 {
                found = f.as_u64().map(|v| v as u32);
            }
        }
        Ok(found)
    }

    /// Returns the name indices of the declarations of a kind: functions
    /// (`Class.function` 9, `Package.function` 3, or the synthetic class's
    /// own `Function`) or properties (`Class.property` 10,
    /// `Package.property` 4); each declaration's `name` is field 2.
    fn declarations(
        &self,
        properties: bool,
    ) -> Result<impl Iterator<Item = Result<u32>> + use<'s, 'd, 'a>> {
        let kind = self.metadata.kind()?;
        let number = match (kind, properties) {
            (Some(MetadataKind::Class), false) => Some(9),
            (Some(MetadataKind::Class), true) => Some(10),
            (Some(MetadataKind::FileFacade | MetadataKind::MultiFilePart), false) => Some(3),
            (Some(MetadataKind::FileFacade | MetadataKind::MultiFilePart), true) => Some(4),
            _ => None,
        };
        let own = kind == Some(MetadataKind::SyntheticClass) && !properties;
        let message = self.message();
        let nested = number
            .into_iter()
            .flat_map(move |n| {
                message
                    .clone()
                    .filter(move |f| f.as_ref().map_or(true, |f| f.number == n))
            })
            .map(|f| -> Result<u32> {
                let f = f?;
                let fields = f.message().ok_or(Error::Malformed {
                    what: "kotlin declaration",
                    offset: f.offset,
                })?;
                name_of(fields)
            });
        let own_name = own.then(|| name_of(self.message()));
        Ok(nested.chain(own_name))
    }

    /// Returns the name indices of the functions.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn functions(&self) -> Result<impl Iterator<Item = Result<u32>> + use<'s, 'd, 'a>> {
        self.declarations(false)
    }

    /// Returns the name indices of the properties.
    ///
    /// # Errors
    ///
    /// The errors of reading the annotation.
    pub fn properties(&self) -> Result<impl Iterator<Item = Result<u32>> + use<'s, 'd, 'a>> {
        self.declarations(true)
    }
}

/// The UTF-16 units of a name's source.
enum Units<'t> {
    /// Text of the payload or a predefined name.
    Text(EncodeUtf16<'t>),
    /// A string of `d2`.
    Dex(Utf16Units<'t>),
}

impl Iterator for Units<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        match self {
            Units::Text(t) => t.next(),
            Units::Dex(d) => d.next(),
        }
    }
}

/// Returns the `name` (field 2) of a declaration message.
fn name_of(fields: Fields<'_>) -> Result<u32> {
    let mut found = None;
    for f in fields {
        let f = f?;
        if f.number == 2 {
            found = f.as_u64();
        }
    }
    found.map(|v| v as u32).ok_or(Error::NotFound {
        what: "kotlin declaration name",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_bit_decoding_inverts_the_encoder() {
        // BitEncoding.encode8to7 then addModuloByte(1), written here from
        // the encoder's source.
        let data: Vec<u8> = (0..=255).chain([0, 1, 0x7f, 0x80]).collect();
        // `(data.length * 8 + 6) / 7`.
        let n = (data.len() * 8).div_ceil(7);
        let mut enc = vec![0_u8; n];
        let (mut bi, mut bit) = (0_usize, 0_u32);
        for (i, slot) in enc.iter_mut().enumerate().take(n - 1) {
            if bit == 0 {
                *slot = data[bi] & 0x7f;
                bit = 7;
                continue;
            }
            let first = u32::from(data[bi]) >> bit;
            let new_bit = (bit + 7) & 7;
            bi += 1;
            let second = (u32::from(data[bi]) & ((1 << new_bit) - 1)) << (8 - bit);
            *slot = (first + second) as u8;
            bit = new_bit;
            let _ = i;
        }
        enc[n - 1] = (u32::from(data[bi]) >> bit) as u8;
        for b in enc.iter_mut() {
            *b = (*b + 1) & 0x7f;
        }
        decode_7to8(&mut enc);
        assert_eq!(&enc[..data.len()], &data[..]);
    }
}
