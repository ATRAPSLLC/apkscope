//! String pools (`ResStringPool`): the strings of a binary XML document or a
//! resource table, UTF-8 or UTF-16, with optional style spans.
//!
//! [`StringPool::parse`] reads every pool whose header lies in the data and
//! records, as [`PoolFault`]s, each check by which Android refuses the pool,
//! with the release that introduced it; [`StringPool::refusal`] answers per
//! release. Strings are read as `android17-release` reads them
//! ([`StringPool::lookup`]); older releases differ as follows:
//!
//! | Release | Difference |
//! |---|---|
//! | 5 | A string need not end in NUL. |
//! | 5 to 8 | A UTF-8 string's length is never recovered past 15 bits, and its UTF-16 length must equal the declared one exactly (from 9: the low 15 bits). |
//!
//! Source: `ResourceTypes.cpp`, `ResStringPool::setTo`, `stringAt`,
//! `stringDecodeAt`, `styleAt`, `decodeLength`, at `android17-release` and at
//! `android-5.0.0_r1` to `android-16.0.0_r1`; `system/core`
//! `libutils/binder/Unicode.cpp` (`utf8_to_utf16_length`,
//! `utf8_to_utf16_no_null_terminator`) at `android17-release`.

use core::{char::DecodeUtf16, fmt, iter::FusedIterator, result, str::from_utf8};

use crate::{
    blob::Blob,
    error::{Error, Result},
    limits::Limits,
    note::{NoteKind, Notes},
    platform::Platform,
    reader::{u8_at, u16_at, u32_at},
    res::chunk::{ChunkHeader, STRING_POOL},
};

/// Pool flag: the strings are sorted (`SORTED_FLAG`).
pub const SORTED_FLAG: u32 = 1 << 0;
/// Pool flag: the strings are UTF-8 (`UTF8_FLAG`); else UTF-16.
pub const UTF8_FLAG: u32 = 1 << 8;
/// The span name that ends a style (`ResStringPool_span::END`).
pub const SPAN_END: u32 = 0xffff_ffff;

fixed_view! {
    /// The string pool header. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 8 | chunk header (type `0x0001`) |
    /// | 8 | 4 | `stringCount` |
    /// | 12 | 4 | `styleCount` |
    /// | 16 | 4 | `flags` (`SORTED_FLAG` 1 << 0, `UTF8_FLAG` 1 << 8) |
    /// | 20 | 4 | `stringsStart`: string data, from the chunk start |
    /// | 24 | 4 | `stylesStart`: style data, from the chunk start |
    ///
    /// The header is followed by `stringCount` and then `styleCount` 32-bit
    /// offsets, relative to `stringsStart` and `stylesStart`.
    ///
    /// Source: `ResourceTypes.h`, `ResStringPool_header`.
    pub struct PoolHeader, 28, "string pool header";
}

impl PoolHeader<'_> {
    /// Returns the chunk type.
    pub fn chunk_type(&self) -> u16 {
        self.field_u16(0)
    }

    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the declared string count.
    pub fn string_count(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the declared style count.
    pub fn style_count(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the flags.
    pub fn flags(&self) -> u32 {
        self.field_u32(16)
    }

    /// Returns the offset of the string data from the chunk start.
    pub fn strings_start(&self) -> u32 {
        self.field_u32(20)
    }

    /// Returns the offset of the style data from the chunk start.
    pub fn styles_start(&self) -> u32 {
        self.field_u32(24)
    }
}

fixed_view! {
    /// One style span. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `name`: string index of the tag (`0xffffffff` ends the style) |
    /// | 4 | 4 | `firstChar`: first UTF-16 unit covered |
    /// | 8 | 4 | `lastChar`: last UTF-16 unit covered |
    ///
    /// Source: `ResourceTypes.h`, `ResStringPool_span`.
    pub struct Span, 12, "string pool span";
}

impl Span<'_> {
    /// Returns the string index of the tag name.
    pub fn name(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the first UTF-16 unit covered.
    pub fn first_char(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the last UTF-16 unit covered.
    pub fn last_char(&self) -> u32 {
        self.field_u32(8)
    }
}

/// A check by which Android refuses a string pool, in Android's order.
///
/// Source: `ResStringPool::setTo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolFault {
    /// The data given is smaller than the 28-byte header (from Android 9).
    SmallerThanHeader,
    /// The chunk header fails `validate_chunk` with a 28-byte minimum
    /// (from Android 9).
    ChunkCheck,
    /// The header size exceeds the chunk size, or the chunk size the data.
    HeaderOutside,
    /// The string offsets run past the data.
    EntriesPastEnd,
    /// `stringsStart` leaves no room for the smallest string.
    StringsPastEnd,
    /// `stylesStart` leaves no room for the smallest string.
    StylesPastEnd,
    /// The styles do not follow the strings.
    StylesBeforeStrings,
    /// Strings are declared but the string data is empty.
    NoStringData,
    /// The UTF-8 string data does not end in NUL.
    LastUtf8Unterminated,
    /// The UTF-16 string data does not end in NUL (from Android 7).
    LastUtf16Unterminated,
    /// The style offsets start past the data.
    StyleEntriesPastEnd,
    /// `stylesStart` is past the chunk size.
    StylesPastSize,
    /// The style count overflows when scaled to bytes (from Android 17).
    StyleCountOverflow,
    /// The style offsets run into the string data (from Android 17).
    StyleEntriesPastStrings,
}

impl PoolFault {
    /// Every fault, in the order Android checks them.
    pub const ALL: [PoolFault; 14] = [
        PoolFault::SmallerThanHeader,
        PoolFault::ChunkCheck,
        PoolFault::HeaderOutside,
        PoolFault::EntriesPastEnd,
        PoolFault::StringsPastEnd,
        PoolFault::StylesPastEnd,
        PoolFault::StylesBeforeStrings,
        PoolFault::NoStringData,
        PoolFault::LastUtf8Unterminated,
        PoolFault::LastUtf16Unterminated,
        PoolFault::StyleEntriesPastEnd,
        PoolFault::StylesPastSize,
        PoolFault::StyleCountOverflow,
        PoolFault::StyleEntriesPastStrings,
    ];

    /// Returns the API level of the first release that refuses a pool with
    /// this fault.
    pub fn since(self) -> u32 {
        match self {
            PoolFault::SmallerThanHeader | PoolFault::ChunkCheck => 28,
            PoolFault::LastUtf16Unterminated => 24,
            PoolFault::StyleCountOverflow | PoolFault::StyleEntriesPastStrings => 37,
            _ => 21,
        }
    }

    /// Returns the fault's bit in a fault set.
    fn bit(self) -> u16 {
        let i = PoolFault::ALL
            .iter()
            .position(|&f| f == self)
            .unwrap_or_default();
        1_u16.checked_shl(i as u32).unwrap_or(0)
    }
}

/// Why a string cannot be read, as `stringAt` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StringFault {
    /// The index is not below the string count, or its offset entry lies
    /// outside the chunk.
    IndexOutOfRange,
    /// The string's offset is outside the string data.
    OffsetOutside,
    /// The string's length runs past the string data.
    LengthOverrun,
    /// No NUL follows the string.
    Unterminated,
    /// A UTF-8 sequence runs past the string's end.
    Utf8Overrun,
    /// The UTF-16 length of a UTF-8 string differs from the declared one.
    LengthDiffers,
    /// The search for a recovered UTF-8 length reached `Limits::string_bytes`.
    LimitExceeded,
}

impl StringFault {
    /// Returns the note kind that records this fault.
    pub fn note_kind(self) -> NoteKind {
        match self {
            StringFault::IndexOutOfRange => NoteKind::StringIndexOutOfRange,
            StringFault::OffsetOutside => NoteKind::StringOffsetOutside,
            StringFault::LengthOverrun => NoteKind::StringLengthOverrun,
            StringFault::Unterminated => NoteKind::StringUnterminated,
            StringFault::Utf8Overrun => NoteKind::BadUtf8,
            StringFault::LengthDiffers | StringFault::LimitExceeded => {
                NoteKind::StringLengthDiffers
            }
        }
    }
}

/// One span of a style a written pool holds ([`StringPool::write`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StyleSpan {
    /// The pool index of the tag name.
    pub name: u32,
    /// The first UTF-16 unit covered.
    pub first_char: u32,
    /// The last UTF-16 unit covered.
    pub last_char: u32,
}

/// The encoding a written pool holds its strings in ([`StringPool::write`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// UTF-8 ([`UTF8_FLAG`]), as aapt2 writes resource tables and XML
    /// resources.
    Utf8,
    /// UTF-16, as aapt2 writes a manifest.
    Utf16,
}

/// The size of a pool header (`ResStringPool_header`).
const POOL_HEADER_SIZE: u16 = 28;

/// A string pool. A view over the pool's bytes that reads strings on demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringPool<'a> {
    /// All the data the pool was read from.
    data: Blob<&'a [u8]>,
    /// Offset of the pool chunk.
    offset: usize,
    /// The declared string count.
    string_count: u32,
    /// The declared style count.
    style_count: u32,
    /// The flags.
    flags: u32,
    /// Offset of the string offsets.
    entries: usize,
    /// String offsets that lie in the chunk.
    count: u32,
    /// Style offsets that lie in the chunk.
    style_entries: u32,
    /// Offset of the string data.
    strings: usize,
    /// Units (bytes or 16-bit units) of string data (`mStringPoolSize`).
    pool_units: u32,
    /// Offset of the style data.
    styles: usize,
    /// 32-bit words of style data (`mStylePoolSize`).
    style_words: u32,
    /// The [`PoolFault`]s found, as bits in [`PoolFault::ALL`] order.
    faults: u16,
    /// [`Limits::string_bytes`].
    string_bytes: u32,
}

impl<'a> StringPool<'a> {
    /// Reads the pool chunk at `offset` of `data`, given `available` bytes
    /// from `offset` (the size Android passes to `setTo`).
    ///
    /// Counts that do not fit the chunk are clamped (notes
    /// [`NoteKind::StringCountClamped`] and [`NoteKind::StyleCountClamped`]);
    /// unknown flag bits give [`NoteKind::PoolFlagsUnknown`].
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the 28-byte header does not lie in `data`.
    pub fn parse(
        data: &'a [u8],
        offset: usize,
        available: usize,
        limits: &Limits,
        notes: &mut Notes,
    ) -> Result<Self> {
        let h = PoolHeader::parse(data, offset)?;
        let header_size = usize::from(h.header_size());
        let size = h.size();
        let size_us = size as usize;
        let utf8 = h.flags() & UTF8_FLAG != 0;
        let char_size: u32 = if utf8 { 1 } else { 2 };
        let mut faults = 0_u16;
        let mut fault = |f: PoolFault| faults |= f.bit();

        if available < PoolHeader::SIZE {
            fault(PoolFault::SmallerThanHeader);
        }
        let header = ChunkHeader::parse(data, offset)?;
        if header
            .check(PoolHeader::SIZE, offset.saturating_add(available))
            .is_some()
        {
            fault(PoolFault::ChunkCheck);
        }
        if header_size > size_us || size_us > available {
            fault(PoolFault::HeaderOutside);
        }
        let m_size = size_us as u64;
        let string_count = h.string_count();
        let style_count = h.style_count();
        let strings_start = h.strings_start();
        let styles_start = h.styles_start();
        let mut pool_units = 0_u32;
        if string_count > 0 {
            let entries_end = (header_size as u64).saturating_add(u64::from(string_count) * 4);
            if entries_end > available as u64 {
                fault(PoolFault::EntriesPastEnd);
            }
            // `mSize - sizeof(uint16_t)` wraps below 2, which passes.
            let room = m_size.wrapping_sub(2);
            if u64::from(strings_start) >= room {
                fault(PoolFault::StringsPastEnd);
            }
            pool_units = if style_count == 0 {
                m_size
                    .wrapping_sub(u64::from(strings_start))
                    .checked_div(u64::from(char_size))
                    .unwrap_or(0) as u32
            } else {
                if u64::from(styles_start) >= room {
                    fault(PoolFault::StylesPastEnd);
                }
                if styles_start <= strings_start {
                    fault(PoolFault::StylesBeforeStrings);
                }
                styles_start
                    .wrapping_sub(strings_start)
                    .checked_div(char_size)
                    .unwrap_or(0)
            };
            if pool_units == 0 {
                fault(PoolFault::NoStringData);
            }
        }
        // The chunk as far as the data and the declared sizes reach.
        let chunk_end = offset
            .saturating_add(size_us.min(available))
            .min(data.len());
        let entries = offset.saturating_add(header_size);
        let strings = offset.saturating_add(strings_start as usize);
        // String data that lies in the chunk.
        let fit_units = chunk_end
            .saturating_sub(strings)
            .checked_div(char_size as usize)
            .unwrap_or(0);
        let read_units = if strings > chunk_end {
            0
        } else {
            pool_units.min(u32::try_from(fit_units).unwrap_or(u32::MAX))
        };
        if string_count > 0 && pool_units > 0 {
            let last = pool_units.wrapping_sub(1) as usize;
            let nul = if utf8 {
                strings.checked_add(last).and_then(|at| u8_at(data, at)) == Some(0)
            } else {
                strings
                    .checked_add(last.saturating_mul(2))
                    .and_then(|at| u16_at(data, at))
                    == Some(0)
            };
            if !nul {
                fault(if utf8 {
                    PoolFault::LastUtf8Unterminated
                } else {
                    PoolFault::LastUtf16Unterminated
                });
            }
        }
        let style_offsets = (header_size as u64).saturating_add(u64::from(string_count) * 4);
        let mut style_words = 0_u32;
        if style_count > 0 {
            if style_offsets > available as u64 {
                fault(PoolFault::StyleEntriesPastEnd);
            }
            if styles_start >= size {
                fault(PoolFault::StylesPastSize);
            }
            if style_count > u32::MAX / 4 {
                fault(PoolFault::StyleCountOverflow);
            }
            let gap = u64::from(strings_start).wrapping_sub(style_offsets);
            if u64::from(style_count) * 4 > gap {
                fault(PoolFault::StyleEntriesPastStrings);
            }
            style_words = size.wrapping_sub(styles_start) / 4;
        }
        let in_chunk = |start: u64, n: u32| -> u32 {
            let room = (chunk_end as u64).saturating_sub(start) / 4;
            u32::try_from(room).unwrap_or(u32::MAX).min(n)
        };
        let count = in_chunk(entries as u64, string_count);
        let style_entries = in_chunk((offset as u64).saturating_add(style_offsets), style_count);
        if count < string_count {
            notes.add(
                NoteKind::StringCountClamped,
                offset.saturating_add(8),
                u64::from(string_count),
                u64::from(count),
            );
        }
        if style_entries < style_count {
            notes.add(
                NoteKind::StyleCountClamped,
                offset.saturating_add(12),
                u64::from(style_count),
                u64::from(style_entries),
            );
        }
        if h.flags() & !(SORTED_FLAG | UTF8_FLAG) != 0 {
            notes.add(
                NoteKind::PoolFlagsUnknown,
                offset.saturating_add(16),
                u64::from(h.flags()),
                u64::from(h.flags() & (SORTED_FLAG | UTF8_FLAG)),
            );
        }
        let styles = offset.saturating_add(styles_start as usize);
        let style_fit = chunk_end.saturating_sub(styles) / 4;
        Ok(StringPool {
            data: Blob(data),
            offset,
            string_count,
            style_count,
            flags: h.flags(),
            entries,
            count,
            style_entries,
            strings,
            pool_units: read_units,
            styles,
            style_words: if styles > chunk_end {
                0
            } else {
                style_words.min(u32::try_from(style_fit).unwrap_or(u32::MAX))
            },
            faults,
            string_bytes: limits.string_bytes,
        })
    }

    /// Writes a pool chunk holding `strings`, in order, to `out`, as aapt2
    /// lays one out (`StringPool::Flatten`): each string prefixed by its
    /// length, in UTF-16 its units, in UTF-8 its UTF-16 units then its bytes
    /// (a length past 15 or 7 bits in two units), the bytes in modified UTF-8
    /// (a character past the Basic Multilingual Plane as its two surrogates),
    /// and a NUL. `styles[i]` holds the spans of `strings[i]`: the styled
    /// strings come first, each style its spans and an end marker, the style
    /// table closed by a whole span of `0xffffffff`. The chunk is padded to
    /// 4 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::LimitExceeded`] for a string longer than its encoding can
    /// state (0x7fff units in UTF-8, 0x7fff_ffff in UTF-16), more styles than
    /// strings, or a pool past 4 GiB.
    pub fn write(
        strings: &[impl AsRef<str>],
        styles: &[Vec<StyleSpan>],
        encoding: Encoding,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let too_large = |limit: u64| Error::LimitExceeded {
            what: "string pool size",
            limit,
        };
        if styles.len() > strings.len() {
            return Err(too_large(strings.len() as u64));
        }
        let mut offsets = Vec::with_capacity(strings.len());
        let mut data = Vec::new();
        for s in strings {
            offsets.push(u32::try_from(data.len()).map_err(|_| too_large(u64::from(u32::MAX)))?);
            let s = s.as_ref();
            let units = s.encode_utf16().count();
            match encoding {
                Encoding::Utf16 => {
                    encode_length16(units, &mut data).ok_or(too_large(0x7fff_ffff))?;
                    data.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
                    data.extend_from_slice(&[0, 0]);
                }
                Encoding::Utf8 => {
                    let modified = modified_utf8(s);
                    encode_length8(units, &mut data).ok_or(too_large(0x7fff))?;
                    encode_length8(modified.len(), &mut data).ok_or(too_large(0x7fff))?;
                    data.extend_from_slice(&modified);
                    data.push(0);
                }
            }
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let mut style_offsets = Vec::with_capacity(styles.len());
        let mut style_data = Vec::new();
        for spans in styles {
            style_offsets
                .push(u32::try_from(style_data.len()).map_err(|_| too_large(u64::from(u32::MAX)))?);
            for span in spans {
                for word in [span.name, span.first_char, span.last_char] {
                    style_data.extend_from_slice(&word.to_le_bytes());
                }
            }
            style_data.extend_from_slice(&SPAN_END.to_le_bytes());
        }
        if !styles.is_empty() {
            style_data.extend_from_slice(&[0xff; 8]);
        }
        let count = u32::try_from(strings.len()).map_err(|_| too_large(u64::from(u32::MAX)))?;
        let style_count =
            u32::try_from(styles.len()).map_err(|_| too_large(u64::from(u32::MAX)))?;
        let strings_start = count
            .checked_add(style_count)
            .and_then(|n| n.checked_mul(4))
            .and_then(|o| o.checked_add(u32::from(POOL_HEADER_SIZE)))
            .ok_or(too_large(u64::from(u32::MAX)))?;
        let styles_start = u32::try_from(data.len())
            .ok()
            .and_then(|d| d.checked_add(strings_start))
            .ok_or(too_large(u64::from(u32::MAX)))?;
        let size = u32::try_from(style_data.len())
            .ok()
            .and_then(|d| d.checked_add(styles_start))
            .ok_or(too_large(u64::from(u32::MAX)))?;
        let flags = match encoding {
            Encoding::Utf8 => UTF8_FLAG,
            Encoding::Utf16 => 0,
        };
        let styles_at = if styles.is_empty() { 0 } else { styles_start };
        out.extend_from_slice(&STRING_POOL.to_le_bytes());
        out.extend_from_slice(&POOL_HEADER_SIZE.to_le_bytes());
        for word in [size, count, style_count, flags, strings_start, styles_at] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend(offsets.iter().flat_map(|o| o.to_le_bytes()));
        out.extend(style_offsets.iter().flat_map(|o| o.to_le_bytes()));
        out.extend_from_slice(&data);
        out.extend_from_slice(&style_data);
        Ok(())
    }

    /// Returns an empty pool, as Android reads a document without one.
    pub fn empty() -> Self {
        StringPool {
            data: Blob(&[]),
            offset: 0,
            string_count: 0,
            style_count: 0,
            flags: 0,
            entries: 0,
            count: 0,
            style_entries: 0,
            strings: 0,
            pool_units: 0,
            styles: 0,
            style_words: 0,
            faults: 0,
            string_bytes: 0,
        }
    }

    /// Returns the offset of the pool chunk.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for [`StringPool::empty`].
    pub fn header(&self) -> Result<PoolHeader<'a>> {
        PoolHeader::parse(self.data.0, self.offset)
    }

    /// Returns the declared string count.
    pub fn declared_len(&self) -> u32 {
        self.string_count
    }

    /// Returns the number of strings whose offset lies in the chunk.
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Returns whether no string offset lies in the chunk.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the declared style count.
    pub fn declared_styles(&self) -> u32 {
        self.style_count
    }

    /// Returns whether the strings are UTF-8.
    pub fn is_utf8(&self) -> bool {
        self.flags & UTF8_FLAG != 0
    }

    /// Returns whether the pool declares its strings sorted.
    pub fn is_sorted(&self) -> bool {
        self.flags & SORTED_FLAG != 0
    }

    /// Returns the faults found, in Android's order.
    pub fn faults(&self) -> impl Iterator<Item = PoolFault> + 'static {
        let bits = self.faults;
        PoolFault::ALL
            .into_iter()
            .filter(move |f| bits & f.bit() != 0)
    }

    /// Returns the first fault by which release `platform` refuses the pool,
    /// or `None` if it reads it.
    pub fn refusal(&self, platform: Platform) -> Option<PoolFault> {
        self.faults().find(|f| platform.at_least(f.since()))
    }

    /// Returns string `index`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] for an index without an offset in the chunk,
    /// [`Error::Malformed`] for a string Android cannot read (see
    /// [`StringPool::lookup`]), [`Error::LimitExceeded`] when the search for
    /// a recovered length reaches [`Limits::string_bytes`].
    pub fn get(&self, index: u32) -> Result<PoolStr<'a>> {
        self.lookup(index).map_err(|f| match f {
            StringFault::IndexOutOfRange => Error::BadIndex {
                what: "string pool index",
                index,
                count: self.count,
            },
            StringFault::LimitExceeded => Error::LimitExceeded {
                what: "string_bytes",
                limit: u64::from(self.string_bytes),
            },
            _ => Error::Malformed {
                what: "string pool string",
                offset: self.entry_offset(index),
            },
        })
    }

    /// Returns the offset of string `index`'s offset entry.
    fn entry_offset(&self, index: u32) -> usize {
        self.entries
            .saturating_add((index as usize).saturating_mul(4))
    }

    /// Returns string `index` as `stringAt` reads it, or why it cannot.
    ///
    /// # Errors
    ///
    /// The [`StringFault`] that stops `stringAt`.
    pub fn lookup(&self, index: u32) -> result::Result<PoolStr<'a>, StringFault> {
        if index >= self.count {
            return Err(StringFault::IndexOutOfRange);
        }
        let data = self.data.0;
        let entry = u32_at(data, self.entry_offset(index)).ok_or(StringFault::IndexOutOfRange)?;
        let utf8 = self.is_utf8();
        let off = if utf8 { entry } else { entry / 2 };
        if self.pool_units == 0 || off >= self.pool_units.saturating_sub(1) {
            return Err(StringFault::OffsetOutside);
        }
        if utf8 {
            self.lookup_utf8(index, off)
        } else {
            self.lookup_utf16(index, off)
        }
    }

    /// Reads a UTF-16 string whose length prefix is at unit `off`.
    fn lookup_utf16(&self, index: u32, off: u32) -> result::Result<PoolStr<'a>, StringFault> {
        let data = self.data.0;
        let unit = |i: u64| -> Option<u16> {
            let at = (self.strings as u64).checked_add(i.checked_mul(2)?)?;
            u16_at(data, usize::try_from(at).ok()?)
        };
        let first = unit(u64::from(off)).ok_or(StringFault::LengthOverrun)?;
        let (len, start) = if first & 0x8000 != 0 {
            let second =
                unit(u64::from(off).saturating_add(1)).ok_or(StringFault::LengthOverrun)?;
            (
                (u64::from(first & 0x7fff) << 16) | u64::from(second),
                u64::from(off).saturating_add(2),
            )
        } else {
            (u64::from(first), u64::from(off).saturating_add(1))
        };
        let end = start.saturating_add(len);
        if end >= u64::from(self.pool_units) {
            return Err(StringFault::LengthOverrun);
        }
        if unit(end) != Some(0) {
            return Err(StringFault::Unterminated);
        }
        let begin = self
            .strings
            .saturating_add((start as usize).saturating_mul(2));
        let bytes = data
            .get(begin..begin.saturating_add((len as usize).saturating_mul(2)))
            .ok_or(StringFault::LengthOverrun)?;
        Ok(PoolStr {
            bytes: Blob(bytes),
            utf8: false,
            offset: begin,
            index,
            units: len as u32,
            recovered: false,
        })
    }

    /// Reads a UTF-8 string whose length prefixes are at byte `off`.
    fn lookup_utf8(&self, index: u32, off: u32) -> result::Result<PoolStr<'a>, StringFault> {
        let data = self.data.0;
        // Bytes past the string data are read as Android reads them, from
        // the memory that follows, here the rest of the data.
        let byte = |i: u64| -> Option<u8> {
            let at = (self.strings as u64).checked_add(i)?;
            u8_at(data, usize::try_from(at).ok()?)
        };
        let mut pos = u64::from(off);
        let mut length = || -> Option<u64> {
            let b = byte(pos)?;
            pos = pos.saturating_add(1);
            if b & 0x80 != 0 {
                let c = byte(pos)?;
                pos = pos.saturating_add(1);
                Some((u64::from(b & 0x7f) << 8) | u64::from(c))
            } else {
                Some(u64::from(b))
            }
        };
        let u16len = length().ok_or(StringFault::LengthOverrun)?;
        let enc_len = length().ok_or(StringFault::LengthOverrun)?;
        let start = pos;
        let units = u64::from(self.pool_units);
        if start.saturating_add(enc_len) >= units {
            return Err(StringFault::LengthOverrun);
        }
        // `stringDecodeAt`: a length past 15 bits was truncated by old
        // tools; the NUL is searched at `len`, `len | 1 << 15`, `len | 2 << 15`.
        let mut i = 0_u64;
        let mut end = enc_len;
        let found = loop {
            if start.saturating_add(end) >= units {
                break None;
            }
            if end > u64::from(self.string_bytes) {
                return Err(StringFault::LimitExceeded);
            }
            if byte(start.saturating_add(end)) == Some(0) {
                break Some(end);
            }
            i = i.saturating_add(1);
            end = i.checked_shl(15).unwrap_or(u64::MAX) | enc_len;
        };
        let end = found.ok_or(StringFault::Unterminated)?;
        let begin = self.strings.saturating_add(start as usize);
        let bytes = data
            .get(begin..begin.saturating_add(end as usize))
            .ok_or(StringFault::LengthOverrun)?;
        let actual = utf16_length(bytes).ok_or(StringFault::Utf8Overrun)?;
        if actual & 0x7fff != u16len {
            return Err(StringFault::LengthDiffers);
        }
        Ok(PoolStr {
            bytes: Blob(bytes),
            utf8: true,
            offset: begin,
            index,
            units: u32::try_from(actual).unwrap_or(u32::MAX),
            recovered: i != 0,
        })
    }

    /// Returns the spans of style `index` (the style of string `index`), or
    /// `None` if the pool has no style there.
    pub fn style(&self, index: u32) -> Option<Spans<'a>> {
        if index >= self.style_entries {
            return None;
        }
        let at = self
            .entries
            .checked_add((self.string_count as usize).checked_mul(4)?)?
            .checked_add((index as usize).checked_mul(4)?)?;
        let word = u32_at(self.data.0, at)? / 4;
        if word >= self.style_words {
            return None;
        }
        Some(Spans {
            data: Blob(self.data.0),
            next: self.styles.checked_add((word as usize).checked_mul(4)?)?,
            done: false,
        })
    }
}

/// Returns the UTF-16 length of `bytes` as Android's
/// `utf8_to_utf16_length` counts it, or `None` if a sequence runs past the
/// end.
///
/// Every lead byte below `0x80` or from `0x80` to `0xbf` counts as one unit
/// and one byte; `0xc0` to `0xdf` one unit and two bytes; `0xe0` to `0xef`
/// one unit and three bytes; `0xf0` and above four bytes and one unit, or
/// two if the code point it encodes is `U+10000` or more. Trail bytes are
/// not checked.
pub fn utf16_length(bytes: &[u8]) -> Option<u64> {
    let mut at = 0_usize;
    let mut units = 0_u64;
    while let Some(&c) = bytes.get(at) {
        units = units.saturating_add(1);
        let step = match c {
            0x00..=0xbf => 1,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            _ => {
                let b = |k: usize| bytes.get(at.saturating_add(k)).copied().unwrap_or(0);
                if four_byte(c, b(1), b(2), b(3)) >= 0x1_0000 {
                    units = units.saturating_add(1);
                }
                4
            }
        };
        at = at.saturating_add(step);
    }
    (at == bytes.len()).then_some(units)
}

/// Returns the code point of a four-byte sequence as Android decodes it
/// (`utf8_4b_to_utf32`: three bits of the lead byte).
fn four_byte(c1: u8, c2: u8, c3: u8, c4: u8) -> u32 {
    (u32::from(c1 & 0x07) << 18)
        | (u32::from(c2 & 0x3f) << 12)
        | (u32::from(c3 & 0x3f) << 6)
        | u32::from(c4 & 0x3f)
}

/// A string read from a [`StringPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStr<'a> {
    /// The string's bytes, without length prefix or NUL.
    bytes: Blob<&'a [u8]>,
    /// Whether the bytes are UTF-8 (else UTF-16LE).
    utf8: bool,
    /// Offset of the bytes.
    offset: usize,
    /// The string's index.
    index: u32,
    /// Its length in UTF-16 units.
    units: u32,
    /// Whether its UTF-8 length was recovered past 15 bits.
    recovered: bool,
}

impl<'a> PoolStr<'a> {
    /// Returns the bytes, without length prefix or NUL.
    pub fn raw(&self) -> &'a [u8] {
        self.bytes.0
    }

    /// Returns the offset of the bytes.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the string's index in its pool.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Returns whether the bytes are UTF-8.
    pub fn is_utf8(&self) -> bool {
        self.utf8
    }

    /// Returns the length in UTF-16 units.
    pub fn len_units(&self) -> u32 {
        self.units
    }

    /// Returns whether the string is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.0.is_empty()
    }

    /// Returns whether the declared UTF-8 length was 15 bits short and the
    /// string's end was found by Android's recovery.
    pub fn length_recovered(&self) -> bool {
        self.recovered
    }

    /// Returns the string if it is UTF-8 and valid.
    pub fn as_str(&self) -> Option<&'a str> {
        if self.utf8 {
            from_utf8(self.bytes.0).ok()
        } else {
            None
        }
    }

    /// Returns the UTF-16 units Android decodes.
    pub fn units(&self) -> Units<'a> {
        Units {
            bytes: self.bytes.0,
            utf8: self.utf8,
            at: 0,
            low: None,
        }
    }

    /// Returns the characters; a unit that is not part of a valid UTF-16
    /// sequence becomes `U+FFFD`.
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a {
        let decoded: DecodeUtf16<Units<'a>> = char::decode_utf16(self.units());
        decoded.map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// Returns whether the units are valid UTF-16 and, for a UTF-8 string,
    /// whether the bytes are valid UTF-8.
    pub fn is_well_formed(&self) -> bool {
        if self.utf8 {
            self.as_str().is_some()
        } else {
            char::decode_utf16(self.units()).all(|c| c.is_ok())
        }
    }

    /// Returns whether the string equals `s`.
    pub fn eq_str(&self, s: &str) -> bool {
        match self.as_str() {
            Some(own) => own == s,
            None => self.chars().eq(s.chars()),
        }
    }
}

impl fmt::Display for PoolStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Some(s) => f.write_str(s),
            None => self.chars().try_for_each(|c| fmt::Write::write_char(f, c)),
        }
    }
}

/// The UTF-16 units of a [`PoolStr`], decoded as Android decodes them
/// (`utf8_to_utf16_no_null_terminator` for UTF-8).
#[derive(Debug, Clone)]
pub struct Units<'a> {
    /// The string's bytes.
    bytes: &'a [u8],
    /// Whether the bytes are UTF-8.
    utf8: bool,
    /// Offset of the next byte.
    at: usize,
    /// The low surrogate still to yield.
    low: Option<u16>,
}

impl Iterator for Units<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        if let Some(low) = self.low.take() {
            return Some(low);
        }
        if !self.utf8 {
            let unit = u16_at(self.bytes, self.at)?;
            self.at = self.at.saturating_add(2);
            return Some(unit);
        }
        let b = |k: usize| self.bytes.get(self.at.saturating_add(k)).copied();
        let c = b(0)?;
        let (unit, step) = match c {
            0x00..=0xbf => (u16::from(c), 1),
            0xc0..=0xdf => {
                let c2 = b(1)?;
                ((u16::from(c & 0x1f) << 6) | u16::from(c2 & 0x3f), 2)
            }
            0xe0..=0xef => {
                let (c2, c3) = (b(1)?, b(2)?);
                (
                    (u16::from(c & 0x0f) << 12)
                        | (u16::from(c2 & 0x3f) << 6)
                        | u16::from(c3 & 0x3f),
                    3,
                )
            }
            _ => {
                let w = four_byte(c, b(1)?, b(2)?, b(3)?);
                self.at = self.at.saturating_add(4);
                if w < 0x1_0000 {
                    return Some(w as u16);
                }
                let v = w.wrapping_sub(0x1_0000);
                self.low = Some(((v & 0x3ff) as u16).wrapping_add(0xdc00));
                return Some(((v >> 10) as u16).wrapping_add(0xd800));
            }
        };
        self.at = self.at.saturating_add(step);
        Some(unit)
    }
}

impl FusedIterator for Units<'_> {}

/// The spans of one style. Stream: ends at the `0xffffffff` name, or after
/// the first `Err` (a span past the data).
#[derive(Debug, Clone)]
pub struct Spans<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// Offset of the next span.
    next: usize,
    /// Whether the stream has ended.
    done: bool,
}

impl<'a> Iterator for Spans<'a> {
    type Item = Result<Span<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if u32_at(self.data.0, self.next) == Some(SPAN_END) {
            self.done = true;
            return None;
        }
        match Span::parse(self.data.0, self.next) {
            Ok(span) => {
                self.next = self.next.saturating_add(Span::SIZE);
                Some(Ok(span))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Spans<'_> {}

/// Writes the UTF-16 length `units` of a pool string (`EncodeLength<char16_t>`):
/// one unit, or two with the high bit set past 0x7fff. `None` past 0x7fff_ffff.
fn encode_length16(units: usize, out: &mut Vec<u8>) -> Option<()> {
    let units = u32::try_from(units).ok().filter(|&u| u <= 0x7fff_ffff)?;
    if units > 0x7fff {
        out.extend_from_slice(&(0x8000 | (units >> 16) as u16).to_le_bytes());
    }
    out.extend_from_slice(&(units as u16).to_le_bytes());
    Some(())
}

/// Writes a UTF-8 pool string's length `len` (`EncodeLength<char>`): one
/// byte, or two with the high bit set past 0x7f. `None` past 0x7fff.
fn encode_length8(len: usize, out: &mut Vec<u8>) -> Option<()> {
    let len = u16::try_from(len).ok().filter(|&l| l <= 0x7fff)?;
    if len > 0x7f {
        out.push(0x80 | (len >> 8) as u8);
    }
    out.push(len as u8);
    Some(())
}

/// Returns `s` in modified UTF-8 (`util::Utf8ToModifiedUtf8`): a character
/// past the Basic Multilingual Plane as its two surrogates, each in three
/// bytes.
fn modified_utf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if u32::from(c) > 0xffff {
            let mut units = [0; 2];
            for unit in c.encode_utf16(&mut units).iter() {
                let u = u32::from(*unit);
                out.extend_from_slice(&[
                    0xe0 | (u >> 12) as u8,
                    0x80 | ((u >> 6) & 0x3f) as u8,
                    0x80 | (u & 0x3f) as u8,
                ]);
            }
        } else {
            let mut bytes = [0; 4];
            out.extend_from_slice(c.encode_utf8(&mut bytes).as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests;
