//! ZIP archives as Android reads them.
//!
//! [`Zip::parse`] finds the end of central directory record as Android's
//! `libziparchive` finds it, follows it (and the ZIP64 records) to the
//! central directory, and indexes every central record in directory order,
//! duplicates included. Everything Android objects to, and everything
//! that disagrees with itself, is a note: the archive is still read. What a
//! given Android release does with the archive is answered separately, by
//! [`Zip::android_refusal`] and [`Entry::effective_method`] with a
//! [`Platform`], from the rules of [`android`].
//!
//! The index is the module's one allocation in `parse`, bounded by
//! [`Limits::zip_entries`]; lookup by name is a binary search over a sorted
//! copy of it, so there is no hash map and no hash flooding.
//!
//! Sources: PKWARE `APPNOTE.TXT` 6.3; `system/libziparchive/zip_archive.cc`
//! (`FindCentralDirectoryInfo`, `FindCentralDirectoryInfoForZip64`,
//! `ParseZipArchive`, `FindEntry`, `ParseZip64ExtendedInfoInExtraField`).

pub mod android;
pub mod records;

use core::{
    cmp::Ordering,
    mem,
    ops::{Deref, Range},
};
use std::borrow::Cow;

use crate::{
    blob::Blob,
    error::{Error, Result},
    hash::Crc32,
    inflate,
    limits::Limits,
    note::{NoteKind, Notes},
    platform::Platform,
    reader::{bytes_at, u16_at, u32_at, u64_at},
    sealed::ViewAt,
    table::FixedView,
};

use self::records::{
    CENTRAL_SIGNATURE, CentralHeader, DESCRIPTOR_SIGNATURE, EOCD_SIGNATURE, EOCD64_SIGNATURE,
    EocdRecord, FLAG_DATA_DESCRIPTOR, FLAG_ENCRYPTED, LOCAL_SIGNATURE, LOCATOR_SIGNATURE,
    LocalHeader, ZIP64_EXTRA_ID, Zip64Eocd, Zip64Locator,
};

pub use self::android::{AndroidReader, ArchiveRefusal, EffectiveMethod, EntryRefusal};

/// How far before the end the end record is searched for: the record and
/// the longest comment (`kMaxEOCDSearch`).
const EOCD_SEARCH: usize = 22 + 65_535;

/// A compression method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// 0: stored.
    Stored,
    /// 8: deflated.
    Deflated,
    /// Any other value.
    Other(u16),
}

impl Method {
    /// Returns the method of a stored value.
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            0 => Method::Stored,
            8 => Method::Deflated,
            other => Method::Other(other),
        }
    }

    /// Returns the stored value.
    pub fn raw(self) -> u16 {
        match self {
            Method::Stored => 0,
            Method::Deflated => 8,
            Method::Other(v) => v,
        }
    }
}

/// One central record as indexed by [`Zip::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryRef {
    /// Offset of the central record.
    record: usize,
    /// Position in the central directory.
    ordinal: u32,
    /// How many earlier records have the same name.
    rank: u32,
    /// The compressed size, from ZIP64 when saturated.
    compressed: u64,
    /// The uncompressed size, from ZIP64 when saturated.
    uncompressed: u64,
    /// The local header offset, from ZIP64 when saturated.
    local: u64,
}

/// A ZIP archive: its end records and an index of its central directory.
#[derive(Debug, Clone)]
pub struct Zip<'a> {
    /// The archive's bytes.
    data: Blob<&'a [u8]>,
    /// The end of central directory record used.
    eocd: EocdRecord<'a>,
    /// The ZIP64 end record, when the classic one points to it.
    eocd64: Option<Zip64Eocd<'a>>,
    /// Every end record in the search window whose fixed fields read, last
    /// first: the first is the one Android takes.
    end_records: Vec<EocdRecord<'a>>,
    /// Offset of the central directory.
    cd_offset: usize,
    /// End of the records read.
    cd_end: usize,
    /// The records, in directory order.
    index: Vec<EntryRef>,
    /// Positions in `index`, sorted by name then directory order.
    by_name: Vec<u32>,
    /// The skeleton's notes.
    notes: Notes,
}

/// Reads the ZIP64 extended information of a central record's extra field,
/// for the saturated fields in their order (APPNOTE 4.5.3): uncompressed
/// size, compressed size, local header offset.
fn zip64_values(extra: &[u8], header: &CentralHeader<'_>) -> (u64, u64, u64) {
    let mut uncompressed = u64::from(header.uncompressed_size());
    let mut compressed = u64::from(header.compressed_size());
    let mut local = u64::from(header.local_offset());
    let mut pos = 0_usize;
    while let (Some(id), Some(len)) = (u16_at(extra, pos), u16_at(extra, pos.saturating_add(2))) {
        let body = pos.saturating_add(4);
        let end = body.saturating_add(usize::from(len));
        if id == ZIP64_EXTRA_ID {
            let field = extra.get(body..end).unwrap_or(&[]);
            let mut at = 0_usize;
            let mut take = |slot: &mut u64| {
                if let Some(v) = u64_at(field, at) {
                    *slot = v;
                    at = at.saturating_add(8);
                }
            };
            if header.uncompressed_size() == u32::MAX {
                take(&mut uncompressed);
            }
            if header.compressed_size() == u32::MAX {
                take(&mut compressed);
            }
            if header.local_offset() == u32::MAX {
                take(&mut local);
            }
            break;
        }
        pos = end;
    }
    (compressed, uncompressed, local)
}

impl<'a> Zip<'a> {
    /// Reads the archive in `data`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] without an end of central directory record;
    /// [`Error::OutOfBounds`] if the central directory lies outside the data;
    /// [`Error::LimitExceeded`] past `limits.zip_entries` records.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        let mut notes = Notes::new(limits);
        let (eocd, end_records) = Self::find_eocd(data)?;
        let eocd_at = eocd.offset();
        for other in end_records
            .iter()
            .map(EocdRecord::offset)
            .filter(|&other| other != eocd_at)
        {
            notes.add(NoteKind::ExtraEocd, other, eocd_at as u64, other as u64);
        }
        let end = eocd_at
            .saturating_add(EocdRecord::SIZE)
            .saturating_add(usize::from(eocd.comment_len()));
        if end < data.len() {
            notes.add(NoteKind::TrailingData, end, end as u64, data.len() as u64);
        }
        if eocd.comment_len() > 0 {
            notes.add(
                NoteKind::EocdComment,
                eocd_at.saturating_add(20),
                u64::from(eocd.comment_len()),
                0,
            );
        }
        if eocd.disk() != 0 || eocd.cd_disk() != 0 {
            notes.add(
                NoteKind::DiskNumber,
                eocd_at.saturating_add(4),
                u64::from(eocd.disk()),
                u64::from(eocd.cd_disk()),
            );
        }

        let mut records = u64::from(eocd.records());
        let mut cd_size = u64::from(eocd.cd_size());
        let mut cd_offset = u64::from(eocd.cd_offset());
        let mut eocd64 = None;
        if eocd.wants_zip64()
            && let Some(at) = eocd_at.checked_sub(Zip64Locator::SIZE)
            && let Ok(locator) = Zip64Locator::parse(data, at)
            && locator.signature() == LOCATOR_SIGNATURE
            && let Ok(record) = Zip64Eocd::parse(
                data,
                usize::try_from(locator.eocd64_offset()).unwrap_or(usize::MAX),
            )
            && record.signature() == EOCD64_SIGNATURE
        {
            records = record.records();
            cd_size = record.cd_size();
            cd_offset = record.cd_offset();
            eocd64 = Some(record);
        }
        let cd_start = usize::try_from(cd_offset).unwrap_or(usize::MAX);
        if cd_start > data.len() {
            return Err(Error::OutOfBounds {
                what: "zip central directory offset",
                offset: cd_offset,
                limit: data.len() as u64,
            });
        }

        // Walk the directory record by record, up to the declared count.
        let mut index = Vec::new();
        let mut pos = cd_start;
        let mut ordinal = 0_u32;
        while u64::from(ordinal) < records {
            let Ok(header) = CentralHeader::parse(data, pos) else {
                break;
            };
            if header.signature() != CENTRAL_SIGNATURE {
                break;
            }
            let record_len = header.record_len();
            let Ok(record) = bytes_at(data, pos, record_len, "zip central directory record") else {
                break;
            };
            if index.len() >= usize::try_from(limits.zip_entries).unwrap_or(usize::MAX) {
                return Err(Error::LimitExceeded {
                    what: "zip_entries",
                    limit: u64::from(limits.zip_entries),
                });
            }
            let name_end = 46_usize.saturating_add(usize::from(header.name_len()));
            let extra = record
                .get(name_end..name_end.saturating_add(usize::from(header.extra_len())))
                .unwrap_or(&[]);
            let (compressed, uncompressed, local) = zip64_values(extra, &header);
            index.push(EntryRef {
                record: pos,
                ordinal,
                rank: 0,
                compressed,
                uncompressed,
                local,
            });
            pos = pos.saturating_add(record_len);
            ordinal = ordinal.saturating_add(1);
        }
        if u64::from(ordinal) != records {
            notes.add(
                NoteKind::DirectoryCountDiffers,
                eocd_at.saturating_add(10),
                records,
                u64::from(ordinal),
            );
        }
        let walked = pos.saturating_sub(cd_start) as u64;
        if walked != cd_size {
            notes.add(
                NoteKind::DirectorySizeDiffers,
                eocd_at.saturating_add(12),
                cd_size,
                walked,
            );
        }

        let mut zip = Zip {
            data: Blob(data),
            eocd,
            eocd64,
            end_records,
            cd_offset: cd_start,
            cd_end: pos,
            index,
            by_name: Vec::new(),
            notes,
        };
        zip.rank_names();
        zip.note_entries();
        Ok(zip)
    }

    /// Finds the end record: the last signature in the search window whose
    /// record fits the data. Returns it and every record in the window whose
    /// fixed fields read, last first (the first is the one Android takes even
    /// when it does not fit). The window bounds them.
    fn find_eocd(data: &'a [u8]) -> Result<(EocdRecord<'a>, Vec<EocdRecord<'a>>)> {
        let start = data.len().saturating_sub(EOCD_SEARCH);
        let last = data.len().saturating_sub(EocdRecord::SIZE);
        let mut found: Option<EocdRecord<'a>> = None;
        let mut end_records = Vec::new();
        let mut i = last;
        loop {
            if i < start {
                break;
            }
            if u32_at(data, i) == Some(EOCD_SIGNATURE)
                && let Ok(record) = EocdRecord::parse(data, i)
            {
                end_records.push(record);
                let fits = i
                    .saturating_add(EocdRecord::SIZE)
                    .saturating_add(usize::from(record.comment_len()))
                    <= data.len();
                if found.is_none() && fits {
                    found = Some(record);
                }
            }
            match i.checked_sub(1) {
                Some(n) => i = n,
                None => break,
            }
        }
        found.map(|f| (f, end_records)).ok_or(Error::NotFound {
            what: "zip end of central directory",
        })
    }

    /// Sorts the name index and ranks duplicate names, noting each duplicate.
    fn rank_names(&mut self) {
        let data = self.data.0;
        let name_of = |e: &EntryRef| -> &'a [u8] {
            let len = u16_at(data, e.record.saturating_add(28)).unwrap_or(0);
            data.get(
                e.record.saturating_add(46)
                    ..e.record.saturating_add(46).saturating_add(usize::from(len)),
            )
            .unwrap_or(&[])
        };
        let mut order: Vec<u32> = (0..self.index.len())
            .filter_map(|i| u32::try_from(i).ok())
            .collect();
        let index = &self.index;
        order.sort_by(|&a, &b| {
            let ea = index.get(a as usize);
            let eb = index.get(b as usize);
            match (ea, eb) {
                (Some(ea), Some(eb)) => name_of(ea)
                    .cmp(name_of(eb))
                    .then(ea.ordinal.cmp(&eb.ordinal)),
                _ => Ordering::Equal,
            }
        });
        let mut prev: Option<&[u8]> = None;
        let mut rank = 0_u32;
        for &i in &order {
            let Some(e) = self.index.get(i as usize) else {
                continue;
            };
            let name = name_of(e);
            rank = if prev == Some(name) {
                rank.saturating_add(1)
            } else {
                0
            };
            prev = Some(name);
            let record = e.record;
            if rank > 0 {
                self.notes
                    .add(NoteKind::DuplicateName, record, u64::from(rank), 0);
            }
            if let Some(e) = self.index.get_mut(i as usize) {
                e.rank = rank;
            }
        }
        self.by_name = order;
    }

    /// Notes per entry: methods, flags, local headers that disagree, the
    /// prefix, gaps and overlaps of the entries' data.
    fn note_entries(&mut self) {
        let mut spans: Vec<(u64, u64)> = Vec::with_capacity(self.index.len());
        let mut notes = mem::take(&mut self.notes);
        for entry in self.entries() {
            let c = entry.central();
            let at = entry.record_offset();
            if let Method::Other(m) = entry.method() {
                notes.add(
                    NoteKind::UnknownMethod,
                    at.saturating_add(10),
                    u64::from(m),
                    0,
                );
            }
            if c.flags() & FLAG_ENCRYPTED != 0 {
                notes.add(
                    NoteKind::EncryptedFlag,
                    at.saturating_add(8),
                    u64::from(c.flags()),
                    0,
                );
            }
            let Ok(local) = entry.local() else { continue };
            let lat = local.offset();
            if local.method() != c.method() {
                notes.add(
                    NoteKind::LocalMethodDiffers,
                    lat.saturating_add(8),
                    u64::from(c.method()),
                    u64::from(local.method()),
                );
            }
            if local.flags() != c.flags() {
                notes.add(
                    NoteKind::LocalFlagsDiffers,
                    lat.saturating_add(6),
                    u64::from(c.flags()),
                    u64::from(local.flags()),
                );
            }
            let descriptor = local.flags() & FLAG_DATA_DESCRIPTOR != 0;
            if !descriptor {
                if entry.local_sizes() != Some((entry.compressed_size(), entry.uncompressed_size()))
                {
                    notes.add(
                        NoteKind::LocalSizeDiffers,
                        lat.saturating_add(18),
                        u64::from(c.compressed_size()),
                        u64::from(local.compressed_size()),
                    );
                }
                if local.crc32() != c.crc32() {
                    notes.add(
                        NoteKind::LocalCrcDiffers,
                        lat.saturating_add(14),
                        u64::from(c.crc32()),
                        u64::from(local.crc32()),
                    );
                }
            }
            if entry.local_name() != Some(entry.name()) {
                notes.add(
                    NoteKind::LocalNameDiffers,
                    lat.saturating_add(30),
                    u64::from(c.name_len()),
                    u64::from(local.name_len()),
                );
            }
            if let Ok(range) = entry.data_range() {
                spans.push((entry.local_offset(), range.end as u64));
            }
        }
        spans.sort_unstable();
        if let Some(&(first, _)) = spans.first()
            && first > 0
        {
            notes.add(NoteKind::PrefixData, 0, first, 0);
        }
        let mut reach = 0_u64;
        for (i, &(start, end)) in spans.iter().enumerate() {
            if i > 0 {
                if start < reach {
                    notes.add(
                        NoteKind::OverlappingEntries,
                        usize::try_from(start).unwrap_or(usize::MAX),
                        reach,
                        start,
                    );
                } else if start > reach && !self.descriptor_gap(reach, start) {
                    notes.add(
                        NoteKind::GapBetweenEntries,
                        usize::try_from(reach).unwrap_or(usize::MAX),
                        reach,
                        start,
                    );
                }
            }
            reach = reach.max(end);
        }
        // The APK Signing Block lies between the last entry and the central
        // directory by design, after zero padding up to a 4,096-byte page
        // boundary (apksig, `generateApkSigningBlockPadding`); only other
        // bytes before it are unaccounted.
        let cd = self.signing_block().map_or(self.cd_offset, |r| r.start) as u64;
        let page_padding = self.signing_block().is_some()
            && cd.is_multiple_of(4096)
            && cd.saturating_sub(reach) < 4096
            && usize::try_from(reach)
                .ok()
                .zip(usize::try_from(cd).ok())
                .and_then(|(a, b)| self.data.0.get(a..b))
                .is_some_and(|g| g.iter().all(|&x| x == 0));
        if !spans.is_empty() && reach < cd && !page_padding && !self.descriptor_gap(reach, cd) {
            notes.add(
                NoteKind::GapBetweenEntries,
                usize::try_from(reach).unwrap_or(usize::MAX),
                reach,
                cd,
            );
        }
        self.notes = notes;
    }

    /// Returns the range of the APK Signing Block, when one ends right before
    /// the central directory: its 16-byte magic `APK Sig Block 42` last, the
    /// block size before the magic and again at its start (the APK Signature
    /// Scheme v2 layout; the block itself is read by the `sign` module).
    pub fn signing_block(&self) -> Option<Range<usize>> {
        let cd = self.cd_offset;
        let magic = self.data.0.get(cd.checked_sub(16)?..cd)?;
        if magic != b"APK Sig Block 42" {
            return None;
        }
        let size = u64_at(self.data.0, cd.checked_sub(24)?)?;
        let start = cd.checked_sub(usize::try_from(size).ok()?.checked_add(8)?)?;
        (u64_at(self.data.0, start) == Some(size)).then_some(start..cd)
    }

    /// Returns whether the bytes from `start` to `end` are exactly a data
    /// descriptor (with or without its signature, 32- or 64-bit sizes).
    fn descriptor_gap(&self, start: u64, end: u64) -> bool {
        let len = end.saturating_sub(start);
        let signed = usize::try_from(start)
            .ok()
            .and_then(|s| u32_at(self.data.0, s))
            == Some(DESCRIPTOR_SIGNATURE);
        matches!((len, signed), (12 | 20, false) | (16 | 24, true))
    }

    /// Returns the archive's bytes.
    pub fn data(&self) -> &'a [u8] {
        self.data.0
    }

    /// Returns the end of central directory record used.
    pub fn eocd(&self) -> EocdRecord<'a> {
        self.eocd
    }

    /// Returns the offset of the last end record signature: the one Android
    /// takes, which may differ from [`Zip::eocd`] when it does not fit.
    pub fn last_eocd_signature(&self) -> usize {
        self.end_records.first().map_or(0, EocdRecord::offset)
    }

    /// Returns every end record in the search window whose fixed fields
    /// read, last first: the one Android takes, the one used
    /// ([`Zip::eocd`]) and any others a writer or a tamperer left.
    pub fn end_records(&self) -> &[EocdRecord<'a>] {
        &self.end_records
    }

    /// Returns the ZIP64 end record, when the archive uses one.
    pub fn eocd64(&self) -> Option<Zip64Eocd<'a>> {
        self.eocd64
    }

    /// Returns the range of the central directory records read.
    pub fn directory(&self) -> Range<usize> {
        self.cd_offset..self.cd_end
    }

    /// Returns the skeleton's notes.
    pub fn notes(&self) -> &Notes {
        &self.notes
    }

    /// Returns the number of central records read.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns whether the archive has no entry.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns the entries in directory order, duplicates included.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = Entry<'a>> + '_ {
        let data = self.data.0;
        self.index.iter().map(move |r| Entry {
            data: Blob(data),
            r: *r,
        })
    }

    /// Returns the entry at position `i` of the directory.
    pub fn entry(&self, i: usize) -> Option<Entry<'a>> {
        self.index.get(i).map(|r| Entry {
            data: self.data,
            r: *r,
        })
    }

    /// Returns the entries named `name`, in directory order.
    pub fn all_by_name<'z>(&'z self, name: &'z [u8]) -> impl Iterator<Item = Entry<'a>> + 'z {
        let first = self
            .by_name
            .partition_point(|&i| self.entry(i as usize).is_some_and(|e| e.name() < name));
        self.by_name
            .get(first..)
            .unwrap_or(&[])
            .iter()
            .map_while(move |&i| self.entry(i as usize).filter(|e| e.name() == name))
    }

    /// Returns the first entry named `name` in directory order. Android
    /// refuses an archive with duplicate names
    /// ([`Zip::android_refusal`]); readers that accept one differ on which
    /// copy they use, so the others stay reachable by
    /// [`Zip::all_by_name`].
    pub fn by_name(&self, name: &[u8]) -> Option<Entry<'a>> {
        self.all_by_name(name).next()
    }

    /// Returns the bytes before the first local header (none for a regular archive).
    pub fn prefix(&self) -> &'a [u8] {
        let first = self
            .entries()
            .map(|e| e.local_offset())
            .min()
            .and_then(|o| usize::try_from(o).ok())
            .unwrap_or(0)
            .min(self.cd_offset);
        self.data.0.get(..first).unwrap_or(&[])
    }

    /// Reads the data of `entry`: borrowed when stored, inflated into
    /// `scratch` when deflated. The data of an unknown method is read as
    /// Android's resource reader reads it from Android 9 (its uncompressed
    /// size in bytes from the data's start, as stored) when those bytes
    /// have the entry's CRC-32; otherwise as stored when its two sizes
    /// agree, and inflated when they do not, so an analyst always gets the
    /// bytes. What a given release does is [`Zip::read_as`]. The CRC-32 is
    /// computed; a mismatch is in the result, not an error.
    ///
    /// # Errors
    ///
    /// The errors of [`Entry::data_range`]; [`Error::Decompress`] for a bad
    /// stream; [`Error::LimitExceeded`] past the inflate limits.
    pub fn read<'s>(
        &self,
        entry: &Entry<'a>,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<Read<'a, 's>> {
        let range = entry.data_range()?;
        let raw = self.data.0.get(range.clone()).unwrap_or(&[]);
        let data = match entry.method() {
            Method::Stored => Data::Stored(raw),
            Method::Deflated => inflate_entry(raw, range.start, scratch, limits)?,
            Method::Other(_) => match self.as_stored(entry, range.start) {
                Ok(bytes) if crc32(bytes) == entry.crc32() => Data::Stored(bytes),
                _ if entry.compressed_size() == entry.uncompressed_size() => Data::Stored(raw),
                _ => inflate_entry(raw, range.start, scratch, limits)?,
            },
        };
        Ok(Read::of(data, entry))
    }

    /// Reads the data of `entry` as `reader` on the Android release
    /// `platform` does ([`Entry::effective_method`]): as stored, the
    /// entry's uncompressed size in bytes from the data's start, whatever
    /// its compressed size (`AssetsProvider::OpenInternal`,
    /// `ZipFileRO::getEntryInfo` and `CopyEntryToWriter` take that length);
    /// deflated, its compressed bytes inflated.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a method the reader refuses; the errors of
    /// [`Entry::data_range`]; [`Error::OutOfBounds`] for stored bytes past
    /// the end of the archive; the errors of inflating.
    pub fn read_as<'s>(
        &self,
        entry: &Entry<'a>,
        platform: Platform,
        reader: AndroidReader,
        scratch: &'s mut Vec<u8>,
        limits: &Limits,
    ) -> Result<Read<'a, 's>> {
        let range = entry.data_range()?;
        let data = match entry.effective_method(platform, reader) {
            EffectiveMethod::Refused => {
                return Err(Error::Unsupported {
                    what: "zip entry method",
                    value: u64::from(entry.method().raw()),
                });
            }
            EffectiveMethod::Stored => Data::Stored(self.as_stored(entry, range.start)?),
            EffectiveMethod::Deflated => {
                let raw = self.data.0.get(range.clone()).unwrap_or(&[]);
                inflate_entry(raw, range.start, scratch, limits)?
            }
        };
        Ok(Read::of(data, entry))
    }

    /// Returns the entry's uncompressed size in bytes from `start`, as
    /// Android maps a stored entry.
    fn as_stored(&self, entry: &Entry<'a>, start: usize) -> Result<&'a [u8]> {
        let end = (start as u64).saturating_add(entry.uncompressed_size());
        usize::try_from(end)
            .ok()
            .and_then(|end| self.data.0.get(start..end))
            .ok_or(Error::OutOfBounds {
                what: "zip entry data",
                offset: end,
                limit: self.data.0.len() as u64,
            })
    }

    /// Returns the first reason the Android release `platform` refuses the
    /// whole archive, or `None` if it opens it (see [`android`]).
    pub fn android_refusal(&self, platform: Platform) -> Option<ArchiveRefusal> {
        android::archive_refusal(self, platform)
    }
}

/// An entry's data as [`Zip::read`] returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data<'a, 's> {
    /// Stored data, borrowed from the archive.
    Stored(&'a [u8]),
    /// Inflated data, in the caller's buffer.
    Inflated(&'s [u8]),
}

impl Deref for Data<'_, '_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Data::Stored(b) | Data::Inflated(b) => b,
        }
    }
}

/// Inflates the data of an entry at `start` into `scratch`.
fn inflate_entry<'a, 's>(
    raw: &[u8],
    start: usize,
    scratch: &'s mut Vec<u8>,
    limits: &Limits,
) -> Result<Data<'a, 's>> {
    let bound = inflate::output_bound(raw.len(), limits);
    inflate::inflate(raw, scratch, bound, "zip entry data", start)?;
    Ok(Data::Inflated(scratch.as_slice()))
}

/// Returns the CRC-32 of `data`.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc32::default();
    crc.update(data);
    crc.finish()
}

impl<'a, 's> Read<'a, 's> {
    /// Returns the read of `data` for `entry`, its CRC-32 computed.
    fn of(data: Data<'a, 's>, entry: &Entry<'a>) -> Self {
        let computed_crc = crc32(&data);
        Read {
            data,
            computed_crc,
            crc_matches: computed_crc == entry.crc32(),
        }
    }
}

/// The result of [`Zip::read`] and [`Zip::read_as`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read<'a, 's> {
    /// The data.
    pub data: Data<'a, 's>,
    /// The CRC-32 of the data.
    pub computed_crc: u32,
    /// Whether it equals the entry's stored CRC-32.
    pub crc_matches: bool,
}

/// One entry of the central directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The archive's bytes.
    data: Blob<&'a [u8]>,
    /// The index record.
    r: EntryRef,
}

impl<'a> Entry<'a> {
    /// Returns the central directory record.
    pub fn central(&self) -> CentralHeader<'a> {
        // Validated by `Zip::parse`.
        sealed_view(self.data.0, self.r.record)
    }

    /// Returns the offset of the central record.
    pub fn record_offset(&self) -> usize {
        self.r.record
    }

    /// Returns the position in the central directory.
    pub fn ordinal(&self) -> u32 {
        self.r.ordinal
    }

    /// Returns how many earlier records in the directory have the same name.
    pub fn duplicate_rank(&self) -> u32 {
        self.r.rank
    }

    /// Returns the name as stored.
    pub fn name(&self) -> &'a [u8] {
        let at = self.r.record.saturating_add(46);
        self.data
            .0
            .get(at..at.saturating_add(usize::from(self.central().name_len())))
            .unwrap_or(&[])
    }

    /// Returns the name as text, invalid UTF-8 replaced.
    pub fn name_str(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.name())
    }

    /// Returns the extra field of the central record.
    pub fn extra(&self) -> &'a [u8] {
        let at = self
            .r
            .record
            .saturating_add(46)
            .saturating_add(usize::from(self.central().name_len()));
        self.data
            .0
            .get(at..at.saturating_add(usize::from(self.central().extra_len())))
            .unwrap_or(&[])
    }

    /// Returns the comment of the central record.
    pub fn comment(&self) -> &'a [u8] {
        let c = self.central();
        let at = self
            .r
            .record
            .saturating_add(46)
            .saturating_add(usize::from(c.name_len()))
            .saturating_add(usize::from(c.extra_len()));
        self.data
            .0
            .get(at..at.saturating_add(usize::from(c.comment_len())))
            .unwrap_or(&[])
    }

    /// Returns the compression method of the central record.
    pub fn method(&self) -> Method {
        Method::from_raw(self.central().method())
    }

    /// Returns the general purpose flags of the central record.
    pub fn flags(&self) -> u16 {
        self.central().flags()
    }

    /// Returns the CRC-32 of the central record.
    pub fn crc32(&self) -> u32 {
        self.central().crc32()
    }

    /// Returns the compressed size (ZIP64 when the 32-bit field is saturated).
    pub fn compressed_size(&self) -> u64 {
        self.r.compressed
    }

    /// Returns the uncompressed size (ZIP64 when the 32-bit field is saturated).
    pub fn uncompressed_size(&self) -> u64 {
        self.r.uncompressed
    }

    /// Returns the local header offset (ZIP64 when the 32-bit field is saturated).
    pub fn local_offset(&self) -> u64 {
        self.r.local
    }

    /// Returns whether the name ends with `/` (a directory entry).
    pub fn is_dir(&self) -> bool {
        self.name().ends_with(b"/")
    }

    /// Returns the local file header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if it does not fit; [`Error::BadMagic`] without
    /// its signature.
    pub fn local(&self) -> Result<LocalHeader<'a>> {
        let at = usize::try_from(self.r.local).unwrap_or(usize::MAX);
        let local = LocalHeader::parse(self.data.0, at)?;
        if local.signature() != LOCAL_SIGNATURE {
            return Err(Error::BadMagic {
                what: "zip local file header",
                offset: at,
            });
        }
        Ok(local)
    }

    /// Returns the compressed and uncompressed sizes of the local header,
    /// resolved through its ZIP64 extra field when the 32-bit fields are
    /// saturated (that field then holds both, uncompressed first:
    /// `FindEntry`, "MUST include BOTH"). `None` if the local header cannot
    /// be read, or is saturated without a usable ZIP64 field.
    pub fn local_sizes(&self) -> Option<(u64, u64)> {
        let local = self.local().ok()?;
        let (c, u) = (local.compressed_size(), local.uncompressed_size());
        if c != u32::MAX && u != u32::MAX {
            return Some((u64::from(c), u64::from(u)));
        }
        let at = local
            .offset()
            .saturating_add(30)
            .saturating_add(usize::from(local.name_len()));
        let extra = self
            .data
            .0
            .get(at..at.saturating_add(usize::from(local.extra_len())))?;
        let mut pos = 0_usize;
        while let (Some(id), Some(len)) = (u16_at(extra, pos), u16_at(extra, pos.saturating_add(2)))
        {
            let body = pos.saturating_add(4);
            if id == ZIP64_EXTRA_ID {
                let u = u64_at(extra, body)?;
                let c = u64_at(extra, body.saturating_add(8))?;
                return Some((c, u));
            }
            pos = body.saturating_add(usize::from(len));
        }
        None
    }

    /// Returns the name stored in the local header, if it can be read.
    pub fn local_name(&self) -> Option<&'a [u8]> {
        let local = self.local().ok()?;
        let at = local.offset().saturating_add(30);
        self.data
            .0
            .get(at..at.saturating_add(usize::from(local.name_len())))
    }

    /// Returns the range of the entry's stored data: after the local header,
    /// its name and its extra field (the local lengths, as Android reads
    /// them), for the central compressed size.
    ///
    /// # Errors
    ///
    /// The errors of [`Entry::local`]; [`Error::OutOfBounds`] if the data
    /// runs past the archive.
    pub fn data_range(&self) -> Result<Range<usize>> {
        let local = self.local()?;
        let start = local
            .offset()
            .saturating_add(30)
            .saturating_add(usize::from(local.name_len()))
            .saturating_add(usize::from(local.extra_len()));
        let len = usize::try_from(self.r.compressed).unwrap_or(usize::MAX);
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.data.0.len())
            .ok_or(Error::OutOfBounds {
                what: "zip entry data",
                offset: (start as u64).saturating_add(self.r.compressed),
                limit: self.data.0.len() as u64,
            })?;
        Ok(start..end)
    }

    /// Returns the stored bytes of the entry, compressed or not, zero-copy.
    ///
    /// # Errors
    ///
    /// The errors of [`Entry::data_range`].
    pub fn stored_bytes(&self) -> Result<&'a [u8]> {
        let r = self.data_range()?;
        Ok(self.data.0.get(r).unwrap_or(&[]))
    }

    /// Returns what `reader` on the Android release `platform` does with the
    /// entry's method (see [`android`]).
    pub fn effective_method(&self, platform: Platform, reader: AndroidReader) -> EffectiveMethod {
        android::effective_method(self.method(), platform, reader)
    }

    /// Returns the first reason the Android release `platform` refuses to
    /// read the entry, or `None` (see [`android`]).
    pub fn android_refusal(&self, platform: Platform) -> Option<EntryRefusal> {
        android::entry_refusal(self, platform)
    }
}

/// Builds a fixed view at an offset `Zip::parse` validated.
fn sealed_view<'a, T: FixedView<'a>>(data: &'a [u8], offset: usize) -> T {
    <T as ViewAt<'a>>::view_at(data, offset)
}

#[cfg(test)]
mod tests;
