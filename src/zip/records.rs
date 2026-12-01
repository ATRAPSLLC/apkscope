//! The fixed records of the ZIP format.
//!
//! Source: PKWARE `APPNOTE.TXT` 6.3 (4.3.7 local file header, 4.3.12 central
//! directory header, 4.3.14 to 4.3.16 the ZIP64 and classic end records,
//! 4.5.3 the ZIP64 extended information extra field), and Android's reading of
//! them in `system/libziparchive/zip_archive_common.h` (`LocalFileHeader`,
//! `CentralDirectoryRecord`, `EocdRecord`, `Zip64EocdLocator`,
//! `Zip64EocdRecord`).

/// Signature of a local file header (`PK\x03\x04`).
pub const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
/// Signature of a central directory header (`PK\x01\x02`).
pub const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
/// Signature of the end of central directory record (`PK\x05\x06`).
pub const EOCD_SIGNATURE: u32 = 0x0605_4b50;
/// Signature of the ZIP64 end of central directory record (`PK\x06\x06`).
pub const EOCD64_SIGNATURE: u32 = 0x0606_4b50;
/// Signature of the ZIP64 end of central directory locator (`PK\x06\x07`).
pub const LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
/// Signature of an optional data descriptor (`PK\x07\x08`).
pub const DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;
/// Id of the ZIP64 extended information extra field.
pub const ZIP64_EXTRA_ID: u16 = 0x0001;
/// General purpose flag bit 0: the entry is encrypted.
pub const FLAG_ENCRYPTED: u16 = 0x0001;
/// General purpose flag bit 3: sizes and CRC follow the data in a descriptor.
pub const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

fixed_view! {
    /// The end of central directory record, without its comment. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | signature `PK\x05\x06` |
    /// | 4 | 2 | number of this disk |
    /// | 6 | 2 | disk where the central directory starts |
    /// | 8 | 2 | records on this disk |
    /// | 10 | 2 | records in total |
    /// | 12 | 4 | size of the central directory |
    /// | 16 | 4 | offset of the central directory |
    /// | 20 | 2 | comment length |
    ///
    /// Source: APPNOTE 4.3.16; `EocdRecord`.
    pub struct EocdRecord, 22, "zip end of central directory";
}

impl EocdRecord<'_> {
    /// Returns the signature.
    pub fn signature(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the number of this disk.
    pub fn disk(&self) -> u16 {
        self.field_u16(4)
    }

    /// Returns the disk where the central directory starts.
    pub fn cd_disk(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the number of records on this disk.
    pub fn records_on_disk(&self) -> u16 {
        self.field_u16(8)
    }

    /// Returns the total number of records.
    pub fn records(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the size of the central directory.
    pub fn cd_size(&self) -> u32 {
        self.field_u32(12)
    }

    /// Returns the offset of the central directory.
    pub fn cd_offset(&self) -> u32 {
        self.field_u32(16)
    }

    /// Returns the comment length.
    pub fn comment_len(&self) -> u16 {
        self.field_u16(20)
    }

    /// Returns whether a field is saturated, so the ZIP64 record holds the
    /// real value (the condition of `FindCentralDirectoryInfo`).
    pub fn wants_zip64(&self) -> bool {
        self.records_on_disk() == u16::MAX
            || self.records() == u16::MAX
            || self.cd_size() == u32::MAX
            || self.cd_offset() == u32::MAX
    }
}

fixed_view! {
    /// The ZIP64 end of central directory locator. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | signature `PK\x06\x07` |
    /// | 4 | 4 | disk of the ZIP64 end record |
    /// | 8 | 8 | offset of the ZIP64 end record |
    /// | 16 | 4 | total number of disks |
    ///
    /// Source: APPNOTE 4.3.15; `Zip64EocdLocator`.
    pub struct Zip64Locator, 20, "zip64 end of central directory locator";
}

impl Zip64Locator<'_> {
    /// Returns the signature.
    pub fn signature(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the disk of the ZIP64 end record.
    pub fn disk(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the offset of the ZIP64 end record.
    pub fn eocd64_offset(&self) -> u64 {
        self.field_u64(8)
    }

    /// Returns the total number of disks.
    pub fn disks(&self) -> u32 {
        self.field_u32(16)
    }
}

fixed_view! {
    /// The ZIP64 end of central directory record, without its extensible
    /// data. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | signature `PK\x06\x06` |
    /// | 4 | 8 | size of the rest of the record |
    /// | 12 | 2 | version made by |
    /// | 14 | 2 | version needed |
    /// | 16 | 4 | number of this disk |
    /// | 20 | 4 | disk where the central directory starts |
    /// | 24 | 8 | records on this disk |
    /// | 32 | 8 | records in total |
    /// | 40 | 8 | size of the central directory |
    /// | 48 | 8 | offset of the central directory |
    ///
    /// Source: APPNOTE 4.3.14; `Zip64EocdRecord`.
    pub struct Zip64Eocd, 56, "zip64 end of central directory";
}

impl Zip64Eocd<'_> {
    /// Returns the signature.
    pub fn signature(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the size of the rest of the record.
    pub fn record_size(&self) -> u64 {
        self.field_u64(4)
    }

    /// Returns the number of this disk.
    pub fn disk(&self) -> u32 {
        self.field_u32(16)
    }

    /// Returns the disk where the central directory starts.
    pub fn cd_disk(&self) -> u32 {
        self.field_u32(20)
    }

    /// Returns the number of records on this disk.
    pub fn records_on_disk(&self) -> u64 {
        self.field_u64(24)
    }

    /// Returns the total number of records.
    pub fn records(&self) -> u64 {
        self.field_u64(32)
    }

    /// Returns the size of the central directory.
    pub fn cd_size(&self) -> u64 {
        self.field_u64(40)
    }

    /// Returns the offset of the central directory.
    pub fn cd_offset(&self) -> u64 {
        self.field_u64(48)
    }
}

fixed_view! {
    /// The fixed part of a central directory header; the name, extra field
    /// and comment follow. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | signature `PK\x01\x02` |
    /// | 4 | 2 | version made by |
    /// | 6 | 2 | version needed |
    /// | 8 | 2 | general purpose flags |
    /// | 10 | 2 | compression method |
    /// | 12 | 2 | modification time |
    /// | 14 | 2 | modification date |
    /// | 16 | 4 | CRC-32 |
    /// | 20 | 4 | compressed size |
    /// | 24 | 4 | uncompressed size |
    /// | 28 | 2 | name length |
    /// | 30 | 2 | extra field length |
    /// | 32 | 2 | comment length |
    /// | 34 | 2 | disk number start |
    /// | 36 | 2 | internal attributes |
    /// | 38 | 4 | external attributes |
    /// | 42 | 4 | offset of the local header |
    ///
    /// Source: APPNOTE 4.3.12; `CentralDirectoryRecord`.
    pub struct CentralHeader, 46, "zip central directory header";
}

impl CentralHeader<'_> {
    /// Returns the signature.
    pub fn signature(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the version made by (high byte: the host system).
    pub fn version_made_by(&self) -> u16 {
        self.field_u16(4)
    }

    /// Returns the version needed to extract.
    pub fn version_needed(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the general purpose flags.
    pub fn flags(&self) -> u16 {
        self.field_u16(8)
    }

    /// Returns the compression method.
    pub fn method(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the DOS modification time.
    pub fn mod_time(&self) -> u16 {
        self.field_u16(12)
    }

    /// Returns the DOS modification date.
    pub fn mod_date(&self) -> u16 {
        self.field_u16(14)
    }

    /// Returns the CRC-32.
    pub fn crc32(&self) -> u32 {
        self.field_u32(16)
    }

    /// Returns the 32-bit compressed size.
    pub fn compressed_size(&self) -> u32 {
        self.field_u32(20)
    }

    /// Returns the 32-bit uncompressed size.
    pub fn uncompressed_size(&self) -> u32 {
        self.field_u32(24)
    }

    /// Returns the name length.
    pub fn name_len(&self) -> u16 {
        self.field_u16(28)
    }

    /// Returns the extra field length.
    pub fn extra_len(&self) -> u16 {
        self.field_u16(30)
    }

    /// Returns the comment length.
    pub fn comment_len(&self) -> u16 {
        self.field_u16(32)
    }

    /// Returns the disk number where the entry starts.
    pub fn disk_start(&self) -> u16 {
        self.field_u16(34)
    }

    /// Returns the internal attributes.
    pub fn internal_attributes(&self) -> u16 {
        self.field_u16(36)
    }

    /// Returns the external attributes.
    pub fn external_attributes(&self) -> u32 {
        self.field_u32(38)
    }

    /// Returns the 32-bit offset of the local header.
    pub fn local_offset(&self) -> u32 {
        self.field_u32(42)
    }

    /// Returns the size of the whole record: the fixed part, the name, the
    /// extra field and the comment.
    pub fn record_len(&self) -> usize {
        46_usize
            .saturating_add(usize::from(self.name_len()))
            .saturating_add(usize::from(self.extra_len()))
            .saturating_add(usize::from(self.comment_len()))
    }
}

fixed_view! {
    /// The fixed part of a local file header; the name and extra field follow.
    /// Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | signature `PK\x03\x04` |
    /// | 4 | 2 | version needed |
    /// | 6 | 2 | general purpose flags |
    /// | 8 | 2 | compression method |
    /// | 10 | 2 | modification time |
    /// | 12 | 2 | modification date |
    /// | 14 | 4 | CRC-32 |
    /// | 18 | 4 | compressed size |
    /// | 22 | 4 | uncompressed size |
    /// | 26 | 2 | name length |
    /// | 28 | 2 | extra field length |
    ///
    /// Source: APPNOTE 4.3.7; `LocalFileHeader`.
    pub struct LocalHeader, 30, "zip local file header";
}

impl LocalHeader<'_> {
    /// Returns the signature.
    pub fn signature(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the version needed to extract.
    pub fn version_needed(&self) -> u16 {
        self.field_u16(4)
    }

    /// Returns the general purpose flags.
    pub fn flags(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the compression method.
    pub fn method(&self) -> u16 {
        self.field_u16(8)
    }

    /// Returns the DOS modification time.
    pub fn mod_time(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the DOS modification date.
    pub fn mod_date(&self) -> u16 {
        self.field_u16(12)
    }

    /// Returns the CRC-32.
    pub fn crc32(&self) -> u32 {
        self.field_u32(14)
    }

    /// Returns the 32-bit compressed size.
    pub fn compressed_size(&self) -> u32 {
        self.field_u32(18)
    }

    /// Returns the 32-bit uncompressed size.
    pub fn uncompressed_size(&self) -> u32 {
        self.field_u32(22)
    }

    /// Returns the name length.
    pub fn name_len(&self) -> u16 {
        self.field_u16(26)
    }

    /// Returns the extra field length.
    pub fn extra_len(&self) -> u16 {
        self.field_u16(28)
    }
}
