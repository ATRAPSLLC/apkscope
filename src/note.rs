//! Notes: what a file declares against what its bytes are.
//!
//! A [`Note`] records one disagreement between a declared value and the value
//! found or computed: a checksum that does not match, a count larger than its
//! table, a local header that differs from its central record. Android reads
//! such files, so the readers do too; the note is how the disagreement stays
//! visible. A note is never an error and never a verdict: whether it matters
//! is the caller's decision.
//!
//! Notes have two sources: `parse` of a top-level view collects
//! the notes of the skeleton it validates, and `audit(&mut Notes)` of a view
//! walks everything below it once. Both push into a [`Notes`], a collector
//! bounded by [`Limits::notes`](crate::limits::Limits::notes).

use core::slice;

use crate::limits::Limits;

/// One disagreement between what a field declares and what the bytes are.
///
/// `Copy` and without text: a consumer maps [`NoteKind`] onto its own
/// vocabulary. [`NoteKind::describe`] gives a sentence for listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Note {
    /// What disagrees.
    pub kind: NoteKind,
    /// File offset of the field that declares the value.
    pub offset: usize,
    /// The value the file states (zero when the kind has none).
    pub declared: u64,
    /// The value found or computed (zero when the kind has none).
    pub actual: u64,
}

impl Note {
    /// Returns a note of `kind` at `offset` with the declared and actual values.
    pub fn new(kind: NoteKind, offset: usize, declared: u64, actual: u64) -> Self {
        Note {
            kind,
            offset,
            declared,
            actual,
        }
    }
}

/// The group of formats a [`NoteKind`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoteGroup {
    /// The ZIP container.
    Zip,
    /// Chunk framing of binary XML.
    Chunk,
    /// String pools.
    Pool,
    /// Binary XML documents.
    Axml,
    /// Resource tables.
    Arsc,
    /// DEX files.
    Dex,
    /// Dalvik bytecode.
    Dalvik,
}

/// Generates [`NoteKind`] with its group and description tables from one list,
/// so a kind cannot exist without both.
macro_rules! note_kinds {
    ($( $(#[$doc:meta])* $name:ident => $group:ident, $text:literal; )*) => {
        /// What a [`Note`] records.
        ///
        /// `#[non_exhaustive]`: the catalogue grows as readers learn to see
        /// more. Every kind is produced by at least one test of the reader
        /// that emits it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum NoteKind {
            $( $(#[$doc])* $name, )*
        }

        impl NoteKind {
            /// Every kind, in declaration order.
            pub const ALL: &'static [NoteKind] = &[ $( NoteKind::$name, )* ];

            /// Returns the group of formats the kind belongs to.
            pub fn group(self) -> NoteGroup {
                match self {
                    $( NoteKind::$name => NoteGroup::$group, )*
                }
            }

            /// Returns one sentence describing the kind, for listings.
            pub fn describe(self) -> &'static str {
                match self {
                    $( NoteKind::$name => $text, )*
                }
            }
        }
    };
}

note_kinds! {
    // ZIP.
    /// More than one end-of-central-directory record was found; `declared` is
    /// the offset of the one used, `actual` that of another.
    ExtraEocd => Zip, "more than one end-of-central-directory record";
    /// Bytes follow the end-of-central-directory record and its comment.
    TrailingData => Zip, "data after the end-of-central-directory record";
    /// The end-of-central-directory record carries a comment.
    EocdComment => Zip, "the end-of-central-directory record has a comment";
    /// A disk number field is not zero.
    DiskNumber => Zip, "a disk number is not zero";
    /// Bytes precede the first local header.
    PrefixData => Zip, "data before the first local header";
    /// Bytes lie between one entry's data and the next local header.
    GapBetweenEntries => Zip, "unaccounted bytes between entries";
    /// Two central records name the same entry.
    DuplicateName => Zip, "two entries have the same name";
    /// The local header names a different compression method.
    LocalMethodDiffers => Zip, "the local header's method differs from the central record";
    /// The local header states different sizes.
    LocalSizeDiffers => Zip, "the local header's sizes differ from the central record";
    /// The local header states a different CRC-32.
    LocalCrcDiffers => Zip, "the local header's CRC-32 differs from the central record";
    /// The local header states different flags.
    LocalFlagsDiffers => Zip, "the local header's flags differ from the central record";
    /// The local header names the entry differently.
    LocalNameDiffers => Zip, "the local header's name differs from the central record";
    /// The compression method is neither stored nor deflated.
    UnknownMethod => Zip, "an unknown compression method";
    /// The encryption flag is set.
    EncryptedFlag => Zip, "the encryption flag is set";
    /// The entry count of the end record differs from the records found.
    DirectoryCountDiffers => Zip, "the end record's entry count differs from the central directory";
    /// The directory size of the end record differs from the records found.
    DirectorySizeDiffers => Zip, "the end record's directory size differs from the central directory";
    /// Two entries' data ranges overlap.
    OverlappingEntries => Zip, "two entries' data overlap";

    // Chunks.
    /// The outermost chunk has an unexpected type.
    OuterChunkType => Chunk, "the outermost chunk has an unexpected type";
    /// The outer chunk's size differs from the file size.
    DeclaredFileSize => Chunk, "the outer chunk's size differs from the file size";
    /// A chunk type is not known and was skipped.
    UnknownChunk => Chunk, "an unknown chunk type was skipped";
    /// A chunk's header size is unusual.
    ChunkHeaderSize => Chunk, "a chunk's header size is unusual";
    /// A chunk that is read once appears again; the last one is used.
    RepeatedChunk => Chunk, "a chunk read once appears again; the last one is used";

    // String pool.
    /// The string count was clamped to what fits.
    StringCountClamped => Pool, "the string count was clamped to what fits";
    /// The style count was clamped to what fits.
    StyleCountClamped => Pool, "the style count was clamped to what fits";
    /// A string offset points outside the pool.
    StringOffsetOutside => Pool, "a string offset points outside the pool";
    /// A string's length runs past the pool.
    StringLengthOverrun => Pool, "a string's length runs past the pool";
    /// The pool flags hold unknown bits.
    PoolFlagsUnknown => Pool, "the pool flags hold unknown bits";
    /// A UTF-8 string does not decode.
    BadUtf8 => Pool, "a UTF-8 string does not decode";
    /// A UTF-16 string does not decode.
    BadUtf16 => Pool, "a UTF-16 string does not decode";
    /// A string index is not below the string count.
    StringIndexOutOfRange => Pool, "a string index is not below the string count";
    /// A string is not followed by NUL.
    StringUnterminated => Pool, "a string is not followed by NUL";
    /// A UTF-8 string's declared UTF-16 length differs from its decoded length.
    StringLengthDiffers => Pool, "a UTF-8 string's declared UTF-16 length differs from its decoded length";
    /// A UTF-8 string's length was recovered past 15 bits.
    StringLengthRecovered => Pool, "a UTF-8 string's length was recovered past 15 bits";

    // Binary XML.
    /// An element's attribute size is not the standard one.
    AttributeSize => Axml, "an element's attribute size is not 20";
    /// An element's attribute start is not the standard one.
    AttributeStart => Axml, "an element's attribute start is not 20";
    /// Start and end elements do not balance.
    UnbalancedElement => Axml, "start and end elements do not balance";
    /// The first chunk after the document header is a node, which Android
    /// skips.
    FirstNodeSkipped => Axml, "the first chunk after the header is a node, which Android skips";

    // Resource table.
    /// The package count differs from the packages found.
    PackageCountDiffers => Arsc, "the package count differs from the packages found";


    // DEX.
    /// The stored Adler-32 checksum differs from the computed one.
    ChecksumMismatch => Dex, "the stored checksum differs from the computed one";
    /// The stored SHA-1 signature differs from the computed one.
    SignatureMismatch => Dex, "the stored SHA-1 signature differs from the computed one";
    /// The stored file size differs from the input size.
    FileSizeDiffers => Dex, "the stored file size differs from the input size";
    /// The header size is not the one the version defines.
    HeaderSizeUnusual => Dex, "the header size is not the one the version defines";
    /// The endian tag is not the standard one.
    EndianTag => Dex, "the endian tag is not the standard one";
    /// The map list is absent.
    MapMissing => Dex, "the map list is absent";
    /// The map list disagrees with the header.
    MapDisagreesWithHeader => Dex, "the map list disagrees with the header";
    /// The map list is not sorted by offset.
    MapUnsorted => Dex, "the map list is not sorted by offset";
    /// The map list holds an unknown item type.
    MapUnknownType => Dex, "the map list holds an unknown item type";
    /// Two sections overlap.
    SectionOverlap => Dex, "two sections overlap";
    /// Bytes lie between two sections.
    SectionGap => Dex, "unaccounted bytes between sections";
    /// A section is not aligned as its type requires.
    SectionMisaligned => Dex, "a section is not aligned as its type requires";
    /// The map list names a section type a second time (`declared` is the
    /// type's code, `actual` the repeat's offset); ART refuses the file.
    MapDuplicateType => Dex, "the map list names a section type twice";
    /// `Dex::audit` reached `Limits::audit_steps` and stopped its checks
    /// made per reference (`declared` is the limit, `actual` the check: 1
    /// string order, 2 prototype order, 3 class order).
    AuditIncomplete => Dex, "the audit stopped its per-reference checks at its step limit";
    /// An id table is not sorted as the format requires.
    IdsUnsorted => Dex, "an id table is not sorted";
    /// A class is defined before its superclass or an interface this file
    /// defines (checked from version 037, as ART checks it).
    ClassDefOrder => Dex, "a class is defined before its superclass or an interface";
    /// Two class definitions name the same type.
    DuplicateClassDef => Dex, "two class definitions name the same type";
    /// A code item's instruction count was clamped to what fits.
    InsnsSizeClamped => Dex, "a code item's instruction count was clamped";
    /// A try block lies outside its code.
    TryOutsideCode => Dex, "a try block lies outside its code";
    /// A handler address lies outside its code.
    HandlerOutsideCode => Dex, "a handler address lies outside its code";
    /// The link section is present.
    LinkSectionPresent => Dex, "the link section is present";
    /// A section's declared count was clamped to the items that fit in the
    /// data; `declared` is the stored count, `actual` the count read.
    SectionClamped => Dex, "a section's count was clamped to the items that fit";
    /// A string's data breaks the verifier's MUTF-8 rules or its length.
    StringDataInvalid => Dex, "a string's data is not valid MUTF-8 of its declared length";
    /// An index stored in an item is not below the size of its table.
    IndexOutOfRange => Dex, "an index points past the end of its table";
    /// A container header's `header_offset` is not where the header lies.
    HeaderOffsetDiffers => Dex, "a container header's header_offset is not its offset";
    /// A 041 container holds further DEX files after the one read; `declared`
    /// is the next header's offset, `actual` the container size.
    MoreContainerEntries => Dex, "the container holds further DEX files after this one";
    /// The version is not one Android defines.
    VersionUnknown => Dex, "the version is not one Android defines";

    // Dalvik.
    /// A payload is reached as code.
    PayloadReachedAsCode => Dalvik, "a payload is reached as code";
    /// A payload is not aligned to four bytes.
    PayloadMisaligned => Dalvik, "a payload is not aligned to four bytes";
    /// A payload lies outside its code.
    PayloadOutsideCode => Dalvik, "a payload lies outside its code";
    /// A branch target lies outside its code.
    TargetOutsideCode => Dalvik, "a branch target lies outside its code";
    /// An unused opcode is present.
    UnusedOpcode => Dalvik, "an unused opcode is present";
    /// The last instruction runs past the end of its code.
    TruncatedInstruction => Dalvik, "the last instruction runs past the end of its code";
    /// A payload's ident is not the one its instruction names.
    PayloadIdentDiffers => Dalvik, "a payload's ident does not match its instruction";
}

/// A bounded collector of notes.
///
/// Keeps up to [`Limits::notes`](crate::limits::Limits::notes) notes in the
/// order they were pushed and counts the ones dropped past that bound, so a
/// hostile file cannot make the collector grow without end and the caller
/// still learns that notes were lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    /// The notes kept, in push order.
    kept: Vec<Note>,
    /// The most notes kept.
    cap: u32,
    /// Notes pushed past `cap`.
    dropped: u64,
}

impl Notes {
    /// Returns an empty collector bounded by `limits.notes`.
    pub fn new(limits: &Limits) -> Self {
        Notes {
            kept: Vec::new(),
            cap: limits.notes,
            dropped: 0,
        }
    }

    /// Records `note`, or counts it as dropped once the bound is reached.
    pub fn push(&mut self, note: Note) {
        let room = u32::try_from(self.kept.len()).is_ok_and(|n| n < self.cap);
        if room {
            self.kept.push(note);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Records a note of `kind` at `offset` with the declared and actual values.
    pub fn add(&mut self, kind: NoteKind, offset: usize, declared: u64, actual: u64) {
        self.push(Note::new(kind, offset, declared, actual));
    }

    /// Returns the notes kept, in push order.
    pub fn as_slice(&self) -> &[Note] {
        &self.kept
    }

    /// Returns an iterator over the notes kept.
    pub fn iter(&self) -> slice::Iter<'_, Note> {
        self.kept.iter()
    }

    /// Returns the number of notes kept.
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// Returns whether no note was kept and none dropped.
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty() && self.dropped == 0
    }

    /// Returns the number of notes dropped past the bound.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Returns whether a note of `kind` was kept.
    pub fn contains(&self, kind: NoteKind) -> bool {
        self.kept.iter().any(|n| n.kind == kind)
    }

    /// Returns the number of kept notes of `kind`.
    pub fn count(&self, kind: NoteKind) -> usize {
        self.kept.iter().filter(|n| n.kind == kind).count()
    }

    /// Removes every note and resets the dropped count.
    pub fn clear(&mut self) {
        self.kept.clear();
        self.dropped = 0;
    }
}

impl<'n> IntoIterator for &'n Notes {
    type Item = &'n Note;
    type IntoIter = slice::Iter<'n, Note>;

    fn into_iter(self) -> Self::IntoIter {
        self.kept.iter()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn push_keeps_order_up_to_the_bound() {
        let mut notes = Notes::new(&Limits::NONE.with_notes(2));
        notes.add(NoteKind::ChecksumMismatch, 8, 1, 2);
        notes.add(NoteKind::FileSizeDiffers, 32, 100, 90);
        notes.add(NoteKind::EndianTag, 40, 3, 4);
        notes.add(NoteKind::EndianTag, 40, 3, 4);
        assert_eq!(notes.len(), 2);
        assert_eq!(notes.dropped(), 2);
        assert_eq!(
            notes.as_slice()[0],
            Note::new(NoteKind::ChecksumMismatch, 8, 1, 2)
        );
        assert_eq!(notes.as_slice()[1].kind, NoteKind::FileSizeDiffers);
        assert!(notes.contains(NoteKind::FileSizeDiffers));
        assert!(!notes.contains(NoteKind::EndianTag));
        assert_eq!(notes.count(NoteKind::ChecksumMismatch), 1);
        assert_eq!((&notes).into_iter().count(), 2);
    }

    #[test]
    fn zero_bound_drops_everything_but_is_not_empty() {
        let mut notes = Notes::new(&Limits::NONE.with_notes(0));
        assert!(notes.is_empty());
        notes.add(NoteKind::MapMissing, 0, 0, 0);
        assert_eq!(notes.len(), 0);
        assert_eq!(notes.dropped(), 1);
        assert!(!notes.is_empty());
        notes.clear();
        assert!(notes.is_empty());
    }

    #[test]
    fn every_kind_has_a_distinct_description_and_a_group() {
        let mut seen = HashSet::new();
        for kind in NoteKind::ALL {
            let text = kind.describe();
            assert!(!text.is_empty());
            assert!(seen.insert(text), "duplicate description: {text}");
            let _ = kind.group();
        }
        assert_eq!(NoteKind::ALL.len(), seen.len());
        assert_eq!(NoteKind::DuplicateName.group(), NoteGroup::Zip);
        assert_eq!(NoteKind::ChecksumMismatch.group(), NoteGroup::Dex);
        assert_eq!(NoteKind::StringUnterminated.group(), NoteGroup::Pool);
        assert_eq!(NoteKind::FirstNodeSkipped.group(), NoteGroup::Axml);
        assert_eq!(NoteKind::RepeatedChunk.group(), NoteGroup::Chunk);
    }
}
