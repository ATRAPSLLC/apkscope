//! Resource tables (`resources.arsc`): packages, type specifications, type
//! chunks per configuration, entries, and the platform's choice of a value
//! for a configuration.
//!
//! [`Arsc::parse`] reads the first table chunk and walks every chunk below
//! it once, recording each check by which a release refuses to load the
//! table ([`TableFault`]) with the releases it applies to; nothing is
//! refused by the reader itself, and [`Arsc::android_refusal`] answers per
//! release. Android 5 to 8.1 load tables with `ResTable`; Android 9 and
//! later with `LoadedArsc`; the two differ:
//!
//! | Rule | Releases | Source |
//! |---|---|---|
//! | A chunk header below 8 bytes, above its chunk, or not a multiple of 4 in either size | 5 to 17 | `validate_chunk`; `ChunkIterator::VerifyNextChunk` |
//! | The first chunk of a level without room (under 8 bytes left, or its size past the end) | 9 to 17 (5 to 8.1: the table itself) | `ChunkIterator` constructor; `ResTable::addInternal` |
//! | A later chunk without room | 9 to 11 (5 to 8.1 and 12 to 17 stop the walk there) | `ChunkIterator::Next`, `VerifyNextChunkNonFatal` from 12 |
//! | No global string pool | 5 to 8.1 | `ResTable::addInternal` (`mError = header->values.getError()`) |
//! | Fewer packages than `packageCount` | 5 to 8.1 | `ResTable::addInternal` |
//! | More packages than `packageCount` | 5 to 17 | `addInternal`; `LoadedArsc::LoadTable` |
//! | Package `typeStrings` or `keyStrings` past the package or not a multiple of 4 | 5 to 8.1 | `ResTable::parsePackage` |
//! | Package id above 255 | 5 to 8.1 (aborts), 17 | `parsePackage` (`LOG_ALWAYS_FATAL`); `LoadedPackage::Load` |
//! | `typeIdOffset` above 255, a type spec's id plus it above 255, more than 65535 entries | 9 to 17 | `LoadedPackage::Load` |
//! | Type spec flags past the spec | 5 to 8.1, 15 to 17 (9 to 14 compare with the package's size instead) | `parsePackage`; `LoadedPackage::Load` |
//! | A type chunk whose entry count differs from its type spec's | 5 to 7.1 | `parsePackage` |
//! | A top-level chunk after the table with a bad header, or without room | 9 to 17, 9 to 11 (5 to 8.1 read the table alone) | `LoadedArsc::Load` |
//! | Type checks (`VerifyResTableType`: offsets overlap the entries, entries past the chunk or unaligned; 16-bit offsets counted from 14) | 9 to 17 | `VerifyResTableType` |
//! | Type checks of `ResTable` (offsets past the chunk, entries start too late) | 5 to 8.1 | `parsePackage` |
//! | A type without a preceding type spec (one of 0 entries: 9 to 17; on 5 to 8.1 also after specs of 0 entries only) | 5 to 17 | `parsePackage`; `LoadType` |
//! | Library chunk checks (count fits; package id at least 255, on 5 to 8.1 at least 256) | 5 to 17 | `DynamicRefTable::load`; `LoadedPackage::Load` |
//! | Overlayable chunks (header size, duplicate names, policy counts) | 10 to 17 (ignored before) | `LoadedPackage::Load` |
//! | Staged aliases of the framework package (header size, duplicates; count fits from 13) | 12 to 17 (ignored before) | `LoadedPackage::Load` |
//! | The first top-level chunk is not a table | 5 to 8.1 (read as a table header) | `ResTable::addInternal` |
//!
//! String pools are refused as [`PoolFault`] says. Flagged resources
//! (`RES_TABLE_FLAGGED`, `RES_TABLE_FLAG_LIST`, Android 17 behind a feature
//! flag) are read as chunks of unknown type. Entries are checked when they
//! are read ([`Entry::check`], `VerifyResTableEntry`).
//!
//! Source: `frameworks/base/libs/androidfw/LoadedArsc.cpp`,
//! `ChunkIterator.cpp` at every AOSP release tag from `android-9.0.0_r1` to
//! `android-16.0.0_r1` and at `android17-release`; `ResourceTypes.cpp`
//! (`ResTable`) at `android-5.0.0_r1` to `android-8.0.0_r1`.

pub mod config;
pub mod entry;
pub mod locale;
pub mod locale_data;
pub mod package;
pub mod resolve;
pub mod types;
pub mod walk;

pub use self::{
    config::{Config, ConfigView},
    entry::{Entry, EntryFault, EntryValue, MapEntry, MapItem},
    package::{Package, PackageChunk},
    resolve::Resolved,
    types::{TypeChunk, TypeSpec},
};
use self::{
    package::{LIBRARY_ENTRY_SIZE, OVERLAYABLE_HEADER_SIZE, PACKAGE_MIN_SIZE, POLICY_HEADER_SIZE},
    types::{FLAG_OFFSET16, TYPE_MIN_SIZE, TypeHeader, TypeSpecHeader},
    walk::{ChunkWalk, Step, WalkFault},
};
use crate::{
    blob::Blob,
    error::{Error, Result},
    limits::Limits,
    note::{NoteKind, Notes},
    platform::Platform,
    reader::u32_at,
    res::{
        chunk::{
            ChunkHeader, STRING_POOL, TABLE, TABLE_LIBRARY, TABLE_OVERLAYABLE,
            TABLE_OVERLAYABLE_POLICY, TABLE_PACKAGE, TABLE_STAGED_ALIAS, TABLE_TYPE,
            TABLE_TYPE_SPEC,
        },
        pool::{PoolFault, PoolStr, StringPool},
        value::{ResId, TYPE_STRING},
    },
};

/// A check by which a release refuses to load a resource table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TableFault {
    /// A chunk header below 8 bytes, above its chunk, or unaligned.
    ChunkHeader,
    /// The first chunk of a level has no room.
    FirstChunkRoom,
    /// A later chunk has no room.
    LaterChunkRoom,
    /// The table chunk's size runs past the data, or its header past it.
    TableSize,
    /// The table header is below 12 bytes.
    TableHeaderSmall,
    /// The first top-level chunk is not a table.
    FirstChunkNotTable,
    /// No global string pool.
    NoGlobalPool,
    /// More packages than declared.
    TooManyPackages,
    /// Fewer packages than declared.
    TooFewPackages,
    /// A package header below 284 bytes.
    PackageHeaderSmall,
    /// A package's pool offsets past it or unaligned.
    PackagePoolOffsets,
    /// A package id above 255, which `ResTable` aborts on.
    PackageIdAbort,
    /// A package id above 255, which Android 17 refuses.
    PackageIdTooLarge,
    /// `typeIdOffset` above 255.
    TypeIdOffsetTooLarge,
    /// A type spec header below 16 bytes.
    SpecHeaderSmall,
    /// A type spec of id 0.
    SpecIdZero,
    /// A type spec's id plus `typeIdOffset` above 255.
    SpecIdOverflow,
    /// A type spec with more than 65535 entries.
    SpecTooManyEntries,
    /// A type spec's flags past it, as `ResTable` checks.
    SpecEntriesPastSpecOld,
    /// A type spec's flags past the package (Android 9 to 14).
    SpecEntriesPastPackage,
    /// A type spec's flags past it (Android 15 and later).
    SpecEntriesPastSpec,
    /// A type chunk whose entry count differs from its type spec's.
    TypeCountDiffers,
    /// A top-level chunk after the table with a bad header.
    TopChunkHeader,
    /// A type chunk header below 24 bytes.
    TypeHeaderSmall,
    /// A type chunk of id 0.
    TypeIdZero,
    /// A type chunk with entries without a preceding type spec.
    TypeWithoutSpec,
    /// A type chunk of 0 entries without a preceding type spec.
    EmptyTypeWithoutSpec,
    /// A type chunk after a type spec of 0 entries, which `ResTable` does
    /// not keep.
    TypeAfterEmptySpec,
    /// A type chunk with more than 65535 entries.
    TypeTooManyEntries,
    /// A type chunk's offsets, counted as 32-bit, overlap its entries
    /// (Android 9 to 13 for 16-bit offsets).
    TypeOffsetsOverlapWide,
    /// A type chunk's offsets overlap its entries.
    TypeOffsetsOverlap,
    /// A type chunk's entries start past it.
    TypeEntriesPastSize,
    /// A type chunk's entries start unaligned.
    TypeEntriesUnaligned,
    /// A type chunk's offsets past it, as `ResTable` checks.
    TypeOffsetsPastSize,
    /// A type chunk's entries start past its last 8 bytes, as `ResTable`
    /// checks.
    TypeEntriesStartLate,
    /// A library header below 12 bytes.
    LibraryHeaderSmall,
    /// A library's count does not fit it.
    LibraryCount,
    /// A library package id of 256 or more.
    LibraryIdOld,
    /// A library package id of 255 or more.
    LibraryId,
    /// An overlayable header below its size.
    OverlayableHeaderSmall,
    /// Two overlayables of one name.
    OverlayableDuplicate,
    /// An overlayable policy header below its size.
    PolicyHeaderSmall,
    /// An overlayable policy's count does not fit it.
    PolicyCount,
    /// A staged alias header below 12 bytes.
    StagedAliasHeaderSmall,
    /// A staged alias count does not fit it.
    StagedAliasCount,
    /// Two staged aliases of one staged or finalized id.
    StagedAliasDuplicate,
}

impl TableFault {
    /// Every fault.
    pub const ALL: [TableFault; 46] = [
        TableFault::ChunkHeader,
        TableFault::FirstChunkRoom,
        TableFault::LaterChunkRoom,
        TableFault::TableSize,
        TableFault::TableHeaderSmall,
        TableFault::FirstChunkNotTable,
        TableFault::NoGlobalPool,
        TableFault::TooManyPackages,
        TableFault::TooFewPackages,
        TableFault::PackageHeaderSmall,
        TableFault::PackagePoolOffsets,
        TableFault::PackageIdAbort,
        TableFault::PackageIdTooLarge,
        TableFault::TypeIdOffsetTooLarge,
        TableFault::SpecHeaderSmall,
        TableFault::SpecIdZero,
        TableFault::SpecIdOverflow,
        TableFault::SpecTooManyEntries,
        TableFault::SpecEntriesPastSpecOld,
        TableFault::SpecEntriesPastPackage,
        TableFault::SpecEntriesPastSpec,
        TableFault::TypeCountDiffers,
        TableFault::TopChunkHeader,
        TableFault::TypeHeaderSmall,
        TableFault::TypeIdZero,
        TableFault::TypeWithoutSpec,
        TableFault::EmptyTypeWithoutSpec,
        TableFault::TypeAfterEmptySpec,
        TableFault::TypeTooManyEntries,
        TableFault::TypeOffsetsOverlapWide,
        TableFault::TypeOffsetsOverlap,
        TableFault::TypeEntriesPastSize,
        TableFault::TypeEntriesUnaligned,
        TableFault::TypeOffsetsPastSize,
        TableFault::TypeEntriesStartLate,
        TableFault::LibraryHeaderSmall,
        TableFault::LibraryCount,
        TableFault::LibraryIdOld,
        TableFault::LibraryId,
        TableFault::OverlayableHeaderSmall,
        TableFault::OverlayableDuplicate,
        TableFault::PolicyHeaderSmall,
        TableFault::PolicyCount,
        TableFault::StagedAliasHeaderSmall,
        TableFault::StagedAliasCount,
        TableFault::StagedAliasDuplicate,
    ];

    /// Returns the API levels of the releases that refuse a table for this
    /// fault, first and last (`u32::MAX` for every release since).
    pub fn releases(self) -> (u32, u32) {
        const RES_TABLE: (u32, u32) = (21, 27);
        const LOADED: (u32, u32) = (28, u32::MAX);
        match self {
            TableFault::ChunkHeader
            | TableFault::TableSize
            | TableFault::TableHeaderSmall
            | TableFault::TooManyPackages
            | TableFault::PackageHeaderSmall
            | TableFault::SpecHeaderSmall
            | TableFault::SpecIdZero
            | TableFault::TypeHeaderSmall
            | TableFault::TypeIdZero
            | TableFault::TypeWithoutSpec
            | TableFault::LibraryCount => (21, u32::MAX),
            TableFault::FirstChunkRoom
            | TableFault::TypeIdOffsetTooLarge
            | TableFault::SpecIdOverflow
            | TableFault::SpecTooManyEntries
            | TableFault::TypeTooManyEntries
            | TableFault::TypeEntriesPastSize
            | TableFault::TypeEntriesUnaligned
            | TableFault::LibraryHeaderSmall
            | TableFault::LibraryId
            | TableFault::TopChunkHeader
            | TableFault::EmptyTypeWithoutSpec => LOADED,
            TableFault::LaterChunkRoom => (28, 30),
            TableFault::FirstChunkNotTable
            | TableFault::NoGlobalPool
            | TableFault::TooFewPackages
            | TableFault::PackagePoolOffsets
            | TableFault::PackageIdAbort
            | TableFault::SpecEntriesPastSpecOld
            | TableFault::TypeAfterEmptySpec
            | TableFault::TypeOffsetsPastSize
            | TableFault::TypeEntriesStartLate
            | TableFault::LibraryIdOld => RES_TABLE,
            TableFault::TypeCountDiffers => (21, 25),
            TableFault::PackageIdTooLarge => (37, u32::MAX),
            TableFault::SpecEntriesPastPackage => (28, 34),
            TableFault::SpecEntriesPastSpec => (35, u32::MAX),
            TableFault::TypeOffsetsOverlapWide => (28, 33),
            TableFault::TypeOffsetsOverlap => (34, u32::MAX),
            TableFault::OverlayableHeaderSmall
            | TableFault::OverlayableDuplicate
            | TableFault::PolicyHeaderSmall
            | TableFault::PolicyCount => (29, u32::MAX),
            TableFault::StagedAliasHeaderSmall | TableFault::StagedAliasDuplicate => (31, u32::MAX),
            TableFault::StagedAliasCount => (33, u32::MAX),
        }
    }

    /// Returns whether release `platform` refuses a table for this fault.
    pub fn applies(self, platform: Platform) -> bool {
        let (first, last) = self.releases();
        platform.level() >= first && platform.level() <= last
    }

    /// Returns the fault's index in [`TableFault::ALL`].
    fn index(self) -> usize {
        TableFault::ALL
            .iter()
            .position(|&f| f == self)
            .unwrap_or_default()
    }
}

/// Why a release refuses a resource table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TableRefusal {
    /// A structural check fails at `offset`.
    Fault {
        /// The check.
        fault: TableFault,
        /// Offset of the chunk or field.
        offset: usize,
    },
    /// A string pool (global, type or key names) fails a check.
    Pool {
        /// The check.
        fault: PoolFault,
        /// Offset of the pool.
        offset: usize,
    },
}

/// A resource table.
#[derive(Debug, Clone)]
pub struct Arsc<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The table chunk's header.
    table: ChunkHeader<'a>,
    /// The end of the table chunk, within the data.
    end: usize,
    /// The global string pool, the first one in the table.
    pool: Option<StringPool<'a>>,
    /// The first offset of each [`TableFault`] found, by index.
    faults: [Option<usize>; TableFault::ALL.len()],
    /// The first offset of each [`PoolFault`] of any pool read, by index.
    pool_faults: [Option<usize>; PoolFault::ALL.len()],
    /// Notes from the parse.
    notes: Notes,
    /// The caller's limits.
    limits: Limits,
    /// The packages in file order, when indexed.
    packages: Vec<Package<'a>>,
    /// The type chunks by package (its place in `packages`) and type id,
    /// in file order within each; empty when not indexed.
    types: Vec<TypeEntry<'a>>,
    /// The first type specification of each package and type id, by
    /// package place and type id; empty when not indexed.
    specs: Vec<(u32, u8, TypeSpec<'a>)>,
    /// Whether `packages` and `types` index the table: they do unless it
    /// holds more packages or type chunks than [`Limits::table_chunks`].
    indexed: bool,
}

/// A type chunk in the index of a table.
#[derive(Debug, Clone, Copy)]
struct TypeEntry<'a> {
    /// The package's place among the table's packages.
    package: u32,
    /// The type id.
    id: u8,
    /// The chunk.
    chunk: TypeChunk<'a>,
}

impl<'a> Arsc<'a> {
    /// Reads the resource table in `data`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if no top-level chunk is a table;
    /// [`Error::LimitExceeded`] when a duplicate check needs more than
    /// [`Limits::table_items`] items.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        let mut faults = [None; TableFault::ALL.len()];
        let mut notes = Notes::new(limits);
        let mut table = None;
        let mut first = true;
        for step in ChunkWalk::new(data, 0, data.len()) {
            match step {
                Step::Chunk(c) if c.chunk_type() == TABLE && table.is_none() => {
                    if !first {
                        record(&mut faults, TableFault::FirstChunkNotTable, c.offset());
                    }
                    table = Some(c);
                }
                Step::Chunk(c) => {
                    let kind = if c.chunk_type() == TABLE {
                        NoteKind::RepeatedChunk
                    } else {
                        NoteKind::UnknownChunk
                    };
                    notes.add(kind, c.offset(), u64::from(c.chunk_type()), 0);
                }
                Step::Fault {
                    offset,
                    fault,
                    first: is_first,
                } => {
                    // A table chunk the walk stops at (past the data, or a
                    // bad header) is read for what is there; every release
                    // refuses it.
                    if table.is_none()
                        && let Ok(c) = ChunkHeader::parse(data, offset)
                        && c.chunk_type() == TABLE
                    {
                        let kind = if fault.is_room() {
                            TableFault::TableSize
                        } else {
                            TableFault::ChunkHeader
                        };
                        record(&mut faults, kind, offset);
                        if fault.is_room() {
                            notes.add(
                                NoteKind::DeclaredFileSize,
                                offset.saturating_add(4),
                                u64::from(c.size()),
                                data.len().saturating_sub(offset) as u64,
                            );
                        }
                        if !is_first {
                            record(&mut faults, TableFault::FirstChunkNotTable, offset);
                        }
                        table = Some(c);
                        break;
                    }
                    let kind = match (fault.is_room(), is_first) {
                        (false, _) => TableFault::TopChunkHeader,
                        (true, true) => TableFault::FirstChunkRoom,
                        (true, false) => TableFault::LaterChunkRoom,
                    };
                    record(&mut faults, kind, offset);
                }
            }
            first = false;
        }
        let table = table.ok_or(Error::NotFound {
            what: "arsc table chunk",
        })?;
        let end = table
            .offset()
            .saturating_add(table.size() as usize)
            .min(data.len());
        let mut arsc = Arsc {
            data: Blob(data),
            table,
            end,
            pool: None,
            faults,
            pool_faults: [None; PoolFault::ALL.len()],
            notes,
            limits: *limits,
            packages: Vec::new(),
            types: Vec::new(),
            specs: Vec::new(),
            indexed: false,
        };
        arsc.load()?;
        arsc.index();
        Ok(arsc)
    }

    /// Indexes the packages and their type chunks, so a lookup reads the
    /// chunks of one type rather than walking the table (as `LoadedPackage`
    /// indexes them). Within [`Limits::table_chunks`] entries; past it the
    /// table stays unindexed and lookups walk it.
    fn index(&mut self) {
        let bound = self.limits.table_chunks as usize;
        let packages: Vec<Package<'a>> =
            self.walk_packages().take(bound.saturating_add(1)).collect();
        if packages.len() > bound {
            return;
        }
        let mut types = Vec::new();
        let mut specs = Vec::new();
        for (i, p) in packages.iter().enumerate() {
            let place = u32::try_from(i).unwrap_or(u32::MAX);
            for chunk in p.chunks() {
                if types.len().saturating_add(specs.len()) >= bound {
                    return;
                }
                match chunk {
                    PackageChunk::Type(chunk) => types.push(TypeEntry {
                        package: place,
                        id: chunk.id(),
                        chunk,
                    }),
                    PackageChunk::TypeSpec(spec) => specs.push((place, spec.id(), spec)),
                    _ => {}
                }
            }
        }
        // Stable: file order is kept within one package and type, so the
        // first specification of a type comes first.
        types.sort_by_key(|e| (e.package, e.id));
        specs.sort_by_key(|s| (s.0, s.1));
        specs.dedup_by_key(|s| (s.0, s.1));
        self.packages = packages;
        self.types = types;
        self.specs = specs;
        self.indexed = true;
    }

    /// Returns the first type specification of type `id` of the package at
    /// `place` of the index.
    fn indexed_spec(&self, place: u32, id: u8) -> Option<TypeSpec<'a>> {
        let at = self.specs.partition_point(|s| (s.0, s.1) < (place, id));
        self.specs
            .get(at)
            .filter(|s| (s.0, s.1) == (place, id))
            .map(|s| s.2)
    }

    /// Returns the type chunks of type `id` of the package at `place` of the
    /// index, in file order.
    fn indexed_types(&self, place: u32, id: u8) -> &[TypeEntry<'a>] {
        let start = self
            .types
            .partition_point(|e| (e.package, e.id) < (place, id));
        let end = self
            .types
            .partition_point(|e| (e.package, e.id) <= (place, id));
        self.types.get(start..end).unwrap_or(&[])
    }

    /// Walks the table chunk as the loaders do and records what they
    /// refuse.
    fn load(&mut self) -> Result<()> {
        let data = self.data.0;
        let header_size = usize::from(self.table.header_size());
        if header_size < 12 {
            self.fault(TableFault::TableHeaderSmall, self.table.offset());
            return Ok(());
        }
        let declared = u32_at(data, self.table.offset().saturating_add(8)).unwrap_or(0);
        let mut packages = 0_u32;
        let start = self.table.offset().saturating_add(header_size);
        let mut walk = ChunkWalk::new(data, start, self.end);
        for step in walk.by_ref() {
            let c = match step {
                Step::Chunk(c) => c,
                Step::Fault {
                    offset,
                    fault,
                    first,
                } => {
                    record_walk(&mut self.faults, offset, fault, first);
                    break;
                }
            };
            let chunk_end = c.offset().saturating_add(c.size() as usize);
            match c.chunk_type() {
                STRING_POOL => {
                    if self.pool.is_none() {
                        match StringPool::parse(
                            data,
                            c.offset(),
                            c.size() as usize,
                            &self.limits,
                            &mut self.notes,
                        ) {
                            Ok(pool) => {
                                self.record_pool(&pool);
                                self.pool = Some(pool);
                            }
                            Err(_) => self.pool_too_small(c.offset()),
                        }
                    } else {
                        self.notes.add(
                            NoteKind::RepeatedChunk,
                            c.offset(),
                            u64::from(STRING_POOL),
                            0,
                        );
                    }
                }
                TABLE_PACKAGE => {
                    packages = packages.saturating_add(1);
                    if packages > declared {
                        self.fault(TableFault::TooManyPackages, c.offset());
                    }
                    self.load_package(c, chunk_end)?;
                }
                other => self
                    .notes
                    .add(NoteKind::UnknownChunk, c.offset(), u64::from(other), 0),
            }
        }
        if self.pool.is_none() {
            self.fault(TableFault::NoGlobalPool, self.table.offset());
        }
        if packages < declared {
            self.fault(
                TableFault::TooFewPackages,
                self.table.offset().saturating_add(8),
            );
            self.notes.add(
                NoteKind::PackageCountDiffers,
                self.table.offset().saturating_add(8),
                u64::from(declared),
                u64::from(packages),
            );
        } else if packages > declared {
            self.notes.add(
                NoteKind::PackageCountDiffers,
                self.table.offset().saturating_add(8),
                u64::from(declared),
                u64::from(packages),
            );
        }
        Ok(())
    }

    /// Records the faults of a pool.
    fn record_pool(&mut self, pool: &StringPool<'a>) {
        for f in pool.faults() {
            let i = PoolFault::ALL
                .iter()
                .position(|&p| p == f)
                .unwrap_or_default();
            if let Some(slot) = self.pool_faults.get_mut(i)
                && slot.is_none()
            {
                *slot = Some(pool.offset());
            }
        }
    }

    /// Records a pool chunk whose 28-byte header is not in the data, as
    /// Android 9 and later refuse it.
    fn pool_too_small(&mut self, offset: usize) {
        let i = PoolFault::ALL
            .iter()
            .position(|&p| p == PoolFault::SmallerThanHeader)
            .unwrap_or_default();
        if let Some(slot) = self.pool_faults.get_mut(i)
            && slot.is_none()
        {
            *slot = Some(offset);
        }
    }

    /// Records `fault` at `offset` if it is the first of its kind.
    fn fault(&mut self, fault: TableFault, offset: usize) {
        record(&mut self.faults, fault, offset);
    }

    /// Walks one package chunk.
    fn load_package(&mut self, c: ChunkHeader<'a>, end: usize) -> Result<()> {
        let data = self.data.0;
        let at = c.offset();
        let header_size = usize::from(c.header_size());
        if header_size < PACKAGE_MIN_SIZE {
            self.fault(TableFault::PackageHeaderSmall, at);
            return Ok(());
        }
        let size = c.size() as usize;
        let id = u32_at(data, at.saturating_add(8)).unwrap_or(0);
        if id > 255 {
            self.fault(TableFault::PackageIdAbort, at.saturating_add(8));
            self.fault(TableFault::PackageIdTooLarge, at.saturating_add(8));
        }
        let type_strings = u32_at(data, at.saturating_add(268)).unwrap_or(0) as usize;
        let key_strings = u32_at(data, at.saturating_add(276)).unwrap_or(0) as usize;
        if type_strings >= size
            || type_strings & 3 != 0
            || key_strings >= size
            || key_strings & 3 != 0
        {
            self.fault(TableFault::PackagePoolOffsets, at.saturating_add(268));
        }
        let type_id_offset = if header_size >= PACKAGE_MIN_SIZE.saturating_add(4) {
            u32_at(data, at.saturating_add(PACKAGE_MIN_SIZE)).unwrap_or(0)
        } else {
            0
        };
        if type_id_offset > 255 {
            self.fault(
                TableFault::TypeIdOffsetTooLarge,
                at.saturating_add(PACKAGE_MIN_SIZE),
            );
        }
        let package_data = size.saturating_sub(header_size);
        // Whether a type spec of each id was seen (`LoadedArsc`), and the
        // entry count of the last one with entries (`ResTable`).
        let mut seen: [bool; 256] = [false; 256];
        let mut kept: [Option<u32>; 256] = [None; 256];
        let mut overlayable_names: Vec<&'a [u8]> = Vec::new();
        let mut aliases: Vec<(u32, u32)> = Vec::new();
        for step in ChunkWalk::new(data, at.saturating_add(header_size), end) {
            let child = match step {
                Step::Chunk(child) => child,
                Step::Fault {
                    offset,
                    fault,
                    first,
                } => {
                    record_walk(&mut self.faults, offset, fault, first);
                    break;
                }
            };
            let child_at = child.offset();
            let child_size = child.size() as usize;
            let child_header = usize::from(child.header_size());
            let child_data = child_size.saturating_sub(child_header);
            let child_end = child_at.saturating_add(child_size);
            match child.chunk_type() {
                STRING_POOL => {
                    if child_at == at.saturating_add(type_strings)
                        || child_at == at.saturating_add(key_strings)
                    {
                        match StringPool::parse(
                            data,
                            child_at,
                            child_size,
                            &self.limits,
                            &mut self.notes,
                        ) {
                            Ok(pool) => self.record_pool(&pool),
                            Err(_) => self.pool_too_small(child_at),
                        }
                    }
                }
                TABLE_TYPE_SPEC => {
                    if child_header < TypeSpecHeader::SIZE {
                        self.fault(TableFault::SpecHeaderSmall, child_at);
                        continue;
                    }
                    let Ok(spec) = TypeSpecHeader::parse(data, child_at) else {
                        continue;
                    };
                    let count = spec.entry_count();
                    if spec.id() == 0 {
                        self.fault(TableFault::SpecIdZero, child_at.saturating_add(8));
                    }
                    if type_id_offset.saturating_add(u32::from(spec.id())) > 255 {
                        self.fault(TableFault::SpecIdOverflow, child_at.saturating_add(8));
                    }
                    if count > 0xffff {
                        self.fault(TableFault::SpecTooManyEntries, child_at.saturating_add(12));
                    }
                    let flags_len = u64::from(count).saturating_mul(4);
                    if count > i32::MAX as u32 / 4
                        || (child_header as u64).saturating_add(flags_len) > child_size as u64
                    {
                        self.fault(
                            TableFault::SpecEntriesPastSpecOld,
                            child_at.saturating_add(12),
                        );
                    }
                    if flags_len > package_data as u64 {
                        self.fault(
                            TableFault::SpecEntriesPastPackage,
                            child_at.saturating_add(12),
                        );
                    }
                    if flags_len > child_data as u64 {
                        self.fault(TableFault::SpecEntriesPastSpec, child_at.saturating_add(12));
                    }
                    if let Some(slot) = seen.get_mut(usize::from(spec.id())) {
                        *slot = true;
                    }
                    if count > 0
                        && let Some(slot) = kept.get_mut(usize::from(spec.id()))
                    {
                        *slot = Some(count);
                    }
                }
                TABLE_TYPE => {
                    if child_header < TYPE_MIN_SIZE {
                        self.fault(TableFault::TypeHeaderSmall, child_at);
                        continue;
                    }
                    let Ok(ty) = TypeHeader::parse(data, child_at) else {
                        continue;
                    };
                    let id = usize::from(ty.id());
                    let seen = seen.get(id).copied().unwrap_or(false);
                    let kept = kept.get(id).copied().flatten();
                    self.check_type(&ty, child_header, child_size, seen, kept);
                }
                TABLE_LIBRARY => self.check_library(child_at, child_header, child_size),
                TABLE_OVERLAYABLE => {
                    if child_header < OVERLAYABLE_HEADER_SIZE {
                        self.fault(TableFault::OverlayableHeaderSmall, child_at);
                        continue;
                    }
                    let name = data
                        .get(child_at.saturating_add(8)..child_at.saturating_add(520))
                        .unwrap_or(&[]);
                    let len = name
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .take_while(|u| **u != [0, 0])
                        .count();
                    let name = name.get(..len.saturating_mul(2)).unwrap_or(name);
                    if overlayable_names.contains(&name) {
                        self.fault(TableFault::OverlayableDuplicate, child_at);
                    }
                    if overlayable_names.len() >= self.limits.table_items as usize {
                        return Err(limit_error(&self.limits));
                    }
                    overlayable_names.push(name);
                    self.check_policies(child_at.saturating_add(child_header), child_end);
                }
                TABLE_STAGED_ALIAS => {
                    // Read only for the framework's package.
                    if id != 0x01 {
                        continue;
                    }
                    if child_header < 12 {
                        self.fault(TableFault::StagedAliasHeaderSmall, child_at);
                        continue;
                    }
                    let count = u32_at(data, child_at.saturating_add(8)).unwrap_or(0);
                    if child_data / 8 < count as usize {
                        self.fault(TableFault::StagedAliasCount, child_at.saturating_add(8));
                    }
                    let first = child_at.saturating_add(child_header);
                    for i in 0..(count as usize).min(child_data / 8) {
                        let pair = first.saturating_add(i.saturating_mul(8));
                        let staged = u32_at(data, pair).unwrap_or(0);
                        let finalized = u32_at(data, pair.saturating_add(4)).unwrap_or(0);
                        if aliases.len() >= self.limits.table_items as usize {
                            return Err(limit_error(&self.limits));
                        }
                        aliases.push((staged, finalized));
                    }
                }
                _ => {}
            }
        }
        if !aliases.is_empty() {
            let mut staged: Vec<u32> = aliases.iter().map(|a| a.0).collect();
            let mut finalized: Vec<u32> = aliases.iter().map(|a| a.1).collect();
            staged.sort_unstable();
            finalized.sort_unstable();
            let dup = |v: &[u32]| v.windows(2).any(|w| w.first() == w.get(1));
            if dup(&staged) || dup(&finalized) {
                self.fault(TableFault::StagedAliasDuplicate, at);
            }
        }
        Ok(())
    }

    /// Records the faults of a type chunk, given whether a type spec of its
    /// id was seen and the entry count of the last one with entries.
    fn check_type(
        &mut self,
        ty: &TypeHeader<'a>,
        header_size: usize,
        size: usize,
        seen: bool,
        kept: Option<u32>,
    ) {
        let at = ty.offset();
        let count = ty.entry_count();
        let entries = ty.entries_start() as usize;
        if ty.id() == 0 {
            self.fault(TableFault::TypeIdZero, at.saturating_add(8));
        }
        match (seen, kept, count) {
            (false, _, 0) => self.fault(TableFault::EmptyTypeWithoutSpec, at),
            (false, _, _) => self.fault(TableFault::TypeWithoutSpec, at),
            (true, None, c) if c > 0 => self.fault(TableFault::TypeAfterEmptySpec, at),
            (true, Some(spec), c) if c > 0 && c != spec => {
                self.fault(TableFault::TypeCountDiffers, at.saturating_add(12));
            }
            _ => {}
        }
        if count > 0xffff {
            self.fault(TableFault::TypeTooManyEntries, at.saturating_add(12));
        }
        let wide = (count as usize).saturating_mul(4);
        let narrow = if ty.flags() & FLAG_OFFSET16 != 0 {
            (count as usize).saturating_mul(2)
        } else {
            wide
        };
        let overlaps =
            |len: usize| header_size > entries || entries.saturating_sub(header_size) < len;
        if overlaps(wide) {
            self.fault(TableFault::TypeOffsetsOverlapWide, at.saturating_add(16));
        }
        if overlaps(narrow) {
            self.fault(TableFault::TypeOffsetsOverlap, at.saturating_add(16));
        }
        if entries > size {
            self.fault(TableFault::TypeEntriesPastSize, at.saturating_add(16));
        }
        if entries & 3 != 0 {
            self.fault(TableFault::TypeEntriesUnaligned, at.saturating_add(16));
        }
        if header_size.saturating_add(wide) > size {
            self.fault(TableFault::TypeOffsetsPastSize, at.saturating_add(12));
        }
        if count != 0 && entries > size.saturating_sub(8) {
            self.fault(TableFault::TypeEntriesStartLate, at.saturating_add(16));
        }
    }

    /// Records the faults of a library chunk.
    fn check_library(&mut self, at: usize, header_size: usize, size: usize) {
        let data = self.data.0;
        if header_size < 12 {
            self.fault(TableFault::LibraryHeaderSmall, at);
        }
        let count = u32_at(data, at.saturating_add(8)).unwrap_or(0);
        let room = size.saturating_sub(header_size);
        if room / LIBRARY_ENTRY_SIZE < count as usize {
            self.fault(TableFault::LibraryCount, at.saturating_add(8));
            return;
        }
        let first = at.saturating_add(header_size);
        for i in 0..count as usize {
            let id = u32_at(
                data,
                first.saturating_add(i.saturating_mul(LIBRARY_ENTRY_SIZE)),
            )
            .unwrap_or(0);
            if id >= 255 {
                self.fault(TableFault::LibraryId, at);
            }
            if id >= 256 {
                self.fault(TableFault::LibraryIdOld, at);
            }
        }
    }

    /// Records the faults of the policies of an overlayable chunk.
    fn check_policies(&mut self, start: usize, end: usize) {
        let data = self.data.0;
        for step in ChunkWalk::new(data, start, end) {
            let c = match step {
                Step::Chunk(c) => c,
                Step::Fault {
                    offset,
                    fault,
                    first,
                } => {
                    record_walk(&mut self.faults, offset, fault, first);
                    break;
                }
            };
            if c.chunk_type() != TABLE_OVERLAYABLE_POLICY {
                continue;
            }
            let header_size = usize::from(c.header_size());
            if header_size < POLICY_HEADER_SIZE {
                self.fault(TableFault::PolicyHeaderSmall, c.offset());
                continue;
            }
            let count = u32_at(data, c.offset().saturating_add(12)).unwrap_or(0);
            let room = (c.size() as usize).saturating_sub(header_size);
            if room / 4 < count as usize {
                self.fault(TableFault::PolicyCount, c.offset().saturating_add(12));
            }
        }
    }

    /// Returns the table chunk's header.
    pub fn header(&self) -> ChunkHeader<'a> {
        self.table
    }

    /// Returns the declared package count.
    pub fn package_count(&self) -> u32 {
        u32_at(self.data.0, self.table.offset().saturating_add(8)).unwrap_or(0)
    }

    /// Returns the global string pool: the values' strings.
    pub fn strings(&self) -> Option<&StringPool<'a>> {
        self.pool.as_ref()
    }

    /// Returns the notes of the parse.
    pub fn notes(&self) -> &Notes {
        &self.notes
    }

    /// Returns the limits the table was parsed with.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Returns the faults found, each with the offset of its first
    /// occurrence.
    pub fn faults(&self) -> impl Iterator<Item = (TableFault, usize)> + '_ {
        TableFault::ALL
            .iter()
            .zip(self.faults.iter())
            .filter_map(|(&f, o)| o.map(|o| (f, o)))
    }

    /// Returns each release Android was studied at ([`Platform::studied`])
    /// that refuses to load the table, oldest first, with why. Every release
    /// is listed for bytes no release loads.
    pub fn refusals(&self) -> impl Iterator<Item = (Platform, TableRefusal)> + '_ {
        Platform::studied().filter_map(|platform| {
            self.android_refusal(platform)
                .map(|refusal| (platform, refusal))
        })
    }

    /// Returns why release `platform` refuses to load the table, the fault
    /// earliest in the file among those it applies; `None` if it loads it.
    pub fn android_refusal(&self, platform: Platform) -> Option<TableRefusal> {
        let structural = self
            .faults()
            .filter(|(f, _)| f.applies(platform))
            .min_by_key(|&(_, o)| o)
            .map(|(fault, offset)| TableRefusal::Fault { fault, offset });
        let pools = PoolFault::ALL
            .iter()
            .zip(self.pool_faults.iter())
            .filter_map(|(&f, o)| o.map(|o| (f, o)))
            .filter(|(f, _)| platform.at_least(f.since()))
            .min_by_key(|&(_, o)| o)
            .map(|(fault, offset)| TableRefusal::Pool { fault, offset });
        match (structural, pools) {
            (Some(s), Some(p)) => Some(if refusal_offset(&p) < refusal_offset(&s) {
                p
            } else {
                s
            }),
            (s, p) => s.or(p),
        }
    }

    /// Returns the packages, as the walk reaches them.
    pub fn packages(&self) -> impl Iterator<Item = Package<'a>> + '_ {
        let (indexed, walked) = if self.indexed {
            (Some(self.packages.iter().copied()), None)
        } else {
            (None, Some(self.walk_packages()))
        };
        indexed
            .into_iter()
            .flatten()
            .chain(walked.into_iter().flatten())
    }

    /// Walks the table for its packages.
    fn walk_packages(&self) -> impl Iterator<Item = Package<'a>> + '_ {
        let data = self.data.0;
        let start = self
            .table
            .offset()
            .saturating_add(usize::from(self.table.header_size()));
        let limits = self.limits;
        ChunkWalk::new(data, start, self.end).filter_map(move |step| {
            let Step::Chunk(c) = step else {
                return None;
            };
            if c.chunk_type() != TABLE_PACKAGE {
                return None;
            }
            let end = c.offset().saturating_add(c.size() as usize);
            let mut scratch = Notes::new(&Limits::NONE.with_notes(0));
            Package::parse(data, c.offset(), end, &limits, &mut scratch).ok()
        })
    }

    /// Returns the first package of id `id`.
    pub fn package(&self, id: u8) -> Option<Package<'a>> {
        self.packages().find(|p| p.id() == u32::from(id))
    }

    /// Returns the files the table's entries name, in table order: each
    /// simple value that is a string of the table's pool in a type other than
    /// `string`, which is how a table points at a file of the package
    /// (`res/layout/main.xml`). The runtime opens such a file as its type
    /// reads it: an `.xml` one as binary XML, except a `raw` one, which it
    /// hands over as it is.
    pub fn files(&self) -> impl Iterator<Item = TableFile<'a>> + '_ {
        let values = self.pool;
        self.packages().flat_map(move |package| {
            package.types().flat_map(move |chunk| {
                let type_name = package.type_name(chunk.id());
                let text = type_name.is_some_and(|name| name.eq_str("string"));
                let config = chunk.config();
                chunk.entries().filter_map(move |(index, entry)| {
                    let value = entry.ok()?.value()?;
                    if text || value.data_type != TYPE_STRING {
                        return None;
                    }
                    Some(TableFile {
                        resource: ResId(
                            (package.id() & 0xff) << 24
                                | u32::from(chunk.id()) << 16
                                | u32::from(index),
                        ),
                        type_name,
                        config,
                        path: values?.lookup(value.data).ok()?,
                    })
                })
            })
        })
    }
}

/// A file a resource table names ([`Arsc::files`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableFile<'a> {
    /// The resource naming it.
    pub resource: ResId,
    /// The name of the resource's type (`layout`, `raw`).
    pub type_name: Option<PoolStr<'a>>,
    /// The configuration of the entry naming it: the runtime opens this file
    /// for the resource where this configuration is the best match
    /// ([`Arsc::resolve`]), so one resource's files are its variants
    /// (`res/layout/main.xml` and `res/layout-land/main.xml`).
    pub config: ConfigView<'a>,
    /// The file's path in the package (`res/layout/main.xml`).
    pub path: PoolStr<'a>,
}

impl TableFile<'_> {
    /// Whether the runtime reads the file as binary XML: an `.xml` file of
    /// any type but `raw`.
    pub fn is_xml(&self) -> bool {
        self.path.to_string().ends_with(".xml")
            && !self.type_name.is_some_and(|name| name.eq_str("raw"))
    }
}

/// Returns the offset of a refusal.
fn refusal_offset(r: &TableRefusal) -> usize {
    match *r {
        TableRefusal::Fault { offset, .. } | TableRefusal::Pool { offset, .. } => offset,
    }
}

/// Returns the error for a duplicate check past [`Limits::table_items`].
fn limit_error(limits: &Limits) -> Error {
    Error::LimitExceeded {
        what: "table_items",
        limit: u64::from(limits.table_items),
    }
}

/// Records `fault` at `offset` in `faults` if it is the first of its kind.
fn record(faults: &mut [Option<usize>; TableFault::ALL.len()], fault: TableFault, offset: usize) {
    if let Some(slot) = faults.get_mut(fault.index())
        && slot.is_none()
    {
        *slot = Some(offset);
    }
}

/// Records a fault of a chunk walk within the table: header faults on
/// every release, room faults on the first chunk of a level from Android 9
/// and on later chunks on Android 9 to 11 (`ResTable` stops its walk there).
fn record_walk(
    faults: &mut [Option<usize>; TableFault::ALL.len()],
    offset: usize,
    fault: WalkFault,
    first: bool,
) {
    let kind = match (fault.is_room(), first) {
        (false, _) => TableFault::ChunkHeader,
        (true, true) => TableFault::FirstChunkRoom,
        (true, false) => TableFault::LaterChunkRoom,
    };
    record(faults, kind, offset);
}

#[cfg(test)]
mod tests;
