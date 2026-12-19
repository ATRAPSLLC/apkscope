//! ART profiles: the methods and classes an app's startup and use need
//! compiled, per DEX file.
//!
//! A profile starts with `pro\0` and a four-byte version:
//!
//! - `010\0` (Android 9, the format of baseline profiles in APKs): a `u8`
//!   dex count, the `u32` sizes of the body inflated and compressed, and the
//!   zlib-compressed body: every dex's header (`u16` key length, `u16` class
//!   count, `u32` hot method region size, `u32` checksum, `u32` method count,
//!   the key), then every dex's hot methods, classes and method bitmap.
//! - `015\0` (Android 12) and `016\0` (boot images): a `u32` section count
//!   and a table of sections (`u32` type, offset, size, and inflated size,
//!   0 when stored): dex files (type 0), classes (2), methods (3), and others
//!   this reader passes over.
//!
//! Hot methods are delta-coded `u16` method indices, each followed by its
//! inline caches; classes are delta-coded `u16` type indices. The method
//! bitmap holds one run of a bit per method for each flag but hot (in 010:
//! startup, then post-startup).
//!
//! A `.dm` file is a ZIP whose `primary.prof` entry is a profile.
//!
//! Source: `art/libprofile/profile/profile_compilation_info.{h,cc}`
//! (`kProfileMagic`, `kProfileVersion`, `FileSectionType`,
//! `DexFileData::ReadMethods`, `MethodHotness::Flag`) and androidx
//! `profileinstaller/ProfileTranscoder.java` (`readProfile`,
//! `readUncompressedBody`, `skipInlineCache`, `methodFlagBitmapIndex`) and
//! `ProfileVersion.java`.

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    inflate::{inflate_zlib_onto, output_bound},
    limits::Limits,
    reader::{u8_at, u16_at, u32_at},
};

/// The magic, `pro\0`.
pub const MAGIC: [u8; 4] = *b"pro\0";
/// The `.dm` entry holding the profile.
pub const DM_ENTRY: &str = "primary.prof";
/// The entry of an APK that holds its baseline profile, where the Android
/// Gradle plugin packs it and the platform's installer looks for it.
pub const BASELINE_ENTRY: &str = "assets/dexopt/baseline.prof";
/// The entry of an APK that holds its baseline profile's metadata.
pub const BASELINE_METADATA_ENTRY: &str = "assets/dexopt/baseline.profm";
/// Method flag: hot.
pub const FLAG_HOT: u16 = 1;
/// Method flag: run at startup.
pub const FLAG_STARTUP: u16 = 1 << 1;
/// Method flag: run after startup.
pub const FLAG_POST_STARTUP: u16 = 1 << 2;

/// The profile formats read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProfileVersion {
    /// `010` (Android 9).
    P,
    /// `015` (Android 12).
    S,
    /// `016` (boot images).
    BootImage,
}

/// A byte range in the inflated data or the input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Span {
    /// Start.
    at: usize,
    /// End.
    end: usize,
}

/// A profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile<'s> {
    /// The version.
    version: ProfileVersion,
    /// The data the sections lie in.
    data: &'s [u8],
    /// The number of dex files (010).
    dex_count: u8,
    /// The body (010) or the dex files section (015).
    dex_files: Span,
    /// The classes section (015).
    classes: Span,
    /// The methods section (015).
    methods: Span,
}

/// Returns an error for a truncated read of `what` at `at`.
fn short(what: &'static str, at: usize) -> Error {
    Error::Truncated {
        what,
        offset: at,
        needed: 1,
        available: 0,
    }
}

impl<'s> Profile<'s> {
    /// Reads the profile `data`, inflating its compressed parts into
    /// `scratch`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] without `pro\0`; [`Error::Unsupported`] for
    /// another version; [`Error::Truncated`] or [`Error::OutOfBounds`] for a
    /// header or section that does not fit; the errors of inflating, bounded
    /// by [`Limits::inflate_bytes`] and [`Limits::inflate_ratio`].
    pub fn parse(data: &'s [u8], scratch: &'s mut Vec<u8>, limits: &Limits) -> Result<Self> {
        if data.get(..4) != Some(&MAGIC[..]) {
            return Err(Error::BadMagic {
                what: "art profile",
                offset: 0,
            });
        }
        let version = match data.get(4..8) {
            Some(b"010\0") => ProfileVersion::P,
            Some(b"015\0") => ProfileVersion::S,
            Some(b"016\0") => ProfileVersion::BootImage,
            _ => {
                return Err(Error::Unsupported {
                    what: "art profile version",
                    value: u64::from(u32_at(data, 4).unwrap_or(0)),
                });
            }
        };
        scratch.clear();
        if version == ProfileVersion::P {
            let count = u8_at(data, 8).ok_or(short("art profile dex count", 8))?;
            let inflated = u32_at(data, 9).ok_or(short("art profile size", 9))? as usize;
            let compressed = u32_at(data, 13).ok_or(short("art profile size", 13))? as usize;
            let body =
                data.get(17..17_usize.saturating_add(compressed))
                    .ok_or(Error::OutOfBounds {
                        what: "art profile body",
                        offset: compressed as u64,
                        limit: data.len().saturating_sub(17) as u64,
                    })?;
            let bound = output_bound(body.len(), limits).min(inflated);
            inflate_zlib_onto(body, scratch, bound, "art profile body", 17)?;
            let end = scratch.len();
            return Ok(Profile {
                version,
                data: scratch,
                dex_count: count,
                dex_files: Span { at: 0, end },
                classes: Span::default(),
                methods: Span::default(),
            });
        }
        let count = u32_at(data, 8).ok_or(short("art profile section count", 8))?;
        let mut spans = [None; 3];
        let mut stored: [Option<Span>; 3] = [None; 3];
        for i in 0..count {
            let at = 12_usize.saturating_add((i as usize).saturating_mul(16));
            let ty = u32_at(data, at).ok_or(short("art profile section", at))?;
            let offset = u32_at(data, at.saturating_add(4))
                .ok_or(short("art profile section", at))? as usize;
            let size = u32_at(data, at.saturating_add(8)).ok_or(short("art profile section", at))?
                as usize;
            let inflated = u32_at(data, at.saturating_add(12))
                .ok_or(short("art profile section", at))? as usize;
            let slot = match ty {
                0 => 0,
                2 => 1,
                3 => 2,
                _ => continue,
            };
            let raw = data
                .get(offset..offset.saturating_add(size))
                .ok_or(Error::OutOfBounds {
                    what: "art profile section",
                    offset: offset.saturating_add(size) as u64,
                    limit: data.len() as u64,
                })?;
            if inflated == 0 {
                if let Some(s) = stored.get_mut(slot) {
                    *s = Some(Span {
                        at: offset,
                        end: offset.saturating_add(size),
                    });
                }
            } else {
                let start = scratch.len();
                let bound = output_bound(raw.len(), limits).min(inflated);
                inflate_zlib_onto(raw, scratch, bound, "art profile section", offset)?;
                if let Some(s) = spans.get_mut(slot) {
                    *s = Some(Span {
                        at: start,
                        end: scratch.len(),
                    });
                }
            }
        }
        // Stored sections are copied after the inflated ones, so every
        // section lies in one buffer.
        for (slot, s) in stored.iter().enumerate() {
            if let Some(s) = s {
                let start = scratch.len();
                scratch.extend_from_slice(data.get(s.at..s.end).unwrap_or(&[]));
                if let Some(t) = spans.get_mut(slot) {
                    *t = Some(Span {
                        at: start,
                        end: scratch.len(),
                    });
                }
            }
        }
        let [dex_files, classes, methods] = spans;
        let dex_files = dex_files.ok_or(Error::NotFound {
            what: "art profile dex files section",
        })?;
        Ok(Profile {
            version,
            data: scratch,
            dex_count: 0,
            dex_files,
            classes: classes.unwrap_or_default(),
            methods: methods.unwrap_or_default(),
        })
    }

    /// Returns the version.
    pub fn version(&self) -> ProfileVersion {
        self.version
    }

    /// Returns the dex files.
    pub fn dex_files(&self) -> DexFiles<'s> {
        let (count, at) = match self.version {
            ProfileVersion::P => (u32::from(self.dex_count), self.dex_files.at),
            _ => (
                u32::from(u16_at(self.data, self.dex_files.at).unwrap_or(0)),
                self.dex_files.at.saturating_add(2),
            ),
        };
        DexFiles {
            profile: *self,
            index: 0,
            count,
            at,
            data_at: 0,
            done: false,
        }
    }
}

/// One dex file of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexProfile<'s> {
    /// The dex file's position in the profile.
    pub index: u32,
    /// The key (the dex file's name, `base.apk!classes2.dex` or such).
    pub key: &'s [u8],
    /// The dex file's checksum.
    pub checksum: u32,
    /// The number of method ids.
    pub method_count: u32,
    /// The number of type ids (015; 0 in 010).
    pub type_count: u32,
    /// The hot methods region (010).
    hot: Span,
    /// The class indices (010).
    classes: Span,
    /// The method bitmap (010).
    bitmap: Span,
    /// The profile.
    profile: Profile<'s>,
}

/// The dex files of a profile. Stream: a header that does not read ends it.
#[derive(Debug, Clone)]
pub struct DexFiles<'s> {
    /// The profile.
    profile: Profile<'s>,
    /// The next dex file's index.
    index: u32,
    /// The number of dex files.
    count: u32,
    /// Offset of the next header.
    at: usize,
    /// Offset of the next dex file's data (010).
    data_at: usize,
    /// Whether the walk has ended.
    done: bool,
}

impl<'s> DexFiles<'s> {
    /// Reads the next header.
    fn read(&mut self) -> Result<DexProfile<'s>> {
        let d = self.profile.data;
        let at = self.at;
        let p = self.profile;
        if p.version == ProfileVersion::P {
            let key_len = usize::from(u16_at(d, at).ok_or(short("art profile dex header", at))?);
            let class_count = usize::from(
                u16_at(d, at.saturating_add(2)).ok_or(short("art profile dex header", at))?,
            );
            let hot_size = u32_at(d, at.saturating_add(4))
                .ok_or(short("art profile dex header", at))? as usize;
            let checksum =
                u32_at(d, at.saturating_add(8)).ok_or(short("art profile dex header", at))?;
            let methods =
                u32_at(d, at.saturating_add(12)).ok_or(short("art profile dex header", at))?;
            let key_at = at.saturating_add(16);
            let key = d
                .get(key_at..key_at.saturating_add(key_len))
                .ok_or(short("art profile dex key", key_at))?;
            self.at = key_at.saturating_add(key_len);
            // The data of the first dex follows the last header.
            if self.index == 0 {
                let mut end = self.at;
                let mut probe = self.at;
                for _ in 1..self.count {
                    let len = usize::from(u16_at(d, probe).unwrap_or(0));
                    end = probe.saturating_add(16).saturating_add(len);
                    probe = end;
                }
                self.data_at = end;
            }
            let hot = Span {
                at: self.data_at,
                end: self.data_at.saturating_add(hot_size),
            };
            let classes = Span {
                at: hot.end,
                end: hot.end.saturating_add(class_count.saturating_mul(2)),
            };
            let bitmap_len = (methods as usize).saturating_mul(2).div_ceil(8);
            let bitmap = Span {
                at: classes.end,
                end: classes.end.saturating_add(bitmap_len),
            };
            if bitmap.end > d.len() {
                return Err(Error::OutOfBounds {
                    what: "art profile dex data",
                    offset: bitmap.end as u64,
                    limit: d.len() as u64,
                });
            }
            self.data_at = bitmap.end;
            return Ok(DexProfile {
                index: self.index,
                key,
                checksum,
                method_count: methods,
                type_count: 0,
                hot,
                classes,
                bitmap,
                profile: p,
            });
        }
        let checksum = u32_at(d, at).ok_or(short("art profile dex header", at))?;
        let types = u32_at(d, at.saturating_add(4)).ok_or(short("art profile dex header", at))?;
        let methods = u32_at(d, at.saturating_add(8)).ok_or(short("art profile dex header", at))?;
        let key_len = usize::from(
            u16_at(d, at.saturating_add(12)).ok_or(short("art profile dex header", at))?,
        );
        let key_at = at.saturating_add(14);
        let key = d
            .get(key_at..key_at.saturating_add(key_len))
            .filter(|_| key_at.saturating_add(key_len) <= p.dex_files.end)
            .ok_or(short("art profile dex key", key_at))?;
        self.at = key_at.saturating_add(key_len);
        Ok(DexProfile {
            index: self.index,
            key,
            checksum,
            method_count: methods,
            type_count: types,
            hot: Span::default(),
            classes: Span::default(),
            bitmap: Span::default(),
            profile: p,
        })
    }
}

impl<'s> Iterator for DexFiles<'s> {
    type Item = Result<DexProfile<'s>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.index >= self.count {
            return None;
        }
        let r = self.read();
        self.index = self.index.saturating_add(1);
        if r.is_err() {
            self.done = true;
        }
        Some(r)
    }
}

impl FusedIterator for DexFiles<'_> {}

/// Delta-coded `u16` indices.
#[derive(Debug, Clone)]
pub struct Deltas<'s> {
    /// The data.
    data: &'s [u8],
    /// Offset of the next delta.
    at: usize,
    /// End of the deltas.
    end: usize,
    /// The last index.
    last: u32,
}

impl Iterator for Deltas<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.at >= self.end {
            return None;
        }
        let d = u16_at(self.data, self.at)?;
        self.at = self.at.saturating_add(2);
        self.last = self.last.saturating_add(u32::from(d));
        Some(self.last)
    }
}

/// Skips inline caches at `at`: in 010 per map entry a profile index and
/// classes; in 015 the classes directly. Returns the offset after them.
fn skip_inline_caches(d: &[u8], mut at: usize, count: u16, p_format: bool) -> Result<usize> {
    for _ in 0..count {
        at = at.saturating_add(2);
        let size = u8_at(d, at).ok_or(short("art profile inline cache", at))?;
        at = at.saturating_add(1);
        if size == 6 || size == 7 {
            continue;
        }
        if p_format {
            for _ in 0..size {
                let classes =
                    u8_at(d, at.saturating_add(1)).ok_or(short("art profile inline cache", at))?;
                at = at
                    .saturating_add(2)
                    .saturating_add(usize::from(classes).saturating_mul(2));
            }
        } else {
            if size >= 5 {
                return Err(Error::Malformed {
                    what: "art profile inline cache size",
                    offset: at,
                });
            }
            at = at.saturating_add(usize::from(size).saturating_mul(2));
        }
    }
    Ok(at)
}

impl<'s> DexProfile<'s> {
    /// Returns the class type indices.
    ///
    /// # Errors
    ///
    /// The error of a classes section entry that does not read (015).
    pub fn classes(&self) -> Result<Deltas<'s>> {
        let d = self.profile.data;
        if self.profile.version == ProfileVersion::P {
            return Ok(Deltas {
                data: d,
                at: self.classes.at,
                end: self.classes.end,
                last: 0,
            });
        }
        let section = self.profile.classes;
        let mut at = section.at;
        while at < section.end {
            let index = u16_at(d, at).ok_or(short("art profile classes", at))?;
            let count = usize::from(
                u16_at(d, at.saturating_add(2)).ok_or(short("art profile classes", at))?,
            );
            let start = at.saturating_add(4);
            let end = start
                .saturating_add(count.saturating_mul(2))
                .min(section.end);
            if u32::from(index) == self.index {
                return Ok(Deltas {
                    data: d,
                    at: start,
                    end,
                    last: 0,
                });
            }
            at = end;
        }
        Ok(Deltas {
            data: d,
            at: 0,
            end: 0,
            last: 0,
        })
    }

    /// Returns this dex file's methods entry (015): its flags and the
    /// offsets of its bitmap and hot methods.
    fn methods_entry(&self) -> Result<Option<(u16, usize, usize, usize)>> {
        let d = self.profile.data;
        let section = self.profile.methods;
        let mut at = section.at;
        while at < section.end {
            let index = u16_at(d, at).ok_or(short("art profile methods", at))?;
            let size =
                u32_at(d, at.saturating_add(2)).ok_or(short("art profile methods", at))? as usize;
            let start = at.saturating_add(6);
            let end = start.saturating_add(size);
            if end > section.end {
                return Err(Error::OutOfBounds {
                    what: "art profile methods entry",
                    offset: end as u64,
                    limit: section.end as u64,
                });
            }
            if u32::from(index) == self.index {
                let flags = u16_at(d, start).ok_or(short("art profile method flags", start))?;
                let bits = ((flags & !FLAG_HOT).count_ones() as usize)
                    .saturating_mul(self.method_count as usize);
                let bitmap = start.saturating_add(2);
                let hot = bitmap.saturating_add(bits.div_ceil(8));
                return Ok(Some((flags, bitmap, hot, end)));
            }
            at = end;
        }
        Ok(None)
    }

    /// Returns the hot method indices.
    ///
    /// # Errors
    ///
    /// The error of a method region that does not read.
    pub fn hot_methods(&self) -> Result<HotMethods<'s>> {
        let (at, end, p_format) = match self.profile.version {
            ProfileVersion::P => (self.hot.at, self.hot.end, true),
            _ => match self.methods_entry()? {
                Some((flags, _, hot, end)) if flags & FLAG_HOT != 0 => (hot, end, false),
                _ => (0, 0, false),
            },
        };
        Ok(HotMethods {
            data: self.profile.data,
            at,
            end,
            last: 0,
            p_format,
            done: false,
        })
    }

    /// Returns the flags of method `index` (hot, startup, post-startup and,
    /// in 015, the others its bitmap holds).
    ///
    /// # Errors
    ///
    /// The error of a method region that does not read.
    pub fn method_flags(&self, index: u32) -> Result<u16> {
        let mut flags = 0_u16;
        // The hot methods are in index order (delta-coded): the scan stops
        // past `index`.
        for m in self.hot_methods()? {
            match m {
                Ok(m) if m == index => {
                    flags |= FLAG_HOT;
                    break;
                }
                Ok(m) if m > index => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if index >= self.method_count {
            return Ok(flags);
        }
        let entry = match self.profile.version {
            ProfileVersion::P => None,
            _ => self.methods_entry()?,
        };
        Ok(flags | self.bitmap_flags(index, entry))
    }

    /// Returns the flags the bitmap gives method `index` (below
    /// `method_count`): startup and post-startup in 010, every flag the
    /// methods entry stores in 015.
    fn bitmap_flags(&self, index: u32, entry: Option<(u16, usize, usize, usize)>) -> u16 {
        let bit = |start: usize, n: usize| -> bool {
            u8_at(self.profile.data, start.saturating_add(n / 8))
                .is_some_and(|b| b & (1 << (n % 8)) != 0)
        };
        let n = self.method_count as usize;
        let i = index as usize;
        let mut flags = 0_u16;
        match self.profile.version {
            ProfileVersion::P => {
                if bit(self.bitmap.at, i) {
                    flags |= FLAG_STARTUP;
                }
                if bit(self.bitmap.at, i.saturating_add(n)) {
                    flags |= FLAG_POST_STARTUP;
                }
            }
            _ => {
                if let Some((stored, bitmap, _, _)) = entry {
                    let mut run = 0_usize;
                    for f in 1..16_u16 {
                        let flag = 1_u16 << f;
                        if stored & flag != 0 {
                            if bit(bitmap, run.saturating_mul(n).saturating_add(i)) {
                                flags |= flag;
                            }
                            run = run.saturating_add(1);
                        }
                    }
                }
            }
        }
        flags
    }

    /// Returns every method that has a flag, in index order, with its
    /// flags: one pass over the hot methods and the bitmap, where calling
    /// [`DexProfile::method_flags`] for each method reads the hot methods
    /// each time. Hot methods past `method_count` come last, hot only.
    ///
    /// # Errors
    ///
    /// The error of a methods entry that does not read (015).
    pub fn flagged_methods(&self) -> Result<FlaggedMethods<'s>> {
        let entry = match self.profile.version {
            ProfileVersion::P => None,
            _ => self.methods_entry()?,
        };
        let mut hot = self.hot_methods()?;
        let next_hot = hot.next();
        Ok(FlaggedMethods {
            dex: *self,
            entry,
            hot,
            next_hot,
            index: 0,
            done: false,
        })
    }
}

/// The hot methods of a dex file. Stream: an entry that does not read ends
/// it.
#[derive(Debug, Clone)]
pub struct HotMethods<'s> {
    /// The data.
    data: &'s [u8],
    /// Offset of the next entry.
    at: usize,
    /// End of the region.
    end: usize,
    /// The last method index.
    last: u32,
    /// Whether the inline caches are in the 010 layout.
    p_format: bool,
    /// Whether the walk has ended.
    done: bool,
}

impl Iterator for HotMethods<'_> {
    type Item = Result<u32>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.end {
            return None;
        }
        let read = (|| {
            let delta = u16_at(self.data, self.at).ok_or(short("art profile method", self.at))?;
            let caches = u16_at(self.data, self.at.saturating_add(2))
                .ok_or(short("art profile method", self.at))?;
            let next =
                skip_inline_caches(self.data, self.at.saturating_add(4), caches, self.p_format)?;
            if next > self.end {
                return Err(Error::OutOfBounds {
                    what: "art profile hot method region",
                    offset: next as u64,
                    limit: self.end as u64,
                });
            }
            self.at = next;
            self.last = self.last.saturating_add(u32::from(delta));
            Ok(self.last)
        })();
        if read.is_err() {
            self.done = true;
        }
        Some(read)
    }
}

impl FusedIterator for HotMethods<'_> {}

/// The methods of a dex file that have a flag ([`DexProfile::flagged_methods`]).
/// Stream: an error of the hot methods ends it.
#[derive(Debug, Clone)]
pub struct FlaggedMethods<'s> {
    /// The dex file.
    dex: DexProfile<'s>,
    /// Its methods entry (015).
    entry: Option<(u16, usize, usize, usize)>,
    /// The hot methods after `next_hot`.
    hot: HotMethods<'s>,
    /// The next hot method.
    next_hot: Option<Result<u32>>,
    /// The next method index.
    index: u32,
    /// Whether the stream has ended.
    done: bool,
}

impl FlaggedMethods<'_> {
    /// Moves past the hot methods equal to `index`; returns whether there
    /// was one, or the hot methods' error.
    fn take_hot(&mut self, index: u32) -> Result<bool> {
        let mut found = false;
        loop {
            match self.next_hot {
                Some(Ok(h)) if h == index => {
                    found = true;
                    self.next_hot = self.hot.next();
                }
                // An error after a match belongs to the next hot method:
                // it is left for the next index.
                Some(Err(_)) if found => return Ok(true),
                Some(Err(_)) => {
                    return Err(self.next_hot.take().and_then(Result::err).unwrap_or(
                        Error::NotFound {
                            what: "art profile hot method",
                        },
                    ));
                }
                _ => return Ok(found),
            }
        }
    }
}

impl Iterator for FlaggedMethods<'_> {
    type Item = Result<(u32, u16)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        while self.index < self.dex.method_count {
            let i = self.index;
            self.index = self.index.saturating_add(1);
            let mut flags = self.dex.bitmap_flags(i, self.entry);
            match self.take_hot(i) {
                Ok(true) => flags |= FLAG_HOT,
                Ok(false) => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
            if flags != 0 {
                return Some(Ok((i, flags)));
            }
        }
        // Hot methods past the method count.
        match self.next_hot {
            Some(Ok(h)) => match self.take_hot(h) {
                Ok(_) => Some(Ok((h, FLAG_HOT))),
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            },
            Some(Err(_)) => {
                self.done = true;
                self.next_hot.take().map(|r| r.map(|h| (h, FLAG_HOT)))
            }
            None => {
                self.done = true;
                None
            }
        }
    }
}

impl FusedIterator for FlaggedMethods<'_> {}

/// The magic of profile metadata (`.profm`), `prm\0`.
pub const METADATA_MAGIC: [u8; 4] = *b"prm\0";

/// Profile metadata (`baseline.profm`, version `002\0`): per dex file its
/// profile key, type count and classes, for devices whose profile format
/// needs them. After the magic and version: a `u16` dex count, the `u32`
/// sizes of the body inflated and compressed, and the zlib body: per dex a
/// `u16` index, a `u16` key length and the key, a `u32` type count, a `u16`
/// class count and the delta-coded `u16` class indices.
///
/// Source: androidx `profileinstaller/ProfileTranscoder.java`
/// (`readMetadataV002`, `readMetadataV002Body`, `MAGIC_PROFM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileMetadata<'s> {
    /// The inflated body.
    body: &'s [u8],
    /// The number of dex files.
    count: u16,
}

/// One dex file's metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexMetadata<'s> {
    /// The index it states.
    pub index: u16,
    /// The profile key.
    pub key: &'s [u8],
    /// The number of type ids.
    pub type_count: u32,
    /// The class indices' bytes.
    classes: (&'s [u8], usize, usize),
}

impl<'s> DexMetadata<'s> {
    /// Returns the class type indices.
    pub fn classes(&self) -> Deltas<'s> {
        let (data, at, end) = self.classes;
        Deltas {
            data,
            at,
            end,
            last: 0,
        }
    }
}

impl<'s> ProfileMetadata<'s> {
    /// Reads metadata `data`, inflating its body into `scratch`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] without `prm\0`; [`Error::Unsupported`] for a
    /// version other than `002\0`; the errors of the sizes and of inflating.
    pub fn parse(data: &'s [u8], scratch: &'s mut Vec<u8>, limits: &Limits) -> Result<Self> {
        if data.get(..4) != Some(&METADATA_MAGIC[..]) {
            return Err(Error::BadMagic {
                what: "art profile metadata",
                offset: 0,
            });
        }
        if data.get(4..8) != Some(&b"002\0"[..]) {
            return Err(Error::Unsupported {
                what: "art profile metadata version",
                value: u64::from(u32_at(data, 4).unwrap_or(0)),
            });
        }
        let count = u16_at(data, 8).ok_or(short("art profile metadata count", 8))?;
        let inflated = u32_at(data, 10).ok_or(short("art profile metadata size", 10))? as usize;
        let compressed = u32_at(data, 14).ok_or(short("art profile metadata size", 14))? as usize;
        let body = data
            .get(18..18_usize.saturating_add(compressed))
            .ok_or(Error::OutOfBounds {
                what: "art profile metadata body",
                offset: compressed as u64,
                limit: data.len().saturating_sub(18) as u64,
            })?;
        scratch.clear();
        let bound = output_bound(body.len(), limits).min(inflated);
        inflate_zlib_onto(body, scratch, bound, "art profile metadata body", 18)?;
        Ok(ProfileMetadata {
            body: scratch,
            count,
        })
    }

    /// Returns the dex files' metadata.
    pub fn dex_files(&self) -> impl Iterator<Item = Result<DexMetadata<'s>>> + use<'s> {
        let body = self.body;
        let mut at = 0_usize;
        let mut left = self.count;
        let mut done = false;
        core::iter::from_fn(move || {
            if done || left == 0 {
                return None;
            }
            left = left.saturating_sub(1);
            let r = (|| {
                let index = u16_at(body, at).ok_or(short("art profile metadata entry", at))?;
                let key_len = usize::from(
                    u16_at(body, at.saturating_add(2))
                        .ok_or(short("art profile metadata entry", at))?,
                );
                let key_at = at.saturating_add(4);
                let key = body
                    .get(key_at..key_at.saturating_add(key_len))
                    .ok_or(short("art profile metadata key", key_at))?;
                let after = key_at.saturating_add(key_len);
                let type_count =
                    u32_at(body, after).ok_or(short("art profile metadata entry", after))?;
                let classes = usize::from(
                    u16_at(body, after.saturating_add(4))
                        .ok_or(short("art profile metadata entry", after))?,
                );
                let start = after.saturating_add(6);
                let end = start.saturating_add(classes.saturating_mul(2));
                if end > body.len() {
                    return Err(short("art profile metadata classes", start));
                }
                at = end;
                Ok(DexMetadata {
                    index,
                    key,
                    type_count,
                    classes: (body, start, end),
                })
            })();
            if r.is_err() {
                done = true;
            }
            Some(r)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::{Compression, write::ZlibEncoder};

    use super::*;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A 010 profile of one dex file with `body` as its data after the
    /// header (key "k", `classes` classes, `hot` hot region bytes, 4
    /// methods).
    fn p(classes: u16, hot: u32, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1_u16.to_le_bytes());
        body.extend_from_slice(&classes.to_le_bytes());
        body.extend_from_slice(&hot.to_le_bytes());
        body.extend_from_slice(&7_u32.to_le_bytes());
        body.extend_from_slice(&4_u32.to_le_bytes());
        body.push(b'k');
        body.extend_from_slice(data);
        let z = zlib(&body);
        let mut d = b"pro\x00010\0".to_vec();
        d.push(1);
        d.extend_from_slice(&(body.len() as u32).to_le_bytes());
        d.extend_from_slice(&(z.len() as u32).to_le_bytes());
        d.extend(z);
        d
    }

    #[test]
    fn p_profile_with_inline_caches() {
        // Hot methods 1 (two inline caches: one megamorphic, one with a
        // map entry of two classes) and 3; class 2; bitmap: method 3
        // startup, method 0 post-startup.
        let mut hot = Vec::new();
        hot.extend_from_slice(&[1, 0, 2, 0]);
        hot.extend_from_slice(&[9, 0, 7]);
        hot.extend_from_slice(&[4, 0, 1, 0, 2, 5, 0, 6, 0]);
        hot.extend_from_slice(&[2, 0, 0, 0]);
        let mut data = hot.clone();
        data.extend_from_slice(&[2, 0]);
        data.push(0b0001_1000);
        let d = p(1, hot.len() as u32, &data);
        let mut scratch = Vec::new();
        let prof = Profile::parse(&d, &mut scratch, &Limits::NONE).unwrap();
        let dex = prof.dex_files().next().unwrap().unwrap();
        assert_eq!((dex.key, dex.checksum, dex.method_count), (&b"k"[..], 7, 4));
        assert_eq!(
            dex.hot_methods()
                .unwrap()
                .map(|m| m.unwrap())
                .collect::<Vec<_>>(),
            [1, 3]
        );
        assert_eq!(dex.classes().unwrap().collect::<Vec<_>>(), [2]);
        assert_eq!(dex.method_flags(3).unwrap(), FLAG_HOT | FLAG_STARTUP);
        assert_eq!(dex.method_flags(0).unwrap(), FLAG_POST_STARTUP);
        assert_eq!(dex.method_flags(2).unwrap(), 0);
        // One pass gives the same, in index order.
        let all: Vec<_> = dex.flagged_methods().unwrap().map(Result::unwrap).collect();
        assert_eq!(
            all,
            [
                (0, FLAG_POST_STARTUP),
                (1, FLAG_HOT),
                (3, FLAG_HOT | FLAG_STARTUP)
            ]
        );
    }

    #[test]
    fn flagged_methods_past_the_count_and_after_an_error() {
        // Hot methods 1 and 9 of 4 methods; no bitmap bits.
        let hot = [1_u8, 0, 0, 0, 8, 0, 0, 0];
        let mut data = hot.to_vec();
        data.push(0);
        let d = p(0, hot.len() as u32, &data);
        let mut scratch = Vec::new();
        let prof = Profile::parse(&d, &mut scratch, &Limits::NONE).unwrap();
        let dex = prof.dex_files().next().unwrap().unwrap();
        let all: Vec<_> = dex.flagged_methods().unwrap().map(Result::unwrap).collect();
        assert_eq!(all, [(1, FLAG_HOT), (9, FLAG_HOT)]);
        assert_eq!(dex.method_flags(9).unwrap(), FLAG_HOT);
        // A hot region that ends inside its second method: one method, then
        // the error, then nothing.
        let hot = [1_u8, 0, 0, 0, 8, 0, 3];
        let mut data = hot.to_vec();
        data.push(0);
        let d = p(0, hot.len() as u32, &data);
        let mut scratch = Vec::new();
        let prof = Profile::parse(&d, &mut scratch, &Limits::NONE).unwrap();
        let dex = prof.dex_files().next().unwrap().unwrap();
        let mut it = dex.flagged_methods().unwrap();
        assert_eq!(it.next().unwrap().unwrap(), (1, FLAG_HOT));
        assert!(it.next().unwrap().is_err());
        assert!(it.next().is_none());
    }

    #[test]
    fn hostile_profiles() {
        let mut scratch = Vec::new();
        assert!(matches!(
            Profile::parse(b"prx\x00010\0", &mut scratch, &Limits::NONE),
            Err(Error::BadMagic { .. })
        ));
        assert!(matches!(
            Profile::parse(b"pro\x00099\0", &mut scratch, &Limits::NONE),
            Err(Error::Unsupported { .. })
        ));
        // A hot region that claims more than the body holds.
        let d = p(0, 100, &[]);
        let mut scratch = Vec::new();
        assert!(
            Profile::parse(&d, &mut scratch, &Limits::NONE)
                .unwrap()
                .dex_files()
                .next()
                .unwrap()
                .is_err()
        );
        // An inflated size past the limit.
        let d = p(1, 0, &[0; 3]);
        let mut scratch = Vec::new();
        assert!(Profile::parse(&d, &mut scratch, &Limits::NONE.with_inflate_bytes(4)).is_err());
        // An S profile whose section lies past the end.
        let mut d = b"pro\x00015\0".to_vec();
        d.extend_from_slice(&1_u32.to_le_bytes());
        for v in [0_u32, 100, 10, 0] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        let mut scratch = Vec::new();
        assert!(Profile::parse(&d, &mut scratch, &Limits::NONE).is_err());
        // An S profile without a dex files section.
        let mut d = b"pro\x00015\0".to_vec();
        d.extend_from_slice(&0_u32.to_le_bytes());
        let mut scratch = Vec::new();
        assert!(matches!(
            Profile::parse(&d, &mut scratch, &Limits::NONE),
            Err(Error::NotFound { .. })
        ));
    }
}
