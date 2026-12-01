//! The value the platform chooses for a resource id and a configuration.
//!
//! [`Arsc::resolve`] follows `AssetManager2::FindEntryInternal`: among the
//! type chunks of the resource's type, in file order, every one whose
//! configuration matches the request ([`Config::matches`]) and that has the
//! entry is a candidate; the first candidate is kept and replaced by each
//! later one that is better for the request ([`Config::is_better_than`]).
//! Only the chosen entry is read: if Android cannot read it, the lookup
//! fails, as on the device. [`Arsc::resolve_value`] then follows references
//! as `AssetManager2::ResolveReference` does. The rules and the locale data
//! are those of `android17-release`.
//!
//! Source: `frameworks/base/libs/androidfw/AssetManager2.cpp`
//! (`FindEntryInternal`, `ResolveReference`) and `LoadedArsc.h`
//! (`GetTypeSpecByTypeIndex`).

use core::fmt::{self, Write};

use crate::{
    arsc::{
        Arsc,
        config::Config,
        entry::{Entry, EntryValue},
        package::Package,
        types::TypeChunk,
    },
    error::{Error, Result},
    res::value::{ResId, TYPE_REFERENCE},
};

/// The most references `ResolveReference` follows after the first lookup.
pub const MAX_REFERENCES: u32 = 20;

/// The entry chosen for a resource id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved<'a> {
    /// The resource id looked up.
    pub id: ResId,
    /// The package holding the entry.
    pub package: Package<'a>,
    /// The type chunk holding the entry.
    pub chunk: TypeChunk<'a>,
    /// The entry.
    pub entry: Entry<'a>,
    /// The type spec flags of the entry, if its type spec holds them.
    pub spec_flags: Option<u32>,
}

impl<'a> Resolved<'a> {
    /// Returns the configuration of the chosen value.
    pub fn config(&self) -> Config {
        self.chunk.config().config()
    }

    /// Returns the value of a simple or compact entry.
    pub fn value(&self) -> Option<EntryValue> {
        self.entry.value()
    }
}

/// A writer that records whether anything was written.
struct Tracked<'w, W: Write> {
    /// The writer.
    out: &'w mut W,
    /// Whether a character was written.
    any: bool,
}

impl<W: Write> Write for Tracked<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.any |= !s.is_empty();
        self.out.write_str(s)
    }
}

impl<'a> Arsc<'a> {
    /// Returns the type chunks that hold resource `id`, in file order, each
    /// with the entry's offset in it: the values of every configuration.
    pub fn candidates(
        &self,
        id: ResId,
    ) -> impl Iterator<Item = (Package<'a>, TypeChunk<'a>, u32)> + '_ {
        let (indexed, walked) = if self.indexed {
            (Some(self.indexed_candidates(id)), None)
        } else {
            (None, Some(self.walked_candidates(id)))
        };
        indexed
            .into_iter()
            .flatten()
            .chain(walked.into_iter().flatten())
    }

    /// [`Arsc::candidates`] through the index.
    fn indexed_candidates(
        &self,
        id: ResId,
    ) -> impl Iterator<Item = (Package<'a>, TypeChunk<'a>, u32)> + '_ {
        self.packages
            .iter()
            .enumerate()
            .filter(move |(_, p)| p.id() == u32::from(id.package()))
            .flat_map(move |(place, p)| {
                let type_id = u32::from(id.type_id())
                    .checked_sub(p.type_id_offset())
                    .and_then(|t| u8::try_from(t).ok());
                let place = u32::try_from(place).unwrap_or(u32::MAX);
                type_id
                    .into_iter()
                    .flat_map(move |t| self.indexed_types(place, t))
                    .filter_map(move |e| e.chunk.entry_offset(id.entry()).map(|o| (*p, e.chunk, o)))
            })
    }

    /// [`Arsc::candidates`] by walking the table.
    fn walked_candidates(
        &self,
        id: ResId,
    ) -> impl Iterator<Item = (Package<'a>, TypeChunk<'a>, u32)> + '_ {
        self.walk_packages()
            .filter(move |p| p.id() == u32::from(id.package()))
            .flat_map(move |p| {
                let type_id = u32::from(id.type_id())
                    .checked_sub(p.type_id_offset())
                    .and_then(|t| u8::try_from(t).ok());
                type_id
                    .into_iter()
                    .flat_map(move |t| p.types_of(t))
                    .filter_map(move |chunk| chunk.entry_offset(id.entry()).map(|o| (p, chunk, o)))
            })
    }

    /// Writes the name of resource `id` as `Resources.getResourceName`
    /// gives it: `package:type/entry`, from the first type chunk holding
    /// the entry in any configuration (`GetResourceName`,
    /// `ToFormattedResourceString`). Returns `false` when no chunk holds it.
    ///
    /// # Errors
    ///
    /// The error of the entry, or of a type or key string that does not
    /// read; [`Error::Write`] for those of `out`.
    pub fn write_resource_name(&self, id: ResId, out: &mut impl Write) -> Result<bool> {
        let Some((package, chunk, _)) = self.candidates(id).next() else {
            return Ok(false);
        };
        let Some(entry) = chunk.entry(id.entry()) else {
            return Ok(false);
        };
        let entry = entry?;
        let mut out = Tracked { out, any: false };
        write!(out, "{}", package.name())?;
        let type_name = package
            .type_strings()
            .map(|pool| pool.get(u32::from(chunk.id()).saturating_sub(1)))
            .transpose()?;
        if let Some(t) = type_name {
            if out.any {
                out.write_char(':')?;
            }
            write!(out, "{t}")?;
        }
        let key = package
            .key_strings()
            .map(|pool| pool.get(entry.key()))
            .transpose()?;
        if let Some(k) = key {
            if out.any {
                out.write_char('/')?;
            }
            write!(out, "{k}")?;
        }
        Ok(true)
    }

    /// Returns the entry the platform chooses for resource `id` on a device
    /// configured as `config`, `None` when no configuration matches.
    ///
    /// # Errors
    ///
    /// The errors of reading the chosen entry ([`Entry::parse`]).
    pub fn resolve(&self, id: ResId, config: &Config) -> Result<Option<Resolved<'a>>> {
        if self.indexed {
            return self.resolve_indexed(id, config);
        }
        let mut best: Option<(Package<'a>, TypeChunk<'a>, Config, u32)> = None;
        for (package, chunk, offset) in self.candidates(id) {
            let this = chunk.config().config();
            if !this.matches(config) {
                continue;
            }
            if let Some((_, _, best_config, _)) = &best
                && !this.is_better_than(best_config, Some(config))
            {
                continue;
            }
            best = Some((package, chunk, this, offset));
        }
        let Some((package, chunk, _, _)) = best else {
            return Ok(None);
        };
        let entry = match chunk.entry(id.entry()) {
            Some(entry) => entry?,
            None => return Ok(None),
        };
        let type_id = u32::from(id.type_id()).saturating_sub(package.type_id_offset());
        let spec_flags = u8::try_from(type_id)
            .ok()
            .and_then(|t| package.type_spec(t))
            .and_then(|s| s.flags(u32::from(id.entry())));
        Ok(Some(Resolved {
            id,
            package,
            chunk,
            entry,
            spec_flags,
        }))
    }

    /// [`Arsc::resolve`] through the index: the best candidate is kept by
    /// its place, so only the chosen one is copied out.
    fn resolve_indexed(&self, id: ResId, config: &Config) -> Result<Option<Resolved<'a>>> {
        // (package place, the chunk's entry in the index, its configuration)
        let mut best: Option<(usize, &TypeChunk<'a>, Config)> = None;
        for (place, package) in self.packages.iter().enumerate() {
            if package.id() != u32::from(id.package()) {
                continue;
            }
            let Some(type_id) = u32::from(id.type_id())
                .checked_sub(package.type_id_offset())
                .and_then(|t| u8::try_from(t).ok())
            else {
                continue;
            };
            let place32 = u32::try_from(place).unwrap_or(u32::MAX);
            for e in self.indexed_types(place32, type_id) {
                if e.chunk.entry_offset(id.entry()).is_none() {
                    continue;
                }
                let this = e.chunk.config().config();
                if !this.matches(config) {
                    continue;
                }
                if let Some((_, _, best_config)) = &best
                    && !this.is_better_than(best_config, Some(config))
                {
                    continue;
                }
                best = Some((place, &e.chunk, this));
            }
        }
        let Some((place, chunk, _)) = best else {
            return Ok(None);
        };
        let entry = match chunk.entry(id.entry()) {
            Some(entry) => entry?,
            None => return Ok(None),
        };
        let Some(&package) = self.packages.get(place) else {
            return Ok(None);
        };
        let type_id = u32::from(id.type_id()).saturating_sub(package.type_id_offset());
        let place32 = u32::try_from(place).unwrap_or(u32::MAX);
        let spec_flags = u8::try_from(type_id)
            .ok()
            .and_then(|t| self.indexed_spec(place32, t))
            .and_then(|s| s.flags(u32::from(id.entry())));
        Ok(Some(Resolved {
            id,
            package,
            chunk: *chunk,
            entry,
            spec_flags,
        }))
    }

    /// Returns the entry the platform ends at for resource `id`, following
    /// references as `ResolveReference` does: while the value is a non-zero
    /// reference to another id, at most [`MAX_REFERENCES`] times.
    ///
    /// # Errors
    ///
    /// The errors of [`Arsc::resolve`]; [`Error::LimitExceeded`] when the
    /// chain is longer than [`Limits::reference_depth`](crate::limits::Limits::reference_depth).
    pub fn resolve_value(&self, id: ResId, config: &Config) -> Result<Option<Resolved<'a>>> {
        let mut current = id;
        let mut steps = 0_u32;
        loop {
            let Some(found) = self.resolve(current, config)? else {
                return Ok(None);
            };
            let Some(value) = found.value() else {
                return Ok(Some(found));
            };
            if value.data_type != TYPE_REFERENCE
                || value.data == 0
                || value.data == current.0
                || steps == MAX_REFERENCES
            {
                return Ok(Some(found));
            }
            if steps >= self.limits().reference_depth {
                return Err(Error::LimitExceeded {
                    what: "reference_depth",
                    limit: u64::from(self.limits().reference_depth),
                });
            }
            steps = steps.saturating_add(1);
            current = ResId(value.data);
        }
    }
}
