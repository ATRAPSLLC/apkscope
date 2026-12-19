//! The DEX container of version 041: several DEX files in one.
//!
//! A container is a sequence of DEX files laid end to end; each header
//! carries `header_offset` (where it starts) and `container_size`. Every
//! stored offset of every entry is relative to the container's start, and
//! entries share tables: the first entry of a D8 container names a string
//! table that lies inside the second (measured on the fixture of
//! `tests/samples/container/`). Each entry is therefore a [`Dex`] over the
//! whole container with its header at its own offset.
//!
//! Source: `art/libdexfile/dex/dex_file_loader.cc` (the loop over entries:
//! the next header follows at `header_offset + file_size`, and the last
//! entry is the one whose end is the container's end,
//! `IsDexContainerLastEntry`), `dex_file.cc` (`GetDataRange`).

use core::iter::FusedIterator;

use crate::{
    error::{Error, Result},
    limits::Limits,
    note::Notes,
};

use super::Dex;

/// A DEX file of any version read as a container of one or more entries.
#[derive(Debug, Clone, Copy)]
pub struct DexContainer<'a> {
    /// The container's bytes.
    data: &'a [u8],
    /// The first entry.
    first: Dex<'a>,
    /// The caller's limits, for the entries.
    limits: Limits,
}

impl<'a> DexContainer<'a> {
    /// Reads the container in `data` (a single DEX file of an earlier version
    /// is a container of one).
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::parse`] for the first entry.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Ok(DexContainer {
            data,
            first: Dex::parse_at(data, 0, 0, None, &Limits::NONE, false)?,
            limits: Limits::NONE,
        })
    }

    /// Reads the container and returns the skeleton notes of every entry.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::parse`] for the first entry.
    pub fn parse_with(data: &'a [u8], limits: &Limits) -> Result<(Self, Notes)> {
        let mut notes = Notes::new(limits);
        let first = Dex::parse_at(data, 0, 0, None, limits, false)?;
        let container = DexContainer {
            data,
            first,
            limits: *limits,
        };
        let mut offset = 0_usize;
        let mut entry = 0_usize;
        while let Ok(dex) = Dex::parse_at(data, offset, entry, Some(&mut notes), limits, false) {
            match next_offset(&dex, data.len()) {
                Some(next) => offset = next,
                None => break,
            }
            entry = entry.saturating_add(1);
        }
        Ok((container, notes))
    }

    /// Returns the container's bytes.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the first entry.
    pub fn first(&self) -> Dex<'a> {
        self.first
    }

    /// Returns the entries in order. Fused after the first error.
    pub fn entries(&self) -> Entries<'a> {
        Entries {
            data: self.data,
            offset: Some(0),
            entry: 0,
            limits: self.limits,
        }
    }

    /// Returns the entry at `index`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] past the last entry; the error of an entry before it.
    pub fn get(&self, index: usize) -> Result<Dex<'a>> {
        self.entries().nth(index).unwrap_or(Err(Error::NotFound {
            what: "dex container entry",
        }))
    }
}

/// Returns the offset of the entry after `dex`, or `None` if it is the last:
/// its end is the container's end (or the data's), or its size is zero.
fn next_offset(dex: &Dex<'_>, data_len: usize) -> Option<usize> {
    let header = dex.header();
    let container = usize::try_from(header.container_size()?).ok()?;
    let size = usize::try_from(header.file_size())
        .ok()
        .filter(|&s| s > 0)?;
    let next = header.offset().checked_add(size)?;
    (next < container.min(data_len)).then_some(next)
}

/// The entries of a [`DexContainer`].
#[derive(Debug, Clone)]
pub struct Entries<'a> {
    /// The container's bytes.
    data: &'a [u8],
    /// Offset of the next header, `None` when done.
    offset: Option<usize>,
    /// Which entry the next is, counted from 0.
    entry: usize,
    /// The caller's limits.
    limits: Limits,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Dex<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let offset = self.offset.take()?;
        match Dex::parse_at(self.data, offset, self.entry, None, &self.limits, false) {
            Ok(dex) => {
                self.offset = next_offset(&dex, self.data.len());
                self.entry = self.entry.saturating_add(1);
                Some(Ok(dex))
            }
            Err(e) => Some(Err(e)),
        }
    }
}

impl FusedIterator for Entries<'_> {}
