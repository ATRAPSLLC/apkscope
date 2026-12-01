//! The chunk walk of the runtime's resource table loader.
//!
//! Chunks follow one another by their sizes. The walk checks each chunk's
//! header before yielding it, as `ChunkIterator` does: the first chunk of a
//! level fully, every later chunk first for the room left (too few bytes
//! for a header, or a size past the end) and then fully. On Android 9 to 11
//! every failure ends the load; from Android 12 a later chunk without room
//! only ends the walk.
//!
//! Source: `frameworks/base/libs/androidfw/ChunkIterator.cpp`,
//! `include/androidfw/Chunk.h` at `android-9.0.0_r1` to `android-16.0.0_r1`
//! and `android17-release`.

use core::iter::FusedIterator;

use crate::{blob::Blob, res::chunk::ChunkHeader};

/// What the walk finds wrong with the next chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WalkFault {
    /// Fewer than 8 bytes are left for a chunk header.
    NoRoom,
    /// The chunk's size runs past the end.
    PastEnd,
    /// The header size is below 8.
    HeaderTooSmall,
    /// The header size is above the chunk size.
    HeaderPastSize,
    /// The header size or the chunk size is not a multiple of 4.
    Unaligned,
}

impl WalkFault {
    /// Returns whether the fault is about the room left, the kind Android 12
    /// and later forgive after the first chunk.
    pub fn is_room(self) -> bool {
        matches!(self, WalkFault::NoRoom | WalkFault::PastEnd)
    }
}

/// One step of a [`ChunkWalk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// A chunk whose header passed.
    Chunk(ChunkHeader<'a>),
    /// The walk stops at `offset` for `fault`; `first` when the chunk was
    /// the first of its level.
    Fault {
        /// Offset of the chunk.
        offset: usize,
        /// What is wrong.
        fault: WalkFault,
        /// Whether it was the level's first chunk.
        first: bool,
    },
}

/// The chunks between two offsets. Ends after a [`Step::Fault`].
#[derive(Debug, Clone)]
pub struct ChunkWalk<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// Offset of the next chunk.
    at: usize,
    /// The end of the level.
    end: usize,
    /// Whether no chunk was yielded yet.
    first: bool,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> ChunkWalk<'a> {
    /// Returns the walk over the chunks from `start` to `end` of `data`.
    pub fn new(data: &'a [u8], start: usize, end: usize) -> Self {
        ChunkWalk {
            data: Blob(data),
            at: start,
            end: end.min(data.len()).max(start),
            first: true,
            done: false,
        }
    }

    /// Checks the chunk at the current offset.
    fn check(&self) -> Result<ChunkHeader<'a>, WalkFault> {
        let left = self.end.saturating_sub(self.at);
        if left < ChunkHeader::SIZE {
            return Err(WalkFault::NoRoom);
        }
        let Ok(header) = ChunkHeader::parse(self.data.0, self.at) else {
            return Err(WalkFault::NoRoom);
        };
        let size = header.size() as usize;
        // `VerifyNextChunkNonFatal` first for every chunk after the first.
        if !self.first && size > left {
            return Err(WalkFault::PastEnd);
        }
        let header_size = usize::from(header.header_size());
        if header_size < ChunkHeader::SIZE {
            return Err(WalkFault::HeaderTooSmall);
        }
        if header_size > size {
            return Err(WalkFault::HeaderPastSize);
        }
        if size > left {
            return Err(WalkFault::PastEnd);
        }
        if (size | header_size) & 3 != 0 {
            return Err(WalkFault::Unaligned);
        }
        Ok(header)
    }
}

impl<'a> Iterator for ChunkWalk<'a> {
    type Item = Step<'a>;

    fn next(&mut self) -> Option<Step<'a>> {
        if self.done || self.at >= self.end {
            return None;
        }
        match self.check() {
            Ok(header) => {
                self.first = false;
                self.at = self.at.saturating_add(header.size() as usize);
                Some(Step::Chunk(header))
            }
            Err(fault) => {
                self.done = true;
                Some(Step::Fault {
                    offset: self.at,
                    fault,
                    first: self.first,
                })
            }
        }
    }
}

impl FusedIterator for ChunkWalk<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(t: u16, h: u16, s: u32) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&t.to_le_bytes());
        d.extend_from_slice(&h.to_le_bytes());
        d.extend_from_slice(&s.to_le_bytes());
        d.resize(s.max(8) as usize, 0);
        d
    }

    #[test]
    fn walks_chunks_by_size() {
        let mut d = chunk(1, 8, 16);
        d.extend(chunk(2, 8, 12));
        let steps: Vec<_> = ChunkWalk::new(&d, 0, d.len()).collect();
        assert_eq!(steps.len(), 2);
        assert!(matches!(steps[1], Step::Chunk(c) if c.chunk_type() == 2 && c.offset() == 16));
    }

    #[test]
    fn faults_end_the_walk() {
        // A tail of 4 bytes after a chunk: no room, not the first.
        let mut d = chunk(1, 8, 8);
        d.extend_from_slice(&[0; 4]);
        let steps: Vec<_> = ChunkWalk::new(&d, 0, d.len()).collect();
        assert_eq!(
            steps[1],
            Step::Fault {
                offset: 8,
                fault: WalkFault::NoRoom,
                first: false
            }
        );
        assert!(WalkFault::NoRoom.is_room());
        // A first chunk whose size runs past the end.
        let d = chunk(1, 8, 16);
        let steps: Vec<_> = ChunkWalk::new(&d, 0, 12).collect();
        assert_eq!(
            steps,
            [Step::Fault {
                offset: 0,
                fault: WalkFault::PastEnd,
                first: true
            }]
        );
        // Header checks.
        for (h, s, fault) in [
            (4, 8, WalkFault::HeaderTooSmall),
            (16, 8, WalkFault::HeaderPastSize),
            (8, 10, WalkFault::Unaligned),
        ] {
            let d = chunk(1, h, s);
            let steps: Vec<_> = ChunkWalk::new(&d, 0, d.len()).collect();
            assert!(
                matches!(steps[0], Step::Fault { fault: f, .. } if f == fault),
                "{steps:?}"
            );
            assert!(!fault.is_room());
        }
        assert_eq!(ChunkWalk::new(&d, 4, 4).next(), None);
    }
}
