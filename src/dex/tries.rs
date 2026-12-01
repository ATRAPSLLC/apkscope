//! Try blocks and catch handlers.
//!
//! Sources: `art/libdexfile/dex/dex_file_structs.h` (`TryItem`),
//! `dex_file_exception_helpers.cc` (`CatchHandlerIterator`: a handler is a
//! signed count of typed pairs, negative or zero when a catch-all address
//! follows the pairs), `dex_file_verifier.cc` (`CheckAndGetHandlerOffsets`).

use core::iter::FusedIterator;

use crate::{blob::Blob, error::Result, leb};

use super::ids::TypeIdx;

fixed_view! {
    /// A `try_item`. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `start_addr` (code units) |
    /// | 4 | 2 | `insn_count` (code units) |
    /// | 6 | 2 | `handler_off` (bytes from the start of the handler list) |
    ///
    /// Source: `dex_file_structs.h`, `TryItem`.
    pub struct TryItem, 8, "dex try_item";
}

impl TryItem<'_> {
    /// Returns the first covered code unit.
    pub fn start_addr(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the number of covered code units.
    pub fn insn_count(&self) -> u16 {
        self.field_u16(4)
    }

    /// Returns the offset of the handler in the handler list.
    pub fn handler_off(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the code unit just past the covered range.
    pub fn end_addr(&self) -> u64 {
        u64::from(self.start_addr()).saturating_add(u64::from(self.insn_count()))
    }
}

/// The `encoded_catch_handler_list`: a count and that many handlers. Stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchHandlers<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the list.
    offset: usize,
    /// The declared number of handlers.
    size: u32,
    /// Offset of the first handler.
    first: usize,
}

impl<'a> CatchHandlers<'a> {
    /// Returns the handler list at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the count does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let size = leb::uleb128(data, offset, "dex encoded_catch_handler_list.size")?;
        Ok(CatchHandlers {
            data: Blob(data),
            offset,
            size: size.value,
            first: offset.saturating_add(size.len),
        })
    }

    /// Returns the offset of the list.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the declared number of handlers.
    pub fn len(&self) -> u32 {
        self.size
    }

    /// Returns whether the list declares no handler.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns the handlers in order. Fused after the first error.
    pub fn iter(&self) -> HandlerIter<'a> {
        HandlerIter {
            data: self.data,
            pos: self.first,
            left: self.size,
            failed: false,
        }
    }

    /// Returns the offset just past the list.
    ///
    /// # Errors
    ///
    /// The first error of a handler.
    pub fn end(&self) -> Result<usize> {
        let mut it = self.iter();
        for h in it.by_ref() {
            h?;
        }
        Ok(it.pos)
    }
}

/// The handlers of a [`CatchHandlers`] list.
#[derive(Debug, Clone)]
pub struct HandlerIter<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next handler.
    pos: usize,
    /// Handlers left.
    left: u32,
    /// Whether an error ended the stream.
    failed: bool,
}

impl<'a> Iterator for HandlerIter<'a> {
    type Item = Result<CatchHandler<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        let read = CatchHandler::parse(self.data.0, self.pos).and_then(|h| h.end().map(|e| (h, e)));
        match read {
            Ok((handler, end)) => {
                self.pos = end;
                Some(Ok(handler))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for HandlerIter<'_> {}

/// One typed handler: an exception type and the handler's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchPair {
    /// The exception type caught.
    pub type_idx: TypeIdx,
    /// The handler's address in code units.
    pub addr: u32,
}

/// An `encoded_catch_handler`: typed handlers and an optional catch-all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchHandler<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the handler.
    offset: usize,
    /// The stored signed size.
    size: i32,
    /// Offset of the first pair.
    pairs: usize,
}

impl<'a> CatchHandler<'a> {
    /// Returns the handler at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the size does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let size = leb::sleb128(data, offset, "dex encoded_catch_handler.size")?;
        Ok(CatchHandler {
            data: Blob(data),
            offset,
            size: size.value,
            pairs: offset.saturating_add(size.len),
        })
    }

    /// Returns the offset of the handler.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the stored signed size: the number of typed pairs, negated
    /// when a catch-all follows them.
    pub fn raw_size(&self) -> i32 {
        self.size
    }

    /// Returns the number of typed pairs.
    pub fn pair_count(&self) -> u32 {
        self.size.unsigned_abs()
    }

    /// Returns whether a catch-all address follows the pairs.
    pub fn has_catch_all(&self) -> bool {
        self.size <= 0
    }

    /// Returns the typed pairs. Fused after the first error.
    pub fn pairs(&self) -> Pairs<'a> {
        Pairs {
            data: self.data,
            pos: self.pairs,
            left: self.pair_count(),
            failed: false,
        }
    }

    /// Returns the catch-all address, if the handler has one.
    ///
    /// # Errors
    ///
    /// The first error reading the pairs or the address.
    pub fn catch_all(&self) -> Result<Option<u32>> {
        if !self.has_catch_all() {
            return Ok(None);
        }
        let at = self.pairs_end()?;
        Ok(Some(
            leb::uleb128(self.data.0, at, "dex encoded_catch_handler.catch_all_addr")?.value,
        ))
    }

    /// Returns the offset just past the typed pairs.
    fn pairs_end(&self) -> Result<usize> {
        let mut pairs = self.pairs();
        for p in pairs.by_ref() {
            p?;
        }
        Ok(pairs.pos)
    }

    /// Returns the offset just past the handler.
    ///
    /// # Errors
    ///
    /// The first error reading the handler.
    pub fn end(&self) -> Result<usize> {
        let at = self.pairs_end()?;
        if self.has_catch_all() {
            let addr = leb::uleb128(self.data.0, at, "dex encoded_catch_handler.catch_all_addr")?;
            Ok(at.saturating_add(addr.len))
        } else {
            Ok(at)
        }
    }
}

/// The typed pairs of a [`CatchHandler`].
#[derive(Debug, Clone)]
pub struct Pairs<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next pair.
    pos: usize,
    /// Pairs left.
    left: u32,
    /// Whether an error ended the stream.
    failed: bool,
}

impl Pairs<'_> {
    /// Reads the pair at the current position.
    fn read(&self) -> Result<(CatchPair, usize)> {
        let ty = leb::uleb128(self.data.0, self.pos, "dex encoded_type_addr_pair.type_idx")?;
        let at = self.pos.saturating_add(ty.len);
        let addr = leb::uleb128(self.data.0, at, "dex encoded_type_addr_pair.addr")?;
        Ok((
            CatchPair {
                type_idx: TypeIdx(ty.value),
                addr: addr.value,
            },
            at.saturating_add(addr.len),
        ))
    }
}

impl Iterator for Pairs<'_> {
    type Item = Result<CatchPair>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        match self.read() {
            Ok((pair, next)) => {
                self.pos = next;
                Some(Ok(pair))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Pairs<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_with_pairs_and_catch_all() {
        // size -2: two pairs then catch-all.
        let d = [0x7e, 3, 10, 0x80, 0x01, 20, 30];
        let h = CatchHandler::parse(&d, 0).unwrap();
        assert_eq!(
            (h.raw_size(), h.pair_count(), h.has_catch_all()),
            (-2, 2, true)
        );
        let pairs: Vec<_> = h.pairs().map(|p| p.unwrap()).collect();
        assert_eq!(
            pairs,
            [
                CatchPair {
                    type_idx: TypeIdx(3),
                    addr: 10
                },
                CatchPair {
                    type_idx: TypeIdx(128),
                    addr: 20
                }
            ]
        );
        assert_eq!(h.catch_all().unwrap(), Some(30));
        assert_eq!(h.end().unwrap(), 7);
    }

    #[test]
    fn handler_without_catch_all() {
        let d = [1, 4, 6];
        let h = CatchHandler::parse(&d, 0).unwrap();
        assert!(!h.has_catch_all());
        assert_eq!(h.catch_all().unwrap(), None);
        assert_eq!(h.end().unwrap(), 3);
    }

    #[test]
    fn list_walks_its_handlers() {
        let d = [2, 0x00, 9, 1, 4, 6];
        let l = CatchHandlers::parse(&d, 0).unwrap();
        assert_eq!(l.len(), 2);
        let hs: Vec<_> = l.iter().map(|h| h.unwrap().offset()).collect();
        assert_eq!(hs, [1, 3]);
        assert_eq!(l.end().unwrap(), 6);
        let cut = CatchHandlers::parse(&d[..4], 0).unwrap();
        let mut it = cut.iter();
        assert!(it.next().unwrap().is_ok());
        assert!(it.next().unwrap().is_err());
        assert!(it.next().is_none());
        assert!(cut.end().is_err());
    }

    #[test]
    fn try_item_fields() {
        let t = TryItem::parse(&[1, 0, 0, 0, 2, 0, 3, 0], 0).unwrap();
        assert_eq!(
            (
                t.start_addr(),
                t.insn_count(),
                t.handler_off(),
                t.end_addr()
            ),
            (1, 2, 3, 3)
        );
    }
}
