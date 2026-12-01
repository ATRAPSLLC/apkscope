//! Counted arrays of fixed-size views.
//!
//! A [`Table`] is the shape of every counted array of constant-size records:
//! the DEX id tables, the map list, try items, type lists, resource entries
//! offsets. It is built from a declared count and the bytes after the offset,
//! clamps the count to what fits, and keeps the declared count so the
//! disagreement can be reported. Reading an item is infallible once the table
//! is built: the range of every item was checked at construction.

use core::{fmt, iter::FusedIterator, marker::PhantomData};

use crate::sealed::ViewAt;

/// A view of a structure of constant size.
///
/// Implemented by the fixed views of this crate; it lets them be read from a
/// [`Table`]. Sealed: it cannot be implemented outside the crate.
pub trait FixedView<'a>: ViewAt<'a> + Copy {
    /// The size of the structure in bytes.
    const SIZE: usize;
}

/// A counted array of fixed views.
///
/// `len` is the declared count clamped to the items that fit between the
/// offset and the end of the data; [`Table::declared_len`] keeps the count the
/// file states.
pub struct Table<'a, T> {
    /// The data the offsets of the table are relative to.
    data: &'a [u8],
    /// Offset of the first item in `data`.
    offset: usize,
    /// The number of items that fit.
    len: usize,
    /// The count the file states.
    declared: u32,
    /// The item type.
    marker: PhantomData<T>,
}

impl<'a, T: FixedView<'a>> Table<'a, T> {
    /// Returns the table of `declared` items of `T` at `offset` of `data`,
    /// clamped to the items that fit; [`Table::declared_len`] keeps
    /// `declared`.
    pub fn new(data: &'a [u8], offset: usize, declared: u32) -> Self {
        let room = data.len().saturating_sub(offset);
        let fits = room.checked_div(T::SIZE).unwrap_or(0);
        let wanted = usize::try_from(declared).unwrap_or(usize::MAX);
        Table {
            data,
            offset,
            len: wanted.min(fits),
            declared,
            marker: PhantomData,
        }
    }

    /// Returns an empty table.
    pub fn empty() -> Self {
        Table {
            data: &[],
            offset: 0,
            len: 0,
            declared: 0,
            marker: PhantomData,
        }
    }

    /// Returns the number of items that can be read.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether no item can be read.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the count the file declares.
    pub fn declared_len(&self) -> u32 {
        self.declared
    }

    /// Returns whether the declared count was clamped to what fits.
    pub fn is_clamped(&self) -> bool {
        usize::try_from(self.declared) != Ok(self.len)
    }

    /// Returns the offset of the first item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the size in bytes of the items that can be read.
    pub fn byte_len(&self) -> usize {
        self.len.saturating_mul(T::SIZE)
    }

    /// Returns the item at `index`, or `None` if it is not below [`Table::len`].
    pub fn get(&self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        // In range: index < len, and len items of SIZE fit after offset.
        let at = index
            .checked_mul(T::SIZE)
            .and_then(|o| o.checked_add(self.offset))?;
        Some(<T as ViewAt<'a>>::view_at(self.data, at))
    }

    /// Returns an iterator over the items.
    pub fn iter(&self) -> TableIter<'a, T> {
        TableIter {
            table: *self,
            front: 0,
            back: self.len,
        }
    }
}

impl<T> Clone for Table<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Table<'_, T> {}

impl<T> fmt::Debug for Table<'_, T> {
    /// Prints the offset and counts, not the items.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Table")
            .field("offset", &self.offset)
            .field("len", &self.len)
            .field("declared", &self.declared)
            .finish()
    }
}

impl<'a, T: FixedView<'a>> IntoIterator for Table<'a, T> {
    type Item = T;
    type IntoIter = TableIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An iterator over the items of a [`Table`].
#[derive(Debug)]
pub struct TableIter<'a, T> {
    /// The table.
    table: Table<'a, T>,
    /// Index of the next item from the front.
    front: usize,
    /// One past the index of the next item from the back.
    back: usize,
}

impl<T> Clone for TableIter<'_, T> {
    fn clone(&self) -> Self {
        TableIter {
            table: self.table,
            front: self.front,
            back: self.back,
        }
    }
}

impl<'a, T: FixedView<'a>> Iterator for TableIter<'a, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if self.front >= self.back {
            return None;
        }
        let item = self.table.get(self.front);
        self.front = self.front.saturating_add(1);
        item
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.back.saturating_sub(self.front);
        (n, Some(n))
    }
}

impl<'a, T: FixedView<'a>> DoubleEndedIterator for TableIter<'a, T> {
    fn next_back(&mut self) -> Option<T> {
        if self.front >= self.back {
            return None;
        }
        self.back = self.back.saturating_sub(1);
        self.table.get(self.back)
    }
}

impl<'a, T: FixedView<'a>> ExactSizeIterator for TableIter<'a, T> {}

impl<'a, T: FixedView<'a>> FusedIterator for TableIter<'a, T> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::u16_at;

    /// A two-byte test record.
    #[derive(Debug, Clone, Copy, PartialEq)]
    struct Pair<'a> {
        data: &'a [u8],
        offset: usize,
    }

    impl<'a> ViewAt<'a> for Pair<'a> {
        fn view_at(data: &'a [u8], offset: usize) -> Self {
            Pair { data, offset }
        }

        // The record's own bytes, read from their start.
        fn from_parts(bytes: &'a [u8], _: usize) -> Self {
            Pair {
                data: bytes,
                offset: 0,
            }
        }
    }

    impl<'a> FixedView<'a> for Pair<'a> {
        const SIZE: usize = 2;
    }

    impl Pair<'_> {
        fn value(&self) -> u16 {
            u16_at(self.data, self.offset).unwrap_or(0)
        }
    }

    #[test]
    fn table_reads_items_in_order() {
        let d = [0xaa, 1, 0, 2, 0, 3, 0];
        let t: Table<'_, Pair<'_>> = Table::new(&d, 1, 3);
        assert_eq!(t.len(), 3);
        assert!(!t.is_clamped());
        assert_eq!(t.byte_len(), 6);
        assert_eq!(t.offset(), 1);
        let v: Vec<u16> = t.iter().map(|p| p.value()).collect();
        assert_eq!(v, [1, 2, 3]);
        let r: Vec<u16> = t.iter().rev().map(|p| p.value()).collect();
        assert_eq!(r, [3, 2, 1]);
        assert_eq!(t.get(3), None);
        assert_eq!(t.iter().len(), 3);
    }

    #[test]
    fn declared_count_is_clamped_to_what_fits() {
        let d = [1, 0, 2, 0, 3];
        let t: Table<'_, Pair<'_>> = Table::new(&d, 0, 1000);
        assert_eq!(t.len(), 2);
        assert_eq!(t.declared_len(), 1000);
        assert!(t.is_clamped());
        let t: Table<'_, Pair<'_>> = Table::new(&d, 10, 2);
        assert!(t.is_empty());
        let t: Table<'_, Pair<'_>> = Table::new(&d, usize::MAX, u32::MAX);
        assert!(t.is_empty());
        let t: Table<'_, Pair<'_>> = Table::empty();
        assert_eq!(t.iter().next(), None);
        assert_eq!(format!("{t:?}"), "Table { offset: 0, len: 0, declared: 0 }");
    }

    #[test]
    fn iterator_meets_in_the_middle() {
        let d = [1, 0, 2, 0, 3, 0];
        let t: Table<'_, Pair<'_>> = Table::new(&d, 0, 3);
        let mut it = t.into_iter();
        assert_eq!(it.next().map(|p| p.value()), Some(1));
        assert_eq!(it.next_back().map(|p| p.value()), Some(3));
        assert_eq!(it.len(), 1);
        assert_eq!(it.clone().count(), 1);
        assert_eq!(it.next().map(|p| p.value()), Some(2));
        assert_eq!(it.next(), None);
        assert_eq!(it.next_back(), None);
    }
}
