//! Method bodies: `code_item`.
//!
//! Source: `art/libdexfile/dex/standard_dex_file.h` (`StandardDexFile::CodeItem`),
//! `code_item_accessors-inl.h` and `dex_file.h` (`GetTryItems`: the tries
//! start at the end of the instructions aligned up to four bytes; the
//! handler list follows the tries), `dex_file_verifier.cc`
//! (`CheckIntraCodeItem`).

use crate::{
    blob::Blob,
    error::Result,
    reader::{bytes_at, u16_at, u32_at},
    table::Table,
};

use super::tries::{CatchHandler, CatchHandlers, TryItem};

/// A `code_item`. The fixed header is validated in `parse`; the variable
/// parts (instructions, tries, handlers) are clamped to the data.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 2 | `registers_size` |
/// | 2 | 2 | `ins_size` |
/// | 4 | 2 | `outs_size` |
/// | 6 | 2 | `tries_size` |
/// | 8 | 4 | `debug_info_off` |
/// | 12 | 4 | `insns_size` (code units) |
/// | 16 | 2 x `insns_size` | `insns` |
/// | | 0 or 2 | padding to four bytes, when `tries_size` is not zero |
/// | | 8 x `tries_size` | `tries` |
/// | | | `handlers` (`encoded_catch_handler_list`), when `tries_size` is not zero |
///
/// Source: `standard_dex_file.h`, `StandardDexFile::CodeItem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeItem<'a> {
    /// The data the item lies in.
    data: Blob<&'a [u8]>,
    /// Offset of the item.
    offset: usize,
    /// The 16-byte fixed header.
    head: Blob<&'a [u8]>,
}

/// Size of the fixed header of a `code_item`.
pub const CODE_ITEM_HEADER: usize = 16;

impl<'a> CodeItem<'a> {
    /// Returns the code item at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`](crate::error::Error::Truncated) if the 16-byte
    /// header does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let head = bytes_at(data, offset, CODE_ITEM_HEADER, "dex code_item")?;
        Ok(CodeItem {
            data: Blob(data),
            offset,
            head: Blob(head),
        })
    }

    /// Returns the offset of the item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the number of registers.
    pub fn registers_size(&self) -> u16 {
        u16_at(self.head.0, 0).unwrap_or(0)
    }

    /// Returns the number of argument registers.
    pub fn ins_size(&self) -> u16 {
        u16_at(self.head.0, 2).unwrap_or(0)
    }

    /// Returns the number of outgoing argument registers.
    pub fn outs_size(&self) -> u16 {
        u16_at(self.head.0, 4).unwrap_or(0)
    }

    /// Returns the number of try items.
    pub fn tries_size(&self) -> u16 {
        u16_at(self.head.0, 6).unwrap_or(0)
    }

    /// Returns the offset of the `debug_info_item`, zero for none.
    pub fn debug_info_off(&self) -> u32 {
        u32_at(self.head.0, 8).unwrap_or(0)
    }

    /// Returns the stored number of instruction code units.
    pub fn declared_insns_size(&self) -> u32 {
        u32_at(self.head.0, 12).unwrap_or(0)
    }

    /// Returns the offset of the first instruction: the function entry.
    pub fn insns_offset(&self) -> usize {
        self.offset.saturating_add(CODE_ITEM_HEADER)
    }

    /// Returns the instruction code units, clamped to the data.
    pub fn insns(&self) -> CodeUnits<'a> {
        let start = self.insns_offset();
        let declared = usize::try_from(self.declared_insns_size())
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        let rest = self.data.0.get(start..).unwrap_or(&[]);
        let len = declared.min(rest.len() & !1);
        CodeUnits {
            bytes: Blob(rest.get(..len).unwrap_or(&[])),
            offset: start,
        }
    }

    /// Returns whether the stored instruction count runs past the data.
    pub fn is_clamped(&self) -> bool {
        u64::try_from(self.insns().len()).ok() != Some(u64::from(self.declared_insns_size()))
    }

    /// Returns the offset of the end of the instructions as declared.
    fn declared_insns_end(&self) -> usize {
        let len = usize::try_from(self.declared_insns_size())
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        self.insns_offset().saturating_add(len)
    }

    /// Returns the offset of the try items: the end of the instructions
    /// aligned up to four bytes.
    pub fn tries_offset(&self) -> usize {
        let end = self.declared_insns_end();
        end.saturating_add(3) & !3
    }

    /// Returns the try items, clamped to the data.
    pub fn tries(&self) -> Table<'a, TryItem<'a>> {
        if self.tries_size() == 0 {
            return Table::empty();
        }
        Table::new(
            self.data.0,
            self.tries_offset(),
            u32::from(self.tries_size()),
        )
    }

    /// Returns the offset of the handler list (after the try items).
    pub fn handlers_offset(&self) -> usize {
        self.tries_offset()
            .saturating_add(usize::from(self.tries_size()).saturating_mul(TryItem::SIZE))
    }

    /// Returns the handler list, or `None` without try items.
    ///
    /// # Errors
    ///
    /// The errors of [`CatchHandlers::parse`].
    pub fn handlers(&self) -> Result<Option<CatchHandlers<'a>>> {
        if self.tries_size() == 0 {
            return Ok(None);
        }
        CatchHandlers::parse(self.data.0, self.handlers_offset()).map(Some)
    }

    /// Returns the handler at `handler_off` (a try item's offset into the list).
    ///
    /// # Errors
    ///
    /// The errors of [`CatchHandler::parse`].
    pub fn handler_at(&self, handler_off: u16) -> Result<CatchHandler<'a>> {
        CatchHandler::parse(
            self.data.0,
            self.handlers_offset()
                .saturating_add(usize::from(handler_off)),
        )
    }

    /// Returns the offset just past the item: past the handler list, the
    /// tries, or the instructions.
    ///
    /// # Errors
    ///
    /// The first error reading the handler list.
    pub fn end(&self) -> Result<usize> {
        match self.handlers()? {
            Some(list) => list.end(),
            None => Ok(self.declared_insns_end()),
        }
    }

    /// Returns the size of the item in bytes (see [`CodeItem::end`]).
    ///
    /// # Errors
    ///
    /// The errors of [`CodeItem::end`].
    pub fn byte_len(&self) -> Result<usize> {
        self.end().map(|e| e.saturating_sub(self.offset))
    }
}

/// Instruction code units: a byte range read as little-endian `u16`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeUnits<'a> {
    /// The bytes, an even number.
    bytes: Blob<&'a [u8]>,
    /// Offset of the first unit.
    offset: usize,
}

impl<'a> CodeUnits<'a> {
    /// Returns code units over `bytes` (an odd last byte is ignored).
    pub fn new(bytes: &'a [u8], offset: usize) -> Self {
        let even = bytes.len() & !1;
        CodeUnits {
            bytes: Blob(bytes.get(..even).unwrap_or(&[])),
            offset,
        }
    }

    /// Returns the number of code units.
    pub fn len(&self) -> usize {
        self.bytes.0.len() / 2
    }

    /// Returns whether there is no code unit.
    pub fn is_empty(&self) -> bool {
        self.bytes.0.is_empty()
    }

    /// Returns the code unit at `index`.
    pub fn get(&self, index: usize) -> Option<u16> {
        u16_at(self.bytes.0, index.checked_mul(2)?)
    }

    /// Returns the bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes.0
    }

    /// Returns the offset of the first unit.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the units from `index` on.
    pub fn from(&self, index: usize) -> CodeUnits<'a> {
        let at = index.saturating_mul(2);
        CodeUnits {
            bytes: Blob(self.bytes.0.get(at..).unwrap_or(&[])),
            offset: self.offset.saturating_add(at),
        }
    }

    /// Returns an iterator over the units.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = u16> + 'a {
        let (units, _) = self.bytes.0.as_chunks::<2>();
        units.iter().map(|&u| u16::from_le_bytes(u))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A code item at offset 4: 3 registers, 1 in, 2 outs, one try, debug at
    /// 0x99, three code units, padding, one try, a handler list.
    fn item() -> Vec<u8> {
        let mut d = vec![0xee; 4];
        for v in [3_u16, 1, 2, 1] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(&0x99_u32.to_le_bytes());
        d.extend_from_slice(&3_u32.to_le_bytes());
        for u in [0x0012_u16, 0x0f00, 0x000e] {
            d.extend_from_slice(&u.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0]); // padding
        d.extend_from_slice(&0_u32.to_le_bytes()); // start_addr
        d.extend_from_slice(&2_u16.to_le_bytes()); // insn_count
        d.extend_from_slice(&1_u16.to_le_bytes()); // handler_off
        d.extend_from_slice(&[1, 0x00, 5]); // list: 1 handler, size 0, catch-all at 5
        d
    }

    #[test]
    fn reads_header_insns_tries_and_handlers() {
        let d = item();
        let c = CodeItem::parse(&d, 4).unwrap();
        assert_eq!(
            (
                c.registers_size(),
                c.ins_size(),
                c.outs_size(),
                c.tries_size()
            ),
            (3, 1, 2, 1)
        );
        assert_eq!(c.debug_info_off(), 0x99);
        assert_eq!(c.declared_insns_size(), 3);
        assert_eq!(c.insns_offset(), 20);
        let insns = c.insns();
        assert_eq!(insns.iter().collect::<Vec<_>>(), [0x12, 0x0f00, 0x0e]);
        assert_eq!(insns.get(2), Some(0x0e));
        assert_eq!(insns.get(3), None);
        assert_eq!(insns.from(1).len(), 2);
        assert!(!c.is_clamped());
        assert_eq!(c.tries_offset(), 28);
        let t = c.tries().get(0).unwrap();
        assert_eq!((t.start_addr(), t.insn_count(), t.handler_off()), (0, 2, 1));
        let h = c.handler_at(t.handler_off()).unwrap();
        assert_eq!(h.catch_all().unwrap(), Some(5));
        assert_eq!(c.end().unwrap(), d.len());
        assert_eq!(c.byte_len().unwrap(), d.len() - 4);
    }

    #[test]
    fn clamps_instructions_to_the_data() {
        let mut d = item();
        d[16..20].copy_from_slice(&1000_u32.to_le_bytes());
        let c = CodeItem::parse(&d, 4).unwrap();
        assert!(c.is_clamped());
        assert_eq!(c.insns().len(), (d.len() - 20) / 2);
        assert!(c.tries().is_empty());
        assert!(CodeItem::parse(&d[..19], 4).is_err());
    }

    #[test]
    fn without_tries_the_item_ends_after_the_instructions() {
        let mut d = item();
        d[10..12].copy_from_slice(&0_u16.to_le_bytes());
        let c = CodeItem::parse(&d, 4).unwrap();
        assert!(c.handlers().unwrap().is_none());
        assert_eq!(c.end().unwrap(), 26);
        assert!(CodeUnits::new(&[1, 2, 3], 0).len() == 1);
    }
}
