//! Payloads: switch tables and array data.
//!
//! A payload lies in the method's instructions, reached through the `31t`
//! instruction that names it (`packed-switch`, `sparse-switch`,
//! `fill-array-data`), whose offset is relative to that instruction.
//!
//! | Payload | Layout (code units) |
//! |---|---|
//! | `packed-switch-payload` | ident `0x0100`, `size`, `first_key` (2), `targets` (2 x `size`) |
//! | `sparse-switch-payload` | ident `0x0200`, `size`, `keys` (2 x `size`), `targets` (2 x `size`) |
//! | `fill-array-data-payload` | ident `0x0300`, `element_width`, `size` (2), `data` (`size` x `element_width` bytes, padded) |
//!
//! Source: `art/libdexfile/dex/dex_instruction.h` (`PackedSwitchPayload`,
//! `SparseSwitchPayload`, `ArrayDataPayload`), the bytecode documentation
//! (`dalvik-gingerbread/docs/dalvik-bytecode.html`, "packed-switch-payload
//! Format").

use crate::{
    dex::code::{CodeItem, CodeUnits},
    error::{Error, Result},
};

use super::{Instruction, Opcode, Operands, PayloadKind, decode};

/// A payload reached through its instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// A packed switch.
    PackedSwitch(PackedSwitch<'a>),
    /// A sparse switch.
    SparseSwitch(SparseSwitch<'a>),
    /// Array data.
    FillArrayData(FillArrayData<'a>),
}

/// Reads the `i32` at code units `at` and `at + 1`.
fn int_at(units: &CodeUnits<'_>, at: usize) -> Option<i32> {
    let lo = u32::from(units.get(at)?);
    let hi = u32::from(units.get(at.checked_add(1)?)?);
    Some((lo | (hi << 16)) as i32)
}

/// A `packed-switch-payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedSwitch<'a> {
    /// The payload's units, from its ident.
    units: CodeUnits<'a>,
    /// Offset of the payload in code units.
    offset: u32,
}

impl PackedSwitch<'_> {
    /// Returns the offset of the payload in code units.
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Returns the number of cases.
    pub fn len(&self) -> u16 {
        self.units.get(1).unwrap_or(0)
    }

    /// Returns whether there are no cases.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the first key.
    pub fn first_key(&self) -> i32 {
        int_at(&self.units, 2).unwrap_or(0)
    }

    /// Returns the targets, relative to the switch instruction.
    pub fn targets(&self) -> impl Iterator<Item = i32> + '_ {
        (0..usize::from(self.len()))
            .filter_map(|i| int_at(&self.units, i.saturating_mul(2).saturating_add(4)))
    }

    /// Returns the cases: key and target relative to the switch instruction.
    pub fn cases(&self) -> impl Iterator<Item = (i32, i32)> + '_ {
        let first = self.first_key();
        self.targets()
            .enumerate()
            .map(move |(i, t)| (first.wrapping_add(i as i32), t))
    }
}

/// A `sparse-switch-payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseSwitch<'a> {
    /// The payload's units, from its ident.
    units: CodeUnits<'a>,
    /// Offset of the payload in code units.
    offset: u32,
}

impl SparseSwitch<'_> {
    /// Returns the offset of the payload in code units.
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Returns the number of cases.
    pub fn len(&self) -> u16 {
        self.units.get(1).unwrap_or(0)
    }

    /// Returns whether there are no cases.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the keys, in the stored (ascending, if conforming) order.
    pub fn keys(&self) -> impl Iterator<Item = i32> + '_ {
        (0..usize::from(self.len()))
            .filter_map(|i| int_at(&self.units, i.saturating_mul(2).saturating_add(2)))
    }

    /// Returns the targets, relative to the switch instruction.
    pub fn targets(&self) -> impl Iterator<Item = i32> + '_ {
        let base = usize::from(self.len()).saturating_mul(2).saturating_add(2);
        (0..usize::from(self.len()))
            .filter_map(move |i| int_at(&self.units, i.saturating_mul(2).saturating_add(base)))
    }

    /// Returns the cases: key and target relative to the switch instruction.
    pub fn cases(&self) -> impl Iterator<Item = (i32, i32)> + '_ {
        self.keys().zip(self.targets())
    }
}

/// A `fill-array-data-payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FillArrayData<'a> {
    /// The payload's units, from its ident.
    units: CodeUnits<'a>,
    /// Offset of the payload in code units.
    offset: u32,
}

impl<'a> FillArrayData<'a> {
    /// Returns the offset of the payload in code units.
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Returns the width of one element in bytes.
    pub fn element_width(&self) -> u16 {
        self.units.get(1).unwrap_or(0)
    }

    /// Returns the number of elements.
    pub fn len(&self) -> u32 {
        int_at(&self.units, 2).unwrap_or(0) as u32
    }

    /// Returns whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the element bytes (`len` x `element_width`).
    pub fn data(&self) -> &'a [u8] {
        let n = u64::from(self.element_width()).saturating_mul(u64::from(self.len()));
        let bytes = self.units.from(4).as_bytes();
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        bytes.get(..n).unwrap_or(bytes)
    }

    /// Returns the elements as little-endian integers of the element width
    /// (1, 2, 4 or 8 bytes); other widths yield nothing.
    pub fn elements(&self) -> impl Iterator<Item = u64> + 'a {
        let width = usize::from(self.element_width());
        let data = self.data();
        let usable = matches!(width, 1 | 2 | 4 | 8);
        data.chunks_exact(if usable { width } else { 1 })
            .take_while(move |_| usable)
            .map(|c| {
                c.iter()
                    .rev()
                    .fold(0_u64, |acc, &b| (acc << 8) | u64::from(b))
            })
    }
}

/// Returns the payload named by `insn` in `units`.
///
/// # Errors
///
/// [`Error::Malformed`] if `insn` names no payload, or the payload's ident
/// does not match the instruction; [`Error::OutOfBounds`] if the payload
/// offset lies outside the code; the errors of [`decode`] for the payload.
pub fn payload<'a>(units: CodeUnits<'a>, insn: &Instruction) -> Result<Payload<'a>> {
    let wanted = match insn.opcode {
        Opcode::PackedSwitch => PayloadKind::PackedSwitch,
        Opcode::SparseSwitch => PayloadKind::SparseSwitch,
        Opcode::FillArrayData => PayloadKind::FillArrayData,
        _ => {
            return Err(Error::Malformed {
                what: "dalvik payload (instruction names none)",
                offset: units.offset(),
            });
        }
    };
    let target = insn.payload_offset().unwrap_or(-1);
    let offset = u32::try_from(target)
        .ok()
        .filter(|&t| usize::try_from(t).is_ok_and(|t| t < units.len()))
        .ok_or(Error::OutOfBounds {
            what: "dalvik payload offset",
            offset: target as u64,
            limit: units.len() as u64,
        })?;
    let at = decode(units, offset)?;
    let malformed = Error::Malformed {
        what: "dalvik payload ident",
        offset: units.offset().saturating_add(
            usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .saturating_mul(2),
        ),
    };
    let Operands::Payload { kind } = at.operands else {
        return Err(malformed);
    };
    if kind != wanted {
        return Err(malformed);
    }
    let units = units.from(usize::try_from(offset).unwrap_or(usize::MAX));
    Ok(match kind {
        PayloadKind::PackedSwitch => Payload::PackedSwitch(PackedSwitch { units, offset }),
        PayloadKind::SparseSwitch => Payload::SparseSwitch(SparseSwitch { units, offset }),
        PayloadKind::FillArrayData => Payload::FillArrayData(FillArrayData { units, offset }),
    })
}

impl<'a> CodeItem<'a> {
    /// Returns the payload named by `insn` (see [`payload`]).
    ///
    /// # Errors
    ///
    /// The errors of [`payload`].
    pub fn payload(&self, insn: &Instruction) -> Result<Payload<'a>> {
        payload(self.insns(), insn)
    }
}
