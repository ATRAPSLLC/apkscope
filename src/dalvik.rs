//! Dalvik bytecode: one instruction at a time.
//!
//! [`decode`] reads the instruction at one code-unit offset of a method's
//! instructions and returns an [`Instruction`]: a `Copy` value with its
//! opcode, size and operands, no borrow and no allocation.
//! Payloads (switch tables, array data) are separate views reached through
//! the instruction that references them ([`payload`]).
//!
//! Every byte value decodes: the opcodes ART leaves unassigned decode as
//! [`Opcode::Unused`] of one code unit, so a walk can continue and the
//! caller decides what an unused opcode means. A `nop` whose
//! high byte is a payload ident (`0x01`, `0x02`, `0x03`) decodes as the
//! payload pseudo-instruction with the payload's size, as ART's
//! `Instruction::SizeInCodeUnits` sizes it.
//!
//! Sources: `art/libdexfile/dex/dex_instruction.h`, `dex_instruction-inl.h`
//! (the operand layout of each format: `VRegA`, `VRegB`, `VRegC`,
//! `GetVarArgs`), `dex_instruction.cc` (`SizeInCodeUnitsComplexOpcode`),
//! `dex_instruction_list.h` (the table, see [`opcode`]).

pub mod encode;
pub mod flow;
pub mod format;
pub mod opcode;
pub mod payload;
pub mod text;

use core::iter::FusedIterator;

use crate::{
    dex::{
        code::{CodeItem, CodeUnits},
        ids::{CallSiteIdx, FieldIdx, MethodHandleIdx, MethodIdx, ProtoIdx, StringIdx, TypeIdx},
    },
    error::{Error, Result},
};

pub use self::{
    format::{Format, IndexKind},
    opcode::Opcode,
};

/// The ident of a packed-switch payload (`kPackedSwitchSignature`).
pub const PACKED_SWITCH_IDENT: u16 = 0x0100;
/// The ident of a sparse-switch payload (`kSparseSwitchSignature`).
pub const SPARSE_SWITCH_IDENT: u16 = 0x0200;
/// The ident of a fill-array-data payload (`kArrayDataSignature`).
pub const ARRAY_DATA_IDENT: u16 = 0x0300;

/// The kind of a payload pseudo-instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadKind {
    /// `packed-switch-payload`.
    PackedSwitch,
    /// `sparse-switch-payload`.
    SparseSwitch,
    /// `fill-array-data-payload`.
    FillArrayData,
}

impl PayloadKind {
    /// Returns the kind of a payload ident, if it is one.
    pub fn from_ident(unit: u16) -> Option<Self> {
        match unit {
            PACKED_SWITCH_IDENT => Some(PayloadKind::PackedSwitch),
            SPARSE_SWITCH_IDENT => Some(PayloadKind::SparseSwitch),
            ARRAY_DATA_IDENT => Some(PayloadKind::FillArrayData),
            _ => None,
        }
    }

    /// Returns the ident.
    pub fn ident(self) -> u16 {
        match self {
            PayloadKind::PackedSwitch => PACKED_SWITCH_IDENT,
            PayloadKind::SparseSwitch => SPARSE_SWITCH_IDENT,
            PayloadKind::FillArrayData => ARRAY_DATA_IDENT,
        }
    }
}

/// The operands of an instruction, one variant per family of formats.
///
/// Every field ART ignores is kept as stored (the high byte of a `10x`, the
/// zero byte of `20t` and `30t`, the register nibbles past the count of a
/// `35c`), so [`Instruction::encode`] reproduces the code units exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operands {
    /// `10x`: the high byte of the unit, zero in a conforming file.
    None {
        /// The high byte.
        high: u8,
    },
    /// `11x`: one register.
    A {
        /// `vAA`.
        a: u16,
    },
    /// `12x`, `22x`: two registers.
    AB {
        /// `vA` or `vAA`.
        a: u16,
        /// `vB` or `vBBBB`.
        b: u16,
    },
    /// `32x`: two 16-bit registers.
    AB16 {
        /// `vAAAA`.
        a: u16,
        /// `vBBBB`.
        b: u16,
        /// The high byte of the first unit, zero in a conforming file.
        high: u8,
    },
    /// `23x`: three registers.
    ABC {
        /// `vAA`.
        a: u16,
        /// `vBB`.
        b: u16,
        /// `vCC`.
        c: u16,
    },
    /// `11n`, `21s`, `21h`, `31i`, `51l`: a register and a literal, sign- or
    /// high-extended to its value (`const/high16` holds `B << 16`).
    Literal {
        /// `vA` or `vAA`.
        a: u16,
        /// The literal's value.
        value: i64,
    },
    /// `22b`, `22s`: two registers and a signed literal.
    ABLiteral {
        /// `vA` or `vAA`.
        a: u16,
        /// `vB` or `vBB`.
        b: u16,
        /// The literal.
        value: i32,
    },
    /// `21c`, `31c`: a register and an index.
    Index {
        /// `vAA`.
        a: u16,
        /// The index.
        index: u32,
    },
    /// `22c`: two registers and an index.
    ABIndex {
        /// `vA`.
        a: u16,
        /// `vB`.
        b: u16,
        /// The index.
        index: u32,
    },
    /// `10t`, `20t`, `30t`: a branch offset in code units.
    Goto {
        /// The signed offset from this instruction.
        offset: i32,
        /// The second byte of the first unit for `20t` and `30t` (zero in a
        /// conforming file; it is the offset itself for `10t`).
        high: u8,
    },
    /// `21t`, `31t`: a register and an offset (a branch target, or for
    /// `31t` a payload).
    ABranch {
        /// `vAA`.
        a: u16,
        /// The signed offset from this instruction.
        offset: i32,
    },
    /// `22t`: two registers and a branch offset.
    ABBranch {
        /// `vA`.
        a: u16,
        /// `vB`.
        b: u16,
        /// The signed offset from this instruction.
        offset: i32,
    },
    /// `35c`, `45cc`: up to five argument registers.
    Invoke {
        /// The stored count (the `A` nibble); five at most in a conforming file.
        count: u8,
        /// `vC`, `vD`, `vE`, `vF`, `vG`, all five as stored.
        regs: [u8; 5],
        /// The index (`BBBB`).
        index: u16,
        /// The prototype (`HHHH`, `45cc` only; zero otherwise).
        proto: u16,
    },
    /// `3rc`, `4rcc`: a range of argument registers.
    Range {
        /// The count (`AA`).
        count: u8,
        /// The first register (`CCCC`).
        first: u16,
        /// The index (`BBBB`).
        index: u16,
        /// The prototype (`HHHH`, `4rcc` only; zero otherwise).
        proto: u16,
    },
    /// A payload pseudo-instruction.
    Payload {
        /// The payload's kind.
        kind: PayloadKind,
    },
}

/// A typed index of an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Index {
    /// A string.
    String(StringIdx),
    /// A type.
    Type(TypeIdx),
    /// A field.
    Field(FieldIdx),
    /// A method.
    Method(MethodIdx),
    /// A prototype.
    Proto(ProtoIdx),
    /// A call site.
    CallSite(CallSiteIdx),
    /// A method handle.
    MethodHandle(MethodHandleIdx),
}

/// One decoded instruction: a value, no borrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instruction {
    /// Offset of the instruction in code units from the start of the method's
    /// instructions.
    pub offset: u32,
    /// The opcode.
    pub opcode: Opcode,
    /// The size in code units (the format's, or the payload's).
    pub size: u32,
    /// The operands.
    pub operands: Operands,
}

impl Instruction {
    /// Returns the offset of the next instruction in a linear sweep.
    pub fn next_offset(&self) -> u32 {
        self.offset.saturating_add(self.size)
    }

    /// Returns whether the instruction is a payload pseudo-instruction.
    pub fn is_payload(&self) -> bool {
        matches!(self.operands, Operands::Payload { .. })
    }

    /// Returns the literal of a constant or literal-arithmetic instruction.
    pub fn literal(&self) -> Option<i64> {
        match self.operands {
            Operands::Literal { value, .. } => Some(value),
            Operands::ABLiteral { value, .. } => Some(i64::from(value)),
            _ => None,
        }
    }

    /// Returns the raw index of the instruction, if its format has one.
    pub fn raw_index(&self) -> Option<u32> {
        match self.operands {
            Operands::Index { index, .. } | Operands::ABIndex { index, .. } => Some(index),
            Operands::Invoke { index, .. } | Operands::Range { index, .. } => {
                Some(u32::from(index))
            }
            _ => None,
        }
    }

    /// Returns the typed index (the method, for `invoke-polymorphic`).
    pub fn index(&self) -> Option<Index> {
        let raw = self.raw_index()?;
        Some(match self.opcode.index_kind() {
            IndexKind::String => Index::String(StringIdx(raw)),
            IndexKind::Type => Index::Type(TypeIdx(raw)),
            IndexKind::Field => Index::Field(FieldIdx(raw)),
            IndexKind::Method | IndexKind::MethodAndProto => Index::Method(MethodIdx(raw)),
            IndexKind::Proto => Index::Proto(ProtoIdx(raw)),
            IndexKind::CallSite => Index::CallSite(CallSiteIdx(raw)),
            IndexKind::MethodHandle => Index::MethodHandle(MethodHandleIdx(raw)),
            IndexKind::None | IndexKind::Unknown => return None,
        })
    }

    /// Returns the prototype of `invoke-polymorphic`.
    pub fn second_index(&self) -> Option<ProtoIdx> {
        if self.opcode.index_kind() != IndexKind::MethodAndProto {
            return None;
        }
        match self.operands {
            Operands::Invoke { proto, .. } | Operands::Range { proto, .. } => {
                Some(ProtoIdx(u32::from(proto)))
            }
            _ => None,
        }
    }

    /// Returns the signed offset of a branch, or of the payload of a `31t`.
    pub fn relative_offset(&self) -> Option<i32> {
        match self.operands {
            Operands::Goto { offset, .. }
            | Operands::ABranch { offset, .. }
            | Operands::ABBranch { offset, .. } => Some(offset),
            _ => None,
        }
    }

    /// Returns the absolute branch target in code units (it may lie outside
    /// the method), for `goto`, `if-*`; `None` for anything else.
    pub fn branch_target(&self) -> Option<i64> {
        if self.opcode.format() == Format::F31t {
            return None;
        }
        self.relative_offset()
            .map(|o| i64::from(self.offset).saturating_add(i64::from(o)))
    }

    /// Returns the absolute offset of the payload of `packed-switch`,
    /// `sparse-switch` or `fill-array-data`.
    pub fn payload_offset(&self) -> Option<i64> {
        if self.opcode.format() != Format::F31t {
            return None;
        }
        self.relative_offset()
            .map(|o| i64::from(self.offset).saturating_add(i64::from(o)))
    }

    /// Returns the registers the instruction names, in operand order. For a
    /// `35c` or `45cc` with a stored count above five, the five stored
    /// registers.
    pub fn registers(&self) -> Registers {
        let mut r = Registers {
            regs: [0; 5],
            len: 0,
            range: None,
        };
        let mut put = |v: u16| {
            if let Some(slot) = r.regs.get_mut(usize::from(r.len)) {
                *slot = v;
                r.len = r.len.saturating_add(1);
            }
        };
        match self.operands {
            Operands::A { a } | Operands::Literal { a, .. } | Operands::Index { a, .. } => put(a),
            Operands::ABranch { a, .. } => put(a),
            Operands::AB { a, b }
            | Operands::AB16 { a, b, .. }
            | Operands::ABLiteral { a, b, .. }
            | Operands::ABIndex { a, b, .. }
            | Operands::ABBranch { a, b, .. } => {
                put(a);
                put(b);
            }
            Operands::ABC { a, b, c } => {
                put(a);
                put(b);
                put(c);
            }
            Operands::Invoke { count, regs, .. } => {
                for &reg in regs.iter().take(usize::from(count)) {
                    put(u16::from(reg));
                }
            }
            Operands::Range { count, first, .. } => r.range = Some((first, count)),
            Operands::None { .. } | Operands::Goto { .. } | Operands::Payload { .. } => {}
        }
        r
    }
}

/// The registers of an instruction: up to five listed, or a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registers {
    /// The listed registers.
    regs: [u16; 5],
    /// How many are listed.
    len: u8,
    /// A range: first register and count.
    range: Option<(u16, u8)>,
}

impl Registers {
    /// Returns the number of registers.
    pub fn len(&self) -> usize {
        match self.range {
            Some((_, n)) => usize::from(n),
            None => usize::from(self.len),
        }
    }

    /// Returns whether there is none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the range (first register, count), for the range formats.
    pub fn range(&self) -> Option<(u16, u8)> {
        self.range
    }

    /// Returns the registers in order (a range as its members, which may run
    /// past 65,535 in a malformed file: those are cut off).
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        let listed = self.regs.iter().take(usize::from(self.len)).copied();
        let ranged = self
            .range
            .into_iter()
            .flat_map(|(first, n)| (0..u16::from(n)).map_while(move |i| first.checked_add(i)));
        listed.chain(ranged)
    }
}

/// Returns code unit `at`, or the truncation error of the instruction at
/// `start` that needs `needed` units.
fn unit(units: &CodeUnits<'_>, start: u32, at: u32, needed: u32) -> Result<u16> {
    usize::try_from(at)
        .ok()
        .and_then(|i| units.get(i))
        .ok_or_else(|| truncated(units, start, needed))
}

/// Returns the error of an instruction at `start` that needs `needed` units.
fn truncated(units: &CodeUnits<'_>, start: u32, needed: u32) -> Error {
    let start_us = usize::try_from(start).unwrap_or(usize::MAX);
    Error::Truncated {
        what: "dalvik instruction",
        offset: units.offset().saturating_add(start_us.saturating_mul(2)),
        needed: usize::try_from(needed)
            .unwrap_or(usize::MAX)
            .saturating_mul(2),
        available: units.len().saturating_sub(start_us).saturating_mul(2),
    }
}

/// Returns the size in code units of the payload at `offset` whose ident is
/// `kind`, as ART's `SizeInCodeUnitsComplexOpcode` computes it (in 64 bits).
fn payload_size(units: &CodeUnits<'_>, offset: u32, kind: PayloadKind) -> Result<u64> {
    let at = |k: u32| unit(units, offset, offset.saturating_add(k), k.saturating_add(1));
    Ok(match kind {
        PayloadKind::PackedSwitch => 4_u64.saturating_add(u64::from(at(1)?).saturating_mul(2)),
        PayloadKind::SparseSwitch => 2_u64.saturating_add(u64::from(at(1)?).saturating_mul(4)),
        PayloadKind::FillArrayData => {
            let width = u64::from(at(1)?);
            let len = u64::from(at(2)?) | (u64::from(at(3)?) << 16);
            4_u64.saturating_add(width.saturating_mul(len).saturating_add(1) / 2)
        }
    })
}

/// Decodes the instruction at code unit `offset` of `units`.
///
/// # Errors
///
/// [`Error::Truncated`] if the instruction (or payload) runs past the end of
/// `units`.
pub fn decode(units: CodeUnits<'_>, offset: u32) -> Result<Instruction> {
    let u0 = unit(&units, offset, offset, 1)?;
    let opcode = Opcode::from_byte(u0.to_le_bytes()[0]);
    let hi = u0.to_le_bytes()[1];
    let nib_a = u16::from(hi & 0x0f);
    let nib_b = u16::from(hi >> 4);

    if opcode == Opcode::Nop
        && let Some(kind) = PayloadKind::from_ident(u0)
    {
        let size = payload_size(&units, offset, kind)?;
        let available = units
            .len()
            .saturating_sub(usize::try_from(offset).unwrap_or(usize::MAX));
        if usize::try_from(size).map_or(true, |s| s > available) {
            return Err(truncated(
                &units,
                offset,
                u32::try_from(size).unwrap_or(u32::MAX),
            ));
        }
        return Ok(Instruction {
            offset,
            opcode,
            size: u32::try_from(size).unwrap_or(u32::MAX),
            operands: Operands::Payload { kind },
        });
    }

    let format = opcode.format();
    let size = format.units();
    // Check the whole instruction first, so a truncation reports its size.
    unit(
        &units,
        offset,
        offset.saturating_add(size.saturating_sub(1)),
        size,
    )?;
    let u = |k: u32| unit(&units, offset, offset.saturating_add(k), size);
    let u32_at = |k: u32| -> Result<u32> {
        Ok(u32::from(u(k)?) | (u32::from(u(k.saturating_add(1))?) << 16))
    };
    let aa = u16::from(hi);
    let operands = match format {
        Format::F10x => Operands::None { high: hi },
        Format::F12x => Operands::AB { a: nib_a, b: nib_b },
        Format::F11n => Operands::Literal {
            a: nib_a,
            value: i64::from(((hi as i8) >> 4) as i32),
        },
        Format::F11x => Operands::A { a: aa },
        Format::F10t => Operands::Goto {
            offset: i32::from(hi as i8),
            high: hi,
        },
        Format::F20t => Operands::Goto {
            offset: i32::from(u(1)? as i16),
            high: hi,
        },
        Format::F22x => Operands::AB { a: aa, b: u(1)? },
        Format::F21t => Operands::ABranch {
            a: aa,
            offset: i32::from(u(1)? as i16),
        },
        Format::F21s => Operands::Literal {
            a: aa,
            value: i64::from(u(1)? as i16),
        },
        Format::F21h => {
            let b = i64::from(u(1)? as i16);
            let value = if opcode == Opcode::ConstHigh16 {
                i64::from((b << 16) as i32)
            } else {
                b.wrapping_shl(48)
            };
            Operands::Literal { a: aa, value }
        }
        Format::F21c => Operands::Index {
            a: aa,
            index: u32::from(u(1)?),
        },
        Format::F23x => {
            let [b, c] = u(1)?.to_le_bytes();
            Operands::ABC {
                a: aa,
                b: u16::from(b),
                c: u16::from(c),
            }
        }
        Format::F22b => {
            let [b, c] = u(1)?.to_le_bytes();
            Operands::ABLiteral {
                a: aa,
                b: u16::from(b),
                value: i32::from(c as i8),
            }
        }
        Format::F22t => Operands::ABBranch {
            a: nib_a,
            b: nib_b,
            offset: i32::from(u(1)? as i16),
        },
        Format::F22s => Operands::ABLiteral {
            a: nib_a,
            b: nib_b,
            value: i32::from(u(1)? as i16),
        },
        Format::F22c => Operands::ABIndex {
            a: nib_a,
            b: nib_b,
            index: u32::from(u(1)?),
        },
        Format::F32x => Operands::AB16 {
            a: u(1)?,
            b: u(2)?,
            high: hi,
        },
        Format::F30t => Operands::Goto {
            offset: u32_at(1)? as i32,
            high: hi,
        },
        Format::F31t => Operands::ABranch {
            a: aa,
            offset: u32_at(1)? as i32,
        },
        Format::F31i => Operands::Literal {
            a: aa,
            value: i64::from(u32_at(1)? as i32),
        },
        Format::F31c => Operands::Index {
            a: aa,
            index: u32_at(1)?,
        },
        Format::F35c | Format::F45cc => {
            let [d1, d2] = u(2)?.to_le_bytes();
            let proto = if format == Format::F45cc { u(3)? } else { 0 };
            Operands::Invoke {
                count: hi >> 4,
                regs: [d1 & 0x0f, d1 >> 4, d2 & 0x0f, d2 >> 4, hi & 0x0f],
                index: u(1)?,
                proto,
            }
        }
        Format::F3rc | Format::F4rcc => {
            let proto = if format == Format::F4rcc { u(3)? } else { 0 };
            Operands::Range {
                count: hi,
                first: u(2)?,
                index: u(1)?,
                proto,
            }
        }
        Format::F51l => {
            let lo = u64::from(u32_at(1)?);
            let high = u64::from(u32_at(3)?);
            Operands::Literal {
                a: aa,
                value: (lo | (high << 32)) as i64,
            }
        }
    };
    Ok(Instruction {
        offset,
        opcode,
        size,
        operands,
    })
}

/// A linear sweep over a method's instructions, payloads included and
/// skipped by their size. Fit for listings and tests; an analysis follows
/// control flow instead ([`flow`]). Fused after the first error.
#[derive(Debug, Clone)]
pub struct Instructions<'a> {
    /// The code units.
    units: CodeUnits<'a>,
    /// Offset of the next instruction.
    next: u32,
    /// Whether an error ended the sweep.
    failed: bool,
}

impl<'a> Instructions<'a> {
    /// Returns a sweep over `units` from the start.
    pub fn new(units: CodeUnits<'a>) -> Self {
        Instructions {
            units,
            next: 0,
            failed: false,
        }
    }
}

impl Iterator for Instructions<'_> {
    type Item = Result<Instruction>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || usize::try_from(self.next).map_or(true, |n| n >= self.units.len()) {
            return None;
        }
        match decode(self.units, self.next) {
            Ok(insn) => {
                self.next = insn.next_offset();
                Some(Ok(insn))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Instructions<'_> {}

impl<'a> CodeItem<'a> {
    /// Returns a linear sweep over the instructions (see [`Instructions`]).
    pub fn instructions(&self) -> Instructions<'a> {
        Instructions::new(self.insns())
    }

    /// Decodes the instruction at code unit `pc`.
    ///
    /// # Errors
    ///
    /// The errors of [`decode`].
    pub fn decode_at(&self, pc: u32) -> Result<Instruction> {
        decode(self.insns(), pc)
    }
}

#[cfg(test)]
mod tests;
