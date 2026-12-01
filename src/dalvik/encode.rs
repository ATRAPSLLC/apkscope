//! Re-encoding an instruction into code units.
//!
//! The one encoder of the crate, and its only purpose is the round-trip check
//! of the decoder: decode every instruction of a corpus, encode
//! it, compare the code units. [`Operands`] keeps every field ART ignores, so
//! the units come back exactly.

use super::{Format, Instruction, Opcode, Operands};

/// Packs a low and a high byte into a code unit.
fn unit(low: u8, high: u8) -> u16 {
    u16::from_le_bytes([low, high])
}

/// Packs two nibbles into a byte (`a` low, `b` high).
fn nibbles(a: u16, b: u16) -> u8 {
    ((a & 0x0f) as u8) | (((b & 0x0f) as u8) << 4)
}

impl Instruction {
    /// Writes the instruction's code units into `out` and returns how many,
    /// or `None` for a payload pseudo-instruction (its data is not kept in
    /// the instruction; compare its units directly).
    pub fn encode(&self, out: &mut [u16; 5]) -> Option<usize> {
        let op = self.opcode.byte();
        let format = self.opcode.format();
        let low16 = |v: i64| v as u16;
        let words: [u16; 5] = match (format, self.operands) {
            (_, Operands::Payload { .. }) => return None,
            (Format::F10x, Operands::None { high }) => [unit(op, high), 0, 0, 0, 0],
            (Format::F12x, Operands::AB { a, b }) => [unit(op, nibbles(a, b)), 0, 0, 0, 0],
            (Format::F11n, Operands::Literal { a, value }) => {
                [unit(op, nibbles(a, value as u16)), 0, 0, 0, 0]
            }
            (Format::F11x, Operands::A { a }) => [unit(op, a as u8), 0, 0, 0, 0],
            (Format::F10t, Operands::Goto { offset, .. }) => [unit(op, offset as u8), 0, 0, 0, 0],
            (Format::F20t, Operands::Goto { offset, high }) => {
                [unit(op, high), offset as u16, 0, 0, 0]
            }
            (Format::F22x, Operands::AB { a, b }) => [unit(op, a as u8), b, 0, 0, 0],
            (Format::F21t, Operands::ABranch { a, offset }) => {
                [unit(op, a as u8), offset as u16, 0, 0, 0]
            }
            (Format::F21s, Operands::Literal { a, value }) => {
                [unit(op, a as u8), low16(value), 0, 0, 0]
            }
            (Format::F21h, Operands::Literal { a, value }) => {
                let shift = if self.opcode == Opcode::ConstHigh16 {
                    16
                } else {
                    48
                };
                [unit(op, a as u8), low16(value >> shift), 0, 0, 0]
            }
            (Format::F21c, Operands::Index { a, index }) => {
                [unit(op, a as u8), index as u16, 0, 0, 0]
            }
            (Format::F23x, Operands::ABC { a, b, c }) => {
                [unit(op, a as u8), unit(b as u8, c as u8), 0, 0, 0]
            }
            (Format::F22b, Operands::ABLiteral { a, b, value }) => {
                [unit(op, a as u8), unit(b as u8, value as u8), 0, 0, 0]
            }
            (Format::F22t, Operands::ABBranch { a, b, offset }) => {
                [unit(op, nibbles(a, b)), offset as u16, 0, 0, 0]
            }
            (Format::F22s, Operands::ABLiteral { a, b, value }) => {
                [unit(op, nibbles(a, b)), value as u16, 0, 0, 0]
            }
            (Format::F22c, Operands::ABIndex { a, b, index }) => {
                [unit(op, nibbles(a, b)), index as u16, 0, 0, 0]
            }
            (Format::F32x, Operands::AB16 { a, b, high }) => [unit(op, high), a, b, 0, 0],
            (Format::F30t, Operands::Goto { offset, high }) => {
                let v = offset as u32;
                [unit(op, high), v as u16, (v >> 16) as u16, 0, 0]
            }
            (Format::F31t, Operands::ABranch { a, offset }) => {
                let v = offset as u32;
                [unit(op, a as u8), v as u16, (v >> 16) as u16, 0, 0]
            }
            (Format::F31i, Operands::Literal { a, value }) => {
                let v = value as u32;
                [unit(op, a as u8), v as u16, (v >> 16) as u16, 0, 0]
            }
            (Format::F31c, Operands::Index { a, index }) => {
                [unit(op, a as u8), index as u16, (index >> 16) as u16, 0, 0]
            }
            (
                Format::F35c | Format::F45cc,
                Operands::Invoke {
                    count,
                    regs,
                    index,
                    proto,
                },
            ) => {
                let [c, d, e, f, g] = regs;
                [
                    unit(op, (g & 0x0f) | (count << 4)),
                    index,
                    unit((c & 0x0f) | (d << 4), (e & 0x0f) | (f << 4)),
                    proto,
                    0,
                ]
            }
            (
                Format::F3rc | Format::F4rcc,
                Operands::Range {
                    count,
                    first,
                    index,
                    proto,
                },
            ) => [unit(op, count), index, first, proto, 0],
            (Format::F51l, Operands::Literal { a, value }) => {
                let v = value as u64;
                [
                    unit(op, a as u8),
                    v as u16,
                    (v >> 16) as u16,
                    (v >> 32) as u16,
                    (v >> 48) as u16,
                ]
            }
            // A format and operands that `decode` never pairs.
            _ => return None,
        };
        let n = usize::try_from(format.units()).unwrap_or(5).min(5);
        for (slot, w) in out.iter_mut().zip(words).take(n) {
            *slot = w;
        }
        Some(n)
    }
}
