//! Instruction formats and index kinds.
//!
//! Source: `art/libdexfile/dex/dex_instruction.h` (`Instruction::Format`,
//! `Instruction::IndexType`) and the format descriptions of
//! `dalvik-gingerbread/docs/instruction-formats.html`. The name of a format
//! gives its size in code units (first digit) and its register count (second
//! digit); the letter is its kind.

/// An instruction layout. Sealed: the 26 formats ART defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// `op` (1 unit).
    F10x,
    /// `op vA, vB` (1 unit, two nibble registers).
    F12x,
    /// `op vA, #+B` (1 unit, a signed nibble literal).
    F11n,
    /// `op vAA` (1 unit).
    F11x,
    /// `op +AA` (1 unit, a signed byte branch offset).
    F10t,
    /// `op +AAAA` (2 units).
    F20t,
    /// `op vAA, vBBBB` (2 units).
    F22x,
    /// `op vAA, +BBBB` (2 units).
    F21t,
    /// `op vAA, #+BBBB` (2 units, a signed literal).
    F21s,
    /// `op vAA, #+BBBB0000[00000000]` (2 units, a high-bits literal).
    F21h,
    /// `op vAA, thing@BBBB` (2 units).
    F21c,
    /// `op vAA, vBB, vCC` (2 units).
    F23x,
    /// `op vAA, vBB, #+CC` (2 units, a signed byte literal).
    F22b,
    /// `op vA, vB, +CCCC` (2 units).
    F22t,
    /// `op vA, vB, #+CCCC` (2 units, a signed literal).
    F22s,
    /// `op vA, vB, thing@CCCC` (2 units).
    F22c,
    /// `op vAAAA, vBBBB` (3 units).
    F32x,
    /// `op +AAAAAAAA` (3 units).
    F30t,
    /// `op vAA, +BBBBBBBB` (3 units, a payload offset).
    F31t,
    /// `op vAA, #+BBBBBBBB` (3 units).
    F31i,
    /// `op vAA, thing@BBBBBBBB` (3 units).
    F31c,
    /// `op {vC, vD, vE, vF, vG}, thing@BBBB` (3 units).
    F35c,
    /// `op {vCCCC .. vNNNN}, thing@BBBB` (3 units).
    F3rc,
    /// `op {vC, vD, vE, vF, vG}, meth@BBBB, proto@HHHH` (4 units).
    F45cc,
    /// `op {vCCCC .. vNNNN}, meth@BBBB, proto@HHHH` (4 units).
    F4rcc,
    /// `op vAA, #+BBBBBBBBBBBBBBBB` (5 units).
    F51l,
}

impl Format {
    /// Returns the size of the format in code units.
    pub fn units(self) -> u32 {
        match self {
            Format::F10x | Format::F12x | Format::F11n | Format::F11x | Format::F10t => 1,
            Format::F20t
            | Format::F22x
            | Format::F21t
            | Format::F21s
            | Format::F21h
            | Format::F21c
            | Format::F23x
            | Format::F22b
            | Format::F22t
            | Format::F22s
            | Format::F22c => 2,
            Format::F32x
            | Format::F30t
            | Format::F31t
            | Format::F31i
            | Format::F31c
            | Format::F35c
            | Format::F3rc => 3,
            Format::F45cc | Format::F4rcc => 4,
            Format::F51l => 5,
        }
    }
}

/// What an instruction's index refers to (`Instruction::IndexType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexKind {
    /// No index.
    None,
    /// An unused opcode (`kIndexUnknown`).
    Unknown,
    /// A string.
    String,
    /// A type.
    Type,
    /// A field.
    Field,
    /// A method.
    Method,
    /// A method and a prototype (`invoke-polymorphic`).
    MethodAndProto,
    /// A call site.
    CallSite,
    /// A method handle.
    MethodHandle,
    /// A prototype.
    Proto,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_follow_the_first_digit() {
        assert_eq!(Format::F10x.units(), 1);
        assert_eq!(Format::F22c.units(), 2);
        assert_eq!(Format::F3rc.units(), 3);
        assert_eq!(Format::F45cc.units(), 4);
        assert_eq!(Format::F51l.units(), 5);
    }
}
