//! The Dalvik opcode table.
//!
//! One row per byte value, transcribed by script from
//! `art/libdexfile/dex/dex_instruction_list.h` (`DEX_INSTRUCTION_LIST`) and
//! checked against a committed copy of that header by
//! `tests/opcode_table.rs`: byte, name, format, index kind and flow flags.
//! The six ODEX-era formats ART no longer lists are not decoded; their opcodes
//! are unused here as they are in ART.

use super::format::{Format, IndexKind};

/// The flow flags of an opcode (`kContinue`, `kThrow`, ... in ART).
pub mod flag {
    /// Execution can continue with the next instruction.
    pub const CONTINUE: u8 = 1;
    /// The instruction can throw.
    pub const THROW: u8 = 2;
    /// The instruction can branch.
    pub const BRANCH: u8 = 4;
    /// The instruction is a switch.
    pub const SWITCH: u8 = 8;
    /// The instruction returns.
    pub const RETURN: u8 = 16;
    /// The instruction invokes a method.
    pub const INVOKE: u8 = 32;
    /// The branch is unconditional.
    pub const UNCONDITIONAL: u8 = 64;
}

/// One row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeInfo {
    /// The byte value.
    pub byte: u8,
    /// The name as ART and dexdump print it.
    pub name: &'static str,
    /// The instruction format.
    pub format: Format,
    /// What the instruction's index refers to.
    pub index: IndexKind,
    /// The flow flags ([`flag`]).
    pub flags: u8,
}

/// Builds a row.
const fn row(
    byte: u8,
    name: &'static str,
    format: Format,
    index: IndexKind,
    flags: u8,
) -> OpcodeInfo {
    OpcodeInfo {
        byte,
        name,
        format,
        index,
        flags,
    }
}

/// The row `info` falls back to for a byte without one; every byte has one.
static FALLBACK: OpcodeInfo = row(0x00, "nop", Format::F10x, IndexKind::None, flag::CONTINUE);

/// The table, indexed by byte value.
pub static TABLE: [OpcodeInfo; 256] = [
    row(0x00, "nop", Format::F10x, IndexKind::None, flag::CONTINUE),
    row(0x01, "move", Format::F12x, IndexKind::None, flag::CONTINUE),
    row(
        0x02,
        "move/from16",
        Format::F22x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x03,
        "move/16",
        Format::F32x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x04,
        "move-wide",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x05,
        "move-wide/from16",
        Format::F22x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x06,
        "move-wide/16",
        Format::F32x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x07,
        "move-object",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x08,
        "move-object/from16",
        Format::F22x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x09,
        "move-object/16",
        Format::F32x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x0A,
        "move-result",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x0B,
        "move-result-wide",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x0C,
        "move-result-object",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x0D,
        "move-exception",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x0E,
        "return-void",
        Format::F10x,
        IndexKind::None,
        flag::RETURN,
    ),
    row(0x0F, "return", Format::F11x, IndexKind::None, flag::RETURN),
    row(
        0x10,
        "return-wide",
        Format::F11x,
        IndexKind::None,
        flag::RETURN,
    ),
    row(
        0x11,
        "return-object",
        Format::F11x,
        IndexKind::None,
        flag::RETURN,
    ),
    row(
        0x12,
        "const/4",
        Format::F11n,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x13,
        "const/16",
        Format::F21s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(0x14, "const", Format::F31i, IndexKind::None, flag::CONTINUE),
    row(
        0x15,
        "const/high16",
        Format::F21h,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x16,
        "const-wide/16",
        Format::F21s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x17,
        "const-wide/32",
        Format::F31i,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x18,
        "const-wide",
        Format::F51l,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x19,
        "const-wide/high16",
        Format::F21h,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x1A,
        "const-string",
        Format::F21c,
        IndexKind::String,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x1B,
        "const-string/jumbo",
        Format::F31c,
        IndexKind::String,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x1C,
        "const-class",
        Format::F21c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x1D,
        "monitor-enter",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x1E,
        "monitor-exit",
        Format::F11x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x1F,
        "check-cast",
        Format::F21c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x20,
        "instance-of",
        Format::F22c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x21,
        "array-length",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x22,
        "new-instance",
        Format::F21c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x23,
        "new-array",
        Format::F22c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x24,
        "filled-new-array",
        Format::F35c,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x25,
        "filled-new-array/range",
        Format::F3rc,
        IndexKind::Type,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x26,
        "fill-array-data",
        Format::F31t,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(0x27, "throw", Format::F11x, IndexKind::None, flag::THROW),
    row(
        0x28,
        "goto",
        Format::F10t,
        IndexKind::None,
        flag::BRANCH | flag::UNCONDITIONAL,
    ),
    row(
        0x29,
        "goto/16",
        Format::F20t,
        IndexKind::None,
        flag::BRANCH | flag::UNCONDITIONAL,
    ),
    row(
        0x2A,
        "goto/32",
        Format::F30t,
        IndexKind::None,
        flag::BRANCH | flag::UNCONDITIONAL,
    ),
    row(
        0x2B,
        "packed-switch",
        Format::F31t,
        IndexKind::None,
        flag::CONTINUE | flag::SWITCH,
    ),
    row(
        0x2C,
        "sparse-switch",
        Format::F31t,
        IndexKind::None,
        flag::CONTINUE | flag::SWITCH,
    ),
    row(
        0x2D,
        "cmpl-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x2E,
        "cmpg-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x2F,
        "cmpl-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x30,
        "cmpg-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x31,
        "cmp-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x32,
        "if-eq",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x33,
        "if-ne",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x34,
        "if-lt",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x35,
        "if-ge",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x36,
        "if-gt",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x37,
        "if-le",
        Format::F22t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x38,
        "if-eqz",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x39,
        "if-nez",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x3A,
        "if-ltz",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x3B,
        "if-gez",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x3C,
        "if-gtz",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(
        0x3D,
        "if-lez",
        Format::F21t,
        IndexKind::None,
        flag::CONTINUE | flag::BRANCH,
    ),
    row(0x3E, "unused-3e", Format::F10x, IndexKind::Unknown, 0),
    row(0x3F, "unused-3f", Format::F10x, IndexKind::Unknown, 0),
    row(0x40, "unused-40", Format::F10x, IndexKind::Unknown, 0),
    row(0x41, "unused-41", Format::F10x, IndexKind::Unknown, 0),
    row(0x42, "unused-42", Format::F10x, IndexKind::Unknown, 0),
    row(0x43, "unused-43", Format::F10x, IndexKind::Unknown, 0),
    row(
        0x44,
        "aget",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x45,
        "aget-wide",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x46,
        "aget-object",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x47,
        "aget-boolean",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x48,
        "aget-byte",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x49,
        "aget-char",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4A,
        "aget-short",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4B,
        "aput",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4C,
        "aput-wide",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4D,
        "aput-object",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4E,
        "aput-boolean",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x4F,
        "aput-byte",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x50,
        "aput-char",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x51,
        "aput-short",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x52,
        "iget",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x53,
        "iget-wide",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x54,
        "iget-object",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x55,
        "iget-boolean",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x56,
        "iget-byte",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x57,
        "iget-char",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x58,
        "iget-short",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x59,
        "iput",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5A,
        "iput-wide",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5B,
        "iput-object",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5C,
        "iput-boolean",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5D,
        "iput-byte",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5E,
        "iput-char",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x5F,
        "iput-short",
        Format::F22c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x60,
        "sget",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x61,
        "sget-wide",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x62,
        "sget-object",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x63,
        "sget-boolean",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x64,
        "sget-byte",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x65,
        "sget-char",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x66,
        "sget-short",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x67,
        "sput",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x68,
        "sput-wide",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x69,
        "sput-object",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x6A,
        "sput-boolean",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x6B,
        "sput-byte",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x6C,
        "sput-char",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x6D,
        "sput-short",
        Format::F21c,
        IndexKind::Field,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x6E,
        "invoke-virtual",
        Format::F35c,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x6F,
        "invoke-super",
        Format::F35c,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x70,
        "invoke-direct",
        Format::F35c,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x71,
        "invoke-static",
        Format::F35c,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x72,
        "invoke-interface",
        Format::F35c,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(0x73, "unused-73", Format::F10x, IndexKind::Unknown, 0),
    row(
        0x74,
        "invoke-virtual/range",
        Format::F3rc,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x75,
        "invoke-super/range",
        Format::F3rc,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x76,
        "invoke-direct/range",
        Format::F3rc,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x77,
        "invoke-static/range",
        Format::F3rc,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0x78,
        "invoke-interface/range",
        Format::F3rc,
        IndexKind::Method,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(0x79, "unused-79", Format::F10x, IndexKind::Unknown, 0),
    row(0x7A, "unused-7a", Format::F10x, IndexKind::Unknown, 0),
    row(
        0x7B,
        "neg-int",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x7C,
        "not-int",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x7D,
        "neg-long",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x7E,
        "not-long",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x7F,
        "neg-float",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x80,
        "neg-double",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x81,
        "int-to-long",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x82,
        "int-to-float",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x83,
        "int-to-double",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x84,
        "long-to-int",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x85,
        "long-to-float",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x86,
        "long-to-double",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x87,
        "float-to-int",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x88,
        "float-to-long",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x89,
        "float-to-double",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8A,
        "double-to-int",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8B,
        "double-to-long",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8C,
        "double-to-float",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8D,
        "int-to-byte",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8E,
        "int-to-char",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x8F,
        "int-to-short",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x90,
        "add-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x91,
        "sub-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x92,
        "mul-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x93,
        "div-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x94,
        "rem-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x95,
        "and-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x96,
        "or-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x97,
        "xor-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x98,
        "shl-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x99,
        "shr-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x9A,
        "ushr-int",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x9B,
        "add-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x9C,
        "sub-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x9D,
        "mul-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0x9E,
        "div-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0x9F,
        "rem-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xA0,
        "and-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA1,
        "or-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA2,
        "xor-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA3,
        "shl-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA4,
        "shr-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA5,
        "ushr-long",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA6,
        "add-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA7,
        "sub-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA8,
        "mul-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xA9,
        "div-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAA,
        "rem-float",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAB,
        "add-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAC,
        "sub-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAD,
        "mul-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAE,
        "div-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xAF,
        "rem-double",
        Format::F23x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB0,
        "add-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB1,
        "sub-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB2,
        "mul-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB3,
        "div-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xB4,
        "rem-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xB5,
        "and-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB6,
        "or-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB7,
        "xor-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB8,
        "shl-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xB9,
        "shr-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xBA,
        "ushr-int/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xBB,
        "add-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xBC,
        "sub-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xBD,
        "mul-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xBE,
        "div-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xBF,
        "rem-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xC0,
        "and-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC1,
        "or-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC2,
        "xor-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC3,
        "shl-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC4,
        "shr-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC5,
        "ushr-long/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC6,
        "add-float/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC7,
        "sub-float/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC8,
        "mul-float/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xC9,
        "div-float/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCA,
        "rem-float/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCB,
        "add-double/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCC,
        "sub-double/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCD,
        "mul-double/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCE,
        "div-double/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xCF,
        "rem-double/2addr",
        Format::F12x,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD0,
        "add-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD1,
        "rsub-int",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD2,
        "mul-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD3,
        "div-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xD4,
        "rem-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xD5,
        "and-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD6,
        "or-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD7,
        "xor-int/lit16",
        Format::F22s,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD8,
        "add-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xD9,
        "rsub-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xDA,
        "mul-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xDB,
        "div-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xDC,
        "rem-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xDD,
        "and-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xDE,
        "or-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xDF,
        "xor-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xE0,
        "shl-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xE1,
        "shr-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(
        0xE2,
        "ushr-int/lit8",
        Format::F22b,
        IndexKind::None,
        flag::CONTINUE,
    ),
    row(0xE3, "unused-e3", Format::F10x, IndexKind::Unknown, 0),
    row(0xE4, "unused-e4", Format::F10x, IndexKind::Unknown, 0),
    row(0xE5, "unused-e5", Format::F10x, IndexKind::Unknown, 0),
    row(0xE6, "unused-e6", Format::F10x, IndexKind::Unknown, 0),
    row(0xE7, "unused-e7", Format::F10x, IndexKind::Unknown, 0),
    row(0xE8, "unused-e8", Format::F10x, IndexKind::Unknown, 0),
    row(0xE9, "unused-e9", Format::F10x, IndexKind::Unknown, 0),
    row(0xEA, "unused-ea", Format::F10x, IndexKind::Unknown, 0),
    row(0xEB, "unused-eb", Format::F10x, IndexKind::Unknown, 0),
    row(0xEC, "unused-ec", Format::F10x, IndexKind::Unknown, 0),
    row(0xED, "unused-ed", Format::F10x, IndexKind::Unknown, 0),
    row(0xEE, "unused-ee", Format::F10x, IndexKind::Unknown, 0),
    row(0xEF, "unused-ef", Format::F10x, IndexKind::Unknown, 0),
    row(0xF0, "unused-f0", Format::F10x, IndexKind::Unknown, 0),
    row(0xF1, "unused-f1", Format::F10x, IndexKind::Unknown, 0),
    row(0xF2, "unused-f2", Format::F10x, IndexKind::Unknown, 0),
    row(0xF3, "unused-f3", Format::F10x, IndexKind::Unknown, 0),
    row(0xF4, "unused-f4", Format::F10x, IndexKind::Unknown, 0),
    row(0xF5, "unused-f5", Format::F10x, IndexKind::Unknown, 0),
    row(0xF6, "unused-f6", Format::F10x, IndexKind::Unknown, 0),
    row(0xF7, "unused-f7", Format::F10x, IndexKind::Unknown, 0),
    row(0xF8, "unused-f8", Format::F10x, IndexKind::Unknown, 0),
    row(0xF9, "unused-f9", Format::F10x, IndexKind::Unknown, 0),
    row(
        0xFA,
        "invoke-polymorphic",
        Format::F45cc,
        IndexKind::MethodAndProto,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0xFB,
        "invoke-polymorphic/range",
        Format::F4rcc,
        IndexKind::MethodAndProto,
        flag::CONTINUE | flag::THROW | flag::INVOKE,
    ),
    row(
        0xFC,
        "invoke-custom",
        Format::F35c,
        IndexKind::CallSite,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xFD,
        "invoke-custom/range",
        Format::F3rc,
        IndexKind::CallSite,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xFE,
        "const-method-handle",
        Format::F21c,
        IndexKind::MethodHandle,
        flag::CONTINUE | flag::THROW,
    ),
    row(
        0xFF,
        "const-method-type",
        Format::F21c,
        IndexKind::Proto,
        flag::CONTINUE | flag::THROW,
    ),
];

/// One Dalvik opcode: every named opcode, and `Unused` for the byte values
/// ART leaves unassigned (`3e`-`43`, `73`, `79`-`7a`, `e3`-`f9`). Sealed over
/// the 256 byte values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opcode {
    /// `nop` (0x00).
    Nop,
    /// `move` (0x01).
    Move,
    /// `move/from16` (0x02).
    MoveFrom16,
    /// `move/16` (0x03).
    Move16,
    /// `move-wide` (0x04).
    MoveWide,
    /// `move-wide/from16` (0x05).
    MoveWideFrom16,
    /// `move-wide/16` (0x06).
    MoveWide16,
    /// `move-object` (0x07).
    MoveObject,
    /// `move-object/from16` (0x08).
    MoveObjectFrom16,
    /// `move-object/16` (0x09).
    MoveObject16,
    /// `move-result` (0x0A).
    MoveResult,
    /// `move-result-wide` (0x0B).
    MoveResultWide,
    /// `move-result-object` (0x0C).
    MoveResultObject,
    /// `move-exception` (0x0D).
    MoveException,
    /// `return-void` (0x0E).
    ReturnVoid,
    /// `return` (0x0F).
    Return,
    /// `return-wide` (0x10).
    ReturnWide,
    /// `return-object` (0x11).
    ReturnObject,
    /// `const/4` (0x12).
    Const4,
    /// `const/16` (0x13).
    Const16,
    /// `const` (0x14).
    Const,
    /// `const/high16` (0x15).
    ConstHigh16,
    /// `const-wide/16` (0x16).
    ConstWide16,
    /// `const-wide/32` (0x17).
    ConstWide32,
    /// `const-wide` (0x18).
    ConstWide,
    /// `const-wide/high16` (0x19).
    ConstWideHigh16,
    /// `const-string` (0x1A).
    ConstString,
    /// `const-string/jumbo` (0x1B).
    ConstStringJumbo,
    /// `const-class` (0x1C).
    ConstClass,
    /// `monitor-enter` (0x1D).
    MonitorEnter,
    /// `monitor-exit` (0x1E).
    MonitorExit,
    /// `check-cast` (0x1F).
    CheckCast,
    /// `instance-of` (0x20).
    InstanceOf,
    /// `array-length` (0x21).
    ArrayLength,
    /// `new-instance` (0x22).
    NewInstance,
    /// `new-array` (0x23).
    NewArray,
    /// `filled-new-array` (0x24).
    FilledNewArray,
    /// `filled-new-array/range` (0x25).
    FilledNewArrayRange,
    /// `fill-array-data` (0x26).
    FillArrayData,
    /// `throw` (0x27).
    Throw,
    /// `goto` (0x28).
    Goto,
    /// `goto/16` (0x29).
    Goto16,
    /// `goto/32` (0x2A).
    Goto32,
    /// `packed-switch` (0x2B).
    PackedSwitch,
    /// `sparse-switch` (0x2C).
    SparseSwitch,
    /// `cmpl-float` (0x2D).
    CmplFloat,
    /// `cmpg-float` (0x2E).
    CmpgFloat,
    /// `cmpl-double` (0x2F).
    CmplDouble,
    /// `cmpg-double` (0x30).
    CmpgDouble,
    /// `cmp-long` (0x31).
    CmpLong,
    /// `if-eq` (0x32).
    IfEq,
    /// `if-ne` (0x33).
    IfNe,
    /// `if-lt` (0x34).
    IfLt,
    /// `if-ge` (0x35).
    IfGe,
    /// `if-gt` (0x36).
    IfGt,
    /// `if-le` (0x37).
    IfLe,
    /// `if-eqz` (0x38).
    IfEqz,
    /// `if-nez` (0x39).
    IfNez,
    /// `if-ltz` (0x3A).
    IfLtz,
    /// `if-gez` (0x3B).
    IfGez,
    /// `if-gtz` (0x3C).
    IfGtz,
    /// `if-lez` (0x3D).
    IfLez,
    /// `aget` (0x44).
    Aget,
    /// `aget-wide` (0x45).
    AgetWide,
    /// `aget-object` (0x46).
    AgetObject,
    /// `aget-boolean` (0x47).
    AgetBoolean,
    /// `aget-byte` (0x48).
    AgetByte,
    /// `aget-char` (0x49).
    AgetChar,
    /// `aget-short` (0x4A).
    AgetShort,
    /// `aput` (0x4B).
    Aput,
    /// `aput-wide` (0x4C).
    AputWide,
    /// `aput-object` (0x4D).
    AputObject,
    /// `aput-boolean` (0x4E).
    AputBoolean,
    /// `aput-byte` (0x4F).
    AputByte,
    /// `aput-char` (0x50).
    AputChar,
    /// `aput-short` (0x51).
    AputShort,
    /// `iget` (0x52).
    Iget,
    /// `iget-wide` (0x53).
    IgetWide,
    /// `iget-object` (0x54).
    IgetObject,
    /// `iget-boolean` (0x55).
    IgetBoolean,
    /// `iget-byte` (0x56).
    IgetByte,
    /// `iget-char` (0x57).
    IgetChar,
    /// `iget-short` (0x58).
    IgetShort,
    /// `iput` (0x59).
    Iput,
    /// `iput-wide` (0x5A).
    IputWide,
    /// `iput-object` (0x5B).
    IputObject,
    /// `iput-boolean` (0x5C).
    IputBoolean,
    /// `iput-byte` (0x5D).
    IputByte,
    /// `iput-char` (0x5E).
    IputChar,
    /// `iput-short` (0x5F).
    IputShort,
    /// `sget` (0x60).
    Sget,
    /// `sget-wide` (0x61).
    SgetWide,
    /// `sget-object` (0x62).
    SgetObject,
    /// `sget-boolean` (0x63).
    SgetBoolean,
    /// `sget-byte` (0x64).
    SgetByte,
    /// `sget-char` (0x65).
    SgetChar,
    /// `sget-short` (0x66).
    SgetShort,
    /// `sput` (0x67).
    Sput,
    /// `sput-wide` (0x68).
    SputWide,
    /// `sput-object` (0x69).
    SputObject,
    /// `sput-boolean` (0x6A).
    SputBoolean,
    /// `sput-byte` (0x6B).
    SputByte,
    /// `sput-char` (0x6C).
    SputChar,
    /// `sput-short` (0x6D).
    SputShort,
    /// `invoke-virtual` (0x6E).
    InvokeVirtual,
    /// `invoke-super` (0x6F).
    InvokeSuper,
    /// `invoke-direct` (0x70).
    InvokeDirect,
    /// `invoke-static` (0x71).
    InvokeStatic,
    /// `invoke-interface` (0x72).
    InvokeInterface,
    /// `invoke-virtual/range` (0x74).
    InvokeVirtualRange,
    /// `invoke-super/range` (0x75).
    InvokeSuperRange,
    /// `invoke-direct/range` (0x76).
    InvokeDirectRange,
    /// `invoke-static/range` (0x77).
    InvokeStaticRange,
    /// `invoke-interface/range` (0x78).
    InvokeInterfaceRange,
    /// `neg-int` (0x7B).
    NegInt,
    /// `not-int` (0x7C).
    NotInt,
    /// `neg-long` (0x7D).
    NegLong,
    /// `not-long` (0x7E).
    NotLong,
    /// `neg-float` (0x7F).
    NegFloat,
    /// `neg-double` (0x80).
    NegDouble,
    /// `int-to-long` (0x81).
    IntToLong,
    /// `int-to-float` (0x82).
    IntToFloat,
    /// `int-to-double` (0x83).
    IntToDouble,
    /// `long-to-int` (0x84).
    LongToInt,
    /// `long-to-float` (0x85).
    LongToFloat,
    /// `long-to-double` (0x86).
    LongToDouble,
    /// `float-to-int` (0x87).
    FloatToInt,
    /// `float-to-long` (0x88).
    FloatToLong,
    /// `float-to-double` (0x89).
    FloatToDouble,
    /// `double-to-int` (0x8A).
    DoubleToInt,
    /// `double-to-long` (0x8B).
    DoubleToLong,
    /// `double-to-float` (0x8C).
    DoubleToFloat,
    /// `int-to-byte` (0x8D).
    IntToByte,
    /// `int-to-char` (0x8E).
    IntToChar,
    /// `int-to-short` (0x8F).
    IntToShort,
    /// `add-int` (0x90).
    AddInt,
    /// `sub-int` (0x91).
    SubInt,
    /// `mul-int` (0x92).
    MulInt,
    /// `div-int` (0x93).
    DivInt,
    /// `rem-int` (0x94).
    RemInt,
    /// `and-int` (0x95).
    AndInt,
    /// `or-int` (0x96).
    OrInt,
    /// `xor-int` (0x97).
    XorInt,
    /// `shl-int` (0x98).
    ShlInt,
    /// `shr-int` (0x99).
    ShrInt,
    /// `ushr-int` (0x9A).
    UshrInt,
    /// `add-long` (0x9B).
    AddLong,
    /// `sub-long` (0x9C).
    SubLong,
    /// `mul-long` (0x9D).
    MulLong,
    /// `div-long` (0x9E).
    DivLong,
    /// `rem-long` (0x9F).
    RemLong,
    /// `and-long` (0xA0).
    AndLong,
    /// `or-long` (0xA1).
    OrLong,
    /// `xor-long` (0xA2).
    XorLong,
    /// `shl-long` (0xA3).
    ShlLong,
    /// `shr-long` (0xA4).
    ShrLong,
    /// `ushr-long` (0xA5).
    UshrLong,
    /// `add-float` (0xA6).
    AddFloat,
    /// `sub-float` (0xA7).
    SubFloat,
    /// `mul-float` (0xA8).
    MulFloat,
    /// `div-float` (0xA9).
    DivFloat,
    /// `rem-float` (0xAA).
    RemFloat,
    /// `add-double` (0xAB).
    AddDouble,
    /// `sub-double` (0xAC).
    SubDouble,
    /// `mul-double` (0xAD).
    MulDouble,
    /// `div-double` (0xAE).
    DivDouble,
    /// `rem-double` (0xAF).
    RemDouble,
    /// `add-int/2addr` (0xB0).
    AddInt2addr,
    /// `sub-int/2addr` (0xB1).
    SubInt2addr,
    /// `mul-int/2addr` (0xB2).
    MulInt2addr,
    /// `div-int/2addr` (0xB3).
    DivInt2addr,
    /// `rem-int/2addr` (0xB4).
    RemInt2addr,
    /// `and-int/2addr` (0xB5).
    AndInt2addr,
    /// `or-int/2addr` (0xB6).
    OrInt2addr,
    /// `xor-int/2addr` (0xB7).
    XorInt2addr,
    /// `shl-int/2addr` (0xB8).
    ShlInt2addr,
    /// `shr-int/2addr` (0xB9).
    ShrInt2addr,
    /// `ushr-int/2addr` (0xBA).
    UshrInt2addr,
    /// `add-long/2addr` (0xBB).
    AddLong2addr,
    /// `sub-long/2addr` (0xBC).
    SubLong2addr,
    /// `mul-long/2addr` (0xBD).
    MulLong2addr,
    /// `div-long/2addr` (0xBE).
    DivLong2addr,
    /// `rem-long/2addr` (0xBF).
    RemLong2addr,
    /// `and-long/2addr` (0xC0).
    AndLong2addr,
    /// `or-long/2addr` (0xC1).
    OrLong2addr,
    /// `xor-long/2addr` (0xC2).
    XorLong2addr,
    /// `shl-long/2addr` (0xC3).
    ShlLong2addr,
    /// `shr-long/2addr` (0xC4).
    ShrLong2addr,
    /// `ushr-long/2addr` (0xC5).
    UshrLong2addr,
    /// `add-float/2addr` (0xC6).
    AddFloat2addr,
    /// `sub-float/2addr` (0xC7).
    SubFloat2addr,
    /// `mul-float/2addr` (0xC8).
    MulFloat2addr,
    /// `div-float/2addr` (0xC9).
    DivFloat2addr,
    /// `rem-float/2addr` (0xCA).
    RemFloat2addr,
    /// `add-double/2addr` (0xCB).
    AddDouble2addr,
    /// `sub-double/2addr` (0xCC).
    SubDouble2addr,
    /// `mul-double/2addr` (0xCD).
    MulDouble2addr,
    /// `div-double/2addr` (0xCE).
    DivDouble2addr,
    /// `rem-double/2addr` (0xCF).
    RemDouble2addr,
    /// `add-int/lit16` (0xD0).
    AddIntLit16,
    /// `rsub-int` (0xD1).
    RsubInt,
    /// `mul-int/lit16` (0xD2).
    MulIntLit16,
    /// `div-int/lit16` (0xD3).
    DivIntLit16,
    /// `rem-int/lit16` (0xD4).
    RemIntLit16,
    /// `and-int/lit16` (0xD5).
    AndIntLit16,
    /// `or-int/lit16` (0xD6).
    OrIntLit16,
    /// `xor-int/lit16` (0xD7).
    XorIntLit16,
    /// `add-int/lit8` (0xD8).
    AddIntLit8,
    /// `rsub-int/lit8` (0xD9).
    RsubIntLit8,
    /// `mul-int/lit8` (0xDA).
    MulIntLit8,
    /// `div-int/lit8` (0xDB).
    DivIntLit8,
    /// `rem-int/lit8` (0xDC).
    RemIntLit8,
    /// `and-int/lit8` (0xDD).
    AndIntLit8,
    /// `or-int/lit8` (0xDE).
    OrIntLit8,
    /// `xor-int/lit8` (0xDF).
    XorIntLit8,
    /// `shl-int/lit8` (0xE0).
    ShlIntLit8,
    /// `shr-int/lit8` (0xE1).
    ShrIntLit8,
    /// `ushr-int/lit8` (0xE2).
    UshrIntLit8,
    /// `invoke-polymorphic` (0xFA).
    InvokePolymorphic,
    /// `invoke-polymorphic/range` (0xFB).
    InvokePolymorphicRange,
    /// `invoke-custom` (0xFC).
    InvokeCustom,
    /// `invoke-custom/range` (0xFD).
    InvokeCustomRange,
    /// `const-method-handle` (0xFE).
    ConstMethodHandle,
    /// `const-method-type` (0xFF).
    ConstMethodType,
    /// A byte value ART does not assign; decoded as one code unit.
    Unused(u8),
}

impl Opcode {
    /// Returns the opcode of a byte value.
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Opcode::Nop,
            0x01 => Opcode::Move,
            0x02 => Opcode::MoveFrom16,
            0x03 => Opcode::Move16,
            0x04 => Opcode::MoveWide,
            0x05 => Opcode::MoveWideFrom16,
            0x06 => Opcode::MoveWide16,
            0x07 => Opcode::MoveObject,
            0x08 => Opcode::MoveObjectFrom16,
            0x09 => Opcode::MoveObject16,
            0x0a => Opcode::MoveResult,
            0x0b => Opcode::MoveResultWide,
            0x0c => Opcode::MoveResultObject,
            0x0d => Opcode::MoveException,
            0x0e => Opcode::ReturnVoid,
            0x0f => Opcode::Return,
            0x10 => Opcode::ReturnWide,
            0x11 => Opcode::ReturnObject,
            0x12 => Opcode::Const4,
            0x13 => Opcode::Const16,
            0x14 => Opcode::Const,
            0x15 => Opcode::ConstHigh16,
            0x16 => Opcode::ConstWide16,
            0x17 => Opcode::ConstWide32,
            0x18 => Opcode::ConstWide,
            0x19 => Opcode::ConstWideHigh16,
            0x1a => Opcode::ConstString,
            0x1b => Opcode::ConstStringJumbo,
            0x1c => Opcode::ConstClass,
            0x1d => Opcode::MonitorEnter,
            0x1e => Opcode::MonitorExit,
            0x1f => Opcode::CheckCast,
            0x20 => Opcode::InstanceOf,
            0x21 => Opcode::ArrayLength,
            0x22 => Opcode::NewInstance,
            0x23 => Opcode::NewArray,
            0x24 => Opcode::FilledNewArray,
            0x25 => Opcode::FilledNewArrayRange,
            0x26 => Opcode::FillArrayData,
            0x27 => Opcode::Throw,
            0x28 => Opcode::Goto,
            0x29 => Opcode::Goto16,
            0x2a => Opcode::Goto32,
            0x2b => Opcode::PackedSwitch,
            0x2c => Opcode::SparseSwitch,
            0x2d => Opcode::CmplFloat,
            0x2e => Opcode::CmpgFloat,
            0x2f => Opcode::CmplDouble,
            0x30 => Opcode::CmpgDouble,
            0x31 => Opcode::CmpLong,
            0x32 => Opcode::IfEq,
            0x33 => Opcode::IfNe,
            0x34 => Opcode::IfLt,
            0x35 => Opcode::IfGe,
            0x36 => Opcode::IfGt,
            0x37 => Opcode::IfLe,
            0x38 => Opcode::IfEqz,
            0x39 => Opcode::IfNez,
            0x3a => Opcode::IfLtz,
            0x3b => Opcode::IfGez,
            0x3c => Opcode::IfGtz,
            0x3d => Opcode::IfLez,
            0x44 => Opcode::Aget,
            0x45 => Opcode::AgetWide,
            0x46 => Opcode::AgetObject,
            0x47 => Opcode::AgetBoolean,
            0x48 => Opcode::AgetByte,
            0x49 => Opcode::AgetChar,
            0x4a => Opcode::AgetShort,
            0x4b => Opcode::Aput,
            0x4c => Opcode::AputWide,
            0x4d => Opcode::AputObject,
            0x4e => Opcode::AputBoolean,
            0x4f => Opcode::AputByte,
            0x50 => Opcode::AputChar,
            0x51 => Opcode::AputShort,
            0x52 => Opcode::Iget,
            0x53 => Opcode::IgetWide,
            0x54 => Opcode::IgetObject,
            0x55 => Opcode::IgetBoolean,
            0x56 => Opcode::IgetByte,
            0x57 => Opcode::IgetChar,
            0x58 => Opcode::IgetShort,
            0x59 => Opcode::Iput,
            0x5a => Opcode::IputWide,
            0x5b => Opcode::IputObject,
            0x5c => Opcode::IputBoolean,
            0x5d => Opcode::IputByte,
            0x5e => Opcode::IputChar,
            0x5f => Opcode::IputShort,
            0x60 => Opcode::Sget,
            0x61 => Opcode::SgetWide,
            0x62 => Opcode::SgetObject,
            0x63 => Opcode::SgetBoolean,
            0x64 => Opcode::SgetByte,
            0x65 => Opcode::SgetChar,
            0x66 => Opcode::SgetShort,
            0x67 => Opcode::Sput,
            0x68 => Opcode::SputWide,
            0x69 => Opcode::SputObject,
            0x6a => Opcode::SputBoolean,
            0x6b => Opcode::SputByte,
            0x6c => Opcode::SputChar,
            0x6d => Opcode::SputShort,
            0x6e => Opcode::InvokeVirtual,
            0x6f => Opcode::InvokeSuper,
            0x70 => Opcode::InvokeDirect,
            0x71 => Opcode::InvokeStatic,
            0x72 => Opcode::InvokeInterface,
            0x74 => Opcode::InvokeVirtualRange,
            0x75 => Opcode::InvokeSuperRange,
            0x76 => Opcode::InvokeDirectRange,
            0x77 => Opcode::InvokeStaticRange,
            0x78 => Opcode::InvokeInterfaceRange,
            0x7b => Opcode::NegInt,
            0x7c => Opcode::NotInt,
            0x7d => Opcode::NegLong,
            0x7e => Opcode::NotLong,
            0x7f => Opcode::NegFloat,
            0x80 => Opcode::NegDouble,
            0x81 => Opcode::IntToLong,
            0x82 => Opcode::IntToFloat,
            0x83 => Opcode::IntToDouble,
            0x84 => Opcode::LongToInt,
            0x85 => Opcode::LongToFloat,
            0x86 => Opcode::LongToDouble,
            0x87 => Opcode::FloatToInt,
            0x88 => Opcode::FloatToLong,
            0x89 => Opcode::FloatToDouble,
            0x8a => Opcode::DoubleToInt,
            0x8b => Opcode::DoubleToLong,
            0x8c => Opcode::DoubleToFloat,
            0x8d => Opcode::IntToByte,
            0x8e => Opcode::IntToChar,
            0x8f => Opcode::IntToShort,
            0x90 => Opcode::AddInt,
            0x91 => Opcode::SubInt,
            0x92 => Opcode::MulInt,
            0x93 => Opcode::DivInt,
            0x94 => Opcode::RemInt,
            0x95 => Opcode::AndInt,
            0x96 => Opcode::OrInt,
            0x97 => Opcode::XorInt,
            0x98 => Opcode::ShlInt,
            0x99 => Opcode::ShrInt,
            0x9a => Opcode::UshrInt,
            0x9b => Opcode::AddLong,
            0x9c => Opcode::SubLong,
            0x9d => Opcode::MulLong,
            0x9e => Opcode::DivLong,
            0x9f => Opcode::RemLong,
            0xa0 => Opcode::AndLong,
            0xa1 => Opcode::OrLong,
            0xa2 => Opcode::XorLong,
            0xa3 => Opcode::ShlLong,
            0xa4 => Opcode::ShrLong,
            0xa5 => Opcode::UshrLong,
            0xa6 => Opcode::AddFloat,
            0xa7 => Opcode::SubFloat,
            0xa8 => Opcode::MulFloat,
            0xa9 => Opcode::DivFloat,
            0xaa => Opcode::RemFloat,
            0xab => Opcode::AddDouble,
            0xac => Opcode::SubDouble,
            0xad => Opcode::MulDouble,
            0xae => Opcode::DivDouble,
            0xaf => Opcode::RemDouble,
            0xb0 => Opcode::AddInt2addr,
            0xb1 => Opcode::SubInt2addr,
            0xb2 => Opcode::MulInt2addr,
            0xb3 => Opcode::DivInt2addr,
            0xb4 => Opcode::RemInt2addr,
            0xb5 => Opcode::AndInt2addr,
            0xb6 => Opcode::OrInt2addr,
            0xb7 => Opcode::XorInt2addr,
            0xb8 => Opcode::ShlInt2addr,
            0xb9 => Opcode::ShrInt2addr,
            0xba => Opcode::UshrInt2addr,
            0xbb => Opcode::AddLong2addr,
            0xbc => Opcode::SubLong2addr,
            0xbd => Opcode::MulLong2addr,
            0xbe => Opcode::DivLong2addr,
            0xbf => Opcode::RemLong2addr,
            0xc0 => Opcode::AndLong2addr,
            0xc1 => Opcode::OrLong2addr,
            0xc2 => Opcode::XorLong2addr,
            0xc3 => Opcode::ShlLong2addr,
            0xc4 => Opcode::ShrLong2addr,
            0xc5 => Opcode::UshrLong2addr,
            0xc6 => Opcode::AddFloat2addr,
            0xc7 => Opcode::SubFloat2addr,
            0xc8 => Opcode::MulFloat2addr,
            0xc9 => Opcode::DivFloat2addr,
            0xca => Opcode::RemFloat2addr,
            0xcb => Opcode::AddDouble2addr,
            0xcc => Opcode::SubDouble2addr,
            0xcd => Opcode::MulDouble2addr,
            0xce => Opcode::DivDouble2addr,
            0xcf => Opcode::RemDouble2addr,
            0xd0 => Opcode::AddIntLit16,
            0xd1 => Opcode::RsubInt,
            0xd2 => Opcode::MulIntLit16,
            0xd3 => Opcode::DivIntLit16,
            0xd4 => Opcode::RemIntLit16,
            0xd5 => Opcode::AndIntLit16,
            0xd6 => Opcode::OrIntLit16,
            0xd7 => Opcode::XorIntLit16,
            0xd8 => Opcode::AddIntLit8,
            0xd9 => Opcode::RsubIntLit8,
            0xda => Opcode::MulIntLit8,
            0xdb => Opcode::DivIntLit8,
            0xdc => Opcode::RemIntLit8,
            0xdd => Opcode::AndIntLit8,
            0xde => Opcode::OrIntLit8,
            0xdf => Opcode::XorIntLit8,
            0xe0 => Opcode::ShlIntLit8,
            0xe1 => Opcode::ShrIntLit8,
            0xe2 => Opcode::UshrIntLit8,
            0xfa => Opcode::InvokePolymorphic,
            0xfb => Opcode::InvokePolymorphicRange,
            0xfc => Opcode::InvokeCustom,
            0xfd => Opcode::InvokeCustomRange,
            0xfe => Opcode::ConstMethodHandle,
            0xff => Opcode::ConstMethodType,
            other => Opcode::Unused(other),
        }
    }

    /// Returns the byte value.
    pub fn byte(self) -> u8 {
        match self {
            Opcode::Nop => 0x00,
            Opcode::Move => 0x01,
            Opcode::MoveFrom16 => 0x02,
            Opcode::Move16 => 0x03,
            Opcode::MoveWide => 0x04,
            Opcode::MoveWideFrom16 => 0x05,
            Opcode::MoveWide16 => 0x06,
            Opcode::MoveObject => 0x07,
            Opcode::MoveObjectFrom16 => 0x08,
            Opcode::MoveObject16 => 0x09,
            Opcode::MoveResult => 0x0a,
            Opcode::MoveResultWide => 0x0b,
            Opcode::MoveResultObject => 0x0c,
            Opcode::MoveException => 0x0d,
            Opcode::ReturnVoid => 0x0e,
            Opcode::Return => 0x0f,
            Opcode::ReturnWide => 0x10,
            Opcode::ReturnObject => 0x11,
            Opcode::Const4 => 0x12,
            Opcode::Const16 => 0x13,
            Opcode::Const => 0x14,
            Opcode::ConstHigh16 => 0x15,
            Opcode::ConstWide16 => 0x16,
            Opcode::ConstWide32 => 0x17,
            Opcode::ConstWide => 0x18,
            Opcode::ConstWideHigh16 => 0x19,
            Opcode::ConstString => 0x1a,
            Opcode::ConstStringJumbo => 0x1b,
            Opcode::ConstClass => 0x1c,
            Opcode::MonitorEnter => 0x1d,
            Opcode::MonitorExit => 0x1e,
            Opcode::CheckCast => 0x1f,
            Opcode::InstanceOf => 0x20,
            Opcode::ArrayLength => 0x21,
            Opcode::NewInstance => 0x22,
            Opcode::NewArray => 0x23,
            Opcode::FilledNewArray => 0x24,
            Opcode::FilledNewArrayRange => 0x25,
            Opcode::FillArrayData => 0x26,
            Opcode::Throw => 0x27,
            Opcode::Goto => 0x28,
            Opcode::Goto16 => 0x29,
            Opcode::Goto32 => 0x2a,
            Opcode::PackedSwitch => 0x2b,
            Opcode::SparseSwitch => 0x2c,
            Opcode::CmplFloat => 0x2d,
            Opcode::CmpgFloat => 0x2e,
            Opcode::CmplDouble => 0x2f,
            Opcode::CmpgDouble => 0x30,
            Opcode::CmpLong => 0x31,
            Opcode::IfEq => 0x32,
            Opcode::IfNe => 0x33,
            Opcode::IfLt => 0x34,
            Opcode::IfGe => 0x35,
            Opcode::IfGt => 0x36,
            Opcode::IfLe => 0x37,
            Opcode::IfEqz => 0x38,
            Opcode::IfNez => 0x39,
            Opcode::IfLtz => 0x3a,
            Opcode::IfGez => 0x3b,
            Opcode::IfGtz => 0x3c,
            Opcode::IfLez => 0x3d,
            Opcode::Aget => 0x44,
            Opcode::AgetWide => 0x45,
            Opcode::AgetObject => 0x46,
            Opcode::AgetBoolean => 0x47,
            Opcode::AgetByte => 0x48,
            Opcode::AgetChar => 0x49,
            Opcode::AgetShort => 0x4a,
            Opcode::Aput => 0x4b,
            Opcode::AputWide => 0x4c,
            Opcode::AputObject => 0x4d,
            Opcode::AputBoolean => 0x4e,
            Opcode::AputByte => 0x4f,
            Opcode::AputChar => 0x50,
            Opcode::AputShort => 0x51,
            Opcode::Iget => 0x52,
            Opcode::IgetWide => 0x53,
            Opcode::IgetObject => 0x54,
            Opcode::IgetBoolean => 0x55,
            Opcode::IgetByte => 0x56,
            Opcode::IgetChar => 0x57,
            Opcode::IgetShort => 0x58,
            Opcode::Iput => 0x59,
            Opcode::IputWide => 0x5a,
            Opcode::IputObject => 0x5b,
            Opcode::IputBoolean => 0x5c,
            Opcode::IputByte => 0x5d,
            Opcode::IputChar => 0x5e,
            Opcode::IputShort => 0x5f,
            Opcode::Sget => 0x60,
            Opcode::SgetWide => 0x61,
            Opcode::SgetObject => 0x62,
            Opcode::SgetBoolean => 0x63,
            Opcode::SgetByte => 0x64,
            Opcode::SgetChar => 0x65,
            Opcode::SgetShort => 0x66,
            Opcode::Sput => 0x67,
            Opcode::SputWide => 0x68,
            Opcode::SputObject => 0x69,
            Opcode::SputBoolean => 0x6a,
            Opcode::SputByte => 0x6b,
            Opcode::SputChar => 0x6c,
            Opcode::SputShort => 0x6d,
            Opcode::InvokeVirtual => 0x6e,
            Opcode::InvokeSuper => 0x6f,
            Opcode::InvokeDirect => 0x70,
            Opcode::InvokeStatic => 0x71,
            Opcode::InvokeInterface => 0x72,
            Opcode::InvokeVirtualRange => 0x74,
            Opcode::InvokeSuperRange => 0x75,
            Opcode::InvokeDirectRange => 0x76,
            Opcode::InvokeStaticRange => 0x77,
            Opcode::InvokeInterfaceRange => 0x78,
            Opcode::NegInt => 0x7b,
            Opcode::NotInt => 0x7c,
            Opcode::NegLong => 0x7d,
            Opcode::NotLong => 0x7e,
            Opcode::NegFloat => 0x7f,
            Opcode::NegDouble => 0x80,
            Opcode::IntToLong => 0x81,
            Opcode::IntToFloat => 0x82,
            Opcode::IntToDouble => 0x83,
            Opcode::LongToInt => 0x84,
            Opcode::LongToFloat => 0x85,
            Opcode::LongToDouble => 0x86,
            Opcode::FloatToInt => 0x87,
            Opcode::FloatToLong => 0x88,
            Opcode::FloatToDouble => 0x89,
            Opcode::DoubleToInt => 0x8a,
            Opcode::DoubleToLong => 0x8b,
            Opcode::DoubleToFloat => 0x8c,
            Opcode::IntToByte => 0x8d,
            Opcode::IntToChar => 0x8e,
            Opcode::IntToShort => 0x8f,
            Opcode::AddInt => 0x90,
            Opcode::SubInt => 0x91,
            Opcode::MulInt => 0x92,
            Opcode::DivInt => 0x93,
            Opcode::RemInt => 0x94,
            Opcode::AndInt => 0x95,
            Opcode::OrInt => 0x96,
            Opcode::XorInt => 0x97,
            Opcode::ShlInt => 0x98,
            Opcode::ShrInt => 0x99,
            Opcode::UshrInt => 0x9a,
            Opcode::AddLong => 0x9b,
            Opcode::SubLong => 0x9c,
            Opcode::MulLong => 0x9d,
            Opcode::DivLong => 0x9e,
            Opcode::RemLong => 0x9f,
            Opcode::AndLong => 0xa0,
            Opcode::OrLong => 0xa1,
            Opcode::XorLong => 0xa2,
            Opcode::ShlLong => 0xa3,
            Opcode::ShrLong => 0xa4,
            Opcode::UshrLong => 0xa5,
            Opcode::AddFloat => 0xa6,
            Opcode::SubFloat => 0xa7,
            Opcode::MulFloat => 0xa8,
            Opcode::DivFloat => 0xa9,
            Opcode::RemFloat => 0xaa,
            Opcode::AddDouble => 0xab,
            Opcode::SubDouble => 0xac,
            Opcode::MulDouble => 0xad,
            Opcode::DivDouble => 0xae,
            Opcode::RemDouble => 0xaf,
            Opcode::AddInt2addr => 0xb0,
            Opcode::SubInt2addr => 0xb1,
            Opcode::MulInt2addr => 0xb2,
            Opcode::DivInt2addr => 0xb3,
            Opcode::RemInt2addr => 0xb4,
            Opcode::AndInt2addr => 0xb5,
            Opcode::OrInt2addr => 0xb6,
            Opcode::XorInt2addr => 0xb7,
            Opcode::ShlInt2addr => 0xb8,
            Opcode::ShrInt2addr => 0xb9,
            Opcode::UshrInt2addr => 0xba,
            Opcode::AddLong2addr => 0xbb,
            Opcode::SubLong2addr => 0xbc,
            Opcode::MulLong2addr => 0xbd,
            Opcode::DivLong2addr => 0xbe,
            Opcode::RemLong2addr => 0xbf,
            Opcode::AndLong2addr => 0xc0,
            Opcode::OrLong2addr => 0xc1,
            Opcode::XorLong2addr => 0xc2,
            Opcode::ShlLong2addr => 0xc3,
            Opcode::ShrLong2addr => 0xc4,
            Opcode::UshrLong2addr => 0xc5,
            Opcode::AddFloat2addr => 0xc6,
            Opcode::SubFloat2addr => 0xc7,
            Opcode::MulFloat2addr => 0xc8,
            Opcode::DivFloat2addr => 0xc9,
            Opcode::RemFloat2addr => 0xca,
            Opcode::AddDouble2addr => 0xcb,
            Opcode::SubDouble2addr => 0xcc,
            Opcode::MulDouble2addr => 0xcd,
            Opcode::DivDouble2addr => 0xce,
            Opcode::RemDouble2addr => 0xcf,
            Opcode::AddIntLit16 => 0xd0,
            Opcode::RsubInt => 0xd1,
            Opcode::MulIntLit16 => 0xd2,
            Opcode::DivIntLit16 => 0xd3,
            Opcode::RemIntLit16 => 0xd4,
            Opcode::AndIntLit16 => 0xd5,
            Opcode::OrIntLit16 => 0xd6,
            Opcode::XorIntLit16 => 0xd7,
            Opcode::AddIntLit8 => 0xd8,
            Opcode::RsubIntLit8 => 0xd9,
            Opcode::MulIntLit8 => 0xda,
            Opcode::DivIntLit8 => 0xdb,
            Opcode::RemIntLit8 => 0xdc,
            Opcode::AndIntLit8 => 0xdd,
            Opcode::OrIntLit8 => 0xde,
            Opcode::XorIntLit8 => 0xdf,
            Opcode::ShlIntLit8 => 0xe0,
            Opcode::ShrIntLit8 => 0xe1,
            Opcode::UshrIntLit8 => 0xe2,
            Opcode::InvokePolymorphic => 0xfa,
            Opcode::InvokePolymorphicRange => 0xfb,
            Opcode::InvokeCustom => 0xfc,
            Opcode::InvokeCustomRange => 0xfd,
            Opcode::ConstMethodHandle => 0xfe,
            Opcode::ConstMethodType => 0xff,
            Opcode::Unused(b) => b,
        }
    }

    /// Returns the opcode's row of the table.
    pub fn info(self) -> &'static OpcodeInfo {
        // Every byte value has a row; the fallback is never taken.
        TABLE.get(usize::from(self.byte())).unwrap_or(&FALLBACK)
    }

    /// Returns the name as ART and dexdump print it.
    pub fn name(self) -> &'static str {
        self.info().name
    }

    /// Returns the instruction format.
    pub fn format(self) -> Format {
        self.info().format
    }

    /// Returns what the instruction's index refers to.
    pub fn index_kind(self) -> IndexKind {
        self.info().index
    }

    /// Returns the flow flags ([`flag`]).
    pub fn flags(self) -> u8 {
        self.info().flags
    }

    /// Returns whether the instruction can throw (`kThrow`).
    pub fn can_throw(self) -> bool {
        self.flags() & flag::THROW != 0
    }

    /// Returns whether execution can continue with the next instruction (`kContinue`).
    pub fn can_continue(self) -> bool {
        self.flags() & flag::CONTINUE != 0
    }

    /// Returns whether the opcode is unassigned.
    pub fn is_unused(self) -> bool {
        matches!(self, Opcode::Unused(_))
    }
}
