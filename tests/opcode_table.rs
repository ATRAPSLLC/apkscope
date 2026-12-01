//! The opcode table against its sources.
//!
//! 1. Every row equals the row of `art/libdexfile/dex/dex_instruction_list.h`
//!    (a copy committed under `tests/data/`): name, format, index kind, flags.
//! 2. The throw and fall-through properties equal a classification written
//!    here independently, from the instruction semantics of the bytecode
//!    documentation (`dalvik-bytecode.html`): which instructions can throw
//!    (they resolve something, access memory through a reference, allocate,
//!    divide integers, synchronise, or throw) and which end a block.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use apkscope::dalvik::{
    Format, IndexKind, Opcode,
    opcode::{TABLE, flag},
};

#[test]
fn every_row_equals_the_art_header() {
    let header = include_str!("data/dex_instruction_list.h");
    let mut rows = 0;
    for line in header.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("V(0x") else {
            continue;
        };
        let fields: Vec<&str> = rest.split(", ").collect();
        let byte = u8::from_str_radix(fields[0], 16).unwrap();
        let name = fields[2].trim_matches('"');
        let format = fields[3];
        let index = fields[4];
        let flags = fields[5];
        let row = &TABLE[usize::from(byte)];
        assert_eq!(row.byte, byte);
        assert_eq!(row.name, name, "{byte:#x}");
        assert_eq!(
            format!("{:?}", row.format),
            format!("F{}", &format[1..]),
            "{byte:#x}"
        );
        let want_index = match index {
            "kIndexNone" => IndexKind::None,
            "kIndexUnknown" => IndexKind::Unknown,
            "kIndexStringRef" => IndexKind::String,
            "kIndexTypeRef" => IndexKind::Type,
            "kIndexFieldRef" => IndexKind::Field,
            "kIndexMethodRef" => IndexKind::Method,
            "kIndexMethodAndProtoRef" => IndexKind::MethodAndProto,
            "kIndexCallSiteRef" => IndexKind::CallSite,
            "kIndexMethodHandleRef" => IndexKind::MethodHandle,
            "kIndexProtoRef" => IndexKind::Proto,
            other => panic!("{other}"),
        };
        assert_eq!(row.index, want_index, "{byte:#x}");
        let mut want = 0;
        for f in flags.split('|').map(str::trim) {
            want |= match f {
                "0" => 0,
                "kContinue" => flag::CONTINUE,
                "kThrow" => flag::THROW,
                "kBranch" => flag::BRANCH,
                "kSwitch" => flag::SWITCH,
                "kReturn" => flag::RETURN,
                "kInvoke" => flag::INVOKE,
                "kUnconditional" => flag::UNCONDITIONAL,
                other => panic!("{other}"),
            };
        }
        assert_eq!(row.flags, want, "{byte:#x} {name}");
        assert_eq!(Opcode::from_byte(byte).byte(), byte);
        assert_eq!(Opcode::from_byte(byte).name(), name);
        rows += 1;
    }
    assert_eq!(rows, 256);
}

/// Whether an instruction can throw, by its semantics alone.
fn throws_by_semantics(name: &str) -> bool {
    // Resolving a constant pool entry can fail (class loading, linkage).
    let resolves = [
        "const-string",
        "const-class",
        "const-method-handle",
        "const-method-type",
    ];
    // Through a reference that may be null or of the wrong type, or out of bounds.
    let memory = [
        "aget",
        "aput",
        "iget",
        "iput",
        "sget",
        "sput",
        "array-length",
        "fill-array-data",
    ];
    // Allocation, type checks, synchronisation, invocation.
    let other = [
        "new-instance",
        "new-array",
        "filled-new-array",
        "check-cast",
        "instance-of",
        "monitor-",
        "invoke-",
        "throw",
    ];
    if resolves.iter().any(|p| name.starts_with(p))
        || memory.iter().any(|p| name.starts_with(p))
        || other.iter().any(|p| name.starts_with(p))
    {
        return true;
    }
    // Integer division and remainder by zero; floating point never traps.
    name.starts_with("div-int")
        || name.starts_with("rem-int")
        || name.starts_with("div-long")
        || name.starts_with("rem-long")
}

/// Whether control can fall through to the next instruction, by semantics.
fn continues_by_semantics(name: &str) -> bool {
    !(name.starts_with("return")
        || name.starts_with("goto")
        || name == "throw"
        || name.starts_with("unused"))
}

#[test]
fn throw_and_continue_flags_equal_the_semantics() {
    for b in 0..=255_u8 {
        let op = Opcode::from_byte(b);
        let name = op.name();
        assert_eq!(op.can_throw(), throws_by_semantics(name), "{name}");
        assert_eq!(op.can_continue(), continues_by_semantics(name), "{name}");
    }
}

#[test]
fn unused_ranges_are_the_documented_ones() {
    let unused: Vec<u8> = (0..=255_u8)
        .filter(|&b| Opcode::from_byte(b).is_unused())
        .collect();
    let mut want: Vec<u8> = (0x3e..=0x43).collect();
    want.push(0x73);
    want.extend([0x79, 0x7a]);
    want.extend(0xe3..=0xf9);
    assert_eq!(unused, want);
    assert_eq!(Opcode::from_byte(0xfa).format(), Format::F45cc);
}
