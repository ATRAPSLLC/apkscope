//! Tests of the decoder: every format at its operand limits, every byte value,
//! payloads, flow, and the round trip through the encoder.

use super::{
    flow::FlowKind,
    payload::{Payload, payload},
    *,
};
use crate::dex::code::CodeUnits;

/// Returns the bytes of `units` (little-endian).
fn bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

/// Decodes `units` at offset 0.
fn one(units: &[u16]) -> Result<Instruction> {
    let b = bytes(units);
    decode(CodeUnits::new(&b, 0), 0)
}

/// Decodes, encodes, and checks the units come back.
fn round_trip(units: &[u16]) -> Instruction {
    let insn = one(units).unwrap();
    let mut out = [0_u16; 5];
    let n = insn.encode(&mut out).unwrap();
    assert_eq!(&out[..n], &units[..n], "{insn:?}");
    assert_eq!(n as u32, insn.size);
    insn
}

#[test]
fn formats_at_their_operand_limits() {
    // 12x move vA, vB: nibbles 15 and 15.
    let i = round_trip(&[0xff01]);
    assert_eq!(i.operands, Operands::AB { a: 15, b: 15 });
    // 11n const/4: -8 and 7.
    assert_eq!(round_trip(&[0x8f12]).literal(), Some(-8));
    assert_eq!(round_trip(&[0x7012]).literal(), Some(7));
    // 11x return vAA: 255.
    assert_eq!(round_trip(&[0xff0f]).operands, Operands::A { a: 255 });
    // 10t goto: -128.
    let g = round_trip(&[0x8028]);
    assert_eq!(g.relative_offset(), Some(-128));
    assert_eq!(g.branch_target(), Some(-128));
    // 20t goto/16: -32768; 30t goto/32: i32::MIN.
    assert_eq!(
        round_trip(&[0x0029, 0x8000]).relative_offset(),
        Some(-32768)
    );
    assert_eq!(
        round_trip(&[0x002a, 0x0000, 0x8000]).relative_offset(),
        Some(i32::MIN)
    );
    // 22x move/from16 vAA, vBBBB: 255, 65535.
    assert_eq!(
        round_trip(&[0xff02, 0xffff]).operands,
        Operands::AB { a: 255, b: 65535 }
    );
    // 32x move/16: 65535, 65535.
    assert_eq!(
        round_trip(&[0x0003, 0xffff, 0xffff]).operands,
        Operands::AB16 {
            a: 65535,
            b: 65535,
            high: 0
        }
    );
    // 21t if-eqz: -32768.
    assert_eq!(
        round_trip(&[0x0038, 0x8000]).relative_offset(),
        Some(-32768)
    );
    // 21s const/16: -32768; const-wide/16.
    assert_eq!(round_trip(&[0x0013, 0x8000]).literal(), Some(-32768));
    assert_eq!(round_trip(&[0x0016, 0x7fff]).literal(), Some(32767));
    // 21h const/high16 and const-wide/high16.
    assert_eq!(
        round_trip(&[0x0015, 0x8000]).literal(),
        Some(i64::from(i32::MIN))
    );
    assert_eq!(round_trip(&[0x0019, 0x8000]).literal(), Some(i64::MIN));
    // 21c const-string: index 65535.
    assert_eq!(
        round_trip(&[0x011a, 0xffff]).index(),
        Some(Index::String(StringIdx(65535)))
    );
    // 23x add-int: 255, 255, 255.
    assert_eq!(
        round_trip(&[0xff90, 0xffff]).operands,
        Operands::ABC {
            a: 255,
            b: 255,
            c: 255
        }
    );
    // 22b add-int/lit8: -128.
    assert_eq!(round_trip(&[0x01d8, 0x8002]).literal(), Some(-128));
    // 22t if-eq: two nibbles and a branch.
    let i = round_trip(&[0x2132, 0xfffe]);
    assert_eq!(
        i.operands,
        Operands::ABBranch {
            a: 1,
            b: 2,
            offset: -2
        }
    );
    // 22s add-int/lit16: -32768.
    assert_eq!(round_trip(&[0x21d0, 0x8000]).literal(), Some(-32768));
    // 22c iget: field 65535.
    assert_eq!(
        round_trip(&[0x2152, 0xffff]).index(),
        Some(Index::Field(FieldIdx(65535)))
    );
    // 31t packed-switch: payload offset; 31i const: i32::MIN.
    assert_eq!(
        round_trip(&[0x002b, 0x0004, 0x0000]).payload_offset(),
        Some(4)
    );
    assert_eq!(
        round_trip(&[0x0014, 0x0000, 0x8000]).literal(),
        Some(i64::from(i32::MIN))
    );
    // 31c const-string/jumbo: index u32::MAX.
    assert_eq!(
        round_trip(&[0x001b, 0xffff, 0xffff]).raw_index(),
        Some(u32::MAX)
    );
    // 35c invoke-virtual with five arguments, the last in G.
    let i = round_trip(&[0x5f6e, 0x1234, 0xdcba]);
    assert_eq!(
        i.registers().iter().collect::<Vec<_>>(),
        [0xa, 0xb, 0xc, 0xd, 0xf]
    );
    assert_eq!(i.index(), Some(Index::Method(MethodIdx(0x1234))));
    // 3rc invoke-static/range: 255 registers from 65535 (the range is cut at 65535).
    let i = round_trip(&[0xff77, 0x0001, 0xffff]);
    assert_eq!(i.registers().range(), Some((65535, 255)));
    assert_eq!(i.registers().iter().count(), 1);
    // 45cc invoke-polymorphic, 4rcc invoke-polymorphic/range.
    let i = round_trip(&[0x21fa, 0x0003, 0x0010, 0x0007]);
    assert_eq!(i.second_index(), Some(ProtoIdx(7)));
    assert_eq!(i.registers().iter().collect::<Vec<_>>(), [0, 1]);
    let i = round_trip(&[0x03fb, 0x0003, 0x0010, 0x0007]);
    assert_eq!(i.second_index(), Some(ProtoIdx(7)));
    // 51l const-wide: i64::MIN.
    assert_eq!(
        round_trip(&[0x0018, 0, 0, 0, 0x8000]).literal(),
        Some(i64::MIN)
    );
    // Index kinds of the 038/039 opcodes.
    assert_eq!(
        round_trip(&[0x00fc, 0x0009, 0]).index(),
        Some(Index::CallSite(CallSiteIdx(9)))
    );
    assert_eq!(
        round_trip(&[0x00fe, 0x0009]).index(),
        Some(Index::MethodHandle(MethodHandleIdx(9)))
    );
    assert_eq!(
        round_trip(&[0x00ff, 0x0009]).index(),
        Some(Index::Proto(ProtoIdx(9)))
    );
}

#[test]
fn every_byte_value_decodes_and_round_trips() {
    for b in 0..=255_u16 {
        // Distinct operand bits in every unit; a payload ident only for nop.
        let units = [0xa500 | b, 0x1357, 0x2468, 0x0001, 0x0002];
        let insn = one(&units).unwrap();
        assert_eq!(insn.opcode.byte() as u16, b);
        assert_eq!(insn.size, insn.opcode.format().units());
        let mut out = [0_u16; 5];
        let n = insn.encode(&mut out).unwrap();
        assert_eq!(&out[..n], &units[..n], "{insn:?}");
    }
}

#[test]
fn unused_opcodes_are_one_unit() {
    for b in [0x3e_u16, 0x43, 0x73, 0x79, 0x7a, 0xe3, 0xf9] {
        let i = one(&[b]).unwrap();
        assert!(i.opcode.is_unused());
        assert_eq!(i.size, 1);
        assert_eq!(i.flow().kind, FlowKind::Unused);
        assert!(i.index().is_none());
    }
}

#[test]
fn truncation_is_an_error_with_the_needed_size() {
    let b = bytes(&[0x0018, 0, 0]);
    assert_eq!(
        decode(CodeUnits::new(&b, 0x40), 0).unwrap_err(),
        Error::Truncated {
            what: "dalvik instruction",
            offset: 0x40,
            needed: 10,
            available: 6
        }
    );
    assert!(decode(CodeUnits::new(&b, 0), 3).is_err());
    // A payload whose declared size runs past the code.
    assert!(one(&[0x0100, 0x0010, 0, 0]).is_err());
}

#[test]
fn payloads_by_their_instruction() {
    // 0: packed-switch v0, +4 ; 3: nop ; 4: packed payload, 2 cases from 10.
    let code = [
        0x002b, 0x0004, 0x0000, 0x0000, 0x0100, 0x0002, 0x000a, 0x0000, 0x0003, 0x0000, 0xfffe,
        0xffff,
    ];
    let b = bytes(&code);
    let units = CodeUnits::new(&b, 0);
    let sw = decode(units, 0).unwrap();
    let Payload::PackedSwitch(p) = payload(units, &sw).unwrap() else {
        panic!()
    };
    assert_eq!(p.first_key(), 10);
    assert_eq!(p.cases().collect::<Vec<_>>(), [(10, 3), (11, -2)]);
    let pay = decode(units, 4).unwrap();
    assert_eq!(
        pay.operands,
        Operands::Payload {
            kind: PayloadKind::PackedSwitch
        }
    );
    assert_eq!(pay.size, 8);
    assert_eq!(pay.flow().kind, FlowKind::Payload);
    // The sweep skips the payload by its size.
    let offsets: Vec<_> = Instructions::new(units)
        .map(|i| i.unwrap().offset)
        .collect();
    assert_eq!(offsets, [0, 3, 4]);
    // A sparse-switch pointing at a packed payload is malformed.
    let mut wrong = code;
    wrong[0] = 0x002c;
    let b2 = bytes(&wrong);
    let u2 = CodeUnits::new(&b2, 0);
    assert!(payload(u2, &decode(u2, 0).unwrap()).is_err());
    // Outside the code.
    let mut out = code;
    out[1] = 0x0100;
    let b3 = bytes(&out);
    let u3 = CodeUnits::new(&b3, 0);
    assert!(matches!(
        payload(u3, &decode(u3, 0).unwrap()),
        Err(Error::OutOfBounds { .. })
    ));
}

#[test]
fn sparse_switch_and_array_data() {
    let code = [
        0x002c, 0x0004, 0x0000, 0x0000, 0x0200, 0x0002, 0xffff, 0xffff, 0x0064, 0x0000, 0x0005,
        0x0000, 0x0006, 0x0000, 0x0026, 0x0003, 0x0000, 0x0300, 0x0002, 0x0003, 0x0000, 0x0001,
        0x0002, 0xffff,
    ];
    let b = bytes(&code);
    let units = CodeUnits::new(&b, 0);
    let Payload::SparseSwitch(s) = payload(units, &decode(units, 0).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(s.cases().collect::<Vec<_>>(), [(-1, 5), (100, 6)]);
    let fill = decode(units, 14).unwrap();
    assert_eq!(fill.opcode, Opcode::FillArrayData);
    let Payload::FillArrayData(a) = payload(units, &fill).unwrap() else {
        panic!()
    };
    assert_eq!((a.element_width(), a.len()), (2, 3));
    assert_eq!(a.elements().collect::<Vec<_>>(), [1, 2, 0xffff]);
    assert_eq!(decode(units, 17).unwrap().size, 7);
}

#[test]
fn flow_kinds_and_successors() {
    let code = [0x0238, 0x0003, 0x000e, 0x0027, 0x0028, 0x0000];
    let b = bytes(&code);
    let item = {
        let mut d = vec![0_u8; 16];
        d[0] = 1;
        d[12..16].copy_from_slice(&(code.len() as u32).to_le_bytes());
        d.extend_from_slice(&b);
        d
    };
    let c = crate::dex::code::CodeItem::parse(&item, 0).unwrap();
    let ifz = c.decode_at(0).unwrap();
    assert_eq!(ifz.flow().kind, FlowKind::If);
    assert_eq!(c.successors(&ifz).unwrap().collect::<Vec<_>>(), [2, 3]);
    let ret = c.decode_at(2).unwrap();
    assert_eq!(
        ret.flow(),
        flow::Flow {
            kind: FlowKind::Return,
            can_throw: false,
            can_continue: false
        }
    );
    let thr = c.decode_at(3).unwrap();
    assert_eq!(
        thr.flow(),
        flow::Flow {
            kind: FlowKind::Throw,
            can_throw: true,
            can_continue: false
        }
    );
    assert_eq!(c.successors(&thr).unwrap().count(), 0);
    let goto = c.decode_at(4).unwrap();
    assert_eq!(goto.flow().kind, FlowKind::Goto);
    assert_eq!(c.successors(&goto).unwrap().collect::<Vec<_>>(), [4]);
    assert_eq!(c.instructions().count(), 5);
    assert_eq!(c.handlers_covering(0).count(), 0);
}
