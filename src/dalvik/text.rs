//! Instruction text, as `dexdump -d` prints it.
//!
//! For listings and for comparison with `dexdump`. The text follows
//! `art/dexdump/dexdump.cc` (`dumpInstruction`, `indexString`) exactly, so a
//! listing compares line for line: `0005: invoke-direct {v0, v1},
//! Ljava/lang/Object;.<init>:()V // method@000c`. Strings that are not valid
//! UTF-8 are written with U+FFFD; nothing is allocated.

use core::{
    fmt::{self, Write},
    str::from_utf8,
};

use crate::{
    dex::{
        Dex,
        ids::{FieldIdx, MethodIdx, ProtoIdx, StringIdx, TypeIdx},
    },
    lossy,
};

use super::{Format, IndexKind, Instruction, Opcode, Operands, PayloadKind};

/// A fixed buffer that formats without allocating.
struct Buf {
    /// The bytes written.
    bytes: [u8; 64],
    /// How many.
    len: usize,
}

impl Buf {
    /// Returns an empty buffer.
    fn new() -> Self {
        Buf {
            bytes: [0; 64],
            len: 0,
        }
    }

    /// Returns the text written.
    fn as_str(&self) -> &str {
        from_utf8(self.bytes.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl Write for Buf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Writes `v` as C's `%g` does: six significant digits, trailing zeros cut,
/// scientific notation below 1e-4 or from 1e6.
fn write_g(out: &mut impl Write, v: f64) -> fmt::Result {
    if v.is_nan() {
        return out.write_str(if v.is_sign_negative() { "-nan" } else { "nan" });
    }
    if v.is_infinite() {
        return out.write_str(if v > 0.0 { "inf" } else { "-inf" });
    }
    if v == 0.0 {
        return out.write_str(if v.is_sign_negative() { "-0" } else { "0" });
    }
    let mut sci = Buf::new();
    write!(sci, "{v:.5e}")?;
    let (mantissa, exp) = sci.as_str().split_once('e').ok_or(fmt::Error)?;
    let exp: i32 = exp.parse().map_err(|_| fmt::Error)?;
    if !(-4..6).contains(&exp) {
        let m = trim_zeros(mantissa);
        let sign = if exp < 0 { '-' } else { '+' };
        write!(out, "{m}e{sign}{:02}", exp.unsigned_abs())
    } else {
        let decimals = usize::try_from(5_i32.saturating_sub(exp)).unwrap_or(0);
        let mut fixed = Buf::new();
        write!(fixed, "{v:.decimals$}")?;
        out.write_str(trim_zeros(fixed.as_str()))
    }
}

/// Cuts trailing zeros after a decimal point, and the point if bare.
fn trim_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

/// Writes raw MUTF-8 escaped as dexdump's `escapeString` does.
fn write_escaped(out: &mut impl Write, raw: &[u8]) -> fmt::Result {
    let mut start = 0_usize;
    for (i, &c) in raw.iter().enumerate() {
        let esc: Option<&str> = match c {
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            _ => None,
        };
        let octal = matches!(c, 0x00..=0x1f | 0x7f) && esc.is_none();
        if esc.is_some() || octal {
            lossy::write(out, raw.get(start..i).unwrap_or(&[]))?;
            start = i.saturating_add(1);
            match esc {
                Some(e) => out.write_str(e)?,
                None => write!(out, "\\{}{}{}", c / 64, (c % 64) / 8, c % 8)?,
            }
        }
    }
    lossy::write(out, raw.get(start..).unwrap_or(&[]))
}

/// Writes a type descriptor, or `None` if the index does not resolve.
fn ty(dex: &Dex<'_>, out: &mut impl Write, t: TypeIdx) -> Option<fmt::Result> {
    let d = dex.type_descriptor(t).ok()?;
    Some(lossy::write(out, d.raw()))
}

/// Writes a prototype's signature `(params)ret`.
fn signature(dex: &Dex<'_>, out: &mut impl Write, p: ProtoIdx) -> Option<fmt::Result> {
    let proto = dex.proto(p).ok()?;
    let mut write = || -> fmt::Result {
        out.write_char('(')?;
        for t in proto.parameters.iter() {
            ty(dex, out, t).unwrap_or(Ok(()))?;
        }
        out.write_char(')')?;
        ty(dex, out, proto.return_type()).unwrap_or(Ok(()))
    };
    Some(write())
}

/// Writes `Lclass;.name:(sig)` of a method.
fn method(dex: &Dex<'_>, out: &mut impl Write, m: MethodIdx) -> Option<fmt::Result> {
    let r = dex.method(m).ok()?;
    let name = dex.string(r.id().name_idx()).ok()?;
    Some((|| {
        ty(dex, out, r.id().class_idx()).unwrap_or(Ok(()))?;
        out.write_char('.')?;
        lossy::write(out, name.raw())?;
        out.write_char(':')?;
        signature(dex, out, r.id().proto_idx()).unwrap_or(Ok(()))
    })())
}

/// Writes `Lclass;.name:Ltype;` of a field.
fn field(dex: &Dex<'_>, out: &mut impl Write, f: FieldIdx) -> Option<fmt::Result> {
    let r = dex.field(f).ok()?;
    let name = dex.string(r.id().name_idx()).ok()?;
    Some((|| {
        ty(dex, out, r.id().class_idx()).unwrap_or(Ok(()))?;
        out.write_char('.')?;
        lossy::write(out, name.raw())?;
        out.write_char(':')?;
        ty(dex, out, r.id().type_idx()).unwrap_or(Ok(()))
    })())
}

/// Writes a branch target and its relative offset: `0012 // +0004`.
fn target(out: &mut impl Write, at: u32, rel: i32) -> fmt::Result {
    let abs = i64::from(at).wrapping_add(i64::from(rel)) as u32;
    let sign = if rel < 0 { '-' } else { '+' };
    write!(out, "{abs:04x} // {sign}{:04x}", rel.unsigned_abs())
}

impl Instruction {
    /// Writes the index part of the line, as dexdump's `indexString` does.
    fn write_index(&self, dex: &Dex<'_>, out: &mut impl Write) -> fmt::Result {
        let raw = self.raw_index().unwrap_or(0);
        let width = if self.opcode.format() == Format::F31c {
            8
        } else {
            4
        };
        match self.opcode.index_kind() {
            IndexKind::Unknown => out.write_str("<unknown-index>"),
            IndexKind::None => out.write_str("<no-index>"),
            IndexKind::Type => {
                if ty(dex, out, TypeIdx(raw)).is_none() {
                    out.write_str("<type?>")?;
                }
                write!(out, " // type@{raw:0width$x}")
            }
            IndexKind::String => {
                match dex.string(StringIdx(raw)) {
                    Ok(s) => {
                        out.write_char('"')?;
                        write_escaped(out, s.raw())?;
                        out.write_char('"')?;
                    }
                    Err(_) => out.write_str("<string?>")?,
                }
                write!(out, " // string@{raw:0width$x}")
            }
            IndexKind::Method => {
                if method(dex, out, MethodIdx(raw)).is_none() {
                    out.write_str("<method?>")?;
                }
                write!(out, " // method@{raw:0width$x}")
            }
            IndexKind::Field => {
                if field(dex, out, FieldIdx(raw)).is_none() {
                    out.write_str("<field?>")?;
                }
                write!(out, " // field@{raw:0width$x}")
            }
            IndexKind::MethodAndProto => {
                let proto = self.second_index().map_or(0, ProtoIdx::get);
                if method(dex, out, MethodIdx(raw)).is_none() {
                    out.write_str("<method?>")?;
                }
                out.write_str(", ")?;
                if signature(dex, out, ProtoIdx(proto)).is_none() {
                    out.write_str("<proto?>")?;
                }
                write!(out, " // method@{raw:0width$x}, proto@{proto:0width$x}")
            }
            IndexKind::CallSite => write!(out, "call_site@{raw:0width$x}"),
            IndexKind::MethodHandle => write!(out, "method_handle@{raw:0width$x}"),
            IndexKind::Proto => {
                if signature(dex, out, ProtoIdx(raw)).is_none() {
                    out.write_str("<?>")?;
                }
                write!(out, " // proto@{raw:0width$x}")
            }
        }
    }

    /// Writes the instruction as `dexdump -d` prints it after the `|`.
    ///
    /// # Errors
    ///
    /// The errors of `out`.
    pub fn write_dexdump(&self, dex: &Dex<'_>, out: &mut impl Write) -> fmt::Result {
        let at = self.offset;
        if let Operands::Payload { kind } = self.operands {
            let name = match kind {
                PayloadKind::PackedSwitch => "packed-switch-data",
                PayloadKind::SparseSwitch => "sparse-switch-data",
                PayloadKind::FillArrayData => "array-data",
            };
            return write!(out, "{at:04x}: {name} ({} units)", self.size);
        }
        if self.opcode == Opcode::Nop {
            return write!(out, "{at:04x}: nop // spacer");
        }
        write!(out, "{at:04x}: {}", self.opcode.name())?;
        match (self.opcode.format(), self.operands) {
            (Format::F10x, _) => Ok(()),
            (Format::F12x, Operands::AB { a, b }) | (Format::F22x, Operands::AB { a, b }) => {
                write!(out, " v{a}, v{b}")
            }
            (Format::F32x, Operands::AB16 { a, b, .. }) => write!(out, " v{a}, v{b}"),
            (Format::F11n, Operands::Literal { a, value }) => {
                write!(out, " v{a}, #int {value} // #{:x}", value as u8)
            }
            (Format::F11x, Operands::A { a }) => write!(out, " v{a}"),
            (Format::F10t | Format::F20t, Operands::Goto { offset, .. }) => {
                out.write_char(' ')?;
                target(out, at, offset)
            }
            (Format::F30t, Operands::Goto { offset, .. }) => write!(out, " #{:08x}", offset as u32),
            (Format::F21t, Operands::ABranch { a, offset }) => {
                write!(out, " v{a}, ")?;
                target(out, at, offset)
            }
            (Format::F21s, Operands::Literal { a, value }) => {
                write!(out, " v{a}, #int {value} // #{:x}", value as u16)
            }
            (Format::F21h, Operands::Literal { a, value }) => {
                if self.opcode == Opcode::ConstHigh16 {
                    write!(out, " v{a}, #int {value} // #{:x}", (value >> 16) as u16)
                } else {
                    write!(out, " v{a}, #long {value} // #{:x}", (value >> 48) as u16)
                }
            }
            (Format::F21c | Format::F31c, Operands::Index { a, .. }) => {
                write!(out, " v{a}, ")?;
                self.write_index(dex, out)
            }
            (Format::F23x, Operands::ABC { a, b, c }) => write!(out, " v{a}, v{b}, v{c}"),
            (Format::F22b, Operands::ABLiteral { a, b, value }) => {
                write!(out, " v{a}, v{b}, #int {value} // #{:02x}", value as u8)
            }
            (Format::F22t, Operands::ABBranch { a, b, offset }) => {
                write!(out, " v{a}, v{b}, ")?;
                target(out, at, offset)
            }
            (Format::F22s, Operands::ABLiteral { a, b, value }) => {
                write!(out, " v{a}, v{b}, #int {value} // #{:04x}", value as u16)
            }
            (Format::F22c, Operands::ABIndex { a, b, .. }) => {
                write!(out, " v{a}, v{b}, ")?;
                self.write_index(dex, out)
            }
            (Format::F31i, Operands::Literal { a, value }) => {
                write!(out, " v{a}, #float ")?;
                write_g(out, f64::from(f32::from_bits(value as u32)))?;
                write!(out, " // #{:08x}", value as u32)
            }
            (Format::F31t, Operands::ABranch { a, offset }) => {
                let abs = i64::from(at).wrapping_add(i64::from(offset)) as u32;
                write!(out, " v{a}, {abs:08x} // +{:08x}", offset as u32)
            }
            (Format::F35c | Format::F45cc, Operands::Invoke { count, regs, .. }) => {
                out.write_str(" {")?;
                for i in 0..usize::from(count) {
                    if i > 0 {
                        out.write_str(", ")?;
                    }
                    // GetVarArgs reads past the fifth register as zero.
                    write!(out, "v{}", regs.get(i).copied().unwrap_or(0))?;
                }
                out.write_str("}, ")?;
                self.write_index(dex, out)
            }
            (Format::F3rc | Format::F4rcc, Operands::Range { count, first, .. }) => {
                out.write_str(" {")?;
                for i in 0..u32::from(count) {
                    if i > 0 {
                        out.write_str(", ")?;
                    }
                    write!(out, "v{}", u32::from(first).saturating_add(i))?;
                }
                out.write_str("}, ")?;
                self.write_index(dex, out)
            }
            (Format::F51l, Operands::Literal { a, value }) => {
                write!(out, " v{a}, #double ")?;
                write_g(out, f64::from_bits(value as u64))?;
                write!(out, " // #{:016x}", value as u64)
            }
            _ => out.write_str(" ???"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(v: f64) -> String {
        let mut s = String::new();
        write_g(&mut s, v).unwrap();
        s
    }

    #[test]
    fn printf_g() {
        assert_eq!(g(1.5), "1.5");
        assert_eq!(g(-2.25), "-2.25");
        assert_eq!(g(1e300), "1e+300");
        assert_eq!(g(123456.0), "123456");
        assert_eq!(g(1234567.0), "1.23457e+06");
        assert_eq!(g(0.0001), "0.0001");
        assert_eq!(g(0.00001), "1e-05");
        assert_eq!(g(0.0), "0");
        assert_eq!(g(-0.0), "-0");
        assert_eq!(g(f64::INFINITY), "inf");
        assert_eq!(g(f64::NAN), "nan");
        assert_eq!(g(3.4028234663852886e38), "3.40282e+38");
    }

    #[test]
    fn escapes_like_dexdump() {
        let mut s = String::new();
        write_escaped(&mut s, b"a\"b\\\n\x01\x7f").unwrap();
        assert_eq!(s, "a\\\"b\\\\\\n\\001\\177");
    }
}
