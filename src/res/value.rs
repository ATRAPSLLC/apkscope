//! Typed values (`Res_value`) and resource ids.

use core::fmt::{self, Write};

use crate::{
    cfmt::{write_e, write_f, write_g},
    res::pool::StringPool,
};

/// `TYPE_NULL`: no value (`data` 0 undefined, 1 empty).
pub const TYPE_NULL: u8 = 0x00;
/// `TYPE_REFERENCE`: a resource id.
pub const TYPE_REFERENCE: u8 = 0x01;
/// `TYPE_ATTRIBUTE`: an attribute resource id.
pub const TYPE_ATTRIBUTE: u8 = 0x02;
/// `TYPE_STRING`: an index into the string pool.
pub const TYPE_STRING: u8 = 0x03;
/// `TYPE_FLOAT`: an IEEE 754 single.
pub const TYPE_FLOAT: u8 = 0x04;
/// `TYPE_DIMENSION`: a complex number with a dimension unit.
pub const TYPE_DIMENSION: u8 = 0x05;
/// `TYPE_FRACTION`: a complex number with a fraction unit.
pub const TYPE_FRACTION: u8 = 0x06;
/// `TYPE_DYNAMIC_REFERENCE`: a resource id of a shared library.
pub const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
/// `TYPE_DYNAMIC_ATTRIBUTE`: an attribute id of a shared library.
pub const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
/// `TYPE_INT_DEC`: an integer written in decimal.
pub const TYPE_INT_DEC: u8 = 0x10;
/// `TYPE_INT_HEX`: an integer written in hexadecimal.
pub const TYPE_INT_HEX: u8 = 0x11;
/// `TYPE_INT_BOOLEAN`: zero false, anything else true.
pub const TYPE_INT_BOOLEAN: u8 = 0x12;
/// `TYPE_INT_COLOR_ARGB8`: `#aarrggbb`.
pub const TYPE_INT_COLOR_ARGB8: u8 = 0x1c;
/// `TYPE_INT_COLOR_RGB8`: `#rrggbb`.
pub const TYPE_INT_COLOR_RGB8: u8 = 0x1d;
/// `TYPE_INT_COLOR_ARGB4`: `#argb`.
pub const TYPE_INT_COLOR_ARGB4: u8 = 0x1e;
/// `TYPE_INT_COLOR_RGB4`: `#rgb`.
pub const TYPE_INT_COLOR_RGB4: u8 = 0x1f;

/// `data` of a `TYPE_NULL` value that is explicitly empty (`@empty`).
pub const DATA_NULL_EMPTY: u32 = 1;

fixed_view! {
    /// A typed value. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `size`: bytes of the structure (8) |
    /// | 2 | 1 | `res0`: zero |
    /// | 3 | 1 | `dataType` |
    /// | 4 | 4 | `data` |
    ///
    /// Source: `ResourceTypes.h`, `Res_value`.
    pub struct ResValue, 8, "res value";
}

impl ResValue<'_> {
    /// Returns the declared structure size.
    pub fn size(&self) -> u16 {
        self.field_u16(0)
    }

    /// Returns the reserved byte.
    pub fn res0(&self) -> u8 {
        self.field_u8(2)
    }

    /// Returns the data type.
    pub fn data_type(&self) -> u8 {
        self.field_u8(3)
    }

    /// Returns the data.
    pub fn data(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the value decoded by its type.
    pub fn value(&self) -> Value {
        Value::new(self.data_type(), self.data())
    }
}

/// A resource id: `0xPPTTEEEE`, package, type and entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResId(pub u32);

impl ResId {
    /// Returns the package id (`0x01` the framework, `0x7f` the app).
    pub fn package(self) -> u8 {
        self.0.to_be_bytes()[0]
    }

    /// Returns the type id (one-based).
    pub fn type_id(self) -> u8 {
        self.0.to_be_bytes()[1]
    }

    /// Returns the entry index.
    pub fn entry(self) -> u16 {
        (self.0 & 0xffff) as u16
    }
}

impl fmt::Display for ResId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)
    }
}

/// A complex number: a dimension or a fraction.
///
/// | Bits | Field |
/// |---|---|
/// | 0..4 | unit (`COMPLEX_UNIT_*`) |
/// | 4..6 | radix: where the binary point sits in the mantissa |
/// | 8..32 | mantissa, signed |
///
/// Source: `ResourceTypes.h`, `Res_value` (`COMPLEX_*`);
/// `core/java/android/util/TypedValue.java`, `complexToFloat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Complex(pub u32);

/// Multipliers per radix: `1.0f / (1 << 8)` times 1, 2^-7, 2^-15, 2^-23
/// (`TypedValue.RADIX_MULTS`).
const RADIX_MULTS: [f32; 4] = [
    1.0 / 256.0,
    1.0 / 128.0 / 256.0,
    1.0 / 32768.0 / 256.0,
    1.0 / 8_388_608.0 / 256.0,
];

impl Complex {
    /// Returns the unit (`COMPLEX_UNIT_PX` 0 to `COMPLEX_UNIT_MM` 5 for a
    /// dimension, `COMPLEX_UNIT_FRACTION` 0 or `_FRACTION_PARENT` 1).
    pub fn unit(self) -> u8 {
        (self.0 & 0xf) as u8
    }

    /// Returns the radix (0 to 3).
    pub fn radix(self) -> u8 {
        ((self.0 >> 4) & 3) as u8
    }

    /// Returns the value as the runtime computes it
    /// (`TypedValue.complexToFloat`: the mantissa signed).
    pub fn value(self) -> f32 {
        let mantissa = (self.0 & 0xffff_ff00).cast_signed();
        let mult = RADIX_MULTS
            .get(usize::from(self.radix()))
            .copied()
            .unwrap_or(0.0);
        mantissa as f32 * mult
    }

    /// Returns the unit's suffix for a dimension (`px`, `dp`, `sp`, `pt`,
    /// `in`, `mm`) or a fraction (`%`, `%p`); `???` for any other unit, as
    /// `aapt2` prints it.
    pub fn suffix(self, fraction: bool) -> &'static str {
        match (fraction, self.unit()) {
            (false, 0) => "px",
            (false, 1) => "dp",
            (false, 2) => "sp",
            (false, 3) => "pt",
            (false, 4) => "in",
            (false, 5) => "mm",
            (true, 0) => "%",
            (true, 1) => "%p",
            _ => "???",
        }
    }
}

/// A typed value decoded by its data type.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// `TYPE_NULL`: `empty` when `data` is [`DATA_NULL_EMPTY`].
    Null {
        /// Whether the value is `@empty` rather than undefined.
        empty: bool,
        /// The data as stored.
        data: u32,
    },
    /// `TYPE_REFERENCE`: `@id` (zero is `@null`).
    Reference(ResId),
    /// `TYPE_ATTRIBUTE`: `?id`.
    Attribute(ResId),
    /// `TYPE_STRING`: a string pool index.
    String(u32),
    /// `TYPE_FLOAT`.
    Float(f32),
    /// `TYPE_DIMENSION`.
    Dimension(Complex),
    /// `TYPE_FRACTION`.
    Fraction(Complex),
    /// `TYPE_DYNAMIC_REFERENCE`.
    DynamicReference(ResId),
    /// `TYPE_DYNAMIC_ATTRIBUTE`.
    DynamicAttribute(ResId),
    /// `TYPE_INT_DEC`.
    Int(i32),
    /// `TYPE_INT_HEX`.
    Hex(u32),
    /// `TYPE_INT_BOOLEAN`: any non-zero data is true.
    Bool(bool),
    /// `TYPE_INT_COLOR_*`: the colour as `0xAARRGGBB`, and the data type it
    /// was written as.
    Color {
        /// The colour.
        argb: u32,
        /// The data type (`TYPE_INT_COLOR_ARGB8` to `TYPE_INT_COLOR_RGB4`).
        data_type: u8,
    },
    /// Any other data type.
    Other {
        /// The data type.
        data_type: u8,
        /// The data.
        data: u32,
    },
}

impl Value {
    /// Decodes `data` by `data_type`.
    pub fn new(data_type: u8, data: u32) -> Self {
        match data_type {
            TYPE_NULL => Value::Null {
                empty: data == DATA_NULL_EMPTY,
                data,
            },
            TYPE_REFERENCE => Value::Reference(ResId(data)),
            TYPE_ATTRIBUTE => Value::Attribute(ResId(data)),
            TYPE_STRING => Value::String(data),
            TYPE_FLOAT => Value::Float(f32::from_bits(data)),
            TYPE_DIMENSION => Value::Dimension(Complex(data)),
            TYPE_FRACTION => Value::Fraction(Complex(data)),
            TYPE_DYNAMIC_REFERENCE => Value::DynamicReference(ResId(data)),
            TYPE_DYNAMIC_ATTRIBUTE => Value::DynamicAttribute(ResId(data)),
            TYPE_INT_DEC => Value::Int(data.cast_signed()),
            TYPE_INT_HEX => Value::Hex(data),
            TYPE_INT_BOOLEAN => Value::Bool(data != 0),
            TYPE_INT_COLOR_ARGB8..=TYPE_INT_COLOR_RGB4 => Value::Color {
                argb: data,
                data_type,
            },
            _ => Value::Other { data_type, data },
        }
    }
}

/// `2^63` as a single, the value `int64_t` max converts to.
const TWO_63: f32 = 9_223_372_036_854_775_808.0;

/// How a string value is written by [`write_aapt2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringStyle {
    /// As `aapt2 dump` prints it: `"text"`, `(styled string) "text" b:0,3`,
    /// or `(file) res/x.xml type=XML` for a path under `res/`.
    Aapt2,
    /// The text alone.
    Plain,
}

/// Writes a typed value as `aapt2 dump` prints a value read from binary
/// XML (`ResourceUtils::ParseBinaryResValue` read as an attribute value,
/// then `PrettyPrint`):
///
/// | Type | Text |
/// |---|---|
/// | null | `@empty` for data 1, else `@null` |
/// | reference, dynamic reference | `@null` for 0, else `@` and the id as `0x%08x` when its type byte is not 0 |
/// | attribute, dynamic attribute | `@null` for 0, else `?` and the id likewise |
/// | string | see [`StringStyle`] |
/// | decimal integer | signed decimal |
/// | hexadecimal integer | `0x%08x` |
/// | boolean | `true` or `false` |
/// | colours | `#%08x` |
/// | float | `%e` beyond 2^63 or below 1e-10 in magnitude, `%.0f` for an integer, else `%g` |
/// | dimension, fraction | the mantissa read unsigned at its radix, `%f`, and the unit suffix |
/// | other | `(unknown 0x%02x) 0x%08x` |
///
/// Source: `tools/aapt2/ResourceValues.cpp` (`BinaryPrimitive::PrettyPrint`,
/// `DecideFormat`, `ComplexToString`, `PrettyPrintReferenceImpl`,
/// `String::PrettyPrint`, `StyledString::Print`, `FileReference::Print`),
/// `tools/aapt2/ResourceUtils.cpp` (`ParseBinaryResValue`), `Resource.h`
/// (`ResourceId::is_valid`).
///
/// # Errors
///
/// The errors of `out`.
pub fn write_aapt2(
    out: &mut impl Write,
    data_type: u8,
    data: u32,
    pool: &StringPool<'_>,
    style: StringStyle,
) -> fmt::Result {
    match Value::new(data_type, data) {
        Value::Null { empty, .. } => out.write_str(if empty { "@empty" } else { "@null" }),
        Value::Reference(id) | Value::DynamicReference(id) => write_reference(out, '@', id),
        Value::Attribute(id) | Value::DynamicAttribute(id) => write_reference(out, '?', id),
        Value::String(index) => write_string(out, index, pool, style),
        Value::Int(v) => write!(out, "{v}"),
        Value::Hex(v) => write!(out, "0x{v:08x}"),
        Value::Bool(b) => out.write_str(if b { "true" } else { "false" }),
        Value::Color { argb, .. } => write!(out, "#{argb:08x}"),
        Value::Float(f) => write_float(out, f),
        Value::Dimension(c) => write_complex(out, c, false),
        Value::Fraction(c) => write_complex(out, c, true),
        Value::Other { data_type, data } => write!(out, "(unknown 0x{data_type:02x}) 0x{data:08x}"),
    }
}

/// Writes a reference: `@null` for 0, else the sigil and the id when its
/// type byte is set.
fn write_reference(out: &mut impl Write, sigil: char, id: ResId) -> fmt::Result {
    if id.0 == 0 {
        return out.write_str("@null");
    }
    out.write_char(sigil)?;
    if id.type_id() != 0 {
        write!(out, "{id}")?;
    }
    Ok(())
}

/// Writes string `index` of `pool` in `style`; a string that cannot be read
/// is empty.
fn write_string(
    out: &mut impl Write,
    index: u32,
    pool: &StringPool<'_>,
    style: StringStyle,
) -> fmt::Result {
    let text = pool.lookup(index).ok();
    let write_text = |out: &mut dyn Write| match text {
        Some(s) => write!(out, "{s}"),
        None => Ok(()),
    };
    if style == StringStyle::Plain {
        return write_text(out);
    }
    let mut spans = pool
        .style(index)
        .into_iter()
        .flatten()
        .map_while(Result::ok)
        .peekable();
    if spans.peek().is_some() {
        out.write_str("(styled string) \"")?;
        write_text(out)?;
        out.write_char('"')?;
        for span in spans {
            out.write_char(' ')?;
            if let Ok(name) = pool.lookup(span.name()) {
                write!(out, "{name}")?;
            }
            write!(out, ":{},{}", span.first_char(), span.last_char())?;
        }
        return Ok(());
    }
    let is_file = text.is_some_and(|s| s.chars().take(4).eq("res/".chars()));
    if is_file {
        out.write_str("(file) ")?;
        write_text(out)?;
        let ends = |suffix: &str| {
            text.is_some_and(|s| {
                let n = s.chars().count();
                let k = suffix.chars().count();
                n >= k && s.chars().skip(n.saturating_sub(k)).eq(suffix.chars())
            })
        };
        if ends(".xml") {
            out.write_str(" type=XML")?;
        } else if ends(".png") {
            out.write_str(" type=PNG")?;
        }
        return Ok(());
    }
    out.write_char('"')?;
    write_text(out)?;
    out.write_char('"')
}

/// Writes a float as `aapt2` chooses its format (`DecideFormat`).
fn write_float(out: &mut impl Write, f: f32) -> fmt::Result {
    let v = f64::from(f);
    let a = f.abs();
    if a > TWO_63 || f64::from(a) < 1e-10 {
        write_e(out, v, 6)
    } else if f.fract() == 0.0 && f != TWO_63 {
        // `int64_t(f) == f`; 2^63 converts to `INT64_MIN` and fails.
        write_f(out, v, 0)
    } else {
        write_g(out, v, 6)
    }
}

/// Writes a complex value as `aapt2` does (`ComplexToString`): the mantissa
/// unsigned, shifted by its radix, times 2^-23 in single precision.
fn write_complex(out: &mut impl Write, c: Complex, fraction: bool) -> fmt::Result {
    let shifts = [23_u32, 16, 8, 0];
    let shift = shifts.get(usize::from(c.radix())).copied().unwrap_or(0);
    let mantissa = u64::from((c.0 >> 8) & 0x00ff_ffff) << shift;
    let value = mantissa as f32 * (1.0_f32 / 8_388_608.0);
    write_f(out, f64::from(value), 6)?;
    out.write_str(c.suffix(fraction))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn res_value_fields() {
        let d = [8, 0, 0x7a, 0x10, 0x78, 0x56, 0x34, 0x12];
        let v = ResValue::parse(&d, 0).unwrap();
        assert_eq!(v.size(), 8);
        assert_eq!(v.res0(), 0x7a);
        assert_eq!(v.data_type(), TYPE_INT_DEC);
        assert_eq!(v.data(), 0x1234_5678);
        assert_eq!(v.value(), Value::Int(0x1234_5678));
    }

    #[test]
    fn values_by_type() {
        assert_eq!(
            Value::new(0, 1),
            Value::Null {
                empty: true,
                data: 1
            }
        );
        assert_eq!(
            Value::new(1, 0x7f01_0002),
            Value::Reference(ResId(0x7f01_0002))
        );
        assert_eq!(Value::new(0x12, 0xffff_ffff), Value::Bool(true));
        assert_eq!(Value::new(0x10, 0xffff_ffff), Value::Int(-1));
        assert_eq!(Value::new(4, 0x3fc0_0000), Value::Float(1.5));
        assert_eq!(
            Value::new(0x1d, 0xff00_ff00),
            Value::Color {
                argb: 0xff00_ff00,
                data_type: 0x1d
            }
        );
        assert_eq!(
            Value::new(0x99, 5),
            Value::Other {
                data_type: 0x99,
                data: 5
            }
        );
    }

    #[test]
    fn res_id_parts() {
        let id = ResId(0x0102_0304);
        assert_eq!((id.package(), id.type_id(), id.entry()), (1, 2, 0x0304));
        assert_eq!(id.to_string(), "0x01020304");
    }

    #[test]
    fn complex_as_the_runtime_reads_it() {
        // 16dp: mantissa 16 at radix 23p0, unit dip.
        let c = Complex((16 << 8) | 1);
        assert_eq!((c.unit(), c.radix(), c.value()), (1, 0, 16.0));
        assert_eq!(c.suffix(false), "dp");
        // 0.5 at radix 0p23: mantissa 0x400000.
        let half = Complex((0x40_0000 << 8) | (3 << 4));
        assert_eq!(half.value(), 0.5);
        assert_eq!(half.suffix(true), "%");
        // A negative mantissa stays negative.
        let neg = Complex(0xffff_f000 | 1);
        assert_eq!(neg.value(), -16.0);
        assert_eq!(Complex(9).suffix(false), "???");
        assert_eq!(Complex(1).suffix(true), "%p");
    }
}
