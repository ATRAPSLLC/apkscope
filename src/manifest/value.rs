//! Attribute values as the platform's manifest parsers read them.
//!
//! The full parser reads through `TypedArray`: `RetrieveAttributes` resolves
//! references first ([`Typed::retrieve`], with a [`Resolve`] such as
//! [`TableResolver`]), then a getter converts ([`Typed::get_boolean`],
//! [`Typed::get_int`], [`Typed::get_integer`], [`Typed::get_string`],
//! [`Typed::get_non_configuration_string`]). The install-time lite parser
//! reads the stored value through `XmlBlock.Parser`, without resolving
//! ([`lite_int`], [`lite_bool`], [`write_lite_string`]). Other types are read
//! through their text, written by `TypedValue.coerceToString`
//! ([`write_coerced`]).
//!
//! Source: `core/java/android/content/res/TypedArray.java`, `XmlBlock.java`,
//! `core/java/android/util/TypedValue.java` (`coerceToString`),
//! `core/java/android/content/pm/ActivityInfo.java`
//! (`activityInfoConfigNativeToJava`), `libs/androidfw/ResourceTypes.cpp`
//! (`ResXMLParser::getAttributeDataType`, `getAttributeValue`,
//! `DynamicRefTable::lookupResourceValue`), `AttributeResolution.cpp`
//! (`RetrieveAttributes`), `AssetManager2.cpp` (`GetResource`,
//! `ResolveReference`) at `android17-release`, and
//! `frameworks/libs/modules-utils` `XmlUtils.java`
//! (`convertValueToBoolean`, `convertValueToInt`).

use core::fmt::{self, Write};

use crate::{
    arsc::{
        Arsc,
        config::{
            CONFIG_COLOR_MODE, CONFIG_DENSITY, CONFIG_GRAMMATICAL_GENDER, CONFIG_KEYBOARD,
            CONFIG_KEYBOARD_HIDDEN, CONFIG_LAYOUTDIR, CONFIG_LOCALE, CONFIG_MCC, CONFIG_MNC,
            CONFIG_NAVIGATION, CONFIG_ORIENTATION, CONFIG_SCREEN_LAYOUT, CONFIG_SCREEN_SIZE,
            CONFIG_SMALLEST_SCREEN_SIZE, CONFIG_TOUCHSCREEN, CONFIG_UI_MODE, Config,
        },
    },
    axml::Attribute,
    cfmt::Stack,
    error::Result,
    res::{
        pool::PoolStr,
        value::{
            Complex, ResId, TYPE_ATTRIBUTE, TYPE_DIMENSION, TYPE_DYNAMIC_ATTRIBUTE,
            TYPE_DYNAMIC_REFERENCE, TYPE_FLOAT, TYPE_FRACTION, TYPE_INT_BOOLEAN,
            TYPE_INT_COLOR_ARGB8, TYPE_INT_COLOR_RGB4, TYPE_INT_DEC, TYPE_INT_HEX, TYPE_NULL,
            TYPE_REFERENCE, TYPE_STRING,
        },
    },
};

/// The last integer type (`TYPE_LAST_INT`).
const TYPE_LAST_INT: u8 = 0x1f;

/// The most references `ResolveReference` follows after the first
/// (`kMaxIterations`).
const MAX_REFERENCES: u32 = 20;

/// The configuration bits `activityInfoConfigNativeToJava` carries over
/// (`CONFIG_NATIVE_BITS`, at `android17-release`): all but `CONFIG_VERSION`
/// and `CONFIG_SCREEN_ROUND`.
pub const NON_CONFIGURATION_MASK: u32 = CONFIG_MNC
    | CONFIG_MCC
    | CONFIG_LOCALE
    | CONFIG_TOUCHSCREEN
    | CONFIG_KEYBOARD
    | CONFIG_KEYBOARD_HIDDEN
    | CONFIG_NAVIGATION
    | CONFIG_ORIENTATION
    | CONFIG_SCREEN_LAYOUT
    | CONFIG_UI_MODE
    | CONFIG_SCREEN_SIZE
    | CONFIG_SMALLEST_SCREEN_SIZE
    | CONFIG_DENSITY
    | CONFIG_LAYOUTDIR
    | CONFIG_COLOR_MODE
    | CONFIG_GRAMMATICAL_GENDER;

/// Returns whether `data_type` is an integer type (`TYPE_FIRST_INT` to
/// `TYPE_LAST_INT`).
fn is_int(data_type: u8) -> bool {
    (TYPE_INT_DEC..=TYPE_LAST_INT).contains(&data_type)
}

/// A typed value: its type, its data, its string when it is one, and the
/// configurations it varies by (the type spec flags of the entries a
/// reference went through).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typed<'s> {
    /// The data type.
    pub data_type: u8,
    /// The data.
    pub data: u32,
    /// The string, for `TYPE_STRING`; `None` when the index names none.
    pub text: Option<PoolStr<'s>>,
    /// The configuration bits it varies by.
    pub config_flags: u32,
}

/// The result of a getter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Read<T> {
    /// The getter returns the caller's default.
    Default,
    /// The getter returns this value.
    Value(T),
    /// The getter throws: the parse fails.
    Throws,
}

/// A value read as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text<'s> {
    /// `null`.
    Null,
    /// A string of a pool.
    Pool(PoolStr<'s>),
    /// The text of another type ([`write_coerced`]).
    Coerced {
        /// The data type.
        data_type: u8,
        /// The data.
        data: u32,
    },
}

impl Text<'_> {
    /// Writes the text; nothing for [`Text::Null`].
    ///
    /// # Errors
    ///
    /// The errors of `out`.
    pub fn write(&self, out: &mut impl Write) -> fmt::Result {
        match self {
            Text::Null => Ok(()),
            Text::Pool(s) => write!(out, "{s}"),
            Text::Coerced { data_type, data } => write_coerced(out, *data_type, *data),
        }
    }

    /// Returns whether the text is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Text::Null)
    }

    /// Returns whether the text is `null` or empty (`TextUtils.isEmpty`).
    pub fn is_empty(&self) -> bool {
        match self {
            Text::Null => true,
            Text::Pool(s) => s.is_empty(),
            Text::Coerced { .. } => {
                let mut buf = Stack::new();
                // Text longer than the buffer is not empty.
                self.write(&mut buf).is_ok() && buf.is_empty()
            }
        }
    }

    /// Returns whether the text equals `other` (`null` equals nothing).
    pub fn eq_str(&self, other: &str) -> bool {
        match self {
            Text::Null => false,
            Text::Pool(s) => s.eq_str(other),
            Text::Coerced { .. } => {
                let mut buf = Stack::new();
                self.write(&mut buf).is_ok() && buf.as_str() == other
            }
        }
    }

    /// Returns the text as `Integer.parseInt` (base 10) reads it, `None`
    /// where it throws.
    pub fn parse_int(&self) -> Option<i32> {
        if self.is_null() {
            return None;
        }
        ParseInt::run(self, 0, 10)
    }
}

/// Resolves a reference as `AssetManager2::GetResource` does: the value of
/// the entry chosen for the device, or `None` when there is none.
pub trait Resolve<'s> {
    /// Returns the value of resource `id`.
    ///
    /// # Errors
    ///
    /// The errors of the table.
    fn get_resource(&self, id: ResId) -> Result<Option<Typed<'s>>>;
}

/// No resource table: every reference stays unresolved.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTable;

impl<'s> Resolve<'s> for NoTable {
    fn get_resource(&self, _id: ResId) -> Result<Option<Typed<'s>>> {
        Ok(None)
    }
}

/// A resource table and the device configuration to choose entries for.
#[derive(Debug, Clone, Copy)]
pub struct TableResolver<'t, 'a> {
    /// The table.
    pub table: &'t Arsc<'a>,
    /// The device configuration.
    pub config: &'t Config,
}

impl<'a> Resolve<'a> for TableResolver<'_, 'a> {
    fn get_resource(&self, id: ResId) -> Result<Option<Typed<'a>>> {
        let Some(found) = self.table.resolve(id, self.config)? else {
            return Ok(None);
        };
        let config_flags = found.spec_flags.unwrap_or(0);
        // A bag reads as a reference to itself.
        let Some(value) = found.value() else {
            return Ok(Some(Typed {
                data_type: TYPE_REFERENCE,
                data: id.0,
                text: None,
                config_flags,
            }));
        };
        let text = if value.data_type == TYPE_STRING {
            self.table
                .strings()
                .and_then(|pool| pool.lookup(value.data).ok())
        } else {
            None
        };
        Ok(Some(Typed {
            data_type: match value.data_type {
                TYPE_DYNAMIC_REFERENCE => TYPE_REFERENCE,
                TYPE_DYNAMIC_ATTRIBUTE => TYPE_ATTRIBUTE,
                t => t,
            },
            data: value.data,
            text,
            config_flags,
        }))
    }
}

impl<'s> Typed<'s> {
    /// No value (`TYPE_NULL`).
    pub const NULL: Typed<'static> = Typed {
        data_type: TYPE_NULL,
        data: 0,
        text: None,
        config_flags: 0,
    };

    /// Returns the stored value of `a` as the XML parser hands it out: a
    /// dynamic reference reads as a reference and a dynamic attribute as an
    /// attribute.
    pub fn stored(a: &Attribute<'s>) -> Self {
        let t = a.typed();
        let data_type = match t.data_type() {
            TYPE_DYNAMIC_REFERENCE => TYPE_REFERENCE,
            TYPE_DYNAMIC_ATTRIBUTE => TYPE_ATTRIBUTE,
            other => other,
        };
        let text = if data_type == TYPE_STRING {
            a.strings.get(t.data())
        } else {
            None
        };
        Typed {
            data_type,
            data: t.data(),
            text,
            config_flags: 0,
        }
    }

    /// Returns the value `TypedArray` holds for `a` (`None`: the element has
    /// no such attribute), as `RetrieveAttributes` fills it: the stored
    /// value, [resolved](Self::resolve).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn retrieve(a: Option<&Attribute<'s>>, resolver: &impl Resolve<'s>) -> Result<Self> {
        a.map_or(Typed::NULL, Typed::stored).resolve(resolver)
    }

    /// Returns the value with its references followed through `resolver`
    /// as `ResolveReference` does (at most 20 steps after the first,
    /// stopping at a value that is no reference, at `@null`, at a reference
    /// to itself, or where the table has no entry, which keeps the last
    /// reference; the configuration bits of every step combined), then
    /// `@null` turned into no value, as `RetrieveAttributes` does.
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn resolve(self, resolver: &impl Resolve<'s>) -> Result<Self> {
        let mut value = self;
        if value.data_type == TYPE_REFERENCE && value.data != 0 {
            let mut flags = value.config_flags;
            let mut id = value.data;
            let mut step = 0_u32;
            while let Some(found) = resolver.get_resource(ResId(id))? {
                flags |= found.config_flags;
                value = Typed {
                    config_flags: flags,
                    ..found
                };
                if found.data_type != TYPE_REFERENCE
                    || found.data == 0
                    || found.data == id
                    || step == MAX_REFERENCES
                {
                    break;
                }
                id = found.data;
                step = step.saturating_add(1);
            }
        }
        if value.data_type == TYPE_REFERENCE && value.data == 0 {
            return Ok(Typed::NULL);
        }
        Ok(value)
    }

    /// Returns whether there is a value (`TypedArray.hasValue`).
    pub fn has_value(&self) -> bool {
        self.data_type != TYPE_NULL
    }

    /// Returns the value as text, as `TypedValue.coerceToString` gives it
    /// for the value `getValueAt` fills.
    fn coerced(&self) -> Text<'s> {
        match self.data_type {
            TYPE_NULL => Text::Null,
            TYPE_STRING => self.text.map_or(Text::Null, Text::Pool),
            data_type => Text::Coerced {
                data_type,
                data: self.data,
            },
        }
    }

    /// Reads the value as `TypedArray.getBoolean`: integers by non-zero,
    /// other values by their text (`convertValueToBoolean`: `1`, `true` or
    /// `TRUE`; empty text gives the default).
    pub fn get_boolean(&self) -> Read<bool> {
        if self.data_type == TYPE_NULL {
            return Read::Default;
        }
        if is_int(self.data_type) {
            return Read::Value(self.data != 0);
        }
        let text = self.coerced();
        if text.is_empty() {
            return Read::Default;
        }
        Read::Value(text.eq_str("1") || text.eq_str("true") || text.eq_str("TRUE"))
    }

    /// Reads the value as `TypedArray.getInt`: integers as stored, other
    /// values by their text (`convertValueToInt`, which throws where
    /// `Integer.parseInt` does; empty text gives the default).
    pub fn get_int(&self) -> Read<i32> {
        if self.data_type == TYPE_NULL {
            return Read::Default;
        }
        if is_int(self.data_type) {
            return Read::Value(self.data.cast_signed());
        }
        match convert_value_to_int(&self.coerced()) {
            Some(Some(v)) => Read::Value(v),
            Some(None) => Read::Default,
            None => Read::Throws,
        }
    }

    /// Reads the value as `TypedArray.getInteger`: integers as stored; any
    /// other type throws.
    pub fn get_integer(&self) -> Read<i32> {
        match self.data_type {
            TYPE_NULL => Read::Default,
            t if is_int(t) => Read::Value(self.data.cast_signed()),
            _ => Read::Throws,
        }
    }

    /// Reads the value as `TypedArray.getString`: the string, the text of
    /// another type, or `null`.
    pub fn get_string(&self) -> Text<'s> {
        self.coerced()
    }

    /// Reads the value as `TypedArray.getNonConfigurationString` with no
    /// configuration allowed: `null` when the value varies by a
    /// configuration ([`NON_CONFIGURATION_MASK`]), else
    /// [`get_string`](Self::get_string).
    pub fn get_non_configuration_string(&self) -> Text<'s> {
        if self.config_flags & NON_CONFIGURATION_MASK != 0 {
            return Text::Null;
        }
        self.coerced()
    }
}

/// Reads `a` as `XmlBlock.Parser.getAttributeIntValue`: the data of an
/// integer type, else the default (`None`: no such attribute).
pub fn lite_int(a: Option<&Attribute<'_>>) -> Read<i32> {
    match a.map(Typed::stored) {
        Some(t) if is_int(t.data_type) => Read::Value(t.data.cast_signed()),
        _ => Read::Default,
    }
}

/// Reads `a` as `XmlBlock.Parser.getAttributeBooleanValue`: non-zero data of
/// an integer type, else the default.
pub fn lite_bool(a: Option<&Attribute<'_>>) -> Read<bool> {
    match a.map(Typed::stored) {
        Some(t) if is_int(t.data_type) => Read::Value(t.data != 0),
        _ => Read::Default,
    }
}

/// Writes `a` as `XmlBlock.Parser.getAttributeValue` gives it: the raw
/// string when the document kept one, else the stored value's text. Returns
/// `false` for an attribute with neither (the getter throws for one with no
/// value and returns `null` for a type without text).
///
/// # Errors
///
/// The errors of `out`.
pub fn write_lite_string(
    a: &Attribute<'_>,
    out: &mut impl Write,
) -> core::result::Result<bool, fmt::Error> {
    if let Some(raw) = a.raw_value() {
        write!(out, "{raw}")?;
        return Ok(true);
    }
    let t = Typed::stored(a);
    match t.coerced() {
        Text::Null => Ok(false),
        text => {
            text.write(out)?;
            Ok(true)
        }
    }
}

/// Returns the attribute's lite text as [`Text`].
pub fn lite_text<'a>(a: &Attribute<'a>) -> Text<'a> {
    match a.raw_value() {
        Some(raw) => Text::Pool(raw),
        None => Typed::stored(a).coerced(),
    }
}

/// Writes a typed value as `TypedValue.coerceToString` does: references as
/// `@` and `?` with the decimal id, booleans, hexadecimal as `0x` and the
/// digits without leading zeros, colours as `#` likewise, other integers in
/// decimal, floats and complex values in Java's float form with the
/// dimension units `px`, `dip`, `sp`, `pt`, `in`, `mm` and the fraction units
/// `%` and `%p` (fractions times 100); nothing for no value, a string, or an
/// unknown type. Float digits are the shortest that read back as the same
/// single; Android's libcore can print more digits for some values.
///
/// # Errors
///
/// The errors of `out`.
pub fn write_coerced(out: &mut impl Write, data_type: u8, data: u32) -> fmt::Result {
    match data_type {
        TYPE_REFERENCE => write!(out, "@{}", data.cast_signed()),
        TYPE_ATTRIBUTE => write!(out, "?{}", data.cast_signed()),
        TYPE_FLOAT => write_java_float(out, f32::from_bits(data)),
        TYPE_DIMENSION => {
            let c = Complex(data);
            write_java_float(out, c.value())?;
            let units = ["px", "dip", "sp", "pt", "in", "mm"];
            match units.get(usize::from(c.unit())) {
                Some(u) => out.write_str(u),
                // `ArrayIndexOutOfBoundsException`: no text.
                None => Ok(()),
            }
        }
        TYPE_FRACTION => {
            let c = Complex(data);
            write_java_float(out, c.value() * 100.0)?;
            match c.unit() {
                0 => out.write_str("%"),
                1 => out.write_str("%p"),
                _ => Ok(()),
            }
        }
        TYPE_INT_HEX => write!(out, "0x{data:x}"),
        TYPE_INT_BOOLEAN => out.write_str(if data != 0 { "true" } else { "false" }),
        TYPE_INT_COLOR_ARGB8..=TYPE_INT_COLOR_RGB4 => write!(out, "#{data:x}"),
        TYPE_INT_DEC..=TYPE_LAST_INT => write!(out, "{}", data.cast_signed()),
        _ => Ok(()),
    }
}

/// Writes a single as Java's `Float.toString` lays it out: from 10^-3 to
/// below 10^7 in plain notation with at least one fractional digit, else in
/// `d.dddE±n` form; `NaN`, `Infinity`, `-Infinity`.
fn write_java_float(out: &mut impl Write, f: f32) -> fmt::Result {
    if f.is_nan() {
        return out.write_str("NaN");
    }
    if f.is_infinite() {
        return out.write_str(if f < 0.0 { "-Infinity" } else { "Infinity" });
    }
    let a = f.abs();
    if a == 0.0 || (1e-3..1e7).contains(&a) {
        let mut buf = Stack::new();
        write!(buf, "{f}")?;
        let s = buf.as_str();
        out.write_str(s)?;
        if !s.contains('.') {
            out.write_str(".0")?;
        }
        return Ok(());
    }
    let mut buf = Stack::new();
    write!(buf, "{f:e}")?;
    let s = buf.as_str();
    let (mantissa, exp) = s.split_once('e').unwrap_or((s, "0"));
    out.write_str(mantissa)?;
    if !mantissa.contains('.') {
        out.write_str(".0")?;
    }
    write!(out, "E{exp}")
}

/// The first three characters of a text, and its length in characters.
struct Head {
    /// The first characters.
    chars: [char; 3],
    /// Characters seen.
    len: usize,
}

impl Head {
    /// Returns the head of `text`.
    fn of(text: &Text<'_>) -> Self {
        let mut head = Head {
            chars: ['\0'; 3],
            len: 0,
        };
        // A `Head` never fails a write.
        let _ = text.write(&mut head);
        head
    }

    /// Returns character `i`, if the text has one.
    fn at(&self, i: usize) -> Option<char> {
        if i < self.len {
            self.chars.get(i).copied()
        } else {
            None
        }
    }
}

impl Write for Head {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if let Some(slot) = self.chars.get_mut(self.len) {
                *slot = c;
            }
            self.len = self.len.saturating_add(1);
        }
        Ok(())
    }
}

/// `Integer.parseInt(text, radix)` fed one character at a time, after
/// skipping a prefix: an optional sign, then at least one digit, within
/// `i32`. Digits are ASCII digits and letters (Java also accepts other
/// Unicode digits).
struct ParseInt {
    /// Characters still to skip.
    skip: usize,
    /// The radix.
    radix: u32,
    /// Characters read after the skipped ones.
    at: usize,
    /// Whether a minus sign came first.
    negative: bool,
    /// Digits read.
    digits: usize,
    /// The magnitude so far.
    value: i64,
    /// Whether the text is no integer.
    bad: bool,
}

impl ParseInt {
    /// Returns the value of `text` after `skip` characters.
    fn run(text: &Text<'_>, skip: usize, radix: u32) -> Option<i32> {
        let mut p = ParseInt {
            skip,
            radix,
            at: 0,
            negative: false,
            digits: 0,
            value: 0,
            bad: false,
        };
        // A `ParseInt` never fails a write.
        let _ = text.write(&mut p);
        if p.bad || p.digits == 0 {
            return None;
        }
        let value = if p.negative {
            p.value.checked_neg()?
        } else {
            p.value
        };
        i32::try_from(value).ok()
    }
}

impl Write for ParseInt {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.skip > 0 {
                self.skip = self.skip.saturating_sub(1);
                continue;
            }
            if self.at == 0 && (c == '-' || c == '+') {
                self.negative = c == '-';
            } else {
                match c.to_digit(self.radix) {
                    None => self.bad = true,
                    Some(d) if !self.bad => {
                        match self
                            .value
                            .checked_mul(i64::from(self.radix))
                            .and_then(|v| v.checked_add(i64::from(d)))
                        {
                            // Past `i32` in magnitude: no integer.
                            Some(v) if v <= 1_i64 << 31 => self.value = v,
                            _ => self.bad = true,
                        }
                    }
                    Some(_) => {}
                }
                self.digits = self.digits.saturating_add(1);
            }
            self.at = self.at.saturating_add(1);
        }
        Ok(())
    }
}

/// `XmlUtils.convertValueToInt` of `text`: `Some(None)` for empty text (the
/// default), `None` where it throws. A leading `-` negates; then `0x` or `0X`
/// reads hexadecimal, `#` hexadecimal, another leading `0` octal, else
/// decimal, by `Integer.parseInt`.
fn convert_value_to_int(text: &Text<'_>) -> Option<Option<i32>> {
    if text.is_empty() {
        return Some(None);
    }
    let head = Head::of(text);
    let mut index = 0_usize;
    let mut negative = false;
    if head.at(0) == Some('-') {
        negative = true;
        index = 1;
    }
    let mut base = 10_u32;
    match head.at(index) {
        Some('0') => {
            if index == head.len.saturating_sub(1) {
                return Some(Some(0));
            }
            if matches!(head.at(index.saturating_add(1)), Some('x' | 'X')) {
                index = index.saturating_add(2);
                base = 16;
            } else {
                index = index.saturating_add(1);
                base = 8;
            }
        }
        Some('#') => {
            index = index.saturating_add(1);
            base = 16;
        }
        // `charAt` past the end throws.
        None => return None,
        _ => {}
    }
    let value = ParseInt::run(text, index, base)?;
    Some(Some(if negative {
        value.wrapping_neg()
    } else {
        value
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coerced(t: u8, d: u32) -> String {
        let mut s = String::new();
        write_coerced(&mut s, t, d).unwrap();
        s
    }

    fn typed(data_type: u8, data: u32) -> Typed<'static> {
        Typed {
            data_type,
            data,
            text: None,
            config_flags: 0,
        }
    }

    #[test]
    fn coerce_to_string() {
        assert_eq!(coerced(TYPE_REFERENCE, 0x7f01_0000), "@2130771968");
        assert_eq!(coerced(TYPE_ATTRIBUTE, 0x0101_0000), "?16842752");
        assert_eq!(coerced(TYPE_INT_HEX, 0xff), "0xff");
        assert_eq!(coerced(TYPE_INT_BOOLEAN, 7), "true");
        assert_eq!(coerced(TYPE_INT_COLOR_ARGB8, 0xff00_00ff), "#ff0000ff");
        assert_eq!(coerced(TYPE_INT_DEC, 0xffff_fffb), "-5");
        assert_eq!(coerced(TYPE_FLOAT, 1.5_f32.to_bits()), "1.5");
        assert_eq!(coerced(TYPE_FLOAT, 2.0_f32.to_bits()), "2.0");
        assert_eq!(coerced(TYPE_FLOAT, 1e10_f32.to_bits()), "1.0E10");
        assert_eq!(coerced(TYPE_FLOAT, 1.25e-5_f32.to_bits()), "1.25E-5");
        assert_eq!(coerced(TYPE_FLOAT, f32::NAN.to_bits()), "NaN");
        assert_eq!(coerced(TYPE_DIMENSION, (16 << 8) | 1), "16.0dip");
        assert_eq!(coerced(TYPE_FRACTION, (0x40_0000 << 8) | (3 << 4)), "50.0%");
        assert_eq!(coerced(TYPE_NULL, 0), "");
        assert_eq!(coerced(TYPE_STRING, 3), "");
    }

    /// A UTF-8 pool chunk holding `s` alone.
    fn pool_of(s: &str) -> Vec<u8> {
        let len = |n: usize| -> Vec<u8> {
            if n < 0x80 {
                vec![n as u8]
            } else {
                vec![0x80 | (n >> 8) as u8, n as u8]
            }
        };
        let mut body = len(s.chars().count());
        body.extend(len(s.len()));
        body.extend_from_slice(s.as_bytes());
        body.push(0);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        let mut d = Vec::new();
        d.extend_from_slice(&1_u16.to_le_bytes());
        d.extend_from_slice(&28_u16.to_le_bytes());
        for v in [
            32 + body.len() as u32,
            1,
            0,
            crate::res::pool::UTF8_FLAG,
            32,
            0,
            0,
        ] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend(body);
        d
    }

    /// `convertValueToInt` of `s`, through a UTF-8 pool string.
    fn convert(s: &str) -> Option<Option<i32>> {
        let data = pool_of(s);
        let limits = crate::Limits::NONE;
        let mut notes = crate::note::Notes::new(&limits);
        let pool =
            crate::res::pool::StringPool::parse(&data, 0, data.len(), &limits, &mut notes).unwrap();
        convert_value_to_int(&Text::Pool(pool.get(0).unwrap()))
    }

    #[test]
    fn integers_as_xml_utils_reads_them() {
        assert_eq!(convert("42"), Some(Some(42)));
        assert_eq!(convert("-42"), Some(Some(-42)));
        assert_eq!(convert("+42"), Some(Some(42)));
        assert_eq!(convert("0x1F"), Some(Some(31)));
        assert_eq!(convert("#ff"), Some(Some(255)));
        assert_eq!(convert("017"), Some(Some(15)));
        assert_eq!(convert("0"), Some(Some(0)));
        assert_eq!(convert("-0"), Some(Some(0)));
        assert_eq!(convert(""), Some(None));
        assert_eq!(convert("abc"), None);
        assert_eq!(convert("0x"), None);
        assert_eq!(convert("-"), None);
        assert_eq!(convert("2147483647"), Some(Some(i32::MAX)));
        assert_eq!(convert("2147483648"), None);
        assert_eq!(convert("-2147483648"), None);
        assert_eq!(convert("--2147483648"), Some(Some(i32::MIN)));
        assert_eq!(convert("--5"), Some(Some(5)));
        assert_eq!(convert("09"), None);
        // Zero padding past any fixed buffer still reads.
        let padded = format!("{}7", "0".repeat(100));
        assert_eq!(convert(&padded[1..]), Some(Some(7)));
        assert_eq!(convert(&format!("1{}", "0".repeat(100))), None);
        // A long string is no boolean: `false`, not the default.
        let data = pool_of(&"t".repeat(100));
        let limits = crate::Limits::NONE;
        let mut notes = crate::note::Notes::new(&limits);
        let pool =
            crate::res::pool::StringPool::parse(&data, 0, data.len(), &limits, &mut notes).unwrap();
        let long = Typed {
            data_type: TYPE_STRING,
            data: 0,
            text: pool.get(0).ok(),
            config_flags: 0,
        };
        assert_eq!(long.get_boolean(), Read::Value(false));
        assert_eq!(
            Text::Coerced {
                data_type: TYPE_INT_HEX,
                data: 0x15
            }
            .parse_int(),
            None
        );
        assert_eq!(
            Text::Coerced {
                data_type: TYPE_INT_DEC,
                data: 21
            }
            .parse_int(),
            Some(21)
        );
        assert_eq!(Text::Null.parse_int(), None);
    }

    #[test]
    fn getters_by_type() {
        assert_eq!(typed(TYPE_INT_BOOLEAN, 1).get_boolean(), Read::Value(true));
        assert_eq!(typed(TYPE_INT_DEC, 0).get_boolean(), Read::Value(false));
        assert_eq!(Typed::NULL.get_boolean(), Read::Default);
        assert_eq!(typed(TYPE_INT_HEX, 0x10).get_int(), Read::Value(16));
        // A float read as an integer: its text "1.5" does not parse.
        assert_eq!(typed(TYPE_FLOAT, 1.5_f32.to_bits()).get_int(), Read::Throws);
        assert_eq!(
            typed(TYPE_FLOAT, 1.0_f32.to_bits()).get_boolean(),
            Read::Value(false)
        );
        // An attribute is not resolved: its text "?16842752" is no boolean
        // and no integer.
        assert_eq!(
            typed(TYPE_ATTRIBUTE, 0x0101_0000).get_boolean(),
            Read::Value(false)
        );
        assert_eq!(typed(TYPE_ATTRIBUTE, 0x0101_0000).get_int(), Read::Throws);
        // getInteger takes integer types only.
        assert_eq!(typed(TYPE_INT_DEC, 7).get_integer(), Read::Value(7));
        assert_eq!(typed(TYPE_STRING, 0).get_integer(), Read::Throws);
        assert_eq!(
            typed(TYPE_REFERENCE, 0x7f01_0000).get_integer(),
            Read::Throws
        );
        assert_eq!(Typed::NULL.get_integer(), Read::Default);
        // A string whose index names nothing reads as null.
        assert_eq!(typed(TYPE_STRING, 9).get_string(), Text::Null);
        assert_eq!(typed(TYPE_STRING, 9).get_int(), Read::Default);
        // A value varying by locale is no non-configuration string; one
        // varying by version only is.
        let mut t = typed(TYPE_INT_DEC, 1);
        t.config_flags = CONFIG_LOCALE;
        assert_eq!(t.get_non_configuration_string(), Text::Null);
        t.config_flags = crate::arsc::config::CONFIG_VERSION;
        assert!(!t.get_non_configuration_string().is_null());
    }

    /// A table of fixed answers.
    struct Fixed(Vec<(u32, Typed<'static>)>);

    impl Resolve<'static> for Fixed {
        fn get_resource(&self, id: ResId) -> Result<Option<Typed<'static>>> {
            Ok(self.0.iter().find(|(k, _)| *k == id.0).map(|(_, v)| *v))
        }
    }

    #[test]
    fn references_resolve_as_resolve_reference() {
        let mut locale = typed(TYPE_REFERENCE, 0x7f02_0000);
        locale.config_flags = CONFIG_LOCALE;
        let table = Fixed(vec![
            (0x7f01_0000, locale),
            (0x7f02_0000, typed(TYPE_INT_DEC, 33)),
            (0x7f03_0000, typed(TYPE_REFERENCE, 0x7f09_0000)),
            (0x7f04_0000, typed(TYPE_REFERENCE, 0x7f04_0000)),
            (0x7f05_0000, typed(TYPE_REFERENCE, 0)),
        ]);
        let walk = |id: u32| typed(TYPE_REFERENCE, id).resolve(&table).unwrap();
        // Two steps, the flags of both combined.
        let r = walk(0x7f01_0000);
        assert_eq!(
            (r.data_type, r.data, r.config_flags),
            (TYPE_INT_DEC, 33, CONFIG_LOCALE)
        );
        // A missing entry keeps the last reference.
        assert_eq!(walk(0x7f03_0000).data, 0x7f09_0000);
        // A self reference stops.
        assert_eq!(walk(0x7f04_0000).data, 0x7f04_0000);
        // A reference to `@null` is no value.
        assert_eq!(walk(0x7f05_0000), Typed::NULL);
        // Without a table a reference stays.
        assert_eq!(typed(TYPE_REFERENCE, 7).resolve(&NoTable).unwrap().data, 7);
        // A chain longer than 20 steps stops after the 21st lookup.
        let chain = Fixed((1..40).map(|i| (i, typed(TYPE_REFERENCE, i + 1))).collect());
        assert_eq!(typed(TYPE_REFERENCE, 1).resolve(&chain).unwrap().data, 22);
    }
}
