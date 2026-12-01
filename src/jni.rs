//! The symbol names under which the runtime looks up a native method's
//! implementation in a library.
//!
//! The short name is `Java_`, the mangled class name (its descriptor
//! without `L` and `;`) and `_` with the mangled method name; the long name
//! appends `__` and the mangled parameter descriptors. The runtime tries the
//! short name first. Mangling keeps ASCII letters and digits, writes `/` and
//! `.` as `_`, `_` as `_1`, `;` as `_2`, `[` as `_3`, and any other UTF-16
//! unit as `_0` and four lowercase hexadecimal digits.
//!
//! Source: `art/libdexfile/dex/descriptors_names.cc` (`MangleForJni`,
//! `GetJniShortName`), `art/runtime/art_method.cc` (`JniShortName`,
//! `JniLongName`) and `art/runtime/jni/java_vm_ext.cc` (`FindNativeMethod`).

use core::fmt::{self, Write};

use crate::{
    dex::{Dex, ids::MethodIdx, mutf8::DexStr},
    error::{Error, Result},
};

/// Writes the mangled form of the UTF-16 units `units` (`MangleForJni`).
///
/// # Errors
///
/// The errors of `out`.
pub fn write_mangled(units: impl IntoIterator<Item = u16>, out: &mut impl Write) -> fmt::Result {
    for u in units {
        match u {
            0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a => out.write_char(char::from(u as u8))?,
            0x2e | 0x2f => out.write_char('_')?,
            0x5f => out.write_str("_1")?,
            0x3b => out.write_str("_2")?,
            0x5b => out.write_str("_3")?,
            _ => write!(out, "_0{u:04x}")?,
        }
    }
    Ok(())
}

/// Writes the short name for a method of the class with descriptor
/// `class` (`L...;`) named `method` (`GetJniShortName`).
///
/// # Errors
///
/// [`Error::Malformed`] if `class` is no class descriptor; the errors of
/// `out` as [`Error::Write`].
pub fn write_short_name(
    class: &DexStr<'_>,
    method: &DexStr<'_>,
    out: &mut impl Write,
) -> Result<()> {
    let units = class.utf16_len();
    let mut chars = class.chars();
    let (first, last) = (chars.next(), class.chars().nth(units.saturating_sub(1)));
    if units < 2 || first != Some(u16::from(b'L')) || last != Some(u16::from(b';')) {
        return Err(Error::Malformed {
            what: "jni class descriptor",
            offset: class.data_offset(),
        });
    }
    out.write_str("Java_")?;
    write_mangled(chars.take(units.saturating_sub(2)), out)?;
    out.write_char('_')?;
    write_mangled(method.chars(), out)?;
    Ok(())
}

/// The JNI names of one method of a DEX file.
#[derive(Debug, Clone, Copy)]
pub struct JniNames<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The method.
    method: MethodIdx,
}

impl<'d, 'a> JniNames<'d, 'a> {
    /// Returns the names of method `method` of `dex`.
    pub fn new(dex: &'d Dex<'a>, method: MethodIdx) -> Self {
        JniNames { dex, method }
    }

    /// Writes the short name.
    ///
    /// # Errors
    ///
    /// The errors of resolving the method, of [`write_short_name`].
    pub fn write_short(&self, out: &mut impl Write) -> Result<()> {
        let m = self.dex.method(self.method)?;
        write_short_name(&m.class_descriptor()?, &m.name()?, out)
    }

    /// Writes the long name: the short name, `__` and the mangled parameter
    /// descriptors (`JniLongName`).
    ///
    /// # Errors
    ///
    /// The errors of resolving the method and its parameter types, of
    /// [`write_short_name`].
    pub fn write_long(&self, out: &mut impl Write) -> Result<()> {
        self.write_short(out)?;
        out.write_str("__")?;
        let proto = self.dex.method(self.method)?.proto()?;
        for t in proto.parameters.iter() {
            write_mangled(self.dex.type_descriptor(t)?.chars(), out)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mangled(s: &str) -> String {
        let mut out = String::new();
        write_mangled(s.encode_utf16(), &mut out).unwrap();
        out
    }

    #[test]
    fn mangling_as_art() {
        assert_eq!(mangled("com/ex_a/Foo$Bar"), "com_ex_1a_Foo_00024Bar");
        assert_eq!(mangled("I[Ljava/lang/String;"), "I_3Ljava_lang_String_2");
        assert_eq!(mangled("a.b"), "a_b");
        assert_eq!(mangled("\u{e9}"), "_000e9");
        // A supplementary character: both surrogates.
        assert_eq!(mangled("\u{1f600}"), "_0d83d_0de00");
        assert_eq!(mangled("AZaz09"), "AZaz09");
    }
}
