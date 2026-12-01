//! Type and method descriptors, and member keys.
//!
//! A type descriptor is a primitive letter (`V Z B S C I J F D`), a class
//! name (`Ljava/lang/String;`), or `[` repeated before either for arrays. A
//! method descriptor is `(` parameter descriptors `)` return descriptor. A
//! member key names a member across files the way smali and baksmali do:
//! `Lpkg/Class;->name(Lparam;)Lret;` for a method and
//! `Lpkg/Class;->name:Ltype;` for a field.
//!
//! Sources: the DEX format documentation ("TypeDescriptor semantics"),
//! `art/libdexfile/dex/descriptors_names.cc` (`IsValidDescriptor`), and
//! `art/dexdump/dexdump.cc` (`descriptorToDot`, `primitiveTypeLabel`) for the
//! readable form, so listings compare.

use core::{fmt, iter};

use crate::{
    error::{Error, Result},
    lossy,
};

/// The element type of a type descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaseType<'a> {
    /// A primitive type (or `V` for void), by its letter.
    Primitive(u8),
    /// A class, by its binary name without `L` and `;` (`java/lang/String`).
    Class(&'a [u8]),
}

/// A parsed type descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypeDescriptor<'a> {
    /// The descriptor as stored.
    raw: &'a [u8],
    /// The number of array dimensions.
    dimensions: u32,
    /// The element type.
    base: BaseType<'a>,
}

impl<'a> TypeDescriptor<'a> {
    /// Parses `raw` as one type descriptor.
    ///
    /// The shape is checked (leading `[`s, then a primitive letter or
    /// `L...;`); the characters of a class name are not, since ART's rules
    /// for them changed between versions.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `raw` is not one descriptor.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let bad = Error::Malformed {
            what: "type descriptor",
            offset: 0,
        };
        let dims = raw.iter().take_while(|&&b| b == b'[').count();
        let rest = raw.get(dims..).ok_or(bad)?;
        let base = match rest {
            [p @ (b'V' | b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D')] => {
                BaseType::Primitive(*p)
            }
            [b'L', name @ .., b';'] if !name.is_empty() && !name.contains(&b';') => {
                BaseType::Class(name)
            }
            _ => return Err(bad),
        };
        if dims > 0 && base == BaseType::Primitive(b'V') {
            return Err(bad);
        }
        Ok(TypeDescriptor {
            raw,
            dimensions: u32::try_from(dims).unwrap_or(u32::MAX),
            base,
        })
    }

    /// Returns the descriptor as stored.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns the number of array dimensions.
    pub fn dimensions(&self) -> u32 {
        self.dimensions
    }

    /// Returns the element type.
    pub fn base(&self) -> BaseType<'a> {
        self.base
    }

    /// Returns whether the type is an array.
    pub fn is_array(&self) -> bool {
        self.dimensions > 0
    }

    /// Returns whether the type takes two registers (`J` or `D`, not arrays).
    pub fn is_wide(&self) -> bool {
        self.dimensions == 0 && matches!(self.base, BaseType::Primitive(b'J' | b'D'))
    }

    /// Returns a value formatting the type in Java source form
    /// (`java.lang.String[]`, `int`), as `dexdump` writes it.
    pub fn java(&self) -> JavaName<'a> {
        JavaName(*self)
    }
}

/// Returns the Java name of a primitive letter (`primitiveTypeLabel`).
pub fn primitive_name(letter: u8) -> &'static str {
    match letter {
        b'B' => "byte",
        b'C' => "char",
        b'D' => "double",
        b'F' => "float",
        b'I' => "int",
        b'J' => "long",
        b'S' => "short",
        b'V' => "void",
        b'Z' => "boolean",
        _ => "UNKNOWN",
    }
}

/// Formats a [`TypeDescriptor`] in Java source form.
#[derive(Debug, Clone, Copy)]
pub struct JavaName<'a>(TypeDescriptor<'a>);

impl fmt::Display for JavaName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.base {
            BaseType::Primitive(p) => f.write_str(primitive_name(p))?,
            BaseType::Class(name) => {
                for (i, part) in name.split(|&b| b == b'/').enumerate() {
                    if i > 0 {
                        f.write_str(".")?;
                    }
                    lossy::write(f, part)?;
                }
            }
        }
        for _ in 0..self.0.dimensions {
            f.write_str("[]")?;
        }
        Ok(())
    }
}

/// Splits a method descriptor's parameter list (`ILjava/lang/String;[J`)
/// into type descriptors.
///
/// # Errors
///
/// [`Error::Malformed`] at the first piece that is not a type descriptor.
pub fn split_parameters(list: &[u8]) -> impl Iterator<Item = Result<TypeDescriptor<'_>>> {
    let mut rest = list;
    let mut failed = false;
    iter::from_fn(move || {
        if failed || rest.is_empty() {
            return None;
        }
        let dims = rest.iter().take_while(|&&b| b == b'[').count();
        let len = match rest.get(dims) {
            Some(b'L') => rest
                .get(dims..)
                .and_then(|r| r.iter().position(|&b| b == b';'))
                .map(|p| dims.saturating_add(p).saturating_add(1)),
            Some(_) => Some(dims.saturating_add(1)),
            None => None,
        };
        let piece = len.and_then(|l| rest.get(..l));
        match piece {
            Some(p) => {
                rest = rest.get(p.len()..).unwrap_or(&[]);
                let parsed = TypeDescriptor::parse(p);
                failed = parsed.is_err();
                Some(parsed)
            }
            None => {
                failed = true;
                Some(Err(Error::Malformed {
                    what: "method descriptor parameters",
                    offset: 0,
                }))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_names_descriptors() {
        let t = TypeDescriptor::parse(b"[[Ljava/lang/String;").unwrap();
        assert_eq!(t.dimensions(), 2);
        assert_eq!(t.base(), BaseType::Class(b"java/lang/String"));
        assert_eq!(t.java().to_string(), "java.lang.String[][]");
        assert!(t.is_array() && !t.is_wide());
        let i = TypeDescriptor::parse(b"I").unwrap();
        assert_eq!(i.java().to_string(), "int");
        assert!(TypeDescriptor::parse(b"J").unwrap().is_wide());
        assert!(!TypeDescriptor::parse(b"[J").unwrap().is_wide());
        assert_eq!(
            TypeDescriptor::parse(b"V").unwrap().java().to_string(),
            "void"
        );
        assert_eq!(TypeDescriptor::parse(b"La$b;").unwrap().raw(), b"La$b;");
        for bad in [
            &b""[..],
            b"[V",
            b"L;",
            b"Ljava/lang/String",
            b"X",
            b"II",
            b"La;b;",
            b"[",
        ] {
            assert!(TypeDescriptor::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(primitive_name(b'Z'), "boolean");
        assert_eq!(primitive_name(b'?'), "UNKNOWN");
    }

    #[test]
    fn splits_parameter_lists() {
        let parts: Vec<_> = split_parameters(b"IL a;[[JZ")
            .map(|p| p.map(|t| t.raw().to_vec()))
            .collect();
        assert_eq!(parts.len(), 4);
        let parts: Vec<_> = split_parameters(b"ILjava/lang/Object;[JZ")
            .map(|p| p.unwrap().raw())
            .collect();
        assert_eq!(parts, [&b"I"[..], b"Ljava/lang/Object;", b"[J", b"Z"]);
        let mut bad = split_parameters(b"ILjava");
        assert!(bad.next().unwrap().is_ok());
        assert!(bad.next().unwrap().is_err());
        assert!(bad.next().is_none());
        assert!(split_parameters(b"[").next().unwrap().is_err());
    }
}
