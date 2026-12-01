//! Access flags of classes, fields and methods.
//!
//! The same bit means different things by what it is on: `0x20` is
//! `synchronized` on a method, `0x40` is `volatile` on a field and `bridge` on
//! a method, `0x80` is `transient` or `varargs`. [`AccessFlags`] keeps the
//! raw value; [`AccessFlags::names`] names the bits for one kind of member.
//!
//! Sources: `art/libdexfile/dex/modifiers.h` (`kAcc*`), and the names as
//! `art/dexdump/dexdump.cc` (`createAccessFlagStr`) prints them, so listings
//! compare.

use core::fmt;

/// What a set of access flags belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlagsOf {
    /// A class (`class_def_item.access_flags`, or an `InnerClass` annotation).
    Class,
    /// A method.
    Method,
    /// A field.
    Field,
}

/// The names `dexdump` gives the low 18 bits, per kind (`kAccessStrings`).
const NAMES: [[&str; 18]; 3] = [
    [
        "PUBLIC",
        "PRIVATE",
        "PROTECTED",
        "STATIC",
        "FINAL",
        "?",
        "?",
        "?",
        "?",
        "INTERFACE",
        "ABSTRACT",
        "?",
        "SYNTHETIC",
        "ANNOTATION",
        "ENUM",
        "?",
        "VERIFIED",
        "OPTIMIZED",
    ],
    [
        "PUBLIC",
        "PRIVATE",
        "PROTECTED",
        "STATIC",
        "FINAL",
        "SYNCHRONIZED",
        "BRIDGE",
        "VARARGS",
        "NATIVE",
        "?",
        "ABSTRACT",
        "STRICT",
        "SYNTHETIC",
        "?",
        "?",
        "MIRANDA",
        "CONSTRUCTOR",
        "DECLARED_SYNCHRONIZED",
    ],
    [
        "PUBLIC",
        "PRIVATE",
        "PROTECTED",
        "STATIC",
        "FINAL",
        "?",
        "VOLATILE",
        "TRANSIENT",
        "?",
        "?",
        "?",
        "?",
        "SYNTHETIC",
        "?",
        "ENUM",
        "?",
        "?",
        "?",
    ],
];

/// Access flags as stored, with named tests.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct AccessFlags(pub u32);

impl AccessFlags {
    /// `ACC_PUBLIC`.
    pub const PUBLIC: u32 = 0x0001;
    /// `ACC_PRIVATE`.
    pub const PRIVATE: u32 = 0x0002;
    /// `ACC_PROTECTED`.
    pub const PROTECTED: u32 = 0x0004;
    /// `ACC_STATIC`.
    pub const STATIC: u32 = 0x0008;
    /// `ACC_FINAL`.
    pub const FINAL: u32 = 0x0010;
    /// `ACC_SYNCHRONIZED` (methods).
    pub const SYNCHRONIZED: u32 = 0x0020;
    /// `ACC_VOLATILE` (fields).
    pub const VOLATILE: u32 = 0x0040;
    /// `ACC_BRIDGE` (methods).
    pub const BRIDGE: u32 = 0x0040;
    /// `ACC_TRANSIENT` (fields).
    pub const TRANSIENT: u32 = 0x0080;
    /// `ACC_VARARGS` (methods).
    pub const VARARGS: u32 = 0x0080;
    /// `ACC_NATIVE` (methods).
    pub const NATIVE: u32 = 0x0100;
    /// `ACC_INTERFACE` (classes).
    pub const INTERFACE: u32 = 0x0200;
    /// `ACC_ABSTRACT`.
    pub const ABSTRACT: u32 = 0x0400;
    /// `ACC_STRICT` (methods).
    pub const STRICT: u32 = 0x0800;
    /// `ACC_SYNTHETIC`.
    pub const SYNTHETIC: u32 = 0x1000;
    /// `ACC_ANNOTATION` (classes).
    pub const ANNOTATION: u32 = 0x2000;
    /// `ACC_ENUM` (classes and fields).
    pub const ENUM: u32 = 0x4000;
    /// `ACC_CONSTRUCTOR` (methods, DEX only).
    pub const CONSTRUCTOR: u32 = 0x1_0000;
    /// `ACC_DECLARED_SYNCHRONIZED` (methods, DEX only).
    pub const DECLARED_SYNCHRONIZED: u32 = 0x2_0000;

    /// Returns the raw value.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether every bit of `mask` is set.
    pub const fn has(self, mask: u32) -> bool {
        self.0 & mask == mask
    }

    /// Returns whether `ACC_PUBLIC` is set.
    pub const fn is_public(self) -> bool {
        self.has(Self::PUBLIC)
    }

    /// Returns whether `ACC_PRIVATE` is set.
    pub const fn is_private(self) -> bool {
        self.has(Self::PRIVATE)
    }

    /// Returns whether `ACC_PROTECTED` is set.
    pub const fn is_protected(self) -> bool {
        self.has(Self::PROTECTED)
    }

    /// Returns whether `ACC_STATIC` is set.
    pub const fn is_static(self) -> bool {
        self.has(Self::STATIC)
    }

    /// Returns whether `ACC_FINAL` is set.
    pub const fn is_final(self) -> bool {
        self.has(Self::FINAL)
    }

    /// Returns whether `ACC_NATIVE` is set.
    pub const fn is_native(self) -> bool {
        self.has(Self::NATIVE)
    }

    /// Returns whether `ACC_INTERFACE` is set.
    pub const fn is_interface(self) -> bool {
        self.has(Self::INTERFACE)
    }

    /// Returns whether `ACC_ABSTRACT` is set.
    pub const fn is_abstract(self) -> bool {
        self.has(Self::ABSTRACT)
    }

    /// Returns whether `ACC_SYNTHETIC` is set.
    pub const fn is_synthetic(self) -> bool {
        self.has(Self::SYNTHETIC)
    }

    /// Returns whether `ACC_ENUM` is set.
    pub const fn is_enum(self) -> bool {
        self.has(Self::ENUM)
    }

    /// Returns whether `ACC_ANNOTATION` is set.
    pub const fn is_annotation(self) -> bool {
        self.has(Self::ANNOTATION)
    }

    /// Returns whether `ACC_CONSTRUCTOR` is set.
    pub const fn is_constructor(self) -> bool {
        self.has(Self::CONSTRUCTOR)
    }

    /// Returns the names of the set bits for `of`, in bit order, as
    /// `dexdump` prints them (`?` for a bit with no name there; bits above
    /// the eighteenth are not named).
    pub fn names(self, of: FlagsOf) -> impl Iterator<Item = &'static str> {
        let table = match of {
            FlagsOf::Class => &NAMES[0],
            FlagsOf::Method => &NAMES[1],
            FlagsOf::Field => &NAMES[2],
        };
        let bits = self.0;
        table
            .iter()
            .enumerate()
            .filter(move |(i, _)| bits & (1_u32 << i) != 0)
            .map(|(_, name)| *name)
    }

    /// Returns a value that formats the names for `of`, separated by spaces.
    pub fn display(self, of: FlagsOf) -> FlagsDisplay {
        FlagsDisplay { flags: self, of }
    }
}

impl fmt::Debug for AccessFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccessFlags({:#06x})", self.0)
    }
}

/// Formats [`AccessFlags`] for one kind of member (see [`AccessFlags::display`]).
#[derive(Debug, Clone, Copy)]
pub struct FlagsDisplay {
    /// The flags.
    flags: AccessFlags,
    /// What they belong to.
    of: FlagsOf,
}

impl fmt::Display for FlagsDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, name) in self.flags.names(self.of).enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_depend_on_the_member_kind() {
        let f = AccessFlags(0x0019);
        assert_eq!(f.display(FlagsOf::Field).to_string(), "PUBLIC STATIC FINAL");
        let m = AccessFlags(0x10001);
        assert_eq!(m.display(FlagsOf::Method).to_string(), "PUBLIC CONSTRUCTOR");
        let bit40 = AccessFlags(0x40);
        assert_eq!(bit40.display(FlagsOf::Field).to_string(), "VOLATILE");
        assert_eq!(bit40.display(FlagsOf::Method).to_string(), "BRIDGE");
        assert_eq!(bit40.display(FlagsOf::Class).to_string(), "?");
        assert_eq!(
            AccessFlags(0x4601).display(FlagsOf::Class).to_string(),
            "PUBLIC INTERFACE ABSTRACT ENUM"
        );
        assert_eq!(
            AccessFlags(0x4000_0000)
                .display(FlagsOf::Method)
                .to_string(),
            ""
        );
        assert_eq!(format!("{:?}", AccessFlags(1)), "AccessFlags(0x0001)");
    }

    #[test]
    fn named_tests() {
        let f = AccessFlags(AccessFlags::PUBLIC | AccessFlags::STATIC | AccessFlags::NATIVE);
        assert!(f.is_public() && f.is_static() && f.is_native());
        assert!(!f.is_private() && !f.is_protected() && !f.is_final() && !f.is_abstract());
        assert!(!f.is_interface() && !f.is_synthetic() && !f.is_enum() && !f.is_annotation());
        assert!(!f.is_constructor());
        assert_eq!(f.bits(), 0x109);
    }
}
