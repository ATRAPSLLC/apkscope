//! String roles and imports.
//!
//! [`StringRole`] says which id tables use a string: a type descriptor, a
//! member name, a shorty, a source file name. A string no id table uses is
//! text (constants, annotation values, debug names). [`Dex::string_roles`]
//! fills a caller slice in one linear pass over the id tables and class
//! definitions; code and annotations are not walked.
//!
//! Imports are the ids whose class the file does not define. The "defined"
//! bitmap over type ids is held by the caller ([`Dex::defined`]), so nothing
//! is allocated behind the caller's back.

use super::{
    Dex,
    ids::{FieldId, FieldIdx, MethodId, MethodIdx, StringIdx, TypeIdx},
};

/// Which id tables use a string. A bit set; zero is text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct StringRole(pub u8);

impl StringRole {
    /// A `type_id_item` names the string as a descriptor.
    pub const TYPE_DESCRIPTOR: u8 = 1;
    /// A field or method id names the string as the member's name.
    pub const MEMBER_NAME: u8 = 2;
    /// A proto id names the string as its shorty.
    pub const SHORTY: u8 = 4;
    /// A class definition names the string as its source file.
    pub const SOURCE_FILE: u8 = 8;

    /// Returns whether no id table uses the string.
    pub fn is_text(self) -> bool {
        self.0 == 0
    }

    /// Returns whether every bit of `role` is set.
    pub fn has(self, role: u8) -> bool {
        self.0 & role == role
    }
}

/// Sets `role` on string `idx` of `roles`, if the index is in the slice.
fn mark(roles: &mut [StringRole], idx: StringIdx, role: u8) {
    if let Some(r) = roles.get_mut(idx.as_usize()) {
        r.0 |= role;
    }
}

/// Returns whether bit `idx` of `bits` is set.
fn bit(bits: &[u64], idx: u32) -> bool {
    let word = usize::try_from(idx / 64).unwrap_or(usize::MAX);
    bits.get(word)
        .is_some_and(|w| w & (1_u64 << (idx % 64)) != 0)
}

impl<'a> Dex<'a> {
    /// Fills `roles`, indexed by string id, with the roles the id tables
    /// give each string. Entries past the string count are left alone;
    /// indices past the slice are ignored.
    pub fn string_roles(&self, roles: &mut [StringRole]) {
        for t in self.types() {
            mark(roles, t.descriptor_idx(), StringRole::TYPE_DESCRIPTOR);
        }
        for p in self.protos() {
            mark(roles, p.shorty_idx(), StringRole::SHORTY);
        }
        for f in self.fields() {
            mark(roles, f.name_idx(), StringRole::MEMBER_NAME);
        }
        for m in self.methods() {
            mark(roles, m.name_idx(), StringRole::MEMBER_NAME);
        }
        for c in self.class_defs() {
            if let Some(s) = c.source_file_idx() {
                mark(roles, s, StringRole::SOURCE_FILE);
            }
        }
    }

    /// Fills `bits` with one bit per type id, set for the types the file
    /// defines (the `class_idx` of a class definition). `bits` is cleared
    /// and resized by this call; it is the only allocation, and the caller's.
    pub fn defined(&self, bits: &mut Vec<u64>) {
        bits.clear();
        let words = self.types().len().div_ceil(64);
        bits.resize(words, 0);
        for c in self.class_defs() {
            let idx = c.class_idx().get();
            let word = usize::try_from(idx / 64).unwrap_or(usize::MAX);
            if let Some(w) = bits.get_mut(word) {
                *w |= 1_u64 << (idx % 64);
            }
        }
    }

    /// Returns the types the file does not define, by the bitmap of
    /// [`Dex::defined`].
    pub fn external_types<'d>(&'d self, defined: &'d [u64]) -> impl Iterator<Item = TypeIdx> + 'd {
        (0..self.types().len())
            .filter_map(|i| u32::try_from(i).ok())
            .filter(move |&i| !bit(defined, i))
            .map(TypeIdx)
    }

    /// Returns the field ids whose class the file does not define.
    pub fn external_fields<'d>(
        &'d self,
        defined: &'d [u64],
    ) -> impl Iterator<Item = (FieldIdx, FieldId<'a>)> + 'd {
        self.fields()
            .iter()
            .enumerate()
            .filter(move |(_, f)| !bit(defined, f.class_idx().get()))
            .filter_map(|(i, f)| u32::try_from(i).ok().map(|i| (FieldIdx(i), f)))
    }

    /// Returns the method ids whose class the file does not define.
    pub fn external_methods<'d>(
        &'d self,
        defined: &'d [u64],
    ) -> impl Iterator<Item = (MethodIdx, MethodId<'a>)> + 'd {
        self.methods()
            .iter()
            .enumerate()
            .filter(move |(_, m)| !bit(defined, m.class_idx().get()))
            .filter_map(|(i, m)| u32::try_from(i).ok().map(|i| (MethodIdx(i), m)))
    }
}
