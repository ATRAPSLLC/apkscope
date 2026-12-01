//! Prototypes, field and method references, and member keys.
//!
//! [`FieldRef`] and [`MethodRef`] resolve their class, name and type or
//! prototype on demand. [`MemberKey`] formats a member as
//! `Lpkg/Class;->name(Lparam;)Lret;` (method) or `Lpkg/Class;->name:Ltype;`
//! (field), the key every consumer joins on.
//!
//! Sources: `art/libdexfile/dex/dex_file_structs.h` (`ProtoId`, `FieldId`,
//! `MethodId`), `dex_file.cc` (`PrettyMethod`, `PrettyField` for the shape of
//! the names).

use core::fmt;

use crate::{error::Result, lossy};

use super::{
    Dex,
    ids::{FieldId, FieldIdx, MethodId, MethodIdx, ProtoId, ProtoIdx, TypeIdx, TypeList},
    mutf8::DexStr,
};

/// A method prototype: shorty, return type, parameter types.
#[derive(Debug, Clone, Copy)]
pub struct Proto<'a> {
    /// The prototype's index.
    pub index: ProtoIdx,
    /// The `proto_id_item`.
    pub id: ProtoId<'a>,
    /// The shorty descriptor.
    pub shorty: DexStr<'a>,
    /// The parameter types.
    pub parameters: TypeList<'a>,
}

impl Proto<'_> {
    /// Returns the return type.
    pub fn return_type(&self) -> TypeIdx {
        self.id.return_type_idx()
    }
}

/// A field reference, resolved on demand.
#[derive(Debug, Clone, Copy)]
pub struct FieldRef<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The field's index.
    index: FieldIdx,
    /// The `field_id_item`.
    id: FieldId<'a>,
}

impl<'d, 'a> FieldRef<'d, 'a> {
    /// Returns the field's index.
    pub fn index(&self) -> FieldIdx {
        self.index
    }

    /// Returns the `field_id_item`.
    pub fn id(&self) -> FieldId<'a> {
        self.id
    }

    /// Returns the defining class's descriptor.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::type_descriptor`].
    pub fn class_descriptor(&self) -> Result<DexStr<'a>> {
        self.dex.type_descriptor(self.id.class_idx())
    }

    /// Returns the field's name.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::string`].
    pub fn name(&self) -> Result<DexStr<'a>> {
        self.dex.string(self.id.name_idx())
    }

    /// Returns the field type's descriptor.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::type_descriptor`].
    pub fn type_descriptor(&self) -> Result<DexStr<'a>> {
        self.dex.type_descriptor(self.id.type_idx())
    }

    /// Resolves the parts of the member key.
    ///
    /// # Errors
    ///
    /// The first error resolving the class, the name or the type.
    pub fn key(&self) -> Result<MemberKey<'d, 'a>> {
        Ok(MemberKey {
            dex: self.dex,
            class: self.class_descriptor()?,
            name: self.name()?,
            shape: KeyShape::Field(self.type_descriptor()?),
        })
    }
}

/// A method reference, resolved on demand.
#[derive(Debug, Clone, Copy)]
pub struct MethodRef<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The method's index.
    index: MethodIdx,
    /// The `method_id_item`.
    id: MethodId<'a>,
}

impl<'d, 'a> MethodRef<'d, 'a> {
    /// Returns the method's index.
    pub fn index(&self) -> MethodIdx {
        self.index
    }

    /// Returns the `method_id_item`.
    pub fn id(&self) -> MethodId<'a> {
        self.id
    }

    /// Returns the defining class's descriptor.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::type_descriptor`].
    pub fn class_descriptor(&self) -> Result<DexStr<'a>> {
        self.dex.type_descriptor(self.id.class_idx())
    }

    /// Returns the method's name.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::string`].
    pub fn name(&self) -> Result<DexStr<'a>> {
        self.dex.string(self.id.name_idx())
    }

    /// Returns the method's prototype.
    ///
    /// # Errors
    ///
    /// The errors of [`Dex::proto`].
    pub fn proto(&self) -> Result<Proto<'a>> {
        self.dex.proto(self.id.proto_idx())
    }

    /// Resolves the parts of the member key; every parameter type is
    /// resolved once here, so formatting the key cannot fail.
    ///
    /// # Errors
    ///
    /// The first error resolving the class, the name, the prototype or one
    /// of its types.
    pub fn key(&self) -> Result<MemberKey<'d, 'a>> {
        let proto = self.proto()?;
        for t in proto.parameters.iter() {
            self.dex.type_descriptor(t)?;
        }
        let ret = self.dex.type_descriptor(proto.return_type())?;
        Ok(MemberKey {
            dex: self.dex,
            class: self.class_descriptor()?,
            name: self.name()?,
            shape: KeyShape::Method {
                parameters: proto.parameters,
                ret,
            },
        })
    }
}

/// The member-specific part of a [`MemberKey`].
#[derive(Debug, Clone, Copy)]
enum KeyShape<'a> {
    /// A field and its type.
    Field(DexStr<'a>),
    /// A method's parameters and return type.
    Method {
        /// The parameter types.
        parameters: TypeList<'a>,
        /// The return type's descriptor.
        ret: DexStr<'a>,
    },
}

/// The resolved parts of a member, formatting as its key.
///
/// MUTF-8 that is not valid UTF-8 is written with U+FFFD; the raw strings are
/// available from the reference itself.
#[derive(Debug, Clone, Copy)]
pub struct MemberKey<'d, 'a> {
    /// The file, to resolve parameter types while formatting.
    dex: &'d Dex<'a>,
    /// The class descriptor.
    class: DexStr<'a>,
    /// The member name.
    name: DexStr<'a>,
    /// Field type or method signature.
    shape: KeyShape<'a>,
}

impl MemberKey<'_, '_> {
    /// Returns whether the key is a method's.
    pub fn is_method(&self) -> bool {
        matches!(self.shape, KeyShape::Method { .. })
    }
}

/// Writes a string's display form.
fn put(f: &mut fmt::Formatter<'_>, s: &DexStr<'_>) -> fmt::Result {
    lossy::write(f, s.to_str_lossy().as_bytes())
}

impl fmt::Display for MemberKey<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        put(f, &self.class)?;
        f.write_str("->")?;
        put(f, &self.name)?;
        match self.shape {
            KeyShape::Field(ty) => {
                f.write_str(":")?;
                put(f, &ty)
            }
            KeyShape::Method { parameters, ret } => {
                f.write_str("(")?;
                for t in parameters.iter() {
                    // Resolved once by `MethodRef::key`; the same data resolves again.
                    if let Ok(d) = self.dex.type_descriptor(t) {
                        put(f, &d)?;
                    }
                }
                f.write_str(")")?;
                put(f, &ret)
            }
        }
    }
}

impl<'a> Dex<'a> {
    /// Returns the prototype at `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`](crate::error::Error::BadIndex) for an index out of
    /// range; the errors of reading the shorty and the parameter list.
    pub fn proto(&self, idx: ProtoIdx) -> Result<Proto<'a>> {
        let id = Self::item(self.protos(), idx.get(), "dex proto_idx")?;
        Ok(Proto {
            index: idx,
            id,
            shorty: self.string(id.shorty_idx())?,
            parameters: self.type_list(id.parameters_off())?,
        })
    }

    /// Returns the field reference at `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`](crate::error::Error::BadIndex) for an index out of range.
    pub fn field<'d>(&'d self, idx: FieldIdx) -> Result<FieldRef<'d, 'a>> {
        let id = Self::item(self.fields(), idx.get(), "dex field_idx")?;
        Ok(FieldRef {
            dex: self,
            index: idx,
            id,
        })
    }

    /// Returns the method reference at `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`](crate::error::Error::BadIndex) for an index out of range.
    pub fn method<'d>(&'d self, idx: MethodIdx) -> Result<MethodRef<'d, 'a>> {
        let id = Self::item(self.methods(), idx.get(), "dex method_idx")?;
        Ok(MethodRef {
            dex: self,
            index: idx,
            id,
        })
    }
}
