//! The names a DEX file's entities have in Java source.
//!
//! A type is its Java name (`org.example.Main`, `int[]`, `org.example.Main$Inner`);
//! a field and a method are a [`Member`]: the Java name of the class that
//! names it and its own name, written qualified (`org.example.Main.count`) or
//! as a method reference (`org.example.Main::run`); a prototype is a
//! signature (`int(int, long)`); a method handle is the member it reaches;
//! and a call site is its bootstrap method and the name it binds
//! (`java.lang.invoke.LambdaMetafactory.metafactory::applyAsInt`).
//!
//! The names are read from the file's id sections as the file states them;
//! a descriptor that is no type descriptor is spelled as it stands.

use core::fmt;

use crate::{
    Dex, Limits,
    descriptor::TypeDescriptor,
    dex::{
        handle::HandleTarget,
        ids::{FieldIdx, MethodHandleIdx, MethodIdx, ProtoIdx, TypeIdx},
        map::ItemType,
        value::EncodedValue,
    },
    error::{Error, Result},
};

#[cfg(test)]
mod tests;

/// A field or method by the class that names it and its own name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The Java name of the class the reference names it through.
    pub class: String,
    /// Its own name (`count`, `run`, `<init>`).
    pub name: String,
}

impl Member {
    /// The member qualified by its class: `org.example.Main.count`.
    #[must_use]
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.class, self.name)
    }

    /// The member as a Java method reference: `org.example.Main::run`.
    #[must_use]
    pub fn reference(&self) -> String {
        format!("{}::{}", self.class, self.name)
    }
}

/// The member a method handle reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleName {
    /// A field, for the accessor kinds.
    Field(Member),
    /// A method, for the invoker kinds.
    Method(Member),
}

impl HandleName {
    /// The member reached, whatever its kind.
    #[must_use]
    pub const fn member(&self) -> &Member {
        match self {
            Self::Field(member) | Self::Method(member) => member,
        }
    }
}

/// A call site: the bootstrap method that links it and the name it binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteName {
    /// The bootstrap method (`java.lang.invoke.LambdaMetafactory.metafactory`).
    pub bootstrap: Member,
    /// The name it binds (`applyAsInt`).
    pub name: String,
}

impl fmt::Display for CallSiteName {
    /// `java.lang.invoke.LambdaMetafactory.metafactory::applyAsInt`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.bootstrap.qualified(), self.name)
    }
}

/// An entity a reference names, by the id section it indexes, with its
/// Java name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entity {
    /// A type (`java.lang.String`).
    Type(String),
    /// A field.
    Field(Member),
    /// A method.
    Method(Member),
    /// A prototype, as a signature (`int(int, long)`).
    Signature(String),
    /// A method handle, by the member it reaches.
    Handle(HandleName),
    /// A call site.
    CallSite(CallSiteName),
}

/// The Java names of a DEX file's entities.
#[derive(Debug, Clone, Copy)]
pub struct JavaNames<'d, 'a> {
    /// The file.
    dex: &'d Dex<'a>,
    /// The bounds a call site's arguments are read under.
    limits: &'d Limits,
}

impl<'d, 'a> JavaNames<'d, 'a> {
    /// The names of `dex`'s entities, a call site's read under `limits`.
    #[must_use]
    pub const fn new(dex: &'d Dex<'a>, limits: &'d Limits) -> Self {
        Self { dex, limits }
    }

    /// The entity entry `index` of the id section `section` is: a type, a
    /// field, a method, a prototype, a method handle or a call site. `None`
    /// for a section whose entries are no such entity (a string, which is
    /// its text, or a section no reference indexes).
    ///
    /// # Errors
    ///
    /// The errors of reading the entity.
    pub fn entity(&self, section: ItemType, index: u32) -> Result<Option<Entity>> {
        Ok(Some(match section {
            ItemType::TypeId => Entity::Type(self.type_name(TypeIdx(index))?),
            ItemType::FieldId => Entity::Field(self.field(FieldIdx(index))?),
            ItemType::MethodId => Entity::Method(self.method(MethodIdx(index))?),
            ItemType::ProtoId => Entity::Signature(self.signature(ProtoIdx(index))?),
            ItemType::MethodHandle => Entity::Handle(self.handle(MethodHandleIdx(index))?),
            ItemType::CallSiteId => Entity::CallSite(self.call_site(index)?),
            _ => return Ok(None),
        }))
    }

    /// The Java name of type `index` (`java.lang.String`, `int[]`).
    ///
    /// # Errors
    ///
    /// The errors of reading the type's descriptor.
    pub fn type_name(&self, index: TypeIdx) -> Result<String> {
        Ok(java(self.dex.type_descriptor(index)?.raw()))
    }

    /// Field `index`: its class's Java name and its own name.
    ///
    /// # Errors
    ///
    /// The errors of reading the field reference and its strings.
    pub fn field(&self, index: FieldIdx) -> Result<Member> {
        let field = self.dex.field(index)?;
        Ok(Member {
            class: java(field.class_descriptor()?.raw()),
            name: field.name()?.to_str_lossy().into_owned(),
        })
    }

    /// Method `index`: its class's Java name and its own name.
    ///
    /// # Errors
    ///
    /// The errors of reading the method reference and its strings.
    pub fn method(&self, index: MethodIdx) -> Result<Member> {
        let method = self.dex.method(index)?;
        Ok(Member {
            class: java(method.class_descriptor()?.raw()),
            name: method.name()?.to_str_lossy().into_owned(),
        })
    }

    /// Prototype `index` as a Java signature: its return type, then its
    /// parameter types in parentheses (`int(int, long)`).
    ///
    /// # Errors
    ///
    /// The errors of reading the prototype and its types.
    pub fn signature(&self, index: ProtoIdx) -> Result<String> {
        let proto = self.dex.proto(index)?;
        let mut parameters = Vec::new();
        for parameter in proto.parameters.iter() {
            parameters.push(self.type_name(parameter)?);
        }
        Ok(format!(
            "{}({})",
            self.type_name(proto.return_type())?,
            parameters.join(", ")
        ))
    }

    /// The member method handle `index` reaches.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] for an index past the file's handles; the errors
    /// of reading the member.
    pub fn handle(&self, index: MethodHandleIdx) -> Result<HandleName> {
        let handles = self.dex.method_handles();
        let handle = handles
            .get(usize::try_from(index.get()).unwrap_or(usize::MAX))
            .ok_or(Error::BadIndex {
                what: "a method handle reference",
                index: index.get(),
                count: u32::try_from(handles.len()).unwrap_or(u32::MAX),
            })?;
        Ok(match handle.target() {
            HandleTarget::Field(field) => HandleName::Field(self.field(field)?),
            HandleTarget::Method(method) => HandleName::Method(self.method(method)?),
        })
    }

    /// Call site `index`: the bootstrap method its arguments start with and
    /// the name they bind.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] for an index past the file's call sites;
    /// [`Error::Malformed`] for a call site whose arguments do not start
    /// with a method handle and a string, which ART does not link; the
    /// errors of reading its arguments.
    pub fn call_site(&self, index: u32) -> Result<CallSiteName> {
        let sites = self.dex.call_sites();
        let site = sites
            .get(usize::try_from(index).unwrap_or(usize::MAX))
            .ok_or(Error::BadIndex {
                what: "a call site reference",
                index,
                count: u32::try_from(sites.len()).unwrap_or(u32::MAX),
            })?;
        let malformed = || Error::Malformed {
            what: "a call site's bootstrap and name",
            offset: usize::try_from(site.call_site_off()).unwrap_or(usize::MAX),
        };
        let array = self
            .dex
            .encoded_array_at(site.call_site_off(), self.limits)?;
        let mut values = array.iter();
        let Some(EncodedValue::MethodHandle(bootstrap)) = values.next().transpose()? else {
            return Err(malformed());
        };
        let Some(EncodedValue::String(name)) = values.next().transpose()? else {
            return Err(malformed());
        };
        Ok(CallSiteName {
            bootstrap: self.handle(bootstrap)?.member().clone(),
            name: self.dex.string(name)?.to_str_lossy().into_owned(),
        })
    }
}

/// The Java name of the descriptor `raw`, or the descriptor as it stands
/// when it is none.
fn java(raw: &[u8]) -> String {
    match TypeDescriptor::parse(raw) {
        Ok(descriptor) => descriptor.java().to_string(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}
