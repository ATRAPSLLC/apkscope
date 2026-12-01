//! aapt2's protobuf resource formats, as an Android App Bundle holds them:
//! XML documents (`XmlNode`) and the resource table (`ResourceTable`).
//!
//! Every message is read on access from its bytes; a singular field given
//! more than once takes its last value, as protobuf parsers do. Nothing
//! recurses: a caller walks the tree through [`XmlElement::children`].
//!
//! | Message | Fields read |
//! |---|---|
//! | `XmlNode` | `element` 1, `text` 2 |
//! | `XmlElement` | `namespace_declaration` 1, `namespace_uri` 2, `name` 3, `attribute` 4, `child` 5 |
//! | `XmlNamespace` | `prefix` 1, `uri` 2 |
//! | `XmlAttribute` | `namespace_uri` 1, `name` 2, `value` 3, `resource_id` 5, `compiled_item` 6 |
//! | `Item` | `ref` 1, `str` 2, `raw_str` 3, `styled_str` 4, `file` 5, `id` 6, `prim` 7 |
//! | `Reference` | `type` 1, `id` 2, `name` 3 |
//! | `Primitive` | `null_value` 1, `empty_value` 2, `float_value` 3, `int_decimal_value` 6, `int_hexadecimal_value` 7, `boolean_value` 8, colours 9 to 12, `dimension_value` 13, `fraction_value` 14 |
//! | `ResourceTable` | `package` 2 |
//! | `Package` | `package_id` 1, `package_name` 2, `type` 3 |
//! | `Type` | `type_id` 1, `name` 2, `entry` 3 |
//! | `Entry` | `entry_id` 1, `name` 2, `config_value` 6 |
//! | `ConfigValue` | `config` 1, `value` 2 |
//! | `Value` | `item` 4, `compound_value` 5 |
//!
//! Source: `frameworks/base/tools/aapt2/Resources.proto` at
//! `android17-release`.

use core::iter::FusedIterator;

use crate::{
    error::Result,
    wire::{Field, Fields},
};

/// Returns the last field `number` of `fields`.
fn last<'a>(fields: Fields<'a>, number: u32) -> Result<Option<Field<'a>>> {
    let mut found = None;
    for f in fields {
        let f = f?;
        if f.number == number {
            found = Some(f);
        }
    }
    Ok(found)
}

/// Returns the last field `number` of `fields` as text (`None` for
/// invalid UTF-8 or an absent field).
fn text<'a>(fields: Fields<'a>, number: u32) -> Result<Option<&'a str>> {
    Ok(last(fields, number)?.and_then(|f| f.as_str()))
}

/// Returns the last field `number` of `fields` as an integer (0 when
/// absent, the proto3 default).
fn int(fields: Fields<'_>, number: u32) -> Result<u64> {
    Ok(last(fields, number)?.and_then(|f| f.as_u64()).unwrap_or(0))
}

/// Returns the last field `number` of `fields` as a message.
fn message<'a>(fields: Fields<'a>, number: u32) -> Result<Option<Fields<'a>>> {
    Ok(last(fields, number)?.and_then(|f| f.message()))
}

/// The fields `number` of `fields`, each as a message, built with `make`.
fn repeated<'a, T>(
    fields: Fields<'a>,
    number: u32,
    make: fn(Fields<'a>) -> T,
) -> impl Iterator<Item = Result<T>> + use<'a, T> {
    fields
        .filter(move |f| f.as_ref().map_or(true, |f| f.number == number))
        .map(move |f| Ok(make(f?.message().unwrap_or(Fields::new(&[], 0, 0)))))
}

/// A node of an XML document: an element or text.
#[derive(Debug, Clone)]
pub struct XmlNode<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> XmlNode<'a> {
    /// Returns the node encoded in `data` (a whole document is one node).
    pub fn parse(data: &'a [u8]) -> Self {
        XmlNode {
            fields: Fields::of(data),
        }
    }

    /// Returns the element, if the node is one.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn element(&self) -> Result<Option<XmlElement<'a>>> {
        Ok(message(self.fields.clone(), 1)?.map(|fields| XmlElement { fields }))
    }

    /// Returns the text, if the node is text.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn text(&self) -> Result<Option<&'a str>> {
        text(self.fields.clone(), 2)
    }
}

/// An XML element.
#[derive(Debug, Clone)]
pub struct XmlElement<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> XmlElement<'a> {
    /// Returns the namespace URI.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn namespace_uri(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 2)?.unwrap_or(""))
    }

    /// Returns the name.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn name(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 3)?.unwrap_or(""))
    }

    /// Returns the namespace declarations: prefix and URI.
    pub fn namespaces(&self) -> impl Iterator<Item = Result<(&'a str, &'a str)>> + use<'a> {
        repeated(self.fields.clone(), 1, |f| f).map(|r| {
            let f = r?;
            Ok((text(f.clone(), 1)?.unwrap_or(""), text(f, 2)?.unwrap_or("")))
        })
    }

    /// Returns the attributes.
    pub fn attributes(&self) -> impl Iterator<Item = Result<XmlAttribute<'a>>> + use<'a> {
        repeated(self.fields.clone(), 4, |fields| XmlAttribute { fields })
    }

    /// Returns the child nodes.
    pub fn children(&self) -> impl Iterator<Item = Result<XmlNode<'a>>> + use<'a> {
        repeated(self.fields.clone(), 5, |fields| XmlNode { fields })
    }

    /// Returns the first attribute with resource id `id`.
    ///
    /// # Errors
    ///
    /// The error of an attribute before it that does not read.
    pub fn find(&self, id: u32) -> Result<Option<XmlAttribute<'a>>> {
        for a in self.attributes() {
            let a = a?;
            if a.resource_id()? == id {
                return Ok(Some(a));
            }
        }
        Ok(None)
    }

    /// Returns the first attribute with namespace URI `namespace` and name
    /// `name`.
    ///
    /// # Errors
    ///
    /// The error of an attribute before it that does not read.
    pub fn find_name(&self, namespace: &str, name: &str) -> Result<Option<XmlAttribute<'a>>> {
        for a in self.attributes() {
            let a = a?;
            if a.namespace_uri()? == namespace && a.name()? == name {
                return Ok(Some(a));
            }
        }
        Ok(None)
    }
}

/// An XML attribute.
#[derive(Debug, Clone)]
pub struct XmlAttribute<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> XmlAttribute<'a> {
    /// Returns the namespace URI.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn namespace_uri(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 1)?.unwrap_or(""))
    }

    /// Returns the name.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn name(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 2)?.unwrap_or(""))
    }

    /// Returns the value as written in the source.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn value(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 3)?.unwrap_or(""))
    }

    /// Returns the attribute's resource id (0 for none).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn resource_id(&self) -> Result<u32> {
        Ok((int(self.fields.clone(), 5)? & 0xffff_ffff) as u32)
    }

    /// Returns the compiled value.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn compiled(&self) -> Result<Option<Item<'a>>> {
        message(self.fields.clone(), 6)?.map(Item::read).transpose()
    }
}

/// A primitive value (`Primitive`).
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Primitive {
    /// `@null`.
    Null,
    /// `@empty`.
    Empty,
    /// A float.
    Float(f32),
    /// A dimension, encoded as `Res_value` data.
    Dimension(u32),
    /// A fraction, encoded as `Res_value` data.
    Fraction(u32),
    /// A decimal integer.
    IntDecimal(i32),
    /// A hexadecimal integer.
    IntHex(u32),
    /// A boolean.
    Boolean(bool),
    /// A colour `#AARRGGBB`.
    ColorArgb8(u32),
    /// A colour `#RRGGBB`.
    ColorRgb8(u32),
    /// A colour `#ARGB`.
    ColorArgb4(u32),
    /// A colour `#RGB`.
    ColorRgb4(u32),
}

/// A compiled value (`Item`).
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Item<'a> {
    /// A reference: whether to an attribute, the id, the name.
    Reference {
        /// Whether it names an attribute (`?`) rather than a resource (`@`).
        attribute: bool,
        /// The id (0 when only named).
        id: u32,
        /// The name.
        name: &'a str,
    },
    /// A string.
    Str(&'a str),
    /// A raw string.
    RawStr(&'a str),
    /// A styled string (its text).
    StyledStr(&'a str),
    /// A file: its path.
    File(&'a str),
    /// An id.
    Id,
    /// A primitive.
    Primitive(Primitive),
    /// A kind this reader does not name.
    Other,
}

impl<'a> Item<'a> {
    /// Reads an item from its fields.
    fn read(fields: Fields<'a>) -> Result<Self> {
        let mut item = Item::Other;
        for f in fields {
            let f = f?;
            let Some(m) = f.message() else { continue };
            item = match f.number {
                1 => Item::Reference {
                    attribute: int(m.clone(), 1)? == 1,
                    id: (int(m.clone(), 2)? & 0xffff_ffff) as u32,
                    name: text(m, 3)?.unwrap_or(""),
                },
                2 => Item::Str(text(m, 1)?.unwrap_or("")),
                3 => Item::RawStr(text(m, 1)?.unwrap_or("")),
                4 => Item::StyledStr(text(m, 1)?.unwrap_or("")),
                5 => Item::File(text(m, 1)?.unwrap_or("")),
                6 => Item::Id,
                7 => Item::Primitive(primitive(m)?),
                _ => item,
            };
        }
        Ok(item)
    }
}

/// Reads a `Primitive` (the last of its oneof fields).
fn primitive(fields: Fields<'_>) -> Result<Primitive> {
    let mut p = Primitive::Null;
    for f in fields {
        let f = f?;
        let v = f.as_u64().unwrap_or(0);
        let w = (v & 0xffff_ffff) as u32;
        p = match f.number {
            1 => Primitive::Null,
            2 => Primitive::Empty,
            3 => Primitive::Float(f32::from_bits(w)),
            13 => Primitive::Dimension(w),
            14 => Primitive::Fraction(w),
            6 => Primitive::IntDecimal(w.cast_signed()),
            7 => Primitive::IntHex(w),
            8 => Primitive::Boolean(v != 0),
            9 => Primitive::ColorArgb8(w),
            10 => Primitive::ColorRgb8(w),
            11 => Primitive::ColorArgb4(w),
            12 => Primitive::ColorRgb4(w),
            _ => p,
        };
    }
    Ok(p)
}

/// A resource table (`ResourceTable`).
#[derive(Debug, Clone)]
pub struct ProtoTable<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ProtoTable<'a> {
    /// Returns the table encoded in `data`.
    pub fn parse(data: &'a [u8]) -> Self {
        ProtoTable {
            fields: Fields::of(data),
        }
    }

    /// Returns the packages.
    pub fn packages(&self) -> impl Iterator<Item = Result<ProtoPackage<'a>>> + use<'a> {
        repeated(self.fields.clone(), 2, |fields| ProtoPackage { fields })
    }
}

/// Reads the `id` (field 1) of an id message at field 1 of `fields`.
fn id_of(fields: Fields<'_>) -> Result<u32> {
    Ok(match message(fields, 1)? {
        Some(m) => (int(m, 1)? & 0xffff_ffff) as u32,
        None => 0,
    })
}

/// A package of a table.
#[derive(Debug, Clone)]
pub struct ProtoPackage<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ProtoPackage<'a> {
    /// Returns the package id.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn id(&self) -> Result<u32> {
        id_of(self.fields.clone())
    }

    /// Returns the package name.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn name(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 2)?.unwrap_or(""))
    }

    /// Returns the types.
    pub fn types(&self) -> impl Iterator<Item = Result<ProtoType<'a>>> + use<'a> {
        repeated(self.fields.clone(), 3, |fields| ProtoType { fields })
    }
}

/// A type of a package.
#[derive(Debug, Clone)]
pub struct ProtoType<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ProtoType<'a> {
    /// Returns the type id.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn id(&self) -> Result<u32> {
        id_of(self.fields.clone())
    }

    /// Returns the type name.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn name(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 2)?.unwrap_or(""))
    }

    /// Returns the entries.
    pub fn entries(&self) -> impl Iterator<Item = Result<ProtoEntry<'a>>> + use<'a> {
        repeated(self.fields.clone(), 3, |fields| ProtoEntry { fields })
    }
}

/// An entry of a type.
#[derive(Debug, Clone)]
pub struct ProtoEntry<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ProtoEntry<'a> {
    /// Returns the entry id.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn id(&self) -> Result<u32> {
        id_of(self.fields.clone())
    }

    /// Returns the entry name.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn name(&self) -> Result<&'a str> {
        Ok(text(self.fields.clone(), 2)?.unwrap_or(""))
    }

    /// Returns the values per configuration.
    pub fn values(&self) -> impl Iterator<Item = Result<ProtoConfigValue<'a>>> + use<'a> {
        repeated(self.fields.clone(), 6, |fields| ProtoConfigValue { fields })
    }
}

/// A value in one configuration.
#[derive(Debug, Clone)]
pub struct ProtoConfigValue<'a> {
    /// The message's fields.
    fields: Fields<'a>,
}

impl<'a> ProtoConfigValue<'a> {
    /// Returns the configuration message (`aapt.pb.Configuration`), as fields.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn config(&self) -> Result<Option<Fields<'a>>> {
        message(self.fields.clone(), 1)
    }

    /// Returns the item, for a simple value.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn item(&self) -> Result<Option<Item<'a>>> {
        match message(self.fields.clone(), 2)? {
            Some(value) => message(value, 4)?.map(Item::read).transpose(),
            None => Ok(None),
        }
    }

    /// Returns whether the value is compound (an attribute, style,
    /// styleable, array or plural).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn is_compound(&self) -> Result<bool> {
        Ok(match message(self.fields.clone(), 2)? {
            Some(value) => last(value, 5)?.is_some(),
            None => false,
        })
    }
}

impl FusedIterator for XmlNodeWalk<'_> {}

/// The nodes of a document in document order, each with its depth (0 for
/// the root), walked with an explicit stack of at most `max_depth`
/// levels: deeper nodes are not visited.
#[derive(Debug, Clone)]
pub struct XmlNodeWalk<'a> {
    /// The stack: each level's remaining children.
    stack: [Option<Fields<'a>>; 64],
    /// Levels in use.
    depth: usize,
    /// The root, before it is yielded.
    root: Option<XmlNode<'a>>,
    /// The most levels.
    max_depth: usize,
}

impl<'a> XmlNodeWalk<'a> {
    /// Returns the walk from `root`, at most `max_depth` levels deep (and at
    /// most 64).
    pub fn new(root: XmlNode<'a>, max_depth: u32) -> Self {
        XmlNodeWalk {
            stack: [const { None }; 64],
            depth: 0,
            root: Some(root),
            max_depth: (max_depth as usize).min(64),
        }
    }

    /// Enters `node`'s children, if it is an element within the depth.
    fn enter(&mut self, node: &XmlNode<'a>) {
        if self.depth >= self.max_depth {
            return;
        }
        if let Ok(Some(e)) = node.element()
            && let Some(slot) = self.stack.get_mut(self.depth)
        {
            *slot = Some(e.fields.clone());
            self.depth = self.depth.saturating_add(1);
        }
    }
}

impl<'a> Iterator for XmlNodeWalk<'a> {
    type Item = Result<(XmlNode<'a>, usize)>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(root) = self.root.take() {
            self.enter(&root);
            return Some(Ok((root, 0)));
        }
        loop {
            let level = self.depth.checked_sub(1)?;
            let fields = self.stack.get_mut(level)?.as_mut()?;
            match fields.next() {
                None => {
                    if let Some(slot) = self.stack.get_mut(level) {
                        *slot = None;
                    }
                    self.depth = level;
                }
                Some(Err(e)) => {
                    self.depth = 0;
                    return Some(Err(e));
                }
                Some(Ok(f)) if f.number == 5 => {
                    let node = XmlNode {
                        fields: f.message().unwrap_or(Fields::new(&[], 0, 0)),
                    };
                    self.enter(&node);
                    return Some(Ok((node, level.saturating_add(1))));
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
