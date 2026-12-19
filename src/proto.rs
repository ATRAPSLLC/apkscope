//! aapt2's protobuf resource formats, as an Android App Bundle holds them:
//! XML documents (`XmlNode`) and the resource table (`ResourceTable`).
//!
//! Every message is read on access from its bytes; a singular field given
//! more than once takes its last value, as protobuf parsers do. Nothing
//! recurses: a caller walks the tree through [`XmlElement::children`].
//! [`XmlNode::flatten`] writes a document as the binary XML `aapt2 convert`
//! makes of it, [`ProtoTable::flatten`] a table as its `resources.arsc`.
//!
//! | Message | Fields read |
//! |---|---|
//! | `XmlNode` | `element` 1, `text` 2, `source` 3 |
//! | `XmlElement` | `namespace_declaration` 1, `namespace_uri` 2, `name` 3, `attribute` 4, `child` 5 |
//! | `XmlNamespace` | `prefix` 1, `uri` 2, `source` 3 |
//! | `SourcePosition` | `line_number` 1 |
//! | `XmlAttribute` | `namespace_uri` 1, `name` 2, `value` 3, `resource_id` 5, `compiled_item` 6 |
//! | `Item` | `ref` 1, `str` 2, `raw_str` 3, `styled_str` 4, `file` 5, `id` 6, `prim` 7 |
//! | `Reference` | `type` 1, `id` 2, `name` 3, `is_dynamic` 5 (a `Boolean`, `value` 1) |
//! | `String`, `RawString` | `value` 1 |
//! | `StyledString` | `value` 1, `span` 2 (`tag` 1, `first_char` 2, `last_char` 3) |
//! | `FileReference` | `path` 1 |
//! | `Primitive` | `null_value` 1, `empty_value` 2, `float_value` 3, `dimension_value_deprecated` 4, `fraction_value_deprecated` 5, `int_decimal_value` 6, `int_hexadecimal_value` 7, `boolean_value` 8, colours 9 to 12, `dimension_value` 13, `fraction_value` 14 |
//! | `ResourceTable` | `package` 2, `overlayable` 3 (`name` 1, `source` 2, `actor` 3), `dynamic_ref_table` 5 (`package_id` 1, `package_name` 2) |
//! | `Package` | `package_id` 1, `package_name` 2, `type` 3 |
//! | `Type` | `type_id` 1, `name` 2, `entry` 3 |
//! | `Entry` | `entry_id` 1, `name` 2, `visibility` 3 (`level` 1, `staged_api` 4), `overlayable_item` 5 (`policy` 3, `overlayable_idx` 4), `config_value` 6, `staged_id` 7 (`staged_id` 2), `flag_disabled_config_value` 8 |
//! | `ConfigValue` | `config` 1, `value` 2 |
//! | `Configuration` | `mcc` 1 to `sdk_version` 24, `product` 25, `grammatical_gender` 26 |
//! | `Value` | `weak` 3, `item` 4, `compound_value` 5 |
//! | `CompoundValue` | `attr` 1, `style` 2, `styleable` 3, `array` 4, `plural` 5, `macro` 6 |
//! | `Attribute` | `format_flags` 1, `min_int` 2, `max_int` 3, `symbol` 4 (`name` 3, `value` 4, `type` 5) |
//! | `Style` | `parent` 1, `entry` 3 (`key` 3, `item` 4) |
//! | `Styleable` | `entry` 1 (`attr` 3) |
//! | `Array` | `element` 1 (`item` 3) |
//! | `Plural` | `entry` 1 (`arity` 3, `item` 4) |
//!
//! Source: `frameworks/base/tools/aapt2/Resources.proto` and
//! `Configuration.proto` at `android17-release`.

use core::iter::FusedIterator;

use crate::{
    arsc::{
        Config,
        config::{
            KEYSHIDDEN_NO, KEYSHIDDEN_SOFT, KEYSHIDDEN_YES, MASK_HDR, MASK_KEYSHIDDEN,
            MASK_LAYOUTDIR, MASK_NAVHIDDEN, MASK_SCREENLONG, MASK_SCREENROUND, MASK_SCREENSIZE,
            MASK_UI_MODE_NIGHT, MASK_UI_MODE_TYPE, MASK_WIDE_COLOR_GAMUT, NAVHIDDEN_NO,
            NAVHIDDEN_YES,
        },
    },
    error::{Error, Result},
    limits::Limits,
    proto::{flatten::Writer, resources::Table},
    res::{
        pool::Encoding,
        value::{
            DATA_NULL_EMPTY, TYPE_ATTRIBUTE, TYPE_DIMENSION, TYPE_DYNAMIC_ATTRIBUTE,
            TYPE_DYNAMIC_REFERENCE, TYPE_FLOAT, TYPE_FRACTION, TYPE_INT_BOOLEAN,
            TYPE_INT_COLOR_ARGB4, TYPE_INT_COLOR_ARGB8, TYPE_INT_COLOR_RGB4, TYPE_INT_COLOR_RGB8,
            TYPE_INT_DEC, TYPE_INT_HEX, TYPE_NULL, TYPE_REFERENCE,
        },
    },
    wire::{Field, Fields},
};

mod flatten;
mod resources;

/// Returns whether `id` names a resource (`ResourceId::is_valid`): a
/// package and a type.
fn valid(id: u32) -> bool {
    id & 0xff00_0000 != 0 && id & 0x00ff_0000 != 0
}

/// Returns the `Res_value` type and data a `Reference` message flattens to
/// (`Reference::Flatten`): a reference (`@`) or an attribute (`?`), dynamic
/// when marked so and its id valid; the id 0 when it has none. `None` for a
/// reference to a macro, which has no binary form.
///
/// # Errors
///
/// The error of a field that does not read.
fn reference_value(reference: Fields<'_>) -> Result<Option<(u8, u32)>> {
    let name = text(reference.clone(), 3)?.unwrap_or("");
    let kind = name
        .split('/')
        .next()
        .and_then(|before| before.rsplit(':').next())
        .unwrap_or("");
    if name.contains('/') && kind.split('.').next() == Some("macro") {
        return Ok(None);
    }
    let attribute = int(reference.clone(), 1)? == 1;
    let id = (int(reference.clone(), 2)? & 0xffff_ffff) as u32;
    let dynamic = valid(id)
        && match message(reference, 5)? {
            Some(flag) => int(flag, 1)? != 0,
            None => false,
        };
    let kind = match (attribute, dynamic) {
        (false, false) => TYPE_REFERENCE,
        (false, true) => TYPE_DYNAMIC_REFERENCE,
        (true, false) => TYPE_ATTRIBUTE,
        (true, true) => TYPE_DYNAMIC_ATTRIBUTE,
    };
    Ok(Some((kind, id)))
}

/// Reads a `Configuration` as aapt2 does (`DeserializeConfigFromPb`): each
/// qualifier set in turn on the configuration with none, an enumeration
/// value aapt2 does not know left unset.
///
/// # Errors
///
/// [`Error::Malformed`] for a locale aapt2 refuses
/// ([`Config::with_bcp47_tag`]); the error of a field that does not read.
fn configuration(fields: Fields<'_>) -> Result<Config> {
    let get = |number: u32| -> Result<u64> { int(fields.clone(), number) };
    let half = |number: u32| -> Result<u16> { Ok((get(number)? & 0xffff) as u16) };
    let mut config = Config::default().with_mcc(half(1)?).with_mnc(half(2)?);
    if let Some(field) = last(fields.clone(), 3)? {
        let tag = field.as_str().unwrap_or("");
        if !tag.is_empty() {
            config = config.with_bcp47_tag(tag).ok_or(Error::Malformed {
                what: "configuration locale",
                offset: field.offset,
            })?;
        }
    }
    let with = |value: u8, mask: u8, bits: Option<u8>| match bits {
        Some(bits) => (value & !mask) | bits,
        None => value,
    };
    let mut layout = config.screen_layout();
    layout = with(
        layout,
        MASK_LAYOUTDIR,
        match get(4)? {
            1 => Some(0x40),
            2 => Some(0x80),
            _ => None,
        },
    );
    config = config
        .with_smallest_screen_width_dp(half(9)?)
        .with_screen_width_dp(half(7)?)
        .with_screen_height_dp(half(8)?);
    layout = with(
        layout,
        MASK_SCREENSIZE,
        match get(10)? {
            size @ 1..=4 => Some(size as u8),
            _ => None,
        },
    );
    layout = with(
        layout,
        MASK_SCREENLONG,
        match get(11)? {
            1 => Some(0x20),
            2 => Some(0x10),
            _ => None,
        },
    );
    let mut layout2 = config.screen_layout2();
    layout2 = with(
        layout2,
        MASK_SCREENROUND,
        match get(12)? {
            1 => Some(0x02),
            2 => Some(0x01),
            _ => None,
        },
    );
    let mut color = config.color_mode();
    color = with(
        color,
        MASK_WIDE_COLOR_GAMUT,
        match get(13)? {
            1 => Some(0x02),
            2 => Some(0x01),
            _ => None,
        },
    );
    color = with(
        color,
        MASK_HDR,
        match get(14)? {
            1 => Some(0x08),
            2 => Some(0x04),
            _ => None,
        },
    );
    if let orientation @ 1..=3 = get(15)? {
        config = config.with_orientation(orientation as u8);
    }
    let mut ui = config.ui_mode();
    ui = with(
        ui,
        MASK_UI_MODE_TYPE,
        match get(16)? {
            kind @ 1..=7 => Some(kind as u8),
            _ => None,
        },
    );
    ui = with(
        ui,
        MASK_UI_MODE_NIGHT,
        match get(17)? {
            1 => Some(0x20),
            2 => Some(0x10),
            _ => None,
        },
    );
    config = config.with_density(half(18)?);
    if let touch @ 1..=3 = get(19)? {
        config = config.with_touchscreen(touch as u8);
    }
    let mut input = config.input_flags();
    input = with(
        input,
        MASK_KEYSHIDDEN,
        match get(20)? {
            1 => Some(KEYSHIDDEN_NO),
            2 => Some(KEYSHIDDEN_YES),
            3 => Some(KEYSHIDDEN_SOFT),
            _ => None,
        },
    );
    if let keyboard @ 1..=3 = get(21)? {
        config = config.with_keyboard(keyboard as u8);
    }
    input = with(
        input,
        MASK_NAVHIDDEN,
        match get(22)? {
            1 => Some(NAVHIDDEN_NO),
            2 => Some(NAVHIDDEN_YES),
            _ => None,
        },
    );
    if let navigation @ 1..=4 = get(23)? {
        config = config.with_navigation(navigation as u8);
    }
    Ok(config
        .with_screen_layout(layout)
        .with_screen_layout2(layout2)
        .with_color_mode(color)
        .with_ui_mode(ui)
        .with_input_flags(input)
        .with_screen_width(half(5)?)
        .with_screen_height(half(6)?)
        .with_sdk_version(half(24)?)
        .with_grammatical_inflection((get(26)? & 0xff) as u8))
}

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

    /// Returns the line of the node in its source (0 when not recorded).
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    pub fn line(&self) -> Result<u32> {
        line(self.fields.clone(), 3)
    }

    /// Returns the binary XML of the document this node is the root of, as
    /// `aapt2 convert` writes it (see the `flatten` module): its string pool
    /// in `encoding` (aapt2 writes a manifest in UTF-16, other documents in
    /// UTF-8), walked under `limits`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the node is no
    /// element; [`Error::LimitExceeded`] past
    /// [`Limits::xml_depth`] or [`Limits::xml_nodes`]; the error of a field
    /// that does not read.
    pub fn flatten(&self, encoding: Encoding, limits: &Limits) -> Result<Vec<u8>> {
        Writer::document(self, encoding, limits)
    }
}

/// Returns the line of the `SourcePosition` in field `number` of `fields`
/// (0 when absent).
fn line(fields: Fields<'_>, number: u32) -> Result<u32> {
    Ok(match message(fields, number)? {
        Some(position) => (int(position, 1)? & 0xffff_ffff) as u32,
        None => 0,
    })
}

/// A namespace declaration of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlNamespace<'a> {
    /// The prefix.
    pub prefix: &'a str,
    /// The URI.
    pub uri: &'a str,
    /// The line of the declaration in its source (0 when not recorded).
    pub line: u32,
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
        self.namespace_declarations()
            .map(|d| d.map(|d| (d.prefix, d.uri)))
    }

    /// Returns the namespace declarations, with their lines.
    pub fn namespace_declarations(
        &self,
    ) -> impl Iterator<Item = Result<XmlNamespace<'a>>> + use<'a> {
        repeated(self.fields.clone(), 1, |f| f).map(|r| {
            let f = r?;
            Ok(XmlNamespace {
                prefix: text(f.clone(), 1)?.unwrap_or(""),
                uri: text(f.clone(), 2)?.unwrap_or(""),
                line: line(f, 3)?,
            })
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

    /// Returns the `Res_value` type and data of a compiled reference
    /// ([`reference_value`]), `Some(None)` for one to a macro, `None` when
    /// the compiled value is no reference.
    ///
    /// # Errors
    ///
    /// The error of a field that does not read.
    fn compiled_reference(&self) -> Result<Option<Option<(u8, u32)>>> {
        let Some(item) = message(self.fields.clone(), 6)? else {
            return Ok(None);
        };
        message(item, 1)?.map(reference_value).transpose()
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

impl Primitive {
    /// Returns the `Res_value` type and data the primitive flattens to.
    pub fn res_value(self) -> (u8, u32) {
        match self {
            Primitive::Null => (TYPE_NULL, 0),
            Primitive::Empty => (TYPE_NULL, DATA_NULL_EMPTY),
            Primitive::Float(f) => (TYPE_FLOAT, f.to_bits()),
            Primitive::Dimension(d) => (TYPE_DIMENSION, d),
            Primitive::Fraction(f) => (TYPE_FRACTION, f),
            Primitive::IntDecimal(i) => (TYPE_INT_DEC, i.cast_unsigned()),
            Primitive::IntHex(i) => (TYPE_INT_HEX, i),
            Primitive::Boolean(b) => (TYPE_INT_BOOLEAN, if b { 0xffff_ffff } else { 0 }),
            Primitive::ColorArgb8(c) => (TYPE_INT_COLOR_ARGB8, c),
            Primitive::ColorRgb8(c) => (TYPE_INT_COLOR_RGB8, c),
            Primitive::ColorArgb4(c) => (TYPE_INT_COLOR_ARGB4, c),
            Primitive::ColorRgb4(c) => (TYPE_INT_COLOR_RGB4, c),
        }
    }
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
            4 | 13 => Primitive::Dimension(w),
            5 | 14 => Primitive::Fraction(w),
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

    /// Returns the binary resource table `aapt2 convert` writes of this one
    /// (`TableFlattener` with its default options), the `resources.arsc` an
    /// APK built from the bundle carries for the same resources. Its output
    /// is bounded by `limits.inflate_bytes`, its overlayables by
    /// `limits.table_items`.
    ///
    /// # Errors
    ///
    /// What aapt2 refuses: an entry without an id, two values in one
    /// configuration and product, a value or item with no kind, an
    /// overlayable without a policy or under a conflicting name, a package
    /// id mapped to two names, a name too long for its field, a reference
    /// to a macro or a map key without an id where it is written.
    /// [`Error::LimitExceeded`] past `limits.inflate_bytes`, or past
    /// `limits.table_items` overlayables; the error of a field that does not
    /// read.
    pub fn flatten(&self, limits: &Limits) -> Result<Vec<u8>> {
        Table::read(self.fields.clone(), limits)?.flatten(limits)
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

    /// Returns the configuration as aapt2 reads it, the one with no
    /// qualifier when the value states none.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a locale aapt2 refuses; the error of a field
    /// that does not read.
    pub fn configuration(&self) -> Result<Config> {
        match self.config()? {
            Some(fields) => configuration(fields),
            None => Ok(Config::default()),
        }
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
