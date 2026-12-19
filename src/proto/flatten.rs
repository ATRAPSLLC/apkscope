//! Binary XML from an aapt2 protobuf document, as `aapt2 convert` writes it
//! (`XmlFlattener`), so a reader of binary XML reads an App Bundle's
//! documents as the APKs built from it carry them.
//!
//! The walk is the flattener's, without recursion: each element writes its
//! namespace declarations (the tools namespace dropped), its start with its
//! attributes, its children, its end, then its declarations closed in
//! reverse. An attribute with a resource id is named in the pool at that
//! id's priority, so the pool sorts those names first by id and the resource
//! map lists their ids; every other string sorts after them by its bytes.
//! Attributes are ordered by resource id, then those without one by
//! namespace and name; the tools namespace's are dropped. A compiled string
//! is written as a string value; any other compiled item as the `Res_value`
//! it flattens to, with no raw value; an attribute with no compiled item as
//! its text with its escapes resolved (`StringBuilder`, spaces kept). A
//! text node is trimmed, its trimmed ends each kept as one space, and
//! dropped when nothing is left.
//!
//! One departure: aapt2 writes a raw, styled or file string item with an
//! index into a pool it does not write; here it is a string value of its
//! text.
//!
//! Source: `frameworks/base/tools/aapt2` at `android17-release`:
//! `format/binary/XmlFlattener.cpp`, `format/proto/ProtoDeserialize.cpp`
//! (`DeserializeXmlFromPb`), `ResourceValues.cpp` (`Reference::Flatten`,
//! `Id::Flatten`), `ResourceUtils.cpp` (`StringBuilder::AppendText`),
//! `cmd/Convert.cpp` (a manifest in UTF-16, other documents in UTF-8, raw
//! values not kept); `libs/androidfw/StringPool.cpp` (`Sort`).

use core::cmp::Ordering;
use std::{borrow::Cow, collections::HashMap};

use crate::{
    error::{Error, Result},
    limits::Limits,
    proto::{Item, XmlAttribute, XmlElement, XmlNamespace, XmlNode, valid},
    res::{
        chunk::{
            XML, XML_CDATA, XML_END_ELEMENT, XML_END_NAMESPACE, XML_RESOURCE_MAP,
            XML_START_ELEMENT, XML_START_NAMESPACE,
        },
        pool::{Encoding, StringPool},
        value::{TYPE_INT_BOOLEAN, TYPE_STRING},
    },
};

/// The tools namespace, which the flattener drops.
const TOOLS: &str = "http://schemas.android.com/tools";

/// The resource id of `android:id`, whose attribute `idIndex` names.
const ID_ATTRIBUTE: u32 = 0x0101_00d0;

/// A string reference to nothing, and a comment never written.
const NONE: u32 = 0xffff_ffff;

/// The priority of a string with no resource id (`kLowPriority`).
const LOW: u32 = 0xffff_ffff;

/// The size of a node chunk's header (`ResXMLTree_node`).
const NODE_HEADER: u16 = 16;

/// The size of an element's start (`ResXMLTree_attrExt`) and of one
/// attribute (`ResXMLTree_attribute`).
const ATTRIBUTES_START: u16 = 20;

/// The size of one attribute (`ResXMLTree_attribute`).
const ATTRIBUTE_SIZE: u16 = 20;

/// Returns whether `c` is a space as C's `isspace` reads one.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// Returns `value` with its escapes resolved, as `StringBuilder` with spaces
/// kept reads an attribute: `\t`, `\n`, `\uXXXX` (at most four hex digits),
/// any other escaped character as itself, a final backslash dropped. An
/// invalid `\u` sequence ends the text there, as aapt2 keeps what it read.
fn unescape(value: &str) -> Cow<'_, str> {
    if !value.contains('\\') {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            None => {}
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('u') => {
                let mut code = 0u32;
                for _ in 0..4 {
                    let Some(digit) = chars.clone().next() else {
                        break;
                    };
                    let Some(d) = digit.to_digit(16) else {
                        return Cow::Owned(out);
                    };
                    chars.next();
                    code = (code << 4) | d;
                }
                match char::from_u32(code) {
                    Some(c) => out.push(c),
                    None => return Cow::Owned(out),
                }
            }
            Some(other) => out.push(other),
        }
    }
    Cow::Owned(out)
}

/// Returns a text node's text as the flattener writes it, or `None` when
/// only space is left.
fn cdata(text: &str) -> Option<Cow<'_, str>> {
    let trimmed = text.trim_matches(space);
    if trimmed.is_empty() {
        return None;
    }
    let before = text.starts_with(space);
    let after = text.ends_with(space);
    if !before && !after {
        return Some(Cow::Borrowed(trimmed));
    }
    let mut out = String::with_capacity(trimmed.len().saturating_add(2));
    if before {
        out.push(' ');
    }
    out.push_str(trimmed);
    if after {
        out.push(' ');
    }
    Some(Cow::Owned(out))
}

/// What an attribute's value flattens to.
#[derive(Debug, Clone)]
enum Value<'a> {
    /// A string, also its raw value.
    Text(Cow<'a, str>),
    /// A typed value: its type and data.
    Typed(u8, u32),
}

/// An attribute as the flattener writes it.
#[derive(Debug, Clone)]
struct Attribute<'a> {
    /// The namespace URI.
    namespace: &'a str,
    /// The name.
    name: &'a str,
    /// The resource id (0 for none).
    id: u32,
    /// The value.
    value: Value<'a>,
}

impl<'a> Attribute<'a> {
    /// Reads `attribute` as the flattener writes it.
    fn of(attribute: &XmlAttribute<'a>) -> Result<Self> {
        let value = match attribute.compiled()? {
            Some(Item::Str(s) | Item::RawStr(s) | Item::StyledStr(s) | Item::File(s)) => {
                Value::Text(Cow::Borrowed(s))
            }
            Some(Item::Reference { .. }) => match attribute.compiled_reference()? {
                Some(Some((kind, id))) => Value::Typed(kind, id),
                _ => {
                    return Err(Error::Unsupported {
                        what: "xml attribute reference to a macro",
                        value: 0,
                    });
                }
            },
            Some(Item::Id) => Value::Typed(TYPE_INT_BOOLEAN, 0),
            Some(Item::Primitive(p)) => {
                let (kind, data) = p.res_value();
                Value::Typed(kind, data)
            }
            Some(Item::Other) | None => Value::Text(unescape(attribute.value()?)),
        };
        Ok(Attribute {
            namespace: attribute.namespace_uri()?,
            name: attribute.name()?,
            id: attribute.resource_id()?,
            value,
        })
    }

    /// Orders attributes as the flattener does (`cmp_xml_attribute_by_id`):
    /// those with a resource id first, by id; then by namespace and name.
    fn order(&self, other: &Self) -> Ordering {
        match (self.id != 0, other.id != 0) {
            (true, true) => self.id.cmp(&other.id),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => (self.namespace, self.name).cmp(&(other.namespace, other.name)),
        }
    }
}

/// One step of the walk.
#[derive(Debug, Clone)]
enum Step<'a> {
    /// Write a node and its children, at a depth.
    Visit(XmlNode<'a>, u32),
    /// Close an element: its namespace URI, name, line and declarations.
    Close(&'a str, &'a str, u32, Vec<XmlNamespace<'a>>),
}

/// A binary XML document being written.
#[derive(Debug, Default)]
pub struct Writer<'a> {
    /// The strings, each once by text and priority, in the order first added.
    strings: Vec<(Cow<'a, str>, u32)>,
    /// The index in `strings` of each.
    index: HashMap<(Cow<'a, str>, u32), usize>,
    /// The node chunks.
    nodes: Vec<u8>,
    /// Each string reference in `nodes`: its offset and the string.
    refs: Vec<(usize, usize)>,
}

impl<'a> Writer<'a> {
    /// Returns the binary XML of the document `root`, its pool in
    /// `encoding`, walked under `limits` (its depth and node count).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if `root` is no element; [`Error::LimitExceeded`]
    /// past [`Limits::xml_depth`] or [`Limits::xml_nodes`], or for a pool or
    /// chunk past what its sizes state; the errors of a field that does not
    /// read.
    pub fn document(root: &XmlNode<'a>, encoding: Encoding, limits: &Limits) -> Result<Vec<u8>> {
        if root.element()?.is_none() {
            return Err(Error::NotFound {
                what: "xml root element",
            });
        }
        let mut writer = Writer::default();
        let mut steps = vec![Step::Visit(root.clone(), 0)];
        let mut nodes = 0u32;
        while let Some(step) = steps.pop() {
            match step {
                Step::Visit(node, depth) => {
                    nodes = nodes.saturating_add(1);
                    if nodes > limits.xml_nodes {
                        return Err(Error::LimitExceeded {
                            what: "xml_nodes",
                            limit: u64::from(limits.xml_nodes),
                        });
                    }
                    if depth > limits.xml_depth {
                        return Err(Error::LimitExceeded {
                            what: "xml_depth",
                            limit: u64::from(limits.xml_depth),
                        });
                    }
                    let line = node.line()?;
                    match node.element()? {
                        Some(element) => {
                            let declarations = writer.start(&element, line, limits)?;
                            steps.push(Step::Close(
                                element.namespace_uri()?,
                                element.name()?,
                                line,
                                declarations,
                            ));
                            let remaining = limits.xml_nodes.saturating_sub(nodes);
                            let mut children = Vec::new();
                            for child in element.children() {
                                if children.len()
                                    >= usize::try_from(remaining).unwrap_or(usize::MAX)
                                {
                                    return Err(Error::LimitExceeded {
                                        what: "xml_nodes",
                                        limit: u64::from(limits.xml_nodes),
                                    });
                                }
                                children.push(child?);
                            }
                            let deeper = depth.saturating_add(1);
                            steps.extend(
                                children
                                    .into_iter()
                                    .rev()
                                    .map(|child| Step::Visit(child, deeper)),
                            );
                        }
                        None => {
                            if let Some(text) = node.text()?.and_then(cdata) {
                                writer.cdata(text, line, limits)?;
                            }
                        }
                    }
                }
                Step::Close(namespace, name, line, declarations) => {
                    writer.end(namespace, name, line, limits)?;
                    for declaration in declarations.iter().rev() {
                        writer.namespace(XML_END_NAMESPACE, declaration, limits)?;
                    }
                }
            }
        }
        writer.finish(encoding, limits)
    }

    /// Returns the index of `text` at `priority`, adding it if new.
    fn string(&mut self, text: Cow<'a, str>, priority: u32) -> usize {
        let key = (text, priority);
        if let Some(&i) = self.index.get(&key) {
            return i;
        }
        let i = self.strings.len();
        self.strings.push(key.clone());
        self.index.insert(key, i);
        i
    }

    /// Writes a reference to `text` at `priority`; nothing (`0xffffffff`)
    /// for empty text when `null` is set.
    fn reference(&mut self, text: Cow<'a, str>, priority: u32, null: bool) {
        if null && text.is_empty() {
            self.word(NONE);
            return;
        }
        let i = self.string(text, priority);
        self.refs.push((self.nodes.len(), i));
        self.word(0);
    }

    /// Writes `value`.
    fn word(&mut self, value: u32) {
        self.nodes.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes `value`.
    fn half(&mut self, value: u16) {
        self.nodes.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes a node chunk's header: its type, its size with `body` bytes
    /// after the header, its line and no comment.
    fn node(&mut self, kind: u16, body: usize, line: u32, limits: &Limits) -> Result<()> {
        let size = usize::from(NODE_HEADER)
            .checked_add(body)
            .and_then(|s| u32::try_from(s).ok())
            .ok_or(Error::LimitExceeded {
                what: "xml node size",
                limit: u64::from(u32::MAX),
            })?;
        let projected = self.nodes.len().saturating_add(size as usize);
        if u64::try_from(projected).unwrap_or(u64::MAX) > limits.inflate_bytes {
            return Err(Error::LimitExceeded {
                what: "inflate_bytes",
                limit: limits.inflate_bytes,
            });
        }
        self.half(kind);
        self.half(NODE_HEADER);
        self.word(size);
        self.word(line);
        self.word(NONE);
        Ok(())
    }

    /// Writes a namespace's start or end (`kind`).
    fn namespace(
        &mut self,
        kind: u16,
        declaration: &XmlNamespace<'a>,
        limits: &Limits,
    ) -> Result<()> {
        self.node(kind, 8, declaration.line, limits)?;
        self.reference(Cow::Borrowed(declaration.prefix), LOW, false);
        self.reference(Cow::Borrowed(declaration.uri), LOW, false);
        Ok(())
    }

    /// Writes the start of `element` at `line`, its namespace declarations
    /// before it; returns those declarations, to close after its end.
    fn start(
        &mut self,
        element: &XmlElement<'a>,
        line: u32,
        limits: &Limits,
    ) -> Result<Vec<XmlNamespace<'a>>> {
        let declarations = element
            .namespace_declarations()
            .filter(|d| d.as_ref().map_or(true, |d| d.uri != TOOLS))
            .collect::<Result<Vec<_>>>()?;
        for declaration in &declarations {
            self.namespace(XML_START_NAMESPACE, declaration, limits)?;
        }
        let mut attributes = Vec::new();
        for attribute in element.attributes() {
            let attribute = Attribute::of(&attribute?)?;
            if attribute.namespace != TOOLS {
                if attributes.len() >= usize::from(u16::MAX) {
                    return Err(Error::LimitExceeded {
                        what: "xml attribute count",
                        limit: u64::from(u16::MAX),
                    });
                }
                attributes.push(attribute);
            }
        }
        attributes.sort_by(Attribute::order);
        let count = u16::try_from(attributes.len()).map_err(|_| Error::LimitExceeded {
            what: "xml attribute count",
            limit: u64::from(u16::MAX),
        })?;
        let body = usize::from(count)
            .saturating_mul(usize::from(ATTRIBUTE_SIZE))
            .saturating_add(usize::from(ATTRIBUTES_START));
        self.node(XML_START_ELEMENT, body, line, limits)?;
        self.reference(Cow::Borrowed(element.namespace_uri()?), LOW, true);
        self.reference(Cow::Borrowed(element.name()?), LOW, true);
        self.half(ATTRIBUTES_START);
        self.half(ATTRIBUTE_SIZE);
        self.half(count);
        let (mut id, mut class, mut style) = (0u16, 0u16, 0u16);
        for (index, attribute) in attributes.iter().enumerate() {
            let position = u16::try_from(index.saturating_add(1)).unwrap_or(u16::MAX);
            if attribute.id == ID_ATTRIBUTE {
                id = position;
            } else if attribute.namespace.is_empty() {
                match attribute.name {
                    "class" => class = position,
                    "style" => style = position,
                    _ => {}
                }
            }
        }
        self.half(id);
        self.half(class);
        self.half(style);
        for attribute in attributes {
            self.reference(Cow::Borrowed(attribute.namespace), LOW, true);
            let priority = if valid(attribute.id) {
                attribute.id
            } else {
                LOW
            };
            self.reference(Cow::Borrowed(attribute.name), priority, false);
            match attribute.value {
                Value::Text(text) => {
                    self.reference(text.clone(), LOW, false);
                    self.typed(TYPE_STRING);
                    self.reference(text, LOW, false);
                }
                Value::Typed(kind, data) => {
                    self.word(NONE);
                    self.typed(kind);
                    self.word(data);
                }
            }
        }
        Ok(declarations)
    }

    /// Writes the head of a `Res_value` of type `kind`: its size and
    /// reserved byte; its data follows.
    fn typed(&mut self, kind: u8) {
        self.half(8);
        self.nodes.extend_from_slice(&[0, kind]);
    }

    /// Writes the end of the element `name` in `namespace`.
    fn end(&mut self, namespace: &'a str, name: &'a str, line: u32, limits: &Limits) -> Result<()> {
        self.node(XML_END_ELEMENT, 8, line, limits)?;
        self.reference(Cow::Borrowed(namespace), LOW, true);
        self.reference(Cow::Borrowed(name), LOW, true);
        Ok(())
    }

    /// Writes a text node.
    fn cdata(&mut self, text: Cow<'a, str>, line: u32, limits: &Limits) -> Result<()> {
        self.node(XML_CDATA, 12, line, limits)?;
        self.reference(text, LOW, false);
        self.nodes.extend_from_slice(&[0; 8]);
        Ok(())
    }

    /// Sorts the pool, fills in the references and returns the document:
    /// its header, the pool in `encoding`, the resource map, the nodes.
    fn finish(mut self, encoding: Encoding, limits: &Limits) -> Result<Vec<u8>> {
        let mut order: Vec<usize> = (0..self.strings.len()).collect();
        order.sort_by(|&a, &b| {
            let (ta, pa) = self
                .strings
                .get(a)
                .map_or(("", LOW), |(t, p)| (t.as_ref(), *p));
            let (tb, pb) = self
                .strings
                .get(b)
                .map_or(("", LOW), |(t, p)| (t.as_ref(), *p));
            pa.cmp(&pb).then_with(|| ta.as_bytes().cmp(tb.as_bytes()))
        });
        let mut position = vec![0u32; order.len()];
        for (at, &i) in (0u32..).zip(&order) {
            if let Some(slot) = position.get_mut(i) {
                *slot = at;
            }
        }
        for &(offset, i) in &self.refs {
            let index = position.get(i).copied().unwrap_or(NONE);
            if let Some(slot) = offset
                .checked_add(4)
                .and_then(|end| self.nodes.get_mut(offset..end))
            {
                slot.copy_from_slice(&index.to_le_bytes());
            }
        }
        let sorted: Vec<&str> = order
            .iter()
            .filter_map(|&i| self.strings.get(i).map(|(t, _)| t.as_ref()))
            .collect();
        let ids: Vec<u32> = order
            .iter()
            .filter_map(|&i| self.strings.get(i).map(|(_, p)| *p))
            .take_while(|&p| p != LOW && valid(p))
            .collect();

        let mut body = Vec::new();
        StringPool::write(&sorted, &[], encoding, &mut body)?;
        let map_size = ids
            .len()
            .checked_mul(4)
            .and_then(|s| s.checked_add(8))
            .and_then(|s| u32::try_from(s).ok())
            .ok_or(Error::LimitExceeded {
                what: "xml resource map size",
                limit: u64::from(u32::MAX),
            })?;
        body.extend_from_slice(&XML_RESOURCE_MAP.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&map_size.to_le_bytes());
        body.extend(ids.iter().flat_map(|id| id.to_le_bytes()));
        body.append(&mut self.nodes);

        let size = body
            .len()
            .checked_add(8)
            .and_then(|s| u32::try_from(s).ok())
            .ok_or(Error::LimitExceeded {
                what: "xml document size",
                limit: u64::from(u32::MAX),
            })?;
        if u64::from(size) > limits.inflate_bytes {
            return Err(Error::LimitExceeded {
                what: "inflate_bytes",
                limit: limits.inflate_bytes,
            });
        }
        let mut out = Vec::with_capacity(body.len().saturating_add(8));
        out.extend_from_slice(&XML.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.append(&mut body);
        Ok(out)
    }
}
