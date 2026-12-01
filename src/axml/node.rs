//! The nodes of a binary XML document: their fixed structures and the views
//! the event stream yields.

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    platform::Platform,
    reader::u32_at,
    res::{
        chunk::{
            ChunkFault, XML_CDATA, XML_END_ELEMENT, XML_END_NAMESPACE, XML_START_ELEMENT,
            XML_START_NAMESPACE,
        },
        pool::{PoolStr, StringPool},
        value::{ResId, ResValue, Value},
    },
};

/// The index that names no string: Android reads a string index as a signed
/// 32-bit value and treats every negative one as absent.
pub fn is_none(index: u32) -> bool {
    index >= 0x8000_0000
}

fixed_view! {
    /// The header every node chunk starts with. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | chunk type (`0x0100` to `0x0104`) |
    /// | 2 | 2 | `headerSize`: where the node's extension starts |
    /// | 4 | 4 | `size` |
    /// | 8 | 4 | `lineNumber` |
    /// | 12 | 4 | `comment`: string index, `0xffffffff` for none |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_node`.
    pub struct NodeHeader, 16, "xml node header";
}

impl NodeHeader<'_> {
    /// Returns the chunk type.
    pub fn chunk_type(&self) -> u16 {
        self.field_u16(0)
    }

    /// Returns the declared header size.
    pub fn header_size(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the declared chunk size.
    pub fn size(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the source line number.
    pub fn line(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the comment's string index.
    pub fn comment(&self) -> u32 {
        self.field_u32(12)
    }
}

fixed_view! {
    /// The extension of a namespace start or end node. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `prefix`: string index |
    /// | 4 | 4 | `uri`: string index |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_namespaceExt`.
    pub struct NamespaceExt, 8, "xml namespace extension";
}

impl NamespaceExt<'_> {
    /// Returns the prefix's string index.
    pub fn prefix(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the URI's string index.
    pub fn uri(&self) -> u32 {
        self.field_u32(4)
    }
}

fixed_view! {
    /// The extension of an element end node. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `ns`: string index of the namespace URI |
    /// | 4 | 4 | `name`: string index |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_endElementExt`.
    pub struct EndElementExt, 8, "xml end element extension";
}

impl EndElementExt<'_> {
    /// Returns the namespace URI's string index.
    pub fn namespace(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the name's string index.
    pub fn name(&self) -> u32 {
        self.field_u32(4)
    }
}

fixed_view! {
    /// The extension of a character data node. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `data`: string index of the text |
    /// | 4 | 8 | `typedData`: `Res_value` |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_cdataExt`.
    pub struct CdataExt, 12, "xml cdata extension";
}

impl<'a> CdataExt<'a> {
    /// Returns the text's string index.
    pub fn data(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the typed value.
    pub fn typed(&self) -> ResValue<'a> {
        self.field_view(4)
    }
}

fixed_view! {
    /// The extension of an element start node. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `ns`: string index of the namespace URI |
    /// | 4 | 4 | `name`: string index |
    /// | 8 | 2 | `attributeStart`: from the extension's start |
    /// | 10 | 2 | `attributeSize`: bytes per attribute |
    /// | 12 | 2 | `attributeCount` |
    /// | 14 | 2 | `idIndex`: one-based index of the `id` attribute, 0 for none |
    /// | 16 | 2 | `classIndex`: one-based, 0 for none |
    /// | 18 | 2 | `styleIndex`: one-based, 0 for none |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_attrExt`.
    pub struct AttrExt, 20, "xml element extension";
}

impl AttrExt<'_> {
    /// Returns the namespace URI's string index.
    pub fn namespace(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the name's string index.
    pub fn name(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns where the attributes start, from the extension's start.
    pub fn attribute_start(&self) -> u16 {
        self.field_u16(8)
    }

    /// Returns the bytes per attribute.
    pub fn attribute_size(&self) -> u16 {
        self.field_u16(10)
    }

    /// Returns the attribute count.
    pub fn attribute_count(&self) -> u16 {
        self.field_u16(12)
    }

    /// Returns the one-based index of the `id` attribute.
    pub fn id_index(&self) -> u16 {
        self.field_u16(14)
    }

    /// Returns the one-based index of the `class` attribute.
    pub fn class_index(&self) -> u16 {
        self.field_u16(16)
    }

    /// Returns the one-based index of the `style` attribute.
    pub fn style_index(&self) -> u16 {
        self.field_u16(18)
    }
}

fixed_view! {
    /// The flag extension that follows an element extension when
    /// `attributeStart` is 28 (Android 17). Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 1 | `descriptor`: 0 padding, 1 flag information |
    /// | 1 | 1 | `flag_negated` |
    /// | 2 | 2 | reserved |
    /// | 4 | 4 | `flag_name`: string index |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTreeFlagExt`;
    /// `ResourceTypes.cpp`, `ResXMLParser::getFlagInfo`.
    pub struct FlagExt, 8, "xml flag extension";
}

impl FlagExt<'_> {
    /// Returns the descriptor.
    pub fn descriptor(&self) -> u8 {
        self.field_u8(0)
    }

    /// Returns whether the flag is negated.
    pub fn negated(&self) -> bool {
        self.field_u8(1) != 0
    }

    /// Returns the flag name's string index.
    pub fn flag_name(&self) -> u32 {
        self.field_u32(4)
    }
}

fixed_view! {
    /// One attribute of an element. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `ns`: string index of the namespace URI |
    /// | 4 | 4 | `name`: string index |
    /// | 8 | 4 | `rawValue`: string index of the value as written |
    /// | 12 | 8 | `typedValue`: `Res_value` |
    ///
    /// Source: `ResourceTypes.h`, `ResXMLTree_attribute`.
    pub struct RawAttribute, 20, "xml attribute";
}

impl<'a> RawAttribute<'a> {
    /// Returns the namespace URI's string index.
    pub fn namespace(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the name's string index.
    pub fn name(&self) -> u32 {
        self.field_u32(4)
    }

    /// Returns the raw value's string index.
    pub fn raw_value(&self) -> u32 {
        self.field_u32(8)
    }

    /// Returns the typed value.
    pub fn typed(&self) -> ResValue<'a> {
        self.field_view(12)
    }
}

/// What Android's `validateNode` and `nextNode` refuse in a node.
///
/// Source: `ResourceTypes.cpp`, `ResXMLTree::validateNode`,
/// `ResXMLParser::nextNode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NodeFault {
    /// The node fails `validate_chunk` with a 16-byte minimum header.
    Chunk(ChunkFault),
    /// An element start is too small for its extension.
    StartTooSmall,
    /// An element's attribute size is below 20 bytes (from Android 17).
    AttributeSize,
    /// An element's attributes run past the node.
    AttributesOverrun,
    /// The node is too small for its type's extension.
    ExtensionTooSmall,
}

impl NodeFault {
    /// Returns the API level of the first release that refuses a node with
    /// this fault.
    pub fn since(self) -> u32 {
        match self {
            NodeFault::AttributeSize => 37,
            _ => 21,
        }
    }
}

/// The string pool and resource map a document's nodes refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strings<'a> {
    /// The string pool.
    pub pool: StringPool<'a>,
    /// The attribute resource map.
    pub map: ResourceMap<'a>,
}

impl<'a> Strings<'a> {
    /// Returns string `index` as Android reads it: `None` when the index is
    /// negative or the string cannot be read.
    pub fn get(&self, index: u32) -> Option<PoolStr<'a>> {
        if is_none(index) {
            return None;
        }
        self.pool.lookup(index).ok()
    }
}

/// The attribute resource map: resource ids by string index. A view over
/// the ids.
///
/// Source: `ResourceTypes.cpp`, `ResXMLTree::init` (`RES_XML_RESOURCE_MAP_TYPE`)
/// and `ResXMLParser::getAttributeNameResID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceMap<'a> {
    /// The ids, four bytes each.
    ids: Blob<&'a [u8]>,
    /// Offset of the ids.
    offset: usize,
}

impl<'a> ResourceMap<'a> {
    /// Returns the map over `count` ids at `offset` of `data`, clamped to the
    /// data.
    pub fn new(data: &'a [u8], offset: usize, count: usize) -> Self {
        let len = count.saturating_mul(4);
        let end = offset.saturating_add(len).min(data.len());
        let ids = data.get(offset..end).unwrap_or(&[]);
        ResourceMap {
            ids: Blob(ids),
            offset,
        }
    }

    /// Returns an empty map.
    pub fn empty() -> Self {
        ResourceMap {
            ids: Blob(&[]),
            offset: 0,
        }
    }

    /// Returns the offset of the ids.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the number of ids.
    pub fn len(&self) -> usize {
        self.ids.0.len() / 4
    }

    /// Returns whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.ids.0.len() < 4
    }

    /// Returns the id of string `index`, if the map has one.
    pub fn get(&self, index: u32) -> Option<ResId> {
        let at = (index as usize).checked_mul(4)?;
        u32_at(self.ids.0, at).map(ResId)
    }
}

/// The common part of every node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node<'a> {
    /// The node's header.
    pub header: NodeHeader<'a>,
    /// The document's strings.
    pub strings: Strings<'a>,
}

impl<'a> Node<'a> {
    /// Returns the offset of the node.
    pub fn offset(&self) -> usize {
        self.header.offset()
    }

    /// Returns the source line number.
    pub fn line(&self) -> u32 {
        self.header.line()
    }

    /// Returns the comment, if any.
    pub fn comment(&self) -> Option<PoolStr<'a>> {
        self.strings.get(self.header.comment())
    }
}

/// A namespace start or end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Namespace<'a> {
    /// The node.
    pub node: Node<'a>,
    /// The extension.
    pub ext: NamespaceExt<'a>,
}

impl<'a> Namespace<'a> {
    /// Returns the prefix.
    pub fn prefix(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.prefix())
    }

    /// Returns the URI.
    pub fn uri(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.uri())
    }
}

/// An element end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndElement<'a> {
    /// The node.
    pub node: Node<'a>,
    /// The extension.
    pub ext: EndElementExt<'a>,
}

impl<'a> EndElement<'a> {
    /// Returns the namespace URI.
    pub fn namespace(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.namespace())
    }

    /// Returns the name.
    pub fn name(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.name())
    }
}

/// Character data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text<'a> {
    /// The node.
    pub node: Node<'a>,
    /// The extension.
    pub ext: CdataExt<'a>,
}

impl<'a> Text<'a> {
    /// Returns the text.
    pub fn text(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.data())
    }

    /// Returns the typed value.
    pub fn typed(&self) -> ResValue<'a> {
        self.ext.typed()
    }
}

/// The flag an element is guarded by (Android 17 `ResXMLTreeFlagExt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagInfo<'a> {
    /// The flag's name.
    pub name: Option<PoolStr<'a>>,
    /// The flag's string index.
    pub name_index: u32,
    /// Whether the element applies when the flag is off.
    pub negated: bool,
}

/// An element start with its attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
    /// The node.
    pub node: Node<'a>,
    /// The extension.
    pub ext: AttrExt<'a>,
    /// All the data the document was read from.
    data: Blob<&'a [u8]>,
    /// A fault some releases refuse the node for.
    fault: Option<NodeFault>,
}

impl<'a> Element<'a> {
    /// Returns the element of `node`, its extension `ext`, read from `data`,
    /// with the fault some releases refuse it for.
    pub fn new(node: Node<'a>, ext: AttrExt<'a>, data: &'a [u8], fault: Option<NodeFault>) -> Self {
        Element {
            node,
            ext,
            data: Blob(data),
            fault,
        }
    }

    /// Returns the offset of the node.
    pub fn offset(&self) -> usize {
        self.node.offset()
    }

    /// Returns the source line number.
    pub fn line(&self) -> u32 {
        self.node.line()
    }

    /// Returns the namespace URI.
    pub fn namespace(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.namespace())
    }

    /// Returns the name.
    pub fn name(&self) -> Option<PoolStr<'a>> {
        self.node.strings.get(self.ext.name())
    }

    /// Returns the fault for which some releases refuse the element.
    pub fn fault(&self) -> Option<NodeFault> {
        self.fault
    }

    /// Returns the fault for which release `platform` refuses the element.
    pub fn android_refusal(&self, platform: Platform) -> Option<NodeFault> {
        self.fault.filter(|f| platform.at_least(f.since()))
    }

    /// Returns the declared attribute count.
    pub fn attribute_count(&self) -> u16 {
        self.ext.attribute_count()
    }

    /// Returns attribute `index`, read `attributeSize` bytes apart from
    /// `attributeStart` as Android reads it.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] for an index not
    /// below the count, [`Error::Truncated`]
    /// if the attribute's 20 bytes are not in the data.
    pub fn attribute(&self, index: u16) -> Result<Attribute<'a>> {
        if index >= self.attribute_count() {
            return Err(Error::BadIndex {
                what: "xml attribute index",
                index: u32::from(index),
                count: u32::from(self.attribute_count()),
            });
        }
        let at = self
            .ext
            .offset()
            .saturating_add(usize::from(self.ext.attribute_start()))
            .saturating_add(
                usize::from(self.ext.attribute_size()).saturating_mul(usize::from(index)),
            );
        let raw = RawAttribute::parse(self.data.0, at)?;
        Ok(Attribute {
            raw,
            strings: self.node.strings,
        })
    }

    /// Returns the attributes. Stream with fixed framing: an attribute past
    /// the data is an `Err` and the next one is still read.
    pub fn attributes(&self) -> Attributes<'a> {
        Attributes {
            element: *self,
            next: 0,
        }
    }

    /// Returns the first attribute whose name has resource id `id`.
    pub fn find(&self, id: ResId) -> Option<Attribute<'a>> {
        self.attributes()
            .filter_map(Result::ok)
            .find(|a| a.resource_id() == Some(id))
    }

    /// Returns the first attribute with namespace URI `namespace` and stored
    /// name `name`, as `indexOfAttribute` finds it: with `None`, only an
    /// attribute without a namespace, not one whose namespace is empty.
    pub fn find_name(&self, namespace: Option<&str>, name: &str) -> Option<Attribute<'a>> {
        self.attributes().filter_map(Result::ok).find(|a| {
            let ns_ok = match (namespace, a.namespace()) {
                (None, None) => true,
                (Some(want), Some(have)) => have.eq_str(want),
                _ => false,
            };
            ns_ok && a.name().is_some_and(|n| n.eq_str(name))
        })
    }

    /// Returns the flag the element is guarded by: present when
    /// `attributeStart` is 28 and the flag extension's descriptor is 1.
    pub fn flag(&self) -> Option<FlagInfo<'a>> {
        if self.ext.attribute_start() != 28 {
            return None;
        }
        let at = self.ext.offset().checked_add(AttrExt::SIZE)?;
        let flag = FlagExt::parse(self.data.0, at).ok()?;
        (flag.descriptor() == 1).then(|| FlagInfo {
            name: self.node.strings.get(flag.flag_name()),
            name_index: flag.flag_name(),
            negated: flag.negated(),
        })
    }
}

/// The attributes of an [`Element`].
#[derive(Debug, Clone)]
pub struct Attributes<'a> {
    /// The element.
    element: Element<'a>,
    /// The next index.
    next: u16,
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<Attribute<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.element.attribute_count() {
            return None;
        }
        let item = self.element.attribute(self.next);
        self.next = self.next.saturating_add(1);
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.element.attribute_count().saturating_sub(self.next));
        (n, Some(n))
    }
}

impl ExactSizeIterator for Attributes<'_> {}

impl FusedIterator for Attributes<'_> {}

/// One attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The structure.
    pub raw: RawAttribute<'a>,
    /// The document's strings.
    pub strings: Strings<'a>,
}

impl<'a> Attribute<'a> {
    /// Returns the offset of the attribute.
    pub fn offset(&self) -> usize {
        self.raw.offset()
    }

    /// Returns the namespace URI.
    pub fn namespace(&self) -> Option<PoolStr<'a>> {
        self.strings.get(self.raw.namespace())
    }

    /// Returns the name as stored in the string pool.
    pub fn name(&self) -> Option<PoolStr<'a>> {
        self.strings.get(self.raw.name())
    }

    /// Returns the resource id of the name from the resource map: Android
    /// resolves an attribute by this id, whatever the stored name.
    pub fn resource_id(&self) -> Option<ResId> {
        let index = self.raw.name();
        if is_none(index) {
            return None;
        }
        self.strings.map.get(index).filter(|id| id.0 != 0)
    }

    /// Returns the value as written, if the document kept it.
    pub fn raw_value(&self) -> Option<PoolStr<'a>> {
        self.strings.get(self.raw.raw_value())
    }

    /// Returns the typed value.
    pub fn typed(&self) -> ResValue<'a> {
        self.raw.typed()
    }

    /// Returns the typed value decoded.
    pub fn value(&self) -> Value {
        self.raw.typed().value()
    }
}

/// One event of a document walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// A namespace comes into scope.
    StartNamespace(Namespace<'a>),
    /// A namespace goes out of scope.
    EndNamespace(Namespace<'a>),
    /// An element starts.
    StartElement(Element<'a>),
    /// An element ends.
    EndElement(EndElement<'a>),
    /// Character data.
    Text(Text<'a>),
}

impl<'a> Event<'a> {
    /// Returns the event's node.
    pub fn node(&self) -> Node<'a> {
        match self {
            Event::StartNamespace(n) | Event::EndNamespace(n) => n.node,
            Event::StartElement(e) => e.node,
            Event::EndElement(e) => e.node,
            Event::Text(t) => t.node,
        }
    }

    /// Returns the chunk type of the event.
    pub fn chunk_type(&self) -> u16 {
        match self {
            Event::StartNamespace(_) => XML_START_NAMESPACE,
            Event::EndNamespace(_) => XML_END_NAMESPACE,
            Event::StartElement(_) => XML_START_ELEMENT,
            Event::EndElement(_) => XML_END_ELEMENT,
            Event::Text(_) => XML_CDATA,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_views_read_their_fields() {
        let d: Vec<u8> = (1..=20).collect();
        let h = NodeHeader::parse(&d, 0).unwrap();
        assert_eq!(h.chunk_type(), 0x0201);
        assert_eq!(h.header_size(), 0x0403);
        assert_eq!(h.size(), 0x0807_0605);
        assert_eq!(h.line(), 0x0c0b_0a09);
        assert_eq!(h.comment(), 0x100f_0e0d);
        let n = NamespaceExt::parse(&d, 0).unwrap();
        assert_eq!((n.prefix(), n.uri()), (0x0403_0201, 0x0807_0605));
        let e = EndElementExt::parse(&d, 0).unwrap();
        assert_eq!((e.namespace(), e.name()), (0x0403_0201, 0x0807_0605));
        let c = CdataExt::parse(&d, 0).unwrap();
        assert_eq!(c.data(), 0x0403_0201);
        assert_eq!(c.typed().data(), 0x0c0b_0a09);
        assert_eq!(c.typed().offset(), 4);
        let a = AttrExt::parse(&d, 0).unwrap();
        assert_eq!((a.namespace(), a.name()), (0x0403_0201, 0x0807_0605));
        assert_eq!(
            (a.attribute_start(), a.attribute_size(), a.attribute_count()),
            (0x0a09, 0x0c0b, 0x0e0d)
        );
        assert_eq!(
            (a.id_index(), a.class_index(), a.style_index()),
            (0x100f, 0x1211, 0x1413)
        );
        let f = FlagExt::parse(&d, 0).unwrap();
        assert_eq!(
            (f.descriptor(), f.negated(), f.flag_name()),
            (1, true, 0x0807_0605)
        );
        let r = RawAttribute::parse(&d, 0).unwrap();
        assert_eq!(
            (r.namespace(), r.name(), r.raw_value()),
            (0x0403_0201, 0x0807_0605, 0x0c0b_0a09)
        );
        assert_eq!(r.typed().data_type(), 0x10);
        assert_eq!(r.typed().data(), 0x1413_1211);
    }

    #[test]
    fn resource_map_reads_ids() {
        let d = [0, 0, 1, 1, 3, 0, 1, 1, 9];
        let m = ResourceMap::new(&d, 1, 5);
        assert_eq!(m.len(), 2);
        assert_eq!(m.offset(), 1);
        assert_eq!(m.get(1), Some(ResId(0x0901_0100)));
        assert_eq!(m.get(2), None);
        assert!(ResourceMap::empty().is_empty());
    }

    #[test]
    fn negative_indices_name_nothing() {
        assert!(is_none(0xffff_ffff) && is_none(0x8000_0000) && !is_none(0x7fff_ffff));
    }
}
