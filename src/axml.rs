//! Binary XML documents (`AndroidManifest.xml`, compiled layouts): the
//! chunk walk Android performs, the event stream, and `aapt2`-format and
//! XML text.
//!
//! [`Axml::parse`] reads what any release studied reads and records, for
//! every check by which a release refuses to open the document, the release
//! that introduced it; [`Axml::android_refusal`] answers per release, as
//! [`Zip::android_refusal`](crate::zip::Zip::android_refusal) does for
//! archives. [`Axml::events`] walks the nodes as `ResXMLParser::next` does:
//! a node Android cannot read ends the walk with an `Err`, as it ends
//! Android's (the framework throws "Corrupt XML binary file").
//!
//! | Rule | Releases | Source |
//! |---|---|---|
//! | Header size above the declared size, or declared size above the data: refused | 5 to 17 | `ResXMLTree::setTo` / `init` |
//! | Outer chunk type other than `RES_XML_TYPE`: refused | 15 to 17 | `ResXMLTree::setTo` / `init`, "expected root block type" |
//! | A chunk before the first node fails `validate_chunk`: refused | 5 to 17 | `ResXMLTree::setTo` / `init` |
//! | The first node, or the first node Android reaches from it, fails `validateNode` or the extension size check: refused | 5 to 17 | `validateNode`, `nextNode` |
//! | An element's attribute size below 20: refused (earlier releases read 20 bytes per attribute at that stride) | 17 | `validateNode` |
//! | No node before the end: refused | 5 to 17 | "no root element node found" |
//! | No string pool, or a string pool Android refuses (see [`PoolFault`]): refused | 5 to 17 | `mStrings.getError()` |
//! | A later node that fails the same checks: the walk ends there | 5 to 17 | `nextNode`, `BAD_DOCUMENT`; `android_util_XmlBlock.cpp` |
//! | A node of unknown type (with a valid 16-byte header): skipped | 5 to 17 | `nextNode` |
//! | When the first chunk after the header is a node, the walk starts at the chunk after it | 5 to 17 | `init` (`mCurNode = lastChunk`) |
//! | The last string pool and the last resource map before the first node are used | 5 to 17 | `init` |
//!
//! Source: `frameworks/base/libs/androidfw/ResourceTypes.cpp`
//! (`ResXMLTree`, `ResXMLParser`) at `android17-release` and at every AOSP
//! release tag from `android-5.0.0_r1` to `android-16.0.0_r1`.

pub mod node;
pub mod text;

use core::iter::FusedIterator;

use self::node::{AttrExt, CdataExt, EndElementExt, NamespaceExt, NodeHeader, is_none};
pub use self::{
    node::{
        Attribute, Attributes, Element, EndElement, Event, FlagInfo, Namespace, Node, NodeFault,
        ResourceMap, Strings, Text,
    },
    text::{AttrNames, NoNames, write_xmltree_value},
};
use crate::{
    blob::Blob,
    error::{Error, Result},
    limits::Limits,
    note::{NoteKind, Notes},
    platform::Platform,
    res::{
        chunk::{
            ChunkFault, ChunkHeader, STRING_POOL, XML, XML_CDATA, XML_END_ELEMENT,
            XML_END_NAMESPACE, XML_FIRST_NODE, XML_LAST_NODE, XML_RESOURCE_MAP, XML_START_ELEMENT,
            XML_START_NAMESPACE,
        },
        pool::{PoolFault, StringPool},
        value::TYPE_STRING,
    },
};

/// Why a release refuses to open a document, in the order Android checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XmlRefusal {
    /// The outer header size exceeds the declared size, or the declared
    /// size exceeds the data.
    OuterBounds,
    /// The outer chunk type is not `RES_XML_TYPE` (from Android 15).
    OuterType,
    /// A chunk before the first node fails `validate_chunk`.
    PreludeChunk {
        /// Offset of the chunk.
        offset: usize,
        /// The check that fails.
        fault: ChunkFault,
    },
    /// The first node Android reaches fails a node check.
    RootNode {
        /// Offset of the node.
        offset: usize,
        /// The check that fails.
        fault: NodeFault,
    },
    /// No node is reached before the end.
    NoRoot,
    /// No string pool precedes the first node.
    NoStringPool,
    /// The string pool fails a check.
    Pool(PoolFault),
}

impl XmlRefusal {
    /// Returns the API level of the first release that refuses for this
    /// reason.
    pub fn since(self) -> u32 {
        match self {
            XmlRefusal::OuterType => 35,
            XmlRefusal::RootNode { fault, .. } => fault.since(),
            XmlRefusal::Pool(fault) => fault.since(),
            _ => 21,
        }
    }
}

/// A binary XML document.
#[derive(Debug, Clone)]
pub struct Axml<'a> {
    /// All the data.
    data: Blob<&'a [u8]>,
    /// The outer chunk header.
    header: ChunkHeader<'a>,
    /// The end of the document: its declared size, within the data.
    end: usize,
    /// The string pool and resource map.
    strings: Strings<'a>,
    /// Whether a string pool precedes the first node.
    has_pool: bool,
    /// Offset of the first node the walk yields.
    root: Option<usize>,
    /// Whether the outer header size or declared size is out of bounds.
    outer_bounds: bool,
    /// The prelude chunk that fails `validate_chunk`.
    prelude_fault: Option<(usize, ChunkFault)>,
    /// The first node's fault.
    root_fault: Option<(usize, NodeFault)>,
    /// Notes from the parse.
    notes: Notes,
    /// The caller's limits.
    limits: Limits,
}

/// What `validateNode` makes of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeCheck {
    /// Every release refuses the node.
    Refused(NodeFault),
    /// Releases read the node; some refuse it for the fault given.
    Read(Option<NodeFault>),
}

/// One step of the node walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The walk reached the end of the document.
    End,
    /// A node of unknown type, skipped; the next chunk is at the offset.
    Skip {
        /// Offset of the skipped node.
        at: usize,
        /// Its chunk type.
        chunk_type: u16,
        /// Offset of the next chunk.
        next: usize,
    },
    /// A node Android cannot read.
    Bad(usize, NodeFault),
    /// A node of a known type at the offset, with a fault some releases
    /// refuse it for.
    Known(usize, Option<NodeFault>),
}

impl<'a> Axml<'a> {
    /// Reads the binary XML document in `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `data` is shorter than the 8-byte outer chunk
    /// header.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self> {
        let header = ChunkHeader::parse(data, 0)?;
        let mut notes = Notes::new(limits);
        let declared = header.size() as usize;
        let header_size = usize::from(header.header_size());
        let outer_bounds = header_size > declared || declared > data.len();
        if header.chunk_type() != XML {
            notes.add(
                NoteKind::OuterChunkType,
                0,
                u64::from(header.chunk_type()),
                u64::from(XML),
            );
        }
        if declared != data.len() {
            notes.add(
                NoteKind::DeclaredFileSize,
                4,
                u64::from(header.size()),
                data.len() as u64,
            );
        }
        let end = declared.min(data.len());
        let mut doc = Axml {
            data: Blob(data),
            header,
            end,
            strings: Strings {
                pool: StringPool::empty(),
                map: ResourceMap::empty(),
            },
            has_pool: false,
            root: None,
            outer_bounds,
            prelude_fault: None,
            root_fault: None,
            notes,
            limits: *limits,
        };
        doc.prelude()?;
        Ok(doc)
    }

    /// Scans the chunks before the first node as `ResXMLTree::init` does:
    /// string pools, resource maps, unknown chunks, then the first node.
    fn prelude(&mut self) -> Result<()> {
        let data = self.data.0;
        let end = self.end;
        let mut chunk = usize::from(self.header.header_size());
        let mut first = true;
        let mut maps = 0_u32;
        loop {
            // `chunk < mDataEnd - sizeof(ResChunk_header)` and
            // `chunk < mDataEnd - chunk->size`.
            if chunk >= end.saturating_sub(ChunkHeader::SIZE) || end < ChunkHeader::SIZE {
                break;
            }
            let header = ChunkHeader::parse(data, chunk)?;
            let size = header.size() as usize;
            if chunk.saturating_add(size) >= end {
                break;
            }
            if let Some(fault) = header.check(ChunkHeader::SIZE, end) {
                self.prelude_fault = Some((chunk, fault));
                return Ok(());
            }
            let chunk_type = header.chunk_type();
            match chunk_type {
                STRING_POOL => {
                    if self.has_pool {
                        self.notes
                            .add(NoteKind::RepeatedChunk, chunk, u64::from(chunk_type), 0);
                    }
                    // A pool whose 28-byte header runs past the data is read
                    // as none. It never decides a refusal: a first node
                    // after it needs 24 bytes past its 8, so such a document
                    // has no root, which Android reports first.
                    match StringPool::parse(data, chunk, size, &self.limits, &mut self.notes) {
                        Ok(pool) => {
                            self.strings.pool = pool;
                            self.has_pool = true;
                        }
                        Err(_) => {
                            self.strings.pool = StringPool::empty();
                            self.has_pool = false;
                        }
                    }
                }
                XML_RESOURCE_MAP => {
                    if maps > 0 {
                        self.notes
                            .add(NoteKind::RepeatedChunk, chunk, u64::from(chunk_type), 0);
                    }
                    let start = chunk.saturating_add(usize::from(header.header_size()));
                    let count = size.saturating_sub(usize::from(header.header_size())) / 4;
                    self.strings.map = ResourceMap::new(data, start, count);
                    maps = maps.saturating_add(1);
                }
                XML_FIRST_NODE..=XML_LAST_NODE => {
                    match self.check_node(chunk) {
                        NodeCheck::Refused(fault) => {
                            self.root_fault = Some((chunk, fault));
                            return Ok(());
                        }
                        NodeCheck::Read(Some(fault)) => self.root_fault = Some((chunk, fault)),
                        NodeCheck::Read(None) => {}
                    }
                    // `mCurNode = lastChunk; nextNode()`: the walk starts at
                    // the chunk after `lastChunk`, which is this node unless
                    // it is the first chunk.
                    let mut at = if first {
                        self.notes
                            .add(NoteKind::FirstNodeSkipped, chunk, u64::from(chunk_type), 0);
                        chunk.saturating_add(size)
                    } else {
                        chunk
                    };
                    loop {
                        match self.step(at) {
                            Step::End => return Ok(()),
                            Step::Skip { next, .. } => at = next,
                            Step::Bad(offset, fault) => {
                                self.root_fault = Some((offset, fault));
                                return Ok(());
                            }
                            Step::Known(offset, fault) => {
                                if let Some(fault) = fault {
                                    self.root_fault = Some((offset, fault));
                                }
                                self.root = Some(offset);
                                return Ok(());
                            }
                        }
                    }
                }
                _ => self
                    .notes
                    .add(NoteKind::UnknownChunk, chunk, u64::from(chunk_type), 0),
            }
            first = false;
            chunk = chunk.saturating_add(size);
        }
        Ok(())
    }

    /// Runs `validateNode` on the chunk at `at`.
    fn check_node(&self, at: usize) -> NodeCheck {
        let data = self.data.0;
        let Ok(header) = ChunkHeader::parse(data, at) else {
            return NodeCheck::Refused(NodeFault::Chunk(ChunkFault::PastEnd));
        };
        if let Some(fault) = header.check(NodeHeader::SIZE, self.end) {
            return NodeCheck::Refused(NodeFault::Chunk(fault));
        }
        if header.chunk_type() != XML_START_ELEMENT {
            return NodeCheck::Read(None);
        }
        let header_size = usize::from(header.header_size());
        let size = header.size() as usize;
        if size < header_size.saturating_add(AttrExt::SIZE) || header_size == 0 {
            return NodeCheck::Refused(NodeFault::StartTooSmall);
        }
        let Ok(ext) = AttrExt::parse(data, at.saturating_add(header_size)) else {
            return NodeCheck::Refused(NodeFault::StartTooSmall);
        };
        let soft = (usize::from(ext.attribute_size()) < 20).then_some(NodeFault::AttributeSize);
        let used = usize::from(ext.attribute_start()).saturating_add(
            usize::from(ext.attribute_size()).saturating_mul(usize::from(ext.attribute_count())),
        );
        if used > size.saturating_sub(header_size) {
            return NodeCheck::Refused(NodeFault::AttributesOverrun);
        }
        NodeCheck::Read(soft)
    }

    /// Inspects the chunk at `at` as `nextNode` does.
    fn step(&self, at: usize) -> Step {
        if at >= self.end {
            return Step::End;
        }
        let soft = match self.check_node(at) {
            NodeCheck::Refused(fault) => return Step::Bad(at, fault),
            NodeCheck::Read(soft) => soft,
        };
        let Ok(header) = ChunkHeader::parse(self.data.0, at) else {
            return Step::Bad(at, NodeFault::Chunk(ChunkFault::PastEnd));
        };
        let min_ext = match header.chunk_type() {
            XML_START_NAMESPACE | XML_END_NAMESPACE => NamespaceExt::SIZE,
            XML_START_ELEMENT => AttrExt::SIZE,
            XML_END_ELEMENT => EndElementExt::SIZE,
            XML_CDATA => CdataExt::SIZE,
            other => {
                return Step::Skip {
                    at,
                    chunk_type: other,
                    next: at.saturating_add(header.size() as usize),
                };
            }
        };
        let room = (header.size() as usize).saturating_sub(usize::from(header.header_size()));
        if room < min_ext {
            return Step::Bad(at, NodeFault::ExtensionTooSmall);
        }
        Step::Known(at, soft)
    }

    /// Returns the event for the known node at `at`.
    fn event(&self, at: usize, fault: Option<NodeFault>) -> Result<Event<'a>> {
        let data = self.data.0;
        let header = NodeHeader::parse(data, at)?;
        let node = Node {
            header,
            strings: self.strings,
        };
        let ext = at.saturating_add(usize::from(header.header_size()));
        Ok(match header.chunk_type() {
            XML_START_NAMESPACE => Event::StartNamespace(Namespace {
                node,
                ext: NamespaceExt::parse(data, ext)?,
            }),
            XML_END_NAMESPACE => Event::EndNamespace(Namespace {
                node,
                ext: NamespaceExt::parse(data, ext)?,
            }),
            XML_START_ELEMENT => {
                Event::StartElement(Element::new(node, AttrExt::parse(data, ext)?, data, fault))
            }
            XML_END_ELEMENT => Event::EndElement(EndElement {
                node,
                ext: EndElementExt::parse(data, ext)?,
            }),
            _ => Event::Text(Text {
                node,
                ext: CdataExt::parse(data, ext)?,
            }),
        })
    }

    /// Returns the outer chunk header.
    pub fn header(&self) -> ChunkHeader<'a> {
        self.header
    }

    /// Returns the end of the document: its declared size, within the data.
    pub fn end(&self) -> usize {
        self.end
    }

    /// Returns the string pool and the resource map.
    pub fn strings(&self) -> Strings<'a> {
        self.strings
    }

    /// Returns the string pool ([`StringPool::empty`] if none precedes the
    /// first node).
    pub fn pool(&self) -> &StringPool<'a> {
        &self.strings.pool
    }

    /// Returns the attribute resource map.
    pub fn resource_map(&self) -> &ResourceMap<'a> {
        &self.strings.map
    }

    /// Returns the notes of the parse.
    pub fn notes(&self) -> &Notes {
        &self.notes
    }

    /// Returns the limits the document was parsed with.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Returns each release Android was studied at ([`Platform::studied`])
    /// that refuses to open the document, oldest first, with why. Every
    /// release is listed for bytes no release opens.
    pub fn refusals(&self) -> impl Iterator<Item = (Platform, XmlRefusal)> + '_ {
        Platform::studied().filter_map(|platform| {
            self.android_refusal(platform)
                .map(|refusal| (platform, refusal))
        })
    }

    /// Returns why release `platform` refuses to open the document, or
    /// `None` if it opens it.
    pub fn android_refusal(&self, platform: Platform) -> Option<XmlRefusal> {
        let applies = |r: XmlRefusal| platform.at_least(r.since()).then_some(r);
        if self.outer_bounds {
            return Some(XmlRefusal::OuterBounds);
        }
        if self.header.chunk_type() != XML
            && let Some(r) = applies(XmlRefusal::OuterType)
        {
            return Some(r);
        }
        if let Some((offset, fault)) = self.prelude_fault {
            return Some(XmlRefusal::PreludeChunk { offset, fault });
        }
        if let Some((offset, fault)) = self.root_fault
            && let Some(r) = applies(XmlRefusal::RootNode { offset, fault })
        {
            return Some(r);
        }
        if self.root.is_none() {
            return Some(XmlRefusal::NoRoot);
        }
        if !self.has_pool {
            return Some(XmlRefusal::NoStringPool);
        }
        self.strings.pool.refusal(platform).map(XmlRefusal::Pool)
    }

    /// Returns the events from the first node Android reaches, read as the
    /// most lenient release studied reads them: a node only some releases
    /// refuse is yielded, with its fault ([`Element::fault`]).
    pub fn events(&self) -> Events<'_, 'a> {
        Events {
            doc: self,
            at: self.root,
            nodes: 0,
            depth: 0,
            fault: None,
            platform: None,
        }
    }

    /// Returns the events as release `platform` reads them: the walk ends
    /// with an `Err` at the first node that release refuses.
    pub fn events_for(&self, platform: Platform) -> Events<'_, 'a> {
        Events {
            platform: Some(platform),
            ..self.events()
        }
    }

    /// Returns the first element.
    ///
    /// # Errors
    ///
    /// The errors of [`Axml::events`] before the first element.
    pub fn root(&self) -> Result<Option<Element<'a>>> {
        for event in self.events() {
            if let Event::StartElement(e) = event? {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// Returns the child elements of `parent`, an element of this document.
    pub fn children(&self, parent: &Element<'a>) -> Children<'_, 'a> {
        let next = parent
            .offset()
            .saturating_add(parent.node.header.size() as usize);
        Children {
            events: Events {
                at: Some(next),
                ..self.events()
            },
            depth: 0,
            done: false,
        }
    }

    /// Returns the elements below `parent`, an element of this document, in
    /// document order, as a pull parser reaches them; see [`Descendants`].
    pub fn descendants(&self, parent: &Element<'a>) -> Descendants<'_, 'a> {
        let Children { events, .. } = self.children(parent);
        Descendants {
            events,
            depth: 0,
            skip_at: None,
            done: false,
        }
    }

    /// Records, into `notes`, every disagreement between what the document
    /// declares and what its bytes are: each string that cannot be read or
    /// does not decode (once), header sizes other than the standard ones,
    /// attribute sizes and starts other than 20, string indices past the
    /// pool, unknown nodes, and elements that do not balance. The walk stops
    /// where [`Axml::events`] stops.
    pub fn audit(&self, notes: &mut Notes) {
        self.audit_strings(notes);
        let mut at = self.root;
        let mut depth = 0_u32;
        let mut nodes = 0_u32;
        while let Some(offset) = at {
            let (known, fault) = match self.step(offset) {
                Step::End | Step::Bad(..) => break,
                Step::Skip {
                    at: skipped,
                    chunk_type,
                    next,
                } => {
                    notes.add(NoteKind::UnknownChunk, skipped, u64::from(chunk_type), 0);
                    at = Some(next);
                    continue;
                }
                Step::Known(known, fault) => (known, fault),
            };
            nodes = nodes.saturating_add(1);
            if nodes > self.limits.xml_nodes {
                break;
            }
            let Ok(event) = self.event(known, fault) else {
                break;
            };
            let header = event.node().header;
            at = Some(known.saturating_add(header.size() as usize));
            if header.header_size() != 16 {
                notes.add(
                    NoteKind::ChunkHeaderSize,
                    known.saturating_add(2),
                    u64::from(header.header_size()),
                    16,
                );
            }
            self.audit_index(notes, header.offset().saturating_add(12), header.comment());
            match event {
                Event::StartNamespace(n) | Event::EndNamespace(n) => {
                    self.audit_index(notes, n.ext.offset(), n.ext.prefix());
                    self.audit_index(notes, n.ext.offset().saturating_add(4), n.ext.uri());
                }
                Event::StartElement(e) => {
                    depth = depth.saturating_add(1);
                    self.audit_element(notes, &e);
                }
                Event::EndElement(e) => {
                    if depth == 0 {
                        notes.add(NoteKind::UnbalancedElement, known, 0, 1);
                    }
                    depth = depth.saturating_sub(1);
                    self.audit_index(notes, e.ext.offset(), e.ext.namespace());
                    self.audit_index(notes, e.ext.offset().saturating_add(4), e.ext.name());
                }
                Event::Text(t) => {
                    self.audit_index(notes, t.ext.offset(), t.ext.data());
                    if t.typed().data_type() == TYPE_STRING {
                        self.audit_index(
                            notes,
                            t.typed().offset().saturating_add(4),
                            t.typed().data(),
                        );
                    }
                }
            }
        }
        if depth > 0 {
            notes.add(NoteKind::UnbalancedElement, self.end, u64::from(depth), 0);
        }
    }

    /// Records the strings of the pool that cannot be read or do not decode.
    fn audit_strings(&self, notes: &mut Notes) {
        let pool = &self.strings.pool;
        if self.has_pool
            && let Ok(h) = pool.header()
            && h.header_size() != 28
        {
            notes.add(
                NoteKind::ChunkHeaderSize,
                pool.offset().saturating_add(2),
                u64::from(h.header_size()),
                28,
            );
        }
        for index in 0..pool.len() {
            let entry = pool
                .offset()
                .saturating_add(28)
                .saturating_add((index as usize).saturating_mul(4));
            match pool.lookup(index) {
                Err(fault) => notes.add(fault.note_kind(), entry, u64::from(index), 0),
                Ok(s) => {
                    if !s.is_well_formed() {
                        let kind = if s.is_utf8() {
                            NoteKind::BadUtf8
                        } else {
                            NoteKind::BadUtf16
                        };
                        notes.add(kind, s.offset(), u64::from(index), 0);
                    }
                    if s.length_recovered() {
                        notes.add(
                            NoteKind::StringLengthRecovered,
                            s.offset(),
                            u64::from(index),
                            s.raw().len() as u64,
                        );
                    }
                }
            }
        }
    }

    /// Records a string index at `offset` that is past the pool.
    fn audit_index(&self, notes: &mut Notes, offset: usize, index: u32) {
        if !is_none(index) && index >= self.strings.pool.len() {
            notes.add(
                NoteKind::StringIndexOutOfRange,
                offset,
                u64::from(index),
                u64::from(self.strings.pool.len()),
            );
        }
    }

    /// Records the disagreements of one element and its attributes.
    fn audit_element(&self, notes: &mut Notes, e: &Element<'a>) {
        let ext = e.ext;
        if ext.attribute_size() != 20 {
            notes.add(
                NoteKind::AttributeSize,
                ext.offset().saturating_add(10),
                u64::from(ext.attribute_size()),
                20,
            );
        }
        if ext.attribute_start() != 20 && e.flag().is_none() {
            notes.add(
                NoteKind::AttributeStart,
                ext.offset().saturating_add(8),
                u64::from(ext.attribute_start()),
                20,
            );
        }
        self.audit_index(notes, ext.offset(), ext.namespace());
        self.audit_index(notes, ext.offset().saturating_add(4), ext.name());
        for a in e.attributes().flatten() {
            let raw = a.raw;
            self.audit_index(notes, raw.offset(), raw.namespace());
            self.audit_index(notes, raw.offset().saturating_add(4), raw.name());
            self.audit_index(notes, raw.offset().saturating_add(8), raw.raw_value());
            if raw.typed().data_type() == TYPE_STRING {
                self.audit_index(notes, raw.offset().saturating_add(16), raw.typed().data());
            }
        }
    }
}

/// The events of an [`Axml`]. Stream: ends after the first `Err` (a node
/// Android cannot read, or a limit reached).
#[derive(Debug, Clone)]
pub struct Events<'x, 'a> {
    /// The document.
    doc: &'x Axml<'a>,
    /// Offset of the next chunk to inspect.
    at: Option<usize>,
    /// Events yielded.
    nodes: u32,
    /// Open elements.
    depth: u32,
    /// The node fault that ended the walk.
    fault: Option<(usize, NodeFault)>,
    /// The release whose refusals end the walk; `None` for the most lenient.
    platform: Option<Platform>,
}

impl<'x, 'a> Events<'x, 'a> {
    /// Returns the offset and fault of the node that ended the walk with an
    /// `Err`, if one did.
    pub fn fault(&self) -> Option<(usize, NodeFault)> {
        self.fault
    }

    /// Returns the number of open elements.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Returns the document.
    pub fn document(&self) -> &'x Axml<'a> {
        self.doc
    }
}

impl<'a> Iterator for Events<'_, 'a> {
    type Item = Result<Event<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let at = self.at?;
            match self.doc.step(at) {
                Step::End => {
                    self.at = None;
                    return None;
                }
                Step::Skip { next, .. } => self.at = Some(next),
                Step::Bad(offset, fault) => {
                    self.at = None;
                    self.fault = Some((offset, fault));
                    return Some(Err(Error::Malformed {
                        what: "xml node",
                        offset,
                    }));
                }
                Step::Known(known, fault) => {
                    if let (Some(p), Some(f)) = (self.platform, fault)
                        && p.at_least(f.since())
                    {
                        self.at = None;
                        self.fault = Some((known, f));
                        return Some(Err(Error::Malformed {
                            what: "xml node",
                            offset: known,
                        }));
                    }
                    self.nodes = self.nodes.saturating_add(1);
                    if self.nodes > self.doc.limits.xml_nodes {
                        self.at = None;
                        return Some(Err(Error::LimitExceeded {
                            what: "xml_nodes",
                            limit: u64::from(self.doc.limits.xml_nodes),
                        }));
                    }
                    let event = match self.doc.event(known, fault) {
                        Ok(e) => e,
                        Err(e) => {
                            self.at = None;
                            return Some(Err(e));
                        }
                    };
                    self.at = Some(known.saturating_add(event.node().header.size() as usize));
                    match event {
                        Event::StartElement(_) => {
                            self.depth = self.depth.saturating_add(1);
                            if self.depth > self.doc.limits.xml_depth {
                                self.at = None;
                                return Some(Err(Error::LimitExceeded {
                                    what: "xml_depth",
                                    limit: u64::from(self.doc.limits.xml_depth),
                                }));
                            }
                        }
                        Event::EndElement(_) => self.depth = self.depth.saturating_sub(1),
                        _ => {}
                    }
                    return Some(Ok(event));
                }
            }
        }
    }
}

impl FusedIterator for Events<'_, '_> {}

/// The child elements of one element. Stream: ends at the parent's end, or
/// after the first `Err`.
#[derive(Debug, Clone)]
pub struct Children<'x, 'a> {
    /// The walk after the parent's start.
    events: Events<'x, 'a>,
    /// Elements open below the parent.
    depth: u32,
    /// Whether the parent has ended.
    done: bool,
}

impl<'a> Iterator for Children<'_, 'a> {
    type Item = Result<Element<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            match self.events.next() {
                None => {
                    self.done = true;
                    return None;
                }
                Some(Err(e)) => {
                    self.done = true;
                    return Some(Err(e));
                }
                Some(Ok(Event::StartElement(e))) => {
                    self.depth = self.depth.saturating_add(1);
                    if self.depth == 1 {
                        return Some(Ok(e));
                    }
                }
                Some(Ok(Event::EndElement(_))) => {
                    if self.depth == 0 {
                        self.done = true;
                        return None;
                    }
                    self.depth = self.depth.saturating_sub(1);
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

impl FusedIterator for Children<'_, '_> {}

/// The elements below one element, each with its depth (1 for a child), in
/// document order. [`Descendants::skip_subtree`] skips what lies inside the
/// element last returned, as `XmlUtils.skipCurrentTag` does in a pull
/// parser's loop. Stream: ends at the parent's end, or after the first
/// `Err`.
#[derive(Debug, Clone)]
pub struct Descendants<'x, 'a> {
    /// The walk after the parent's start.
    events: Events<'x, 'a>,
    /// Elements open below the parent.
    depth: u32,
    /// The depth of the element whose content is skipped.
    skip_at: Option<u32>,
    /// Whether the parent has ended.
    done: bool,
}

impl Descendants<'_, '_> {
    /// Skips the content of the element last returned.
    pub fn skip_subtree(&mut self) {
        if self.skip_at.is_none() {
            self.skip_at = Some(self.depth);
        }
    }
}

impl<'a> Iterator for Descendants<'_, 'a> {
    type Item = Result<(Element<'a>, u32)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            match self.events.next() {
                None => {
                    self.done = true;
                    return None;
                }
                Some(Err(e)) => {
                    self.done = true;
                    return Some(Err(e));
                }
                Some(Ok(Event::StartElement(e))) => {
                    self.depth = self.depth.saturating_add(1);
                    if self.skip_at.is_none() {
                        return Some(Ok((e, self.depth)));
                    }
                }
                Some(Ok(Event::EndElement(_))) => {
                    if self.depth == 0 {
                        self.done = true;
                        return None;
                    }
                    if self.skip_at == Some(self.depth) {
                        self.skip_at = None;
                    }
                    self.depth = self.depth.saturating_sub(1);
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

impl FusedIterator for Descendants<'_, '_> {}

#[cfg(test)]
mod tests;
