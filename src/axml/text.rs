//! Text of a binary XML document: the `aapt2 dump xmltree` listing and
//! well-formed XML.
//!
//! Both writers walk [`Axml::events`] and keep two stacks: the namespace
//! declarations waiting for their element and in scope, and one entry per
//! open element. Their length is bounded by `Limits::xml_nodes` and
//! `Limits::xml_depth`.

use core::fmt::{self, Write};

use crate::{
    axml::{
        Axml, Event,
        node::{Attribute, Element, Namespace, Strings, is_none},
    },
    error::Result,
    platform::Platform,
    res::{
        pool::PoolStr,
        value::{ResId, StringStyle, TYPE_STRING, write_aapt2},
    },
};

/// Names of attributes by resource id, for attributes whose stored name is
/// empty.
pub trait AttrNames {
    /// Returns the name of attribute `id`, if known.
    fn name(&self, id: ResId) -> Option<&str>;
}

/// No attribute names: an attribute without a stored name is written by its
/// resource id.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNames;

impl AttrNames for NoNames {
    fn name(&self, _: ResId) -> Option<&str> {
        None
    }
}

/// Writes `level` levels of two-space indent.
fn indent(out: &mut impl Write, level: usize) -> fmt::Result {
    (0..level).try_for_each(|_| out.write_str("  "))
}

/// `aapt2`'s `text::Printer`: two spaces per level, written before the
/// first text after each newline, so text with newlines continues at the
/// current level.
struct Printer<'o, W: Write> {
    /// The output.
    out: &'o mut W,
    /// The indent level.
    level: usize,
    /// Whether the next text starts a line.
    needs_indent: bool,
}

impl<W: Write> Write for Printer<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rest = Some(s);
        while let Some(text) = rest {
            let (line, more) = match text.split_once('\n') {
                Some((line, more)) => (line, Some(more)),
                None => (text, None),
            };
            if !line.is_empty() {
                if self.needs_indent {
                    indent(self.out, self.level)?;
                    self.needs_indent = false;
                }
                self.out.write_str(line)?;
            }
            if more.is_some() {
                self.out.write_char('\n')?;
                self.needs_indent = true;
            }
            rest = more;
        }
        Ok(())
    }
}

/// Writes a string that may be absent (absent is empty).
fn put(out: &mut impl Write, s: Option<PoolStr<'_>>) -> fmt::Result {
    match s {
        Some(s) => write!(out, "{s}"),
        None => Ok(()),
    }
}

impl Axml<'_> {
    /// Writes the document as `aapt2 dump xmltree` prints it when its
    /// reader is release `platform`'s (`aapt2` of build-tools 37 reads as
    /// Android 17, [`Platform::LATEST`]).
    ///
    /// A namespace declaration is printed (`N:`) with the element that
    /// follows it, and indents it; an element (`E:`) indents its attributes
    /// (`A:`) by one level and its children by two; text is `T:`, with `\`,
    /// newline and `"` escaped. An attribute prints its namespace URI, its
    /// stored name, its resource id when the resource map gives one, its
    /// value (see [`write_aapt2`]; a string value whose index equals the raw
    /// value's is printed as the raw value in quotes), and the raw value
    /// when there is one.
    ///
    /// The listing differs from `aapt2` only where `aapt2` cannot list the
    /// document: every top-level element is written (`aapt2` keeps the last),
    /// and text or an element end outside any element is written or skipped
    /// (`aapt2` aborts).
    ///
    /// Source: `tools/aapt2/Debug.cpp` (`XmlPrinter`), `xml/XmlDom.cpp`
    /// (`Inflate`, `CopyAttributes`), `text/Printer.cpp`,
    /// `libs/androidfw/ResourceTypes.cpp` (`ResTable::normalizeForOutput`).
    ///
    /// # Errors
    ///
    /// The errors of [`Axml::events_for`] (after writing what precedes
    /// them, as `aapt2` lists a document whose walk ends early) and
    /// [`Error::Write`](crate::error::Error::Write).
    pub fn write_xmltree(&self, platform: Platform, out: &mut impl Write) -> Result<()> {
        let mut pending: Vec<Namespace<'_>> = Vec::new();
        let mut open: Vec<usize> = Vec::new();
        let mut p = Printer {
            out,
            level: 0,
            needs_indent: true,
        };
        for event in self.events_for(platform) {
            match event? {
                Event::StartNamespace(n) => pending.push(n),
                Event::EndNamespace(_) => {}
                Event::StartElement(e) => {
                    let decls = pending.len();
                    for n in pending.drain(..) {
                        p.write_str("N: ")?;
                        put(&mut p, n.prefix())?;
                        p.write_char('=')?;
                        put(&mut p, n.uri())?;
                        writeln!(p, " (line={})", n.node.line())?;
                        p.level = p.level.saturating_add(1);
                    }
                    open.push(decls);
                    p.write_str("E: ")?;
                    if let Some(ns) = e.namespace().filter(|s| !s.is_empty()) {
                        write!(p, "{ns}:")?;
                    }
                    put(&mut p, e.name())?;
                    writeln!(p, " (line={})", e.line())?;
                    p.level = p.level.saturating_add(1);
                    for a in e.attributes() {
                        write_xmltree_attribute(&mut p, &a?, &self.strings)?;
                    }
                    p.level = p.level.saturating_add(1);
                }
                Event::EndElement(_) => {
                    if let Some(decls) = open.pop() {
                        p.level = p.level.saturating_sub(decls.saturating_add(2));
                    }
                }
                Event::Text(t) => {
                    p.write_str("T: '")?;
                    if let Some(text) = t.text() {
                        for c in text.chars() {
                            match c {
                                '\\' => p.write_str("\\\\")?,
                                '\n' => p.write_str("\\n")?,
                                '"' => p.write_str("\\\"")?,
                                c => p.write_char(c)?,
                            }
                        }
                    }
                    p.write_str("'\n")?;
                }
            }
        }
        Ok(())
    }

    /// Writes the document as XML: a declaration, then one element per line,
    /// indented two spaces per level, with its namespace declarations and
    /// attributes. Names are written as stored; an empty or missing name is
    /// `_`, and an attribute without a stored name takes its name from
    /// `names` by resource id, else `_` and the id. A namespace URI that no
    /// declaration in scope gives a prefix gets one, `ns` and its string
    /// index, declared on the element that uses it. Values are the raw value
    /// when the document kept it, else the typed value as `aapt2` prints it
    /// with strings unquoted. Elements left open at the end are closed.
    ///
    /// # Errors
    ///
    /// The errors of [`Axml::events`] (after writing what precedes them,
    /// with open elements closed) and
    /// [`Error::Write`](crate::error::Error::Write).
    pub fn write_xml(&self, names: &dyn AttrNames, out: &mut impl Write) -> Result<()> {
        out.write_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")?;
        let mut w = XmlWriter {
            strings: self.strings,
            names,
            scope: Vec::new(),
            pending: Vec::new(),
            open: Vec::new(),
            tag_open: false,
        };
        let mut result = Ok(());
        for event in self.events() {
            match event {
                Ok(e) => w.event(out, e)?,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        while !w.open.is_empty() {
            w.end(out)?;
        }
        result
    }
}

/// Writes one attribute line of the `xmltree` listing.
fn write_xmltree_attribute(
    out: &mut impl Write,
    a: &Attribute<'_>,
    strings: &Strings<'_>,
) -> fmt::Result {
    out.write_str("A: ")?;
    if let Some(ns) = a.namespace().filter(|s| !s.is_empty()) {
        write!(out, "{ns}:")?;
    }
    put(out, a.name())?;
    if let Some(id) = a.resource_id() {
        write!(out, "({id})")?;
    }
    out.write_char('=')?;
    write_xmltree_value(out, a, strings)?;
    if let Some(raw) = a.raw_value().filter(|s| !s.is_empty()) {
        write!(out, " (Raw: \"{raw}\")")?;
    }
    out.write_char('\n')
}

/// Writes the value of attribute `a` of a document whose strings are
/// `strings` as `aapt2 dump xmltree` prints it: a compiled value as
/// [`write_aapt2`] does, a string kept as written quoted, its raw string not
/// repeated.
///
/// # Errors
///
/// The errors of `out`.
pub fn write_xmltree_value(
    out: &mut impl Write,
    a: &Attribute<'_>,
    strings: &Strings<'_>,
) -> fmt::Result {
    let raw_index = a.raw.raw_value();
    let typed = a.typed();
    let compiled =
        typed.data_type() != TYPE_STRING || is_none(raw_index) || raw_index != typed.data();
    if compiled {
        write_aapt2(
            out,
            typed.data_type(),
            typed.data(),
            &strings.pool,
            StringStyle::Aapt2,
        )
    } else {
        out.write_char('"')?;
        put(out, a.raw_value())?;
        out.write_char('"')
    }
}

/// A namespace in scope for the XML writer.
#[derive(Debug, Clone, Copy)]
enum Scoped {
    /// Declared by the document: prefix and URI string indices.
    Declared(u32, u32),
    /// Given a prefix by the writer: the URI string index.
    Made(u32),
}

/// The state of [`Axml::write_xml`].
struct XmlWriter<'w, 'a> {
    /// The document's strings.
    strings: Strings<'a>,
    /// Attribute names by id.
    names: &'w dyn AttrNames,
    /// Namespaces in scope.
    scope: Vec<Scoped>,
    /// Declarations waiting for their element.
    pending: Vec<Scoped>,
    /// Open elements: the scope length before them, and their namespace and
    /// name indices.
    open: Vec<(usize, u32, u32)>,
    /// Whether the last start tag still lacks its `>`.
    tag_open: bool,
}

impl XmlWriter<'_, '_> {
    /// Writes one event.
    fn event(&mut self, out: &mut impl Write, event: Event<'_>) -> fmt::Result {
        match event {
            Event::StartNamespace(n) => {
                self.pending
                    .push(Scoped::Declared(n.ext.prefix(), n.ext.uri()));
                Ok(())
            }
            Event::EndNamespace(_) => Ok(()),
            Event::StartElement(e) => self.start(out, &e),
            Event::EndElement(_) => {
                if self.open.is_empty() {
                    Ok(())
                } else {
                    self.end(out)
                }
            }
            Event::Text(t) => {
                self.close_tag(out)?;
                indent(out, self.open.len())?;
                if let Some(text) = t.text() {
                    escape(out, text, false)?;
                }
                out.write_char('\n')
            }
        }
    }

    /// Writes `>` after a start tag that still lacks it.
    fn close_tag(&mut self, out: &mut impl Write) -> fmt::Result {
        if self.tag_open {
            self.tag_open = false;
            out.write_str(">\n")?;
        }
        Ok(())
    }

    /// Writes a start tag with its declarations and attributes.
    fn start(&mut self, out: &mut impl Write, e: &Element<'_>) -> fmt::Result {
        self.close_tag(out)?;
        let mark = self.scope.len();
        self.scope.append(&mut self.pending);
        // Namespaces used here that no declaration covers get one.
        let mut used = vec![e.ext.namespace()];
        used.extend(e.attributes().flatten().map(|a| a.raw.namespace()));
        for uri in used {
            if self.needs_prefix(uri) && self.prefix_of(uri).is_none() {
                self.scope.push(Scoped::Made(uri));
            }
        }
        indent(out, self.open.len())?;
        out.write_char('<')?;
        self.qname(out, e.ext.namespace(), e.name(), true)?;
        for i in mark..self.scope.len() {
            let Some(entry) = self.scope.get(i).copied() else {
                continue;
            };
            out.write_str(" xmlns")?;
            let uri = match entry {
                Scoped::Declared(prefix, uri) => {
                    if let Some(p) = self.strings.get(prefix).filter(|p| !p.is_empty()) {
                        write!(out, ":{p}")?;
                    }
                    uri
                }
                Scoped::Made(uri) => {
                    write!(out, ":ns{uri}")?;
                    uri
                }
            };
            out.write_str("=\"")?;
            if let Some(u) = self.strings.get(uri) {
                escape(out, u, true)?;
            }
            out.write_char('"')?;
        }
        for a in e.attributes().flatten() {
            out.write_char(' ')?;
            let name = a.name().filter(|n| !n.is_empty());
            if name.is_none() {
                let ns = a.raw.namespace();
                if !is_none(ns) && self.needs_prefix(ns) {
                    self.prefix(out, ns)?;
                }
                match a.resource_id() {
                    Some(id) => match self.names.name(id) {
                        Some(n) => out.write_str(n)?,
                        None => write!(out, "_{id}")?,
                    },
                    None => out.write_char('_')?,
                }
            } else {
                self.qname(out, a.raw.namespace(), name, false)?;
            }
            out.write_str("=\"")?;
            match a.raw_value() {
                Some(raw) => escape(out, raw, true)?,
                None => {
                    let typed = a.typed();
                    let mut escaped = Escaped { out: &mut *out };
                    write_aapt2(
                        &mut escaped,
                        typed.data_type(),
                        typed.data(),
                        &self.strings.pool,
                        StringStyle::Plain,
                    )?;
                }
            }
            out.write_char('"')?;
        }
        self.open.push((mark, e.ext.namespace(), e.ext.name()));
        self.tag_open = true;
        Ok(())
    }

    /// Writes the end of the innermost open element.
    fn end(&mut self, out: &mut impl Write) -> fmt::Result {
        let Some((mark, ns, name)) = self.open.pop() else {
            return Ok(());
        };
        if self.tag_open {
            self.tag_open = false;
            out.write_str("/>\n")?;
        } else {
            indent(out, self.open.len())?;
            out.write_str("</")?;
            self.qname(out, ns, self.strings.get(name), true)?;
            out.write_str(">\n")?;
        }
        self.scope.truncate(mark);
        Ok(())
    }

    /// Returns whether URI index `uri` names a non-empty namespace.
    fn needs_prefix(&self, uri: u32) -> bool {
        self.strings.get(uri).is_some_and(|u| !u.is_empty())
    }

    /// Returns the innermost scope entry whose URI equals string `uri`.
    fn prefix_of(&self, uri: u32) -> Option<Scoped> {
        let want = self.strings.get(uri)?;
        self.scope.iter().rev().copied().find(|s| {
            let have = match *s {
                Scoped::Declared(_, u) | Scoped::Made(u) => u,
            };
            have == uri
                || self
                    .strings
                    .get(have)
                    .is_some_and(|h| h.chars().eq(want.chars()))
        })
    }

    /// Writes the prefix and colon for namespace URI index `uri`.
    fn prefix(&self, out: &mut impl Write, uri: u32) -> fmt::Result {
        match self.prefix_of(uri) {
            Some(Scoped::Declared(prefix, _)) => {
                match self.strings.get(prefix).filter(|p| !p.is_empty()) {
                    Some(p) => write!(out, "{p}:"),
                    None => Ok(()),
                }
            }
            Some(Scoped::Made(u)) => write!(out, "ns{u}:"),
            None => Ok(()),
        }
    }

    /// Writes a qualified name; `element` names may use a default
    /// namespace.
    fn qname(
        &self,
        out: &mut impl Write,
        ns: u32,
        name: Option<PoolStr<'_>>,
        element: bool,
    ) -> fmt::Result {
        if !is_none(ns) && self.needs_prefix(ns) {
            let default = matches!(
                self.prefix_of(ns),
                Some(Scoped::Declared(p, _)) if self.strings.get(p).is_none_or(|p| p.is_empty())
            );
            if !(default && element) {
                self.prefix(out, ns)?;
            }
        }
        match name.filter(|n| !n.is_empty()) {
            Some(n) => write!(out, "{n}"),
            None => out.write_char('_'),
        }
    }
}

/// Writes `s` escaped for XML text, or for an attribute value in quotes.
fn escape(out: &mut impl Write, s: PoolStr<'_>, attribute: bool) -> fmt::Result {
    s.chars().try_for_each(|c| escape_char(out, c, attribute))
}

/// A writer that escapes what passes through it for an attribute value.
struct Escaped<'o, W: Write> {
    /// The output.
    out: &'o mut W,
}

impl<W: Write> Write for Escaped<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|c| escape_char(self.out, c, true))
    }
}

/// Writes one character escaped: markup characters as entities, line
/// breaks and tabs in attribute values as character references, and the
/// characters XML 1.0 forbids as `U+FFFD`.
fn escape_char(out: &mut impl Write, c: char, attribute: bool) -> fmt::Result {
    match c {
        '&' => out.write_str("&amp;"),
        '<' => out.write_str("&lt;"),
        '>' => out.write_str("&gt;"),
        '"' if attribute => out.write_str("&quot;"),
        '\n' if attribute => out.write_str("&#10;"),
        '\r' => out.write_str("&#13;"),
        '\t' if attribute => out.write_str("&#9;"),
        '\t' | '\n' => out.write_char(c),
        c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => out.write_char('\u{fffd}'),
        c => out.write_char(c),
    }
}
