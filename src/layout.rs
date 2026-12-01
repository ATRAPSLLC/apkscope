//! Compiled layouts: the view tree of a binary XML layout, as the platform's
//! inflater reads it.
//!
//! Each element is a view, named by its tag, or for a `<view>` tag by its
//! `class` attribute (read by name, no namespace). A name without a `.` is
//! completed by the inflater with the first of `android.widget.`,
//! `android.webkit.`, `android.app.` and `android.view.` that names a class
//! ([`UNQUALIFIED_PREFIXES`]); a view factory installed by the app may
//! create the view first. `<merge>` (the root only), `<include>` (its
//! layout in the `layout` attribute, a reference read by name),
//! `<requestFocus>`, `<tag>` and `<blink>` are handled by the inflater
//! itself ([`ViewKind`]). A view's style is the reference the element's
//! style index names.
//!
//! The common attributes are read by their framework id from the element,
//! the first with that id; [`View::attributes`] gives every attribute. Values
//! are read through a [`Resolve`] (a resource table and a device
//! configuration), as [`Typed`] values; [`Size`] reads a layout width or
//! height.
//!
//! Source: `frameworks/base/core/java/android/view/LayoutInflater.java`
//! (`createViewFromTag`, `onCreateView`, `rInflate`, `parseInclude`) and
//! `core/java/com/android/internal/policy/PhoneLayoutInflater.java`
//! (`sClassPrefixList`), `core/jni/android_util_XmlBlock.cpp`
//! (`nativeGetStyleAttribute`) at `android17-release`.

use core::fmt::Write;

use crate::{
    axml::{Attribute, Axml, Element},
    error::{Error, Result},
    manifest::{
        attribute_id, lite_text,
        value::{Resolve, Typed},
    },
    res::{
        pool::PoolStr,
        value::{Complex, ResId, TYPE_ATTRIBUTE, TYPE_DIMENSION, TYPE_INT_DEC, TYPE_REFERENCE},
    },
};

/// The packages the inflater tries for a class name without a `.`, in
/// order (`PhoneLayoutInflater.sClassPrefixList`, then
/// `LayoutInflater.onCreateView`).
pub const UNQUALIFIED_PREFIXES: [&str; 4] = [
    "android.widget.",
    "android.webkit.",
    "android.app.",
    "android.view.",
];

/// What the inflater does with an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ViewKind {
    /// A view.
    View,
    /// `<merge>`: its children join the parent (the root only).
    Merge,
    /// `<include>`: another layout in its place.
    Include,
    /// `<requestFocus>`: the parent asks for focus.
    RequestFocus,
    /// `<tag>`: a tag on the parent.
    Tag,
    /// `<blink>`: a blinking frame.
    Blink,
}

/// A layout document.
#[derive(Debug, Clone, Copy)]
pub struct Layout<'x, 'a> {
    /// The document.
    doc: &'x Axml<'a>,
    /// The root element.
    root: Element<'a>,
}

impl<'x, 'a> Layout<'x, 'a> {
    /// Returns the layout of `doc`.
    ///
    /// # Errors
    ///
    /// The errors of [`Axml::root`]; [`Error::NotFound`] without an element.
    pub fn new(doc: &'x Axml<'a>) -> Result<Self> {
        let root = doc.root()?.ok_or(Error::NotFound {
            what: "layout root element",
        })?;
        Ok(Layout { doc, root })
    }

    /// Returns the root view.
    pub fn root(&self) -> View<'x, 'a> {
        View {
            doc: self.doc,
            element: self.root,
        }
    }
}

/// A view: one element of a layout.
#[derive(Debug, Clone, Copy)]
pub struct View<'x, 'a> {
    /// The document.
    doc: &'x Axml<'a>,
    /// The element.
    element: Element<'a>,
}

/// A layout width or height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Size<'s> {
    /// No value.
    Absent,
    /// `match_parent` (-1).
    MatchParent,
    /// `wrap_content` (-2).
    WrapContent,
    /// A dimension.
    Dimension(Complex),
    /// Another value (an unresolved reference, an integer, a string).
    Other(Typed<'s>),
}

impl<'s> Size<'s> {
    /// Returns the size a resolved value states.
    pub fn of(t: Typed<'s>) -> Self {
        match t.data_type {
            0 => Size::Absent,
            TYPE_DIMENSION => Size::Dimension(Complex(t.data)),
            TYPE_INT_DEC..=0x1f if t.data == u32::MAX => Size::MatchParent,
            TYPE_INT_DEC..=0x1f if t.data == u32::MAX - 1 => Size::WrapContent,
            _ => Size::Other(t),
        }
    }
}

impl<'x, 'a> View<'x, 'a> {
    /// Returns the element.
    pub fn element(&self) -> Element<'a> {
        self.element
    }

    /// Returns the tag name.
    pub fn tag(&self) -> Option<PoolStr<'a>> {
        self.element.name()
    }

    /// Returns what the inflater does with the element.
    pub fn kind(&self) -> ViewKind {
        let Some(tag) = self.tag() else {
            return ViewKind::View;
        };
        [
            ("merge", ViewKind::Merge),
            ("include", ViewKind::Include),
            ("requestFocus", ViewKind::RequestFocus),
            ("tag", ViewKind::Tag),
            ("blink", ViewKind::Blink),
        ]
        .into_iter()
        .find(|(t, _)| tag.eq_str(t))
        .map_or(ViewKind::View, |(_, k)| k)
    }

    /// Writes the class name as written: the tag, or for `<view>` its
    /// `class` attribute. Returns `false` when there is none.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] for the errors of `out`.
    pub fn write_class_name(&self, out: &mut impl Write) -> Result<bool> {
        let Some(tag) = self.tag() else {
            return Ok(false);
        };
        if tag.eq_str("view") {
            let Some(class) = self.element.find_name(None, "class") else {
                return Ok(false);
            };
            let text = lite_text(&class);
            if text.is_null() {
                return Ok(false);
            }
            text.write(out)?;
            return Ok(true);
        }
        write!(out, "{tag}")?;
        Ok(true)
    }

    /// Returns whether the class name holds no `.` (the inflater completes
    /// it with [`UNQUALIFIED_PREFIXES`]).
    pub fn is_unqualified(&self) -> bool {
        let mut dot = DotFinder(false);
        let _ = self.write_class_name(&mut dot);
        !dot.0
    }

    /// Returns the attribute with the id of framework attribute `name`.
    pub fn framework(&self, name: &str) -> Option<Attribute<'a>> {
        self.element.find(attribute_id(name)?)
    }

    /// Returns the value of framework attribute `name`, resolved through
    /// `resolver`.
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn get(&self, name: &str, resolver: &impl Resolve<'a>) -> Result<Typed<'a>> {
        Typed::retrieve(self.framework(name).as_ref(), resolver)
    }

    /// Returns the view's id (`android:id`): the reference it states.
    pub fn id(&self) -> Option<ResId> {
        self.framework("id").and_then(|a| reference(&a))
    }

    /// Returns the style the element's style index names (a reference or
    /// attribute value; `nativeGetStyleAttribute`).
    pub fn style(&self) -> Option<ResId> {
        let index = self.element.ext.style_index().checked_sub(1)?;
        let a = self.element.attribute(index).ok()?;
        let t = a.typed();
        matches!(t.data_type(), TYPE_REFERENCE | TYPE_ATTRIBUTE)
            .then(|| ResId(t.data()))
            .filter(|id| id.0 != 0)
    }

    /// Returns the layout an `<include>` names (`layout`, no namespace, a
    /// reference).
    pub fn include_target(&self) -> Option<ResId> {
        self.element
            .find_name(None, "layout")
            .and_then(|a| reference(&a))
    }

    /// Returns the layout width (`android:layout_width`).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn width(&self, resolver: &impl Resolve<'a>) -> Result<Size<'a>> {
        Ok(Size::of(self.get("layout_width", resolver)?))
    }

    /// Returns the layout height (`android:layout_height`).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn height(&self, resolver: &impl Resolve<'a>) -> Result<Size<'a>> {
        Ok(Size::of(self.get("layout_height", resolver)?))
    }

    /// Returns the child views.
    pub fn children(&self) -> impl Iterator<Item = Result<View<'x, 'a>>> + use<'x, 'a> {
        let doc = self.doc;
        doc.children(&self.element)
            .map(move |e| e.map(|element| View { doc, element }))
    }

    /// Returns every attribute of the element.
    pub fn attributes(&self) -> impl Iterator<Item = Result<Attribute<'a>>> + use<'a> {
        self.element.attributes()
    }
}

/// Returns the reference an attribute's typed value states.
fn reference(a: &Attribute<'_>) -> Option<ResId> {
    let t = a.typed();
    (t.data_type() == TYPE_REFERENCE && t.data() != 0).then(|| ResId(t.data()))
}

/// Records whether a `.` is written.
struct DotFinder(bool);

impl Write for DotFinder {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0 |= s.contains('.');
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        let t = |data_type, data| Typed {
            data_type,
            data,
            text: None,
            config_flags: 0,
        };
        assert_eq!(Size::of(t(0x10, u32::MAX)), Size::MatchParent);
        assert_eq!(Size::of(t(0x10, u32::MAX - 1)), Size::WrapContent);
        assert_eq!(
            Size::of(t(TYPE_DIMENSION, 0x1001)),
            Size::Dimension(Complex(0x1001))
        );
        assert_eq!(Size::of(Typed::NULL), Size::Absent);
        assert!(matches!(Size::of(t(TYPE_REFERENCE, 7)), Size::Other(_)));
        assert!(UNQUALIFIED_PREFIXES[0].ends_with('.'));
    }
}
