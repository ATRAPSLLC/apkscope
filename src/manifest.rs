//! The manifest (`AndroidManifest.xml`) as the platform's package parser
//! reads it: a typed view over an [`Axml`] document.
//!
//! The platform parses a manifest twice. The lite parser
//! (`ApkLiteParseUtils`) reads attributes by name through `XmlBlock.Parser`,
//! without resolving references; the full parser (`ParsingPackageUtils`,
//! `PackageParser` before Android 11) reads most attributes by resource id
//! through `Resources.obtainAttributes` with the element's styleable, and a
//! few by name: the package and split names, and the names of an intent
//! filter's actions and categories. [`read`] follows `RetrieveAttributes`,
//! which walks the styleable's ids (sorted) and the element's attributes (in
//! document order) together: an attribute whose id comes after a larger one
//! in the document is not found, though it is in the file. [`read_by_name`]
//! follows `indexOfAttribute`. A manifest whose attribute names are blanked
//! therefore reads the same by id and loses what is read by name, as on a
//! device.
//!
//! Attributes are returned as stored; [`Typed`] reads them as either parser
//! does ([`value`]).
//!
//! [`Manifest::android_refusal`] answers whether a release refuses the
//! manifest, by these rules, in the order the platform applies them:
//!
//! | Rule | Releases |
//! |---|---|
//! | The package name (`package`, read by name) is missing or invalid: letters, digits after the first letter of a part, `_`, and at least one `.` | all |
//! | ... is empty, `.` or `..`, or longer than 255 bytes (`FileUtils.isValidExtFilename`) | 6 and later |
//! | ... is longer than 223 characters | 12 and later |
//! | The split name (`split`, by name) is invalid (no `.` needed) | all |
//! | A `<uses-sdk>` read by name names a codename or a minimum above the release (lite parser) | 11 and later |
//! | An integer attribute of `<manifest>` read with `TypedArray.getInteger` holds another type | all, per attribute |
//! | The shared user id is invalid (as the package name, the file name rules from Android 10; not for package `android`) | all |
//! | A `<uses-sdk>` names a codename (any, on a release build; `CinnamonBun` passes on Android 17) or a minimum above the release | all |
//! | An `<action>` or `<category>` of an intent filter has no `android:name` (read by name) | all |
//! | ... has an empty one, for an app targeting above API 29 | 11 and later |
//! | No `<application>` and no `<instrumentation>`, for an app targeting above API 29 | 11 and later |
//! | An activity, activity alias, receiver or service with intent filters and no `exported`, for an app targeting above API 30 | 12 and later |
//!
//! The last three are deferred: the platform records them and decides once
//! a `<uses-sdk>` states the target (one that follows decides too), so a
//! manifest without `<uses-sdk>` never fails them. Intent filters are read
//! as the release does: before Android 11 only their direct children, from
//! Android 11 every element inside them except below unknown elements.
//!
//! The platform also checks what this does not: the `<data>` elements of
//! intent filters (a bad MIME type), the number of actions and data
//! elements of a `<queries>` intent, `sharedUserMaxSdkVersion` (read only
//! when the device enables shared user migration), elements the device's
//! feature flags remove (`android:featureFlag`), compatibility overrides of
//! the deferred rules, the storage of `resources.arsc`, and elements nested
//! inside other elements whose handlers do not skip their content (for
//! example an intent filter inside a component's `<meta-data>`).
//!
//! Source: `frameworks/base/core/java/com/android/internal/pm/pkg/parsing/`
//! (`ParsingPackageUtils`, `ParsingUtils.buildClassName`) and
//! `pkg/component/` (`ParsedActivityUtils`, `ParsedServiceUtils`,
//! `ParsedProviderUtils`, `ParsedMainComponentUtils`,
//! `ParsedIntentInfoUtils`), `core/java/android/content/pm/parsing/`
//! (`ApkLiteParseUtils`, `FrameworkParsingPackageUtils`,
//! `result/ParseInput`, `result/ParseTypeImpl`),
//! `core/java/com/android/internal/pm/parsing/pkg/PackageImpl.java`,
//! `core/java/android/os/FileUtils.java` and
//! `libs/androidfw/AttributeResolution.cpp` (`RetrieveAttributes`) at
//! `android17-release`; for earlier releases the same files, or
//! `core/java/android/content/pm/PackageParser.java`, at
//! `android-5.0.0_r1` to `android-16.0.0_r1`.

pub mod attrs;
pub mod names;
pub mod value;

use core::{fmt, iter::FusedIterator};

pub use self::{
    attrs::attr,
    value::{
        NoTable, Read, Resolve, TableResolver, Text, Typed, lite_bool, lite_int, lite_text,
        write_coerced, write_lite_string,
    },
};
use crate::{
    axml::{AttrNames, Attribute, Axml, Children, Element},
    error::{Error, Result},
    platform::Platform,
    res::{
        pool::PoolStr,
        value::{ResId, TYPE_NULL, TYPE_STRING},
    },
};

/// The Android namespace URI.
pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// Returns the public members of the manifest styleable `name`
/// (`AndroidManifestActivity`), sorted as the platform requests them.
///
/// Only members with a public id are listed: the others (private or staged)
/// all have ids above the public range, so they never change which public
/// attribute a read finds.
pub fn styleable(name: &str) -> Option<&'static [u32]> {
    attrs::STYLEABLES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, ids)| *ids)
}

/// Returns the name of public framework attribute `id`.
pub fn attribute_name(id: ResId) -> Option<&'static str> {
    let i = attrs::PUBLIC.binary_search_by(|(k, _)| k.cmp(&id.0)).ok()?;
    attrs::PUBLIC.get(i).map(|(_, n)| *n)
}

/// Returns the id of public framework attribute `name`.
pub fn attribute_id(name: &str) -> Option<ResId> {
    attrs::PUBLIC
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(id, _)| ResId(*id))
}

/// The public framework attributes' names, for writing a document whose
/// attribute names are blanked ([`Axml::write_xml`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameworkNames;

impl AttrNames for FrameworkNames {
    fn name(&self, id: ResId) -> Option<&str> {
        attribute_name(id)
    }
}

/// Returns the attribute of `element` the platform finds for `id` when it
/// requests the ids of `styleable` (`RetrieveAttributes`), `None` when it
/// finds none or `id` is not in `styleable`.
pub fn read<'a>(element: &Element<'a>, styleable: &[u32], id: u32) -> Option<Attribute<'a>> {
    if !styleable.contains(&id) {
        return None;
    }
    let count = element.attribute_count();
    let id_at = |i: u16| -> u32 {
        element
            .attribute(i)
            .ok()
            .and_then(|a| a.resource_id())
            .map_or(0, |r| r.0)
    };
    let mut ix = 0_u16;
    let mut current = id_at(ix);
    for &wanted in styleable {
        while ix < count && wanted > current {
            ix = ix.saturating_add(1);
            current = id_at(ix);
        }
        if ix < count && wanted == current {
            if wanted == id {
                return element.attribute(ix).ok();
            }
            ix = ix.saturating_add(1);
            current = id_at(ix);
        } else if wanted == id {
            return None;
        }
    }
    None
}

/// Returns the attribute of `element` whose stored namespace and name are
/// `namespace` and `name` (`indexOfAttribute`): the first such; with no
/// namespace, only an attribute without one (not one whose namespace is
/// empty).
pub fn read_by_name<'a>(
    element: &Element<'a>,
    namespace: Option<&str>,
    name: &str,
) -> Option<Attribute<'a>> {
    element.find_name(namespace, name)
}

/// The kind of an application component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ComponentKind {
    /// `<activity>`.
    Activity,
    /// `<activity-alias>`.
    ActivityAlias,
    /// `<service>`.
    Service,
    /// `<receiver>`.
    Receiver,
    /// `<provider>`.
    Provider,
}

impl ComponentKind {
    /// Every kind with the tag of its element.
    const TAGS: [(&'static str, ComponentKind); 5] = [
        ("activity", ComponentKind::Activity),
        ("activity-alias", ComponentKind::ActivityAlias),
        ("service", ComponentKind::Service),
        ("receiver", ComponentKind::Receiver),
        ("provider", ComponentKind::Provider),
    ];

    /// Returns the kind of the element named `tag`.
    pub fn of(tag: &PoolStr<'_>) -> Option<Self> {
        Self::TAGS
            .into_iter()
            .find(|(t, _)| tag.eq_str(t))
            .map(|(_, k)| k)
    }

    /// Returns the tag of the element of this kind (`activity-alias`).
    pub fn tag(self) -> &'static str {
        Self::TAGS
            .into_iter()
            .find(|&(_, k)| k == self)
            .map_or("", |(t, _)| t)
    }

    /// Returns whether the platform keeps an intent filter without actions
    /// for this kind (a service or provider; `failOnNoActions`).
    pub fn counts_filters_without_actions(self) -> bool {
        matches!(self, ComponentKind::Service | ComponentKind::Provider)
    }

    /// Returns the styleable the platform reads the element with (a
    /// receiver is read as an activity).
    pub fn styleable(self) -> &'static [u32] {
        let name = match self {
            ComponentKind::Activity | ComponentKind::Receiver => "AndroidManifestActivity",
            ComponentKind::ActivityAlias => "AndroidManifestActivityAlias",
            ComponentKind::Service => "AndroidManifestService",
            ComponentKind::Provider => "AndroidManifestProvider",
        };
        styleable(name).unwrap_or(&[])
    }
}

/// Why a release refuses a manifest ([`Manifest::android_refusal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ManifestRefusal {
    /// The package name is missing or invalid.
    PackageName {
        /// Offset of the attribute, or of `<manifest>` without one.
        offset: usize,
    },
    /// The split name is invalid.
    SplitName {
        /// Offset of the attribute.
        offset: usize,
    },
    /// The shared user id is invalid.
    SharedUserId {
        /// Offset of the attribute.
        offset: usize,
    },
    /// An integer attribute holds another type (`getInteger` throws).
    NotInteger {
        /// Offset of the attribute.
        offset: usize,
    },
    /// A `<uses-sdk>` names a codename or a minimum above the release
    /// (`INSTALL_FAILED_OLDER_SDK`).
    OlderSdk {
        /// Offset of the element.
        offset: usize,
    },
    /// An `<action>` or `<category>` has no `android:name`.
    NoActionName {
        /// Offset of the element.
        offset: usize,
    },
    /// An `<action>` or `<category>` has an empty `android:name`
    /// (`EMPTY_INTENT_ACTION_CATEGORY`).
    EmptyActionName {
        /// Offset of the element.
        offset: usize,
    },
    /// No `<application>` and no `<instrumentation>` (`MISSING_APP_TAG`).
    MissingApplication,
    /// A component with intent filters and no `exported`
    /// (`MISSING_EXPORTED_FLAG`).
    MissingExported {
        /// Offset of the component's element.
        offset: usize,
    },
}

impl ManifestRefusal {
    /// Returns the deferred rule this is, as an index (0 to 2), with the
    /// target SDK above which it applies; `None` for a rule that is not
    /// deferred (`ParseInput.DeferredError`).
    fn deferred(self) -> Option<(usize, i32)> {
        match self {
            ManifestRefusal::EmptyActionName { .. } => Some((0, 29)),
            ManifestRefusal::MissingApplication => Some((1, 29)),
            ManifestRefusal::MissingExported { .. } => Some((2, 30)),
            _ => None,
        }
    }
}

/// The deferred rules as `ParseTypeImpl` tracks them: each recorded once,
/// decided when a target SDK is known.
#[derive(Debug, Clone, Copy, Default)]
struct Deferred {
    /// The target SDK, once a `<uses-sdk>` stated it.
    target: Option<i32>,
    /// Per rule: the first occurrence, and whether it was found disabled.
    seen: [Option<(ManifestRefusal, bool)>; 3],
}

impl Deferred {
    /// Records `refusal` (`deferError`); returns it if it applies now.
    fn defer(&mut self, refusal: ManifestRefusal) -> Option<ManifestRefusal> {
        let (k, above) = refusal.deferred()?;
        let slot = self.seen.get_mut(k)?;
        match self.target {
            Some(target) => {
                if slot.is_some() {
                    return None;
                }
                if target > above {
                    return Some(refusal);
                }
                *slot = Some((refusal, true));
                None
            }
            None => {
                if slot.is_none() {
                    *slot = Some((refusal, false));
                }
                None
            }
        }
    }

    /// States the target SDK (`enableDeferredError`); returns a recorded
    /// rule that applies to it.
    fn enable(&mut self, target: i32) -> Option<ManifestRefusal> {
        self.target = Some(target);
        for slot in self.seen.iter_mut().rev() {
            if let Some((refusal, _)) = *slot {
                let above = refusal.deferred().map_or(i32::MAX, |(_, a)| a);
                if target > above {
                    return Some(refusal);
                }
                *slot = Some((refusal, true));
            }
        }
        None
    }
}

/// An SDK level as a `<uses-sdk>` states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdkLevel<'s> {
    /// An API level.
    Api(i32),
    /// A codename (a string, which may be empty).
    Codename(Text<'s>),
}

impl SdkLevel<'_> {
    /// Returns the level release `platform` runs the app with, or `None`
    /// where it refuses: a codename (release builds know none; Android 17
    /// takes `CinnamonBun` as its own level).
    fn on(&self, platform: Platform) -> Option<i32> {
        match self {
            SdkLevel::Api(v) => Some(*v),
            SdkLevel::Codename(c) => (platform.level() == 37 && c.eq_str("CinnamonBun"))
                .then(|| i32::try_from(platform.level()).unwrap_or(i32::MAX)),
        }
    }
}

/// The SDK levels of one `<uses-sdk>`, as a parser computes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sdk<'s> {
    /// The minimum.
    pub min: SdkLevel<'s>,
    /// The target.
    pub target: SdkLevel<'s>,
}

impl<'s> Sdk<'s> {
    /// The levels without a `<uses-sdk>`: minimum 1, target 0
    /// (`DEFAULT_MIN_SDK_VERSION`, `DEFAULT_TARGET_SDK_VERSION`).
    pub const DEFAULT: Sdk<'static> = Sdk {
        min: SdkLevel::Api(1),
        target: SdkLevel::Api(0),
    };

    /// Returns the levels the full parser computes from the values of
    /// `minSdkVersion` and `targetSdkVersion` (`parseUsesSdk`, `peekValue`):
    /// a string is a codename (an empty one leaves the minimum unassigned),
    /// any other value its data; a codename target with no assigned minimum
    /// sets the minimum too; no target takes the minimum.
    pub fn full(min: Typed<'s>, target: Typed<'s>) -> Self {
        let peek = |t: Typed<'s>| -> Option<SdkLevel<'s>> {
            match (t.data_type, t.text) {
                (TYPE_NULL, _) => None,
                (TYPE_STRING, Some(s)) => Some(SdkLevel::Codename(Text::Pool(s))),
                (_, _) => Some(SdkLevel::Api(t.data.cast_signed())),
            }
        };
        Self::compute(peek(min), peek(target))
    }

    /// Returns the levels the lite parser computes from the texts of
    /// `minSdkVersion` and `targetSdkVersion` read by name (`parseApkLite`):
    /// empty text is no value, text `Integer.parseInt` reads is a level, any
    /// other a codename.
    pub fn lite(min: Option<Text<'s>>, target: Option<Text<'s>>) -> Self {
        let level = |t: Option<Text<'s>>| -> Option<SdkLevel<'s>> {
            let t = t.filter(|t| !t.is_empty())?;
            Some(t.parse_int().map_or(SdkLevel::Codename(t), SdkLevel::Api))
        };
        Self::compute(level(min), level(target))
    }

    /// Combines the two stated levels as both parsers do.
    fn compute(min: Option<SdkLevel<'s>>, target: Option<SdkLevel<'s>>) -> Self {
        let min_assigned = match min {
            Some(SdkLevel::Codename(c)) => !c.is_empty(),
            Some(SdkLevel::Api(_)) => true,
            None => false,
        };
        let min = min.unwrap_or(SdkLevel::Api(1));
        match target {
            None => Sdk { min, target: min },
            Some(SdkLevel::Codename(c)) if !min_assigned => Sdk {
                min: SdkLevel::Codename(c),
                target: SdkLevel::Codename(c),
            },
            Some(target) => Sdk { min, target },
        }
    }

    /// Returns the minimum and target SDK release `platform` runs the app
    /// with, or `None` where it refuses (`computeTargetSdkVersion`, then
    /// `computeMinSdkVersion`: a codename, or a minimum above the release).
    pub fn on(&self, platform: Platform) -> Option<(i32, i32)> {
        let target = self.target.on(platform)?;
        let min = self.min.on(platform)?;
        let level = i32::try_from(platform.level()).unwrap_or(i32::MAX);
        if matches!(self.min, SdkLevel::Api(_)) && min > level {
            return None;
        }
        Some((min, target))
    }
}

/// Checks a package, split or shared user name as `validateName` does on
/// release `platform`; feed it the name's text.
struct NameCheck {
    /// Whether a `.` is required.
    require_separator: bool,
    /// Whether the name must also be a file name.
    require_filename: bool,
    /// The release.
    platform: Platform,
    /// Whether the next character starts a part.
    front: bool,
    /// Whether a `.` was seen.
    has_separator: bool,
    /// Whether a character is not allowed.
    bad: bool,
    /// The length in UTF-16 units.
    units: usize,
    /// The length in UTF-8 bytes.
    bytes: usize,
    /// Whether the name is `.` or `..` so far.
    dots_only: bool,
}

impl NameCheck {
    /// Returns whether `text` is a valid name.
    fn valid(
        text: &Text<'_>,
        require_separator: bool,
        require_filename: bool,
        platform: Platform,
    ) -> bool {
        let mut check = NameCheck {
            require_separator,
            require_filename,
            platform,
            front: true,
            has_separator: false,
            bad: false,
            units: 0,
            bytes: 0,
            dots_only: true,
        };
        if text.is_null() || text.write(&mut check).is_err() {
            return false;
        }
        check.finish()
    }

    /// Returns whether the name read is valid.
    fn finish(&self) -> bool {
        if self.bad {
            return false;
        }
        if self.require_filename && self.platform.at_least(23) {
            // `isValidExtFilename`: not empty, `.` or `..`, and within 255
            // bytes (`trimFilename`).
            if self.units == 0 || (self.dots_only && self.units <= 2) || self.bytes > 255 {
                return false;
            }
            if self.platform.at_least(31) && self.units > 223 {
                return false;
            }
        }
        self.has_separator || !self.require_separator
    }
}

impl fmt::Write for NameCheck {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.units = self.units.saturating_add(c.len_utf16());
            self.bytes = self.bytes.saturating_add(c.len_utf8());
            if c != '.' {
                self.dots_only = false;
            }
            if c.is_ascii_alphabetic() {
                self.front = false;
            } else if !self.front && (c.is_ascii_digit() || c == '_') {
            } else if c == '.' {
                self.has_separator = true;
                self.front = true;
            } else {
                self.bad = true;
            }
        }
        Ok(())
    }
}

/// A manifest.
#[derive(Debug, Clone, Copy)]
pub struct Manifest<'x, 'a> {
    /// The document.
    doc: &'x Axml<'a>,
    /// The `<manifest>` element.
    root: Element<'a>,
}

impl<'x, 'a> Manifest<'x, 'a> {
    /// Returns the manifest of `doc`, whose first element must be
    /// `<manifest>` (`parsePackageSplitNames`: the platform refuses any
    /// other).
    ///
    /// # Errors
    ///
    /// The errors of [`Axml::root`]; [`Error::NotFound`] if there is no
    /// element or the first is not `<manifest>`.
    pub fn new(doc: &'x Axml<'a>) -> Result<Self> {
        let root = doc.root()?.ok_or(Error::NotFound {
            what: "manifest element",
        })?;
        if !root.name().is_some_and(|n| n.eq_str("manifest")) {
            return Err(Error::NotFound {
                what: "manifest element",
            });
        }
        Ok(Manifest { doc, root })
    }

    /// Returns the document.
    pub fn document(&self) -> &'x Axml<'a> {
        self.doc
    }

    /// Returns the `<manifest>` element.
    pub fn root(&self) -> Element<'a> {
        self.root
    }

    /// Returns the `<manifest>` element as the full parser reads it
    /// (`AndroidManifest` styleable).
    pub fn item(&self) -> Item<'x, 'a> {
        self.item_of(self.root, "AndroidManifest")
    }

    /// Returns `element` read with styleable `name`.
    fn item_of(&self, element: Element<'a>, name: &str) -> Item<'x, 'a> {
        Item {
            manifest: *self,
            element,
            styleable: styleable(name).unwrap_or(&[]),
        }
    }

    /// Returns the package name attribute, read by name (`package`, no
    /// namespace).
    pub fn package(&self) -> Option<Attribute<'a>> {
        read_by_name(&self.root, None, "package")
    }

    /// Returns the split name attribute, read by name (`split`, no
    /// namespace).
    pub fn split(&self) -> Option<Attribute<'a>> {
        read_by_name(&self.root, None, "split")
    }

    /// Returns the attribute of `<manifest>` the lite parser reads for
    /// `name` in the Android namespace (`versionCode`).
    pub fn lite_attribute(&self, name: &str) -> Option<Attribute<'a>> {
        read_by_name(&self.root, Some(ANDROID_NS), name)
    }

    /// Returns the version code (`versionCode`).
    pub fn version_code(&self) -> Option<Attribute<'a>> {
        self.item().attribute(attr::VERSION_CODE)
    }

    /// Returns the upper half of the version code (`versionCodeMajor`).
    pub fn version_code_major(&self) -> Option<Attribute<'a>> {
        self.item().attribute(attr::VERSION_CODE_MAJOR)
    }

    /// Returns the version name (`versionName`).
    pub fn version_name(&self) -> Option<Attribute<'a>> {
        self.item().attribute(attr::VERSION_NAME)
    }

    /// Returns the shared user id (`sharedUserId`).
    pub fn shared_user_id(&self) -> Option<Attribute<'a>> {
        self.item().attribute(attr::SHARED_USER_ID)
    }

    /// Returns the compile SDK version (`compileSdkVersion`).
    pub fn compile_sdk(&self) -> Option<Attribute<'a>> {
        self.item().attribute(attr::COMPILE_SDK_VERSION)
    }

    /// Returns the platform build version code, read by name
    /// (`platformBuildVersionCode`, no namespace).
    pub fn platform_build_version_code(&self) -> Option<Attribute<'a>> {
        read_by_name(&self.root, None, "platformBuildVersionCode")
    }

    /// Returns the platform build version name, read by name
    /// (`platformBuildVersionName`, no namespace).
    pub fn platform_build_version_name(&self) -> Option<Attribute<'a>> {
        read_by_name(&self.root, None, "platformBuildVersionName")
    }

    /// Returns the children of `<manifest>` named `tag`, each read with
    /// styleable `styleable_name`.
    pub fn elements(&self, tag: &'static str, styleable_name: &'static str) -> Elements<'x, 'a> {
        Elements {
            manifest: *self,
            children: self.doc.children(&self.root),
            tag,
            styleable: styleable(styleable_name).unwrap_or(&[]),
        }
    }

    /// Returns the `<uses-sdk>` elements; the platform checks each and
    /// keeps the last.
    pub fn uses_sdk(&self) -> Elements<'x, 'a> {
        self.elements("uses-sdk", "AndroidManifestUsesSdk")
    }

    /// Returns the SDK levels the full parser keeps: those of the last
    /// `<uses-sdk>`, with references followed through `resolver`, or
    /// [`Sdk::DEFAULT`] without one.
    ///
    /// # Errors
    ///
    /// The errors of the walk and of `resolver`.
    pub fn sdk(&self, resolver: &impl Resolve<'a>) -> Result<Sdk<'a>> {
        let mut last = None;
        for item in self.uses_sdk() {
            last = Some(item?);
        }
        match last {
            None => Ok(Sdk::DEFAULT),
            Some(uses) => uses.full_sdk(resolver),
        }
    }

    /// Returns the minimum SDK the full parser keeps, `None` for a codename.
    ///
    /// # Errors
    ///
    /// The errors of [`Manifest::sdk`].
    pub fn min_sdk(&self, resolver: &impl Resolve<'a>) -> Result<Option<i32>> {
        Ok(match self.sdk(resolver)?.min {
            SdkLevel::Api(v) => Some(v),
            SdkLevel::Codename(_) => None,
        })
    }

    /// Returns the target SDK the full parser keeps, `None` for a codename.
    ///
    /// # Errors
    ///
    /// The errors of [`Manifest::sdk`].
    pub fn target_sdk(&self, resolver: &impl Resolve<'a>) -> Result<Option<i32>> {
        Ok(match self.sdk(resolver)?.target {
            SdkLevel::Api(v) => Some(v),
            SdkLevel::Codename(_) => None,
        })
    }

    /// Returns the target SDK in force at document offset `offset`: that of
    /// the last `<uses-sdk>` before it as release `platform` takes it, 0
    /// without one (or for one the release refuses).
    ///
    /// # Errors
    ///
    /// The errors of the walk and of `resolver`.
    pub fn target_before(
        &self,
        offset: usize,
        platform: Platform,
        resolver: &impl Resolve<'a>,
    ) -> Result<i32> {
        let mut target = 0;
        for uses in self.uses_sdk() {
            let uses = uses?;
            if uses.element.offset() >= offset {
                break;
            }
            target = uses.full_sdk(resolver)?.on(platform).map_or(0, |(_, t)| t);
        }
        Ok(target)
    }

    /// Returns the `<application>` element the platform reads: the first.
    ///
    /// # Errors
    ///
    /// The errors of the walk.
    pub fn application(&self) -> Result<Option<Application<'x, 'a>>> {
        match self
            .elements("application", "AndroidManifestApplication")
            .next()
        {
            None => Ok(None),
            Some(item) => Ok(Some(Application { item: item? })),
        }
    }

    /// Returns the permissions used: `<uses-permission>` and
    /// `<uses-permission-sdk-23>` (and its alias `uses-permission-sdk-m`).
    pub fn uses_permissions(&self) -> impl Iterator<Item = Result<Item<'x, 'a>>> + use<'x, 'a> {
        let m = *self;
        self.doc.children(&self.root).filter_map(move |c| match c {
            Err(e) => Some(Err(e)),
            Ok(e) => {
                let name = e.name()?;
                [
                    "uses-permission",
                    "uses-permission-sdk-23",
                    "uses-permission-sdk-m",
                ]
                .iter()
                .any(|t| name.eq_str(t))
                .then(|| Ok(m.item_of(e, "AndroidManifestUsesPermission")))
            }
        })
    }

    /// Returns the permissions declared (`<permission>`).
    pub fn permissions(&self) -> Elements<'x, 'a> {
        self.elements("permission", "AndroidManifestPermission")
    }

    /// Returns the features used (`<uses-feature>`).
    pub fn uses_features(&self) -> Elements<'x, 'a> {
        self.elements("uses-feature", "AndroidManifestUsesFeature")
    }

    /// Returns the permission groups declared (`<permission-group>`).
    pub fn permission_groups(&self) -> Elements<'x, 'a> {
        self.elements("permission-group", "AndroidManifestPermissionGroup")
    }

    /// Returns the permission trees declared (`<permission-tree>`).
    pub fn permission_trees(&self) -> Elements<'x, 'a> {
        self.elements("permission-tree", "AndroidManifestPermissionTree")
    }

    /// Returns the `<queries>` elements.
    pub fn queries(&self) -> Elements<'x, 'a> {
        self.elements("queries", "AndroidManifestQueries")
    }

    /// Returns the `<supports-screens>` elements.
    pub fn supports_screens(&self) -> Elements<'x, 'a> {
        self.elements("supports-screens", "AndroidManifestSupportsScreens")
    }

    /// Returns every `<application>` element, in document order (the
    /// platform reads the first, [`Manifest::application`]).
    pub fn applications(&self) -> Elements<'x, 'a> {
        self.elements("application", "AndroidManifestApplication")
    }

    /// Returns the instrumentations (`<instrumentation>`).
    pub fn instrumentations(&self) -> Elements<'x, 'a> {
        self.elements("instrumentation", "AndroidManifestInstrumentation")
    }

    /// Returns why release `platform` refuses the manifest, by the rules
    /// listed in the [module documentation](self), or `None`; references
    /// are followed through `resolver` (an unresolved one reads as a
    /// reference, as on a device whose table lacks it).
    ///
    /// # Errors
    ///
    /// The errors of the walk and of `resolver`.
    pub fn android_refusal(
        &self,
        platform: Platform,
        resolver: &impl Resolve<'a>,
    ) -> Result<Option<ManifestRefusal>> {
        if let Some(r) = self.lite_refusal(platform)? {
            return Ok(Some(r));
        }
        if let Some(r) = self.integer_refusal(platform, resolver)? {
            return Ok(Some(r));
        }
        let package_is_android = self
            .package()
            .is_some_and(|a| lite_text(&a).eq_str("android"));
        if let Some(a) = self.shared_user_id() {
            let text = Typed::retrieve(Some(&a), resolver)?.get_non_configuration_string();
            if !text.is_empty()
                && !package_is_android
                && !NameCheck::valid(&text, true, platform.at_least(29), platform)
            {
                return Ok(Some(ManifestRefusal::SharedUserId { offset: a.offset() }));
            }
        }
        let deferring = platform.at_least(30);
        let mut deferred = Deferred::default();
        let mut found_app = false;
        let mut has_instrumentation = false;
        for child in self.doc.children(&self.root) {
            let child = child?;
            let Some(name) = child.name() else {
                continue;
            };
            if name.eq_str("uses-sdk") {
                let sdk = self
                    .item_of(child, "AndroidManifestUsesSdk")
                    .full_sdk(resolver)?;
                let Some((_, target)) = sdk.on(platform) else {
                    return Ok(Some(ManifestRefusal::OlderSdk {
                        offset: child.offset(),
                    }));
                };
                if deferring && let Some(r) = deferred.enable(target) {
                    return Ok(Some(r));
                }
            } else if name.eq_str("instrumentation") {
                has_instrumentation = true;
            } else if name.eq_str("application") && !found_app {
                found_app = true;
                let app = Application {
                    item: self.item_of(child, "AndroidManifestApplication"),
                };
                for component in app.components() {
                    let component = component?;
                    let mut filters = 0_usize;
                    for filter in component.intent_filters() {
                        let actions = match filter?.check_names(platform, &mut deferred)? {
                            Err(refusal) => return Ok(Some(refusal)),
                            Ok(actions) => actions,
                        };
                        if actions > 0 || component.kind.counts_filters_without_actions() {
                            filters = filters.saturating_add(1);
                        }
                    }
                    if platform.at_least(31)
                        && component.kind != ComponentKind::Provider
                        && filters > 0
                        && !Typed::retrieve(component.attribute(attr::EXPORTED).as_ref(), resolver)?
                            .has_value()
                        && let Some(r) = deferred.defer(ManifestRefusal::MissingExported {
                            offset: component.item.element.offset(),
                        })
                    {
                        return Ok(Some(r));
                    }
                }
            }
        }
        if deferring
            && !found_app
            && !has_instrumentation
            && let Some(r) = deferred.defer(ManifestRefusal::MissingApplication)
        {
            return Ok(Some(r));
        }
        Ok(None)
    }

    /// Returns the lite parser's refusal: the package and split names, and
    /// from Android 11 its own reading of each `<uses-sdk>`.
    fn lite_refusal(&self, platform: Platform) -> Result<Option<ManifestRefusal>> {
        match self.package() {
            None => {
                return Ok(Some(ManifestRefusal::PackageName {
                    offset: self.root.offset(),
                }));
            }
            Some(a) => {
                let text = lite_text(&a);
                if !text.eq_str("android") && !NameCheck::valid(&text, true, true, platform) {
                    return Ok(Some(ManifestRefusal::PackageName { offset: a.offset() }));
                }
            }
        }
        if let Some(a) = self.split() {
            let text = lite_text(&a);
            if !text.is_empty() && !NameCheck::valid(&text, false, false, platform) {
                return Ok(Some(ManifestRefusal::SplitName { offset: a.offset() }));
            }
        }
        if platform.at_least(30) {
            for uses in self.uses_sdk() {
                let uses = uses?.element;
                let text =
                    |name: &str| read_by_name(&uses, Some(ANDROID_NS), name).map(|a| lite_text(&a));
                let sdk = Sdk::lite(text("minSdkVersion"), text("targetSdkVersion"));
                if sdk.on(platform).is_none() {
                    return Ok(Some(ManifestRefusal::OlderSdk {
                        offset: uses.offset(),
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Returns the refusal of an integer attribute of `<manifest>` the
    /// release reads with `getInteger`, holding another type.
    fn integer_refusal(
        &self,
        platform: Platform,
        resolver: &impl Resolve<'a>,
    ) -> Result<Option<ManifestRefusal>> {
        let read = [
            (attr::VERSION_CODE, 21),
            (attr::VERSION_CODE_MAJOR, 28),
            (attr::REVISION_CODE, 23),
            (attr::COMPILE_SDK_VERSION, 28),
            (attr::INSTALL_LOCATION, 21),
            (attr::TARGET_SANDBOX_VERSION, 26),
        ];
        for (id, since) in read {
            if !platform.at_least(since) {
                continue;
            }
            if let Some(a) = self.item().attribute(id)
                && Typed::retrieve(Some(&a), resolver)?.get_integer() == Read::Throws
            {
                return Ok(Some(ManifestRefusal::NotInteger { offset: a.offset() }));
            }
        }
        Ok(None)
    }
}

/// An element as the full parser reads it: with the styleable it requests.
#[derive(Debug, Clone, Copy)]
pub struct Item<'x, 'a> {
    /// The manifest.
    manifest: Manifest<'x, 'a>,
    /// The element.
    pub element: Element<'a>,
    /// The styleable's public ids.
    styleable: &'static [u32],
}

impl<'x, 'a> Item<'x, 'a> {
    /// Returns the attribute the platform finds for `id` ([`read`]).
    pub fn attribute(&self, id: u32) -> Option<Attribute<'a>> {
        read(&self.element, self.styleable, id)
    }

    /// Returns the value the platform reads for `id`, references followed
    /// through `resolver` ([`Typed::retrieve`]).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn get(&self, id: u32, resolver: &impl Resolve<'a>) -> Result<Typed<'a>> {
        Typed::retrieve(self.attribute(id).as_ref(), resolver)
    }

    /// Returns the `android:name` attribute.
    pub fn name(&self) -> Option<Attribute<'a>> {
        self.attribute(attr::NAME)
    }

    /// Writes the class attribute `id` names as the platform builds it from
    /// the package (`buildClassName`): a name starting with `.` is appended
    /// to the package, a name without `.` is appended after one, any other is
    /// taken as written. The platform builds every class name a manifest
    /// states this way: a component's or the application's `android:name`,
    /// an alias's `targetActivity`, `appComponentFactory`, `backupAgent`, an
    /// instrumentation's `android:name`. Writes nothing and returns `false`
    /// without a name. The name is read through `resolver`
    /// (`getNonConfigurationString`).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`, and [`Error::Write`] for those of `out`.
    pub fn write_class_name(
        &self,
        id: u32,
        resolver: &impl Resolve<'a>,
        out: &mut impl fmt::Write,
    ) -> Result<bool> {
        let name = self.get(id, resolver)?.get_non_configuration_string();
        if name.is_empty() {
            return Ok(false);
        }
        let mut head = FirstAndDot::default();
        name.write(&mut head)?;
        if head.first == Some('.') || !head.has_dot {
            if let Some(p) = self.manifest.package() {
                lite_text(&p).write(out)?;
            }
            if head.first != Some('.') {
                out.write_char('.')?;
            }
        }
        name.write(out)?;
        Ok(true)
    }

    /// Writes the class attribute `id` names ([`Item::write_class_name`])
    /// as a type descriptor: `L`, the name with `.` as `/`, `;`. Writes
    /// nothing and returns `false` without a name.
    ///
    /// # Errors
    ///
    /// The errors of [`Item::write_class_name`].
    pub fn write_class_descriptor(
        &self,
        id: u32,
        resolver: &impl Resolve<'a>,
        out: &mut impl fmt::Write,
    ) -> Result<bool> {
        if self
            .get(id, resolver)?
            .get_non_configuration_string()
            .is_empty()
        {
            return Ok(false);
        }
        out.write_char('L')?;
        self.write_class_name(id, resolver, &mut Slashes(out))?;
        out.write_char(';')?;
        Ok(true)
    }

    /// Returns the SDK levels of a `<uses-sdk>` as the full parser computes
    /// them ([`Sdk::full`]).
    ///
    /// # Errors
    ///
    /// The errors of `resolver`.
    pub fn full_sdk(&self, resolver: &impl Resolve<'a>) -> Result<Sdk<'a>> {
        let ids = styleable("AndroidManifestUsesSdk").unwrap_or(&[]);
        let get = |id| Typed::retrieve(read(&self.element, ids, id).as_ref(), resolver);
        Ok(Sdk::full(
            get(attr::MIN_SDK_VERSION)?,
            get(attr::TARGET_SDK_VERSION)?,
        ))
    }

    /// Returns the child elements named `tag`, read with styleable
    /// `styleable_name`.
    pub fn children(&self, tag: &'static str, styleable_name: &'static str) -> Elements<'x, 'a> {
        Elements {
            manifest: self.manifest,
            children: self.manifest.doc.children(&self.element),
            tag,
            styleable: styleable(styleable_name).unwrap_or(&[]),
        }
    }

    /// Returns the `<meta-data>` children.
    pub fn meta_data(&self) -> Elements<'x, 'a> {
        self.children("meta-data", "AndroidManifestMetaData")
    }
}

/// Children of one element with a given tag name, each an [`Item`].
#[derive(Debug, Clone)]
pub struct Elements<'x, 'a> {
    /// The manifest.
    manifest: Manifest<'x, 'a>,
    /// The children walk.
    children: Children<'x, 'a>,
    /// The tag name wanted.
    tag: &'static str,
    /// The styleable to read them with.
    styleable: &'static [u32],
}

impl<'x, 'a> Iterator for Elements<'x, 'a> {
    type Item = Result<Item<'x, 'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let element = match self.children.next()? {
                Ok(e) => e,
                Err(e) => return Some(Err(e)),
            };
            if element.name().is_some_and(|n| n.eq_str(self.tag)) {
                return Some(Ok(Item {
                    manifest: self.manifest,
                    element,
                    styleable: self.styleable,
                }));
            }
        }
    }
}

impl FusedIterator for Elements<'_, '_> {}

/// The `<application>` element.
#[derive(Debug, Clone, Copy)]
pub struct Application<'x, 'a> {
    /// The element as read.
    pub item: Item<'x, 'a>,
}

impl<'x, 'a> Application<'x, 'a> {
    /// Returns the attribute the platform finds for `id`.
    pub fn attribute(&self, id: u32) -> Option<Attribute<'a>> {
        self.item.attribute(id)
    }

    /// Returns the components, in document order.
    pub fn components(&self) -> impl Iterator<Item = Result<Component<'x, 'a>>> + use<'x, 'a> {
        let item = self.item;
        item.manifest
            .doc
            .children(&item.element)
            .filter_map(move |c| match c {
                Err(e) => Some(Err(e)),
                Ok(element) => {
                    let kind = ComponentKind::of(&element.name()?)?;
                    Some(Ok(Component {
                        item: Item {
                            manifest: item.manifest,
                            element,
                            styleable: kind.styleable(),
                        },
                        kind,
                    }))
                }
            })
    }

    /// Returns the libraries used (`<uses-library>`).
    pub fn uses_libraries(&self) -> Elements<'x, 'a> {
        self.item
            .children("uses-library", "AndroidManifestUsesLibrary")
    }

    /// Returns the native libraries used (`<uses-native-library>`).
    pub fn uses_native_libraries(&self) -> Elements<'x, 'a> {
        self.item
            .children("uses-native-library", "AndroidManifestUsesNativeLibrary")
    }
}

/// Whether a component is exported: as declared, and as the platform
/// decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Exported {
    /// Whether `exported` has a value (`TypedArray.hasValue`).
    pub declared: bool,
    /// The intent filters the platform keeps: for an activity, activity
    /// alias or receiver only those with an action.
    pub intent_filters: usize,
    /// The platform's value. For a provider: the declared one
    /// (`getBoolean`), by default whether the target SDK set by the
    /// `<uses-sdk>` elements before it is below API 17. For other kinds: the
    /// declared one (default `false`) when declared, else whether there are
    /// intent filters.
    pub effective: bool,
}

/// An application component.
#[derive(Debug, Clone, Copy)]
pub struct Component<'x, 'a> {
    /// The element as read.
    pub item: Item<'x, 'a>,
    /// The kind.
    kind: ComponentKind,
}

impl<'x, 'a> Component<'x, 'a> {
    /// Returns the kind.
    pub fn kind(&self) -> ComponentKind {
        self.kind
    }

    /// Returns the attribute the platform finds for `id`.
    pub fn attribute(&self, id: u32) -> Option<Attribute<'a>> {
        self.item.attribute(id)
    }

    /// Writes the class name as the platform builds it from the package
    /// and `android:name` ([`Item::write_class_name`]). Writes nothing and
    /// returns `false` without a name.
    ///
    /// # Errors
    ///
    /// The errors of `resolver`, and [`Error::Write`] for those of `out`.
    pub fn write_class_name(
        &self,
        resolver: &impl Resolve<'a>,
        out: &mut impl fmt::Write,
    ) -> Result<bool> {
        self.item.write_class_name(attr::NAME, resolver, out)
    }

    /// Writes the class name ([`Component::write_class_name`]) as a type
    /// descriptor ([`Item::write_class_descriptor`]). Writes nothing and
    /// returns `false` without a name.
    ///
    /// # Errors
    ///
    /// The errors of [`Component::write_class_name`].
    pub fn write_class_descriptor(
        &self,
        resolver: &impl Resolve<'a>,
        out: &mut impl fmt::Write,
    ) -> Result<bool> {
        self.item.write_class_descriptor(attr::NAME, resolver, out)
    }

    /// Returns the intent filters (children named `intent-filter`).
    pub fn intent_filters(
        &self,
    ) -> impl Iterator<Item = Result<IntentFilter<'x, 'a>>> + use<'x, 'a> {
        self.item
            .children("intent-filter", "AndroidManifestIntentFilter")
            .map(|r| r.map(|item| IntentFilter { item }))
    }

    /// Returns the `<meta-data>` children.
    pub fn meta_data(&self) -> Elements<'x, 'a> {
        self.item.meta_data()
    }

    /// Returns whether the component is exported on release `platform`,
    /// references followed through `resolver`.
    ///
    /// # Errors
    ///
    /// The errors of the walk and of `resolver`.
    pub fn exported(&self, platform: Platform, resolver: &impl Resolve<'a>) -> Result<Exported> {
        let value = self.item.get(attr::EXPORTED, resolver)?;
        let mut filters = 0_usize;
        for f in self.intent_filters() {
            if f?.action_count(platform)? > 0 || self.kind.counts_filters_without_actions() {
                filters = filters.saturating_add(1);
            }
        }
        let effective = if self.kind == ComponentKind::Provider {
            match value.get_boolean() {
                Read::Value(b) => b,
                _ => {
                    self.item.manifest.target_before(
                        self.item.element.offset(),
                        platform,
                        resolver,
                    )? < 17
                }
            }
        } else if value.has_value() {
            value.get_boolean() == Read::Value(true)
        } else {
            filters > 0
        };
        Ok(Exported {
            declared: value.has_value(),
            intent_filters: filters,
            effective,
        })
    }
}

/// Writes through to the inner writer with `.` as `/`.
struct Slashes<'w, W: fmt::Write>(&'w mut W);

impl<W: fmt::Write> fmt::Write for Slashes<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.0.write_char(if c == '.' { '/' } else { c })?;
        }
        Ok(())
    }
}

/// Records the first character of a text and whether it holds a `.`.
#[derive(Debug, Default)]
struct FirstAndDot {
    /// The first character.
    first: Option<char>,
    /// Whether a `.` was seen.
    has_dot: bool,
}

impl fmt::Write for FirstAndDot {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.first.is_none() {
                self.first = Some(c);
            }
            self.has_dot |= c == '.';
        }
        Ok(())
    }
}

/// An intent filter.
#[derive(Debug, Clone, Copy)]
pub struct IntentFilter<'x, 'a> {
    /// The element as read.
    pub item: Item<'x, 'a>,
}

impl<'x, 'a> IntentFilter<'x, 'a> {
    /// Returns the priority attribute.
    pub fn priority(&self) -> Option<Attribute<'a>> {
        self.item.attribute(attr::PRIORITY)
    }

    /// Returns the `autoVerify` attribute.
    pub fn auto_verify(&self) -> Option<Attribute<'a>> {
        self.item.attribute(attr::AUTO_VERIFY)
    }

    /// Returns the elements named `tag` the release's loop reaches: before
    /// Android 11 the direct children; from Android 11 every element inside
    /// the filter except below an element that is not `action`, `category`
    /// or `data`.
    fn reached(
        &self,
        platform: Platform,
        tag: &'static str,
    ) -> impl Iterator<Item = Result<Element<'a>>> + use<'x, 'a> {
        let mut walk = self.item.manifest.doc.descendants(&self.item.element);
        let nested = platform.at_least(30);
        core::iter::from_fn(move || {
            loop {
                let (element, _) = match walk.next()? {
                    Ok(e) => e,
                    Err(e) => return Some(Err(e)),
                };
                let name = element.name();
                let handled = name.as_ref().is_some_and(|n| {
                    n.eq_str("action") || n.eq_str("category") || n.eq_str("data")
                });
                if !nested || !handled {
                    walk.skip_subtree();
                }
                if name.is_some_and(|n| n.eq_str(tag)) {
                    return Some(Ok(element));
                }
            }
        })
    }

    /// Returns the `android:name` attributes of `tag` elements, read by
    /// name as the platform reads actions and categories; an element
    /// without one is skipped.
    fn names(
        &self,
        platform: Platform,
        tag: &'static str,
    ) -> impl Iterator<Item = Result<Attribute<'a>>> + use<'x, 'a> {
        self.reached(platform, tag).filter_map(|r| match r {
            Err(e) => Some(Err(e)),
            Ok(element) => read_by_name(&element, Some(ANDROID_NS), "name").map(Ok),
        })
    }

    /// Returns the actions' names on the latest release.
    pub fn actions(&self) -> impl Iterator<Item = Result<Attribute<'a>>> + use<'x, 'a> {
        self.names(Platform::LATEST, "action")
    }

    /// Returns the categories' names on the latest release.
    pub fn categories(&self) -> impl Iterator<Item = Result<Attribute<'a>>> + use<'x, 'a> {
        self.names(Platform::LATEST, "category")
    }

    /// Returns the number of actions release `platform` reads (those with a
    /// name; repeated names count once each time).
    ///
    /// # Errors
    ///
    /// The errors of the walk.
    pub fn action_count(&self, platform: Platform) -> Result<usize> {
        let mut n = 0_usize;
        for a in self.names(platform, "action") {
            a?;
            n = n.saturating_add(1);
        }
        Ok(n)
    }

    /// Checks the names of the actions and categories release `platform`
    /// reaches, as the parser does: no name refuses; from Android 11 an
    /// empty one is recorded in `deferred` and the walk goes on. Returns
    /// `Err` with a refusal, else the number of actions.
    ///
    /// # Errors
    ///
    /// The errors of the walk.
    fn check_names(
        &self,
        platform: Platform,
        deferred: &mut Deferred,
    ) -> Result<core::result::Result<usize, ManifestRefusal>> {
        let mut actions = 0_usize;
        let mut walk = self.item.manifest.doc.descendants(&self.item.element);
        let nested = platform.at_least(30);
        while let Some(step) = walk.next() {
            let (element, _) = step?;
            let name = element.name();
            let is_action = name.as_ref().is_some_and(|n| n.eq_str("action"));
            let is_category = name.as_ref().is_some_and(|n| n.eq_str("category"));
            let is_data = name.as_ref().is_some_and(|n| n.eq_str("data"));
            if !nested || !(is_action || is_category || is_data) {
                walk.skip_subtree();
            }
            if !(is_action || is_category) {
                continue;
            }
            let text = read_by_name(&element, Some(ANDROID_NS), "name").map(|a| lite_text(&a));
            match text {
                None | Some(Text::Null) => {
                    return Ok(Err(ManifestRefusal::NoActionName {
                        offset: element.offset(),
                    }));
                }
                Some(t) if nested && t.is_empty() => {
                    if let Some(r) = deferred.defer(ManifestRefusal::EmptyActionName {
                        offset: element.offset(),
                    }) {
                        return Ok(Err(r));
                    }
                }
                Some(_) => {}
            }
            if is_action {
                actions = actions.saturating_add(1);
            }
        }
        Ok(Ok(actions))
    }

    /// Returns the `<data>` children.
    pub fn data(&self) -> Elements<'x, 'a> {
        self.item.children("data", "AndroidManifestData")
    }
}

#[cfg(test)]
mod tests;
