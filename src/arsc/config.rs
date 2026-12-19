//! Resource configurations (`ResTable_config`): the qualifiers of one set of
//! values, their text, and the platform's matching and best-match rules.
//!
//! [`ConfigView`] reads the structure from a type chunk by its declared
//! size; [`Config`] is the structure as the runtime holds it (64 bytes,
//! fields past the declared size zero, `copyFromDtoH`), on which the rules
//! are defined. A [`Config`] is also the request a resolution is made for.
//!
//! Source: `ResourceTypes.h` (`ResTable_config`), `ResourceTypes.cpp`
//! (`compare`, `diff`, `isMoreSpecificThan`, `isLocaleBetterThan`,
//! `isBetterThan`, `match`, `toString`, `appendDirLocale`,
//! `unpackLanguageOrRegion`, `packLanguageOrRegion`), `LocaleData.cpp`, and
//! `frameworks/native/include/android/configuration.h` (`ACONFIGURATION_*`),
//! at `android17-release`.

use core::{
    cmp::Ordering,
    fmt::{self, Write},
};

use crate::{
    arsc::locale,
    blob::Blob,
    error::{Error, Result},
    reader::{array_at, u8_at, u16_at, u32_at},
};

/// The size of the structure in the newest releases.
pub const SIZE: usize = 64;

/// `ORIENTATION_PORT`.
pub const ORIENTATION_PORT: u8 = 1;
/// `ORIENTATION_LAND`.
pub const ORIENTATION_LAND: u8 = 2;
/// `ORIENTATION_SQUARE`.
pub const ORIENTATION_SQUARE: u8 = 3;
/// `TOUCHSCREEN_NOTOUCH`.
pub const TOUCHSCREEN_NOTOUCH: u8 = 1;
/// `TOUCHSCREEN_STYLUS`.
pub const TOUCHSCREEN_STYLUS: u8 = 2;
/// `TOUCHSCREEN_FINGER`.
pub const TOUCHSCREEN_FINGER: u8 = 3;
/// `DENSITY_DEFAULT`: no density qualifier.
pub const DENSITY_DEFAULT: u16 = 0;
/// `DENSITY_LOW` (ldpi).
pub const DENSITY_LOW: u16 = 120;
/// `DENSITY_MEDIUM` (mdpi).
pub const DENSITY_MEDIUM: u16 = 160;
/// `DENSITY_TV` (tvdpi).
pub const DENSITY_TV: u16 = 213;
/// `DENSITY_HIGH` (hdpi).
pub const DENSITY_HIGH: u16 = 240;
/// `DENSITY_XHIGH` (xhdpi).
pub const DENSITY_XHIGH: u16 = 320;
/// `DENSITY_XXHIGH` (xxhdpi).
pub const DENSITY_XXHIGH: u16 = 480;
/// `DENSITY_XXXHIGH` (xxxhdpi).
pub const DENSITY_XXXHIGH: u16 = 640;
/// `DENSITY_ANY` (anydpi).
pub const DENSITY_ANY: u16 = 0xfffe;
/// `DENSITY_NONE` (nodpi).
pub const DENSITY_NONE: u16 = 0xffff;
/// `MASK_KEYSHIDDEN` of `inputFlags`.
pub const MASK_KEYSHIDDEN: u8 = 0x03;
/// `KEYSHIDDEN_NO`.
pub const KEYSHIDDEN_NO: u8 = 1;
/// `KEYSHIDDEN_YES`.
pub const KEYSHIDDEN_YES: u8 = 2;
/// `KEYSHIDDEN_SOFT`.
pub const KEYSHIDDEN_SOFT: u8 = 3;
/// `MASK_NAVHIDDEN` of `inputFlags`.
pub const MASK_NAVHIDDEN: u8 = 0x0c;
/// `NAVHIDDEN_NO`.
pub const NAVHIDDEN_NO: u8 = 1 << 2;
/// `NAVHIDDEN_YES`.
pub const NAVHIDDEN_YES: u8 = 2 << 2;
/// `MASK_SCREENSIZE` of `screenLayout`.
pub const MASK_SCREENSIZE: u8 = 0x0f;
/// `SCREENSIZE_NORMAL`.
pub const SCREENSIZE_NORMAL: u8 = 2;
/// `MASK_SCREENLONG` of `screenLayout`.
pub const MASK_SCREENLONG: u8 = 0x30;
/// `MASK_LAYOUTDIR` of `screenLayout`.
pub const MASK_LAYOUTDIR: u8 = 0xc0;
/// `MASK_UI_MODE_TYPE` of `uiMode`.
pub const MASK_UI_MODE_TYPE: u8 = 0x0f;
/// `MASK_UI_MODE_NIGHT` of `uiMode`.
pub const MASK_UI_MODE_NIGHT: u8 = 0x30;
/// `MASK_SCREENROUND` of `screenLayout2`.
pub const MASK_SCREENROUND: u8 = 0x03;
/// `MASK_WIDE_COLOR_GAMUT` of `colorMode`.
pub const MASK_WIDE_COLOR_GAMUT: u8 = 0x03;
/// `MASK_HDR` of `colorMode`.
pub const MASK_HDR: u8 = 0x0c;
/// `GRAMMATICAL_INFLECTION_GENDER_MASK`.
pub const GRAMMATICAL_GENDER_MASK: u8 = 0x03;

/// `diff` bit: mobile country code (`CONFIG_MCC`).
pub const CONFIG_MCC: u32 = 0x0001;
/// `diff` bit: mobile network code.
pub const CONFIG_MNC: u32 = 0x0002;
/// `diff` bit: locale.
pub const CONFIG_LOCALE: u32 = 0x0004;
/// `diff` bit: touchscreen.
pub const CONFIG_TOUCHSCREEN: u32 = 0x0008;
/// `diff` bit: keyboard.
pub const CONFIG_KEYBOARD: u32 = 0x0010;
/// `diff` bit: keyboard or navigation hidden.
pub const CONFIG_KEYBOARD_HIDDEN: u32 = 0x0020;
/// `diff` bit: navigation.
pub const CONFIG_NAVIGATION: u32 = 0x0040;
/// `diff` bit: orientation.
pub const CONFIG_ORIENTATION: u32 = 0x0080;
/// `diff` bit: density.
pub const CONFIG_DENSITY: u32 = 0x0100;
/// `diff` bit: screen size in pixels or dp.
pub const CONFIG_SCREEN_SIZE: u32 = 0x0200;
/// `diff` bit: platform version.
pub const CONFIG_VERSION: u32 = 0x0400;
/// `diff` bit: screen layout (size, long).
pub const CONFIG_SCREEN_LAYOUT: u32 = 0x0800;
/// `diff` bit: UI mode.
pub const CONFIG_UI_MODE: u32 = 0x1000;
/// `diff` bit: smallest screen width.
pub const CONFIG_SMALLEST_SCREEN_SIZE: u32 = 0x2000;
/// `diff` bit: layout direction.
pub const CONFIG_LAYOUTDIR: u32 = 0x4000;
/// `diff` bit: round screen.
pub const CONFIG_SCREEN_ROUND: u32 = 0x8000;
/// `diff` bit: colour mode.
pub const CONFIG_COLOR_MODE: u32 = 0x1_0000;
/// `diff` bit: grammatical gender.
pub const CONFIG_GRAMMATICAL_GENDER: u32 = 0x2_0000;

/// A configuration as stored in a type chunk: its declared size and bytes.
/// Fixed view of variable declared size.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | `size`: bytes of the structure as written |
/// | 4 | 2 | `mcc` |
/// | 6 | 2 | `mnc` (`0xffff` for "00") |
/// | 8 | 2 | `language`: two letters, or three packed with the high bit set |
/// | 10 | 2 | `country`: two letters or three digits packed likewise |
/// | 12 | 1 | `orientation` |
/// | 13 | 1 | `touchscreen` |
/// | 14 | 2 | `density` |
/// | 16 | 1 | `keyboard` |
/// | 17 | 1 | `navigation` |
/// | 18 | 1 | `inputFlags`: keys hidden, navigation hidden |
/// | 19 | 1 | `grammaticalInflection` |
/// | 20 | 2 | `screenWidth` |
/// | 22 | 2 | `screenHeight` |
/// | 24 | 2 | `sdkVersion` |
/// | 26 | 2 | `minorVersion` |
/// | 28 | 1 | `screenLayout`: size, long, layout direction |
/// | 29 | 1 | `uiMode`: type, night |
/// | 30 | 2 | `smallestScreenWidthDp` |
/// | 32 | 2 | `screenWidthDp` |
/// | 34 | 2 | `screenHeightDp` |
/// | 36 | 4 | `localeScript` |
/// | 40 | 8 | `localeVariant` |
/// | 48 | 1 | `screenLayout2`: round |
/// | 49 | 1 | `colorMode`: wide colour gamut, HDR |
/// | 50 | 2 | `screenConfigPad2` |
/// | 52 | 1 | `localeScriptWasComputed` |
/// | 53 | 8 | `localeNumberingSystem` |
/// | 61 | 3 | `endPadding` |
///
/// Source: `ResourceTypes.h`, `ResTable_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigView<'a> {
    /// The structure's bytes, as many as its declared size and the data hold.
    bytes: Blob<&'a [u8]>,
    /// Offset of the structure.
    offset: usize,
}

impl<'a> ConfigView<'a> {
    /// Reads the configuration at `offset` of `data` by its declared size,
    /// within `end`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the 4-byte size field is not in the data.
    pub fn parse(data: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        let size = u32_at(data, offset).ok_or(Error::Truncated {
            what: "res config size",
            offset,
            needed: 4,
            available: data.len().saturating_sub(offset),
        })?;
        let stop = offset
            .saturating_add(size as usize)
            .min(end)
            .min(data.len());
        let bytes = data.get(offset..stop).unwrap_or(&[]);
        Ok(ConfigView {
            bytes: Blob(bytes),
            offset,
        })
    }

    /// Returns the offset of the structure.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the bytes read.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes.0
    }

    /// Returns the declared size.
    pub fn declared_size(&self) -> u32 {
        u32_at(self.bytes.0, 0).unwrap_or(0)
    }

    /// Returns the configuration as the runtime holds it: the bytes up to
    /// the declared size, the rest zero (`copyFromDtoH`).
    pub fn config(&self) -> Config {
        let mut bytes = [0_u8; SIZE];
        for (slot, b) in bytes.iter_mut().zip(self.bytes.0) {
            *slot = *b;
        }
        Config { bytes }
    }
}

/// A configuration: the 64-byte structure the runtime matches on.
///
/// `Default` is the configuration with no qualifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Config {
    /// The structure, field layout as [`ConfigView`] gives it.
    bytes: [u8; SIZE],
}

impl Default for Config {
    fn default() -> Self {
        let mut bytes = [0_u8; SIZE];
        if let Some(size) = bytes.get_mut(..4) {
            size.copy_from_slice(&(SIZE as u32).to_le_bytes());
        }
        Config { bytes }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Config(\"{self}\")")
    }
}

/// Reads one field of a [`Config`].
macro_rules! config_fields {
    ($( $(#[$doc:meta])* $name:ident: $ty:ident at $at:literal, $set:ident; )*) => {
        impl Config {
            $(
                $(#[$doc])*
                pub fn $name(&self) -> $ty {
                    config_fields!(@read $ty, self.bytes, $at)
                }

                /// Returns the configuration with the field set.
                pub fn $set(mut self, value: $ty) -> Self {
                    let le = value.to_le_bytes();
                    if let Some(slot) = self.bytes.get_mut($at..).and_then(|s| s.get_mut(..le.len())) {
                        slot.copy_from_slice(&le);
                    }
                    self
                }
            )*
        }
    };
    (@read u8, $b:expr, $at:literal) => { u8_at(&$b, $at).unwrap_or(0) };
    (@read u16, $b:expr, $at:literal) => { u16_at(&$b, $at).unwrap_or(0) };
}

config_fields! {
    /// Returns the mobile country code.
    mcc: u16 at 4, with_mcc;
    /// Returns the mobile network code (`0xffff` for "00").
    mnc: u16 at 6, with_mnc;
    /// Returns the orientation (`ORIENTATION_*`).
    orientation: u8 at 12, with_orientation;
    /// Returns the touchscreen (`TOUCHSCREEN_*`).
    touchscreen: u8 at 13, with_touchscreen;
    /// Returns the density in dpi (`DENSITY_*`).
    density: u16 at 14, with_density;
    /// Returns the keyboard.
    keyboard: u8 at 16, with_keyboard;
    /// Returns the navigation.
    navigation: u8 at 17, with_navigation;
    /// Returns the input flags (`MASK_KEYSHIDDEN`, `MASK_NAVHIDDEN`).
    input_flags: u8 at 18, with_input_flags;
    /// Returns the grammatical inflection.
    grammatical_inflection: u8 at 19, with_grammatical_inflection;
    /// Returns the screen width in pixels.
    screen_width: u16 at 20, with_screen_width;
    /// Returns the screen height in pixels.
    screen_height: u16 at 22, with_screen_height;
    /// Returns the platform version (API level).
    sdk_version: u16 at 24, with_sdk_version;
    /// Returns the minor platform version.
    minor_version: u16 at 26, with_minor_version;
    /// Returns the screen layout (`MASK_SCREENSIZE`, `MASK_SCREENLONG`,
    /// `MASK_LAYOUTDIR`).
    screen_layout: u8 at 28, with_screen_layout;
    /// Returns the UI mode (`MASK_UI_MODE_TYPE`, `MASK_UI_MODE_NIGHT`).
    ui_mode: u8 at 29, with_ui_mode;
    /// Returns the smallest screen width in dp.
    smallest_screen_width_dp: u16 at 30, with_smallest_screen_width_dp;
    /// Returns the screen width in dp.
    screen_width_dp: u16 at 32, with_screen_width_dp;
    /// Returns the screen height in dp.
    screen_height_dp: u16 at 34, with_screen_height_dp;
    /// Returns the second screen layout (`MASK_SCREENROUND`).
    screen_layout2: u8 at 48, with_screen_layout2;
    /// Returns the colour mode (`MASK_WIDE_COLOR_GAMUT`, `MASK_HDR`).
    color_mode: u8 at 49, with_color_mode;
}

/// `en` packed.
const ENGLISH: [u8; 2] = *b"en";
/// `US` packed.
const UNITED_STATES: [u8; 2] = *b"US";
/// `fil` packed.
const FILIPINO: [u8; 2] = [0xad, 0x05];
/// `tl` packed.
const TAGALOG: [u8; 2] = *b"tl";

impl Config {
    /// Returns the configuration whose structure is `bytes`.
    pub fn from_bytes(bytes: [u8; SIZE]) -> Self {
        Config { bytes }
    }

    /// Returns the structure.
    pub fn bytes(&self) -> &[u8; SIZE] {
        &self.bytes
    }

    /// Returns the `N` bytes at `at`.
    fn array<const N: usize>(&self, at: usize) -> [u8; N] {
        array_at(&self.bytes, at).unwrap_or([0; N])
    }

    /// Returns the little-endian `u32` at `at`.
    fn word(&self, at: usize) -> u32 {
        u32_at(&self.bytes, at).unwrap_or(0)
    }

    /// Returns the packed language.
    pub fn language(&self) -> [u8; 2] {
        self.array(8)
    }

    /// Returns the packed region.
    pub fn country(&self) -> [u8; 2] {
        self.array(10)
    }

    /// Returns the locale script.
    pub fn locale_script(&self) -> [u8; 4] {
        self.array(36)
    }

    /// Returns the locale variant.
    pub fn locale_variant(&self) -> [u8; 8] {
        self.array(40)
    }

    /// Returns whether the script was computed rather than given.
    pub fn locale_script_was_computed(&self) -> bool {
        u8_at(&self.bytes, 52).unwrap_or(0) != 0
    }

    /// Returns the locale numbering system.
    pub fn locale_numbering_system(&self) -> [u8; 8] {
        self.array(53)
    }

    /// `imsi`: `mcc` and `mnc` as one word.
    fn imsi(&self) -> u32 {
        self.word(4)
    }

    /// `locale`: language and country as one word.
    fn locale(&self) -> u32 {
        self.word(8)
    }

    /// `screenType`: orientation, touchscreen, density.
    fn screen_type(&self) -> u32 {
        self.word(12)
    }

    /// `input`: keyboard, navigation, input flags (24 bits).
    fn input(&self) -> u32 {
        self.word(16) & 0x00ff_ffff
    }

    /// `screenSize`: width and height in pixels.
    fn screen_size(&self) -> u32 {
        self.word(20)
    }

    /// `version`: SDK and minor version.
    fn version(&self) -> u32 {
        self.word(24)
    }

    /// `screenConfig`: layout, UI mode, smallest width.
    fn screen_config(&self) -> u32 {
        self.word(28)
    }

    /// `screenSizeDp`: width and height in dp.
    fn screen_size_dp(&self) -> u32 {
        self.word(32)
    }

    /// `screenConfig2`: second layout, colour mode, padding.
    fn screen_config2(&self) -> u32 {
        self.word(48)
    }

    /// Returns the configuration with locale `language` and `region` (two or
    /// three letters or digits, `None` for none) and the script the platform
    /// computes for them, as a device configuration has it
    /// (`setBcp47Locale`, `computeScript`).
    pub fn with_locale(mut self, language: &str, region: Option<&str>) -> Self {
        let lang = pack_language_or_region(language.as_bytes(), b'a');
        let reg = region.map_or([0, 0], |r| pack_language_or_region(r.as_bytes(), b'0'));
        if let Some(slot) = self.bytes.get_mut(8..12) {
            slot.copy_from_slice(&[lang[0], lang[1], reg[0], reg[1]]);
        }
        let script = locale::compute_script(lang, reg);
        if let Some(slot) = self.bytes.get_mut(36..40) {
            slot.copy_from_slice(&script);
        }
        if let Some(slot) = self.bytes.get_mut(52) {
            *slot = 1;
        }
        self
    }

    /// Sets `len` bytes of locale field `at` from `bytes`.
    fn set_field(&mut self, at: usize, bytes: &[u8]) {
        if let Some(slot) = self
            .bytes
            .get_mut(at..)
            .and_then(|s| s.get_mut(..bytes.len()))
        {
            slot.copy_from_slice(bytes);
        }
    }

    /// Returns the configuration with the locale of BCP 47 tag `tag`, read
    /// as the platform reads it (`setBcp47Locale`): language and region of
    /// two or three characters, a four-letter script, a variant of four to
    /// eight characters, and the numbering system of a `-u-nu-` extension;
    /// anything else ends the reading. Without a script, the script is
    /// computed.
    pub fn with_bcp47_locale(mut self, tag: &str) -> Self {
        // `clearLocale`.
        for (at, zeros) in [
            (8, &[0_u8; 4][..]),
            (36, &[0; 4]),
            (40, &[0; 8]),
            (52, &[0; 1]),
            (53, &[0; 8]),
        ] {
            self.set_field(at, zeros);
        }
        let mut state = LocaleState::Base;
        let mut unicode = UnicodeState::NoKey;
        for part in tag.split('-') {
            (state, unicode) = self.assign_locale_part(part.as_bytes(), state, unicode);
            if state == LocaleState::IgnoreTheRest {
                break;
            }
        }
        if self.locale_script()[0] == 0 {
            let script = locale::compute_script(self.language(), self.country());
            self.set_field(36, &script);
            self.set_field(52, &[1]);
        }
        self
    }

    /// Returns the configuration with the locale of BCP 47 tag `tag` as
    /// aapt2 reads a protobuf table's (`LocaleValue::InitFromBcp47Tag` and
    /// `WriteTo`), which differs from the platform's reading
    /// ([`Config::with_bcp47_locale`]). The tag is lowercased and split at
    /// `-` into one to four subtags, the language first. Of two, the second
    /// is a region (two or three characters), a script (four, not starting
    /// with a digit) or a variant (four to eight). Of three, the second is a
    /// script (four) or a region (two or three), the third a variant (four
    /// or more) or else the region. Of four: script, region, variant. A
    /// region is uppercased, a script capitalised; each field keeps what fits
    /// it. No script is computed. `None` for a tag aapt2 refuses.
    pub fn with_bcp47_tag(mut self, tag: &str) -> Option<Self> {
        let parts: Vec<Vec<u8>> = tag
            .split('-')
            .map(|p| p.bytes().map(|b| b.to_ascii_lowercase()).collect())
            .collect();
        let none: &[u8] = &[];
        let (language, script, region, variant) = match parts.as_slice() {
            [language] => (language.as_slice(), none, none, none),
            [language, second] => match second.len() {
                2 | 3 => (language.as_slice(), none, second.as_slice(), none),
                4 if !second.first().is_some_and(u8::is_ascii_digit) => {
                    (language.as_slice(), second.as_slice(), none, none)
                }
                4..=8 => (language.as_slice(), none, none, second.as_slice()),
                _ => return None,
            },
            [language, second, third] => {
                let (script, region) = match second.len() {
                    4 => (second.as_slice(), none),
                    2 | 3 => (none, second.as_slice()),
                    _ => return None,
                };
                if third.len() >= 4 {
                    (language.as_slice(), script, region, third.as_slice())
                } else {
                    (language.as_slice(), script, third.as_slice(), none)
                }
            }
            [language, script, region, variant] => (
                language.as_slice(),
                script.as_slice(),
                region.as_slice(),
                variant.as_slice(),
            ),
            _ => return None,
        };
        for (at, zeros) in [
            (8, &[0_u8; 4][..]),
            (36, &[0; 4]),
            (40, &[0; 8]),
            (52, &[0; 1]),
            (53, &[0; 8]),
        ] {
            self.set_field(at, zeros);
        }
        let field = |text: &[u8], width: usize| -> Vec<u8> {
            let mut out = vec![0_u8; width];
            for (o, c) in out.iter_mut().zip(text) {
                *o = *c;
            }
            out
        };
        let region: Vec<u8> = region.iter().map(u8::to_ascii_uppercase).collect();
        self.set_field(8, &pack_language_or_region(&field(language, 4), b'a'));
        self.set_field(10, &pack_language_or_region(&field(&region, 4), b'0'));
        if !script.is_empty() {
            let capitalised: Vec<u8> = script
                .iter()
                .enumerate()
                .map(|(i, c)| if i == 0 { c.to_ascii_uppercase() } else { *c })
                .collect();
            self.set_field(36, &field(&capitalised, 4));
        }
        if !variant.is_empty() {
            self.set_field(40, &field(variant, 8));
        }
        Some(self)
    }

    /// Reads one part of a BCP 47 tag (`assignLocaleComponent`).
    fn assign_locale_part(
        &mut self,
        part: &[u8],
        state: LocaleState,
        unicode: UnicodeState,
    ) -> (LocaleState, UnicodeState) {
        let lower = |b: &[u8]| -> [u8; 8] {
            let mut out = [0_u8; 8];
            for (o, c) in out.iter_mut().zip(b) {
                *o = c.to_ascii_lowercase();
            }
            out
        };
        if state == LocaleState::UnicodeExtension {
            return match part.len() {
                1 => (LocaleState::IgnoreTheRest, unicode),
                2 => {
                    if matches!(unicode, UnicodeState::NoKey | UnicodeState::ExpectKey) {
                        if part.eq_ignore_ascii_case(b"nu") {
                            (state, UnicodeState::NumberingSystem)
                        } else {
                            (state, UnicodeState::IgnoreKey)
                        }
                    } else {
                        (LocaleState::IgnoreTheRest, unicode)
                    }
                }
                3..=8 => match unicode {
                    UnicodeState::NumberingSystem => {
                        if self.locale_numbering_system()[0] == 0 {
                            let value = lower(part);
                            self.set_field(53, value.get(..part.len()).unwrap_or(&value));
                            (state, UnicodeState::ExpectKey)
                        } else {
                            (LocaleState::IgnoreTheRest, unicode)
                        }
                    }
                    UnicodeState::IgnoreKey => (state, UnicodeState::ExpectKey),
                    UnicodeState::ExpectKey => (LocaleState::IgnoreTheRest, unicode),
                    UnicodeState::NoKey => (state, unicode),
                },
                _ => (LocaleState::IgnoreTheRest, unicode),
            };
        }
        match part.len() {
            0 => (LocaleState::IgnoreTheRest, unicode),
            1 => {
                if part.eq_ignore_ascii_case(b"u") {
                    (LocaleState::UnicodeExtension, unicode)
                } else {
                    (LocaleState::IgnoreTheRest, unicode)
                }
            }
            2 | 3 => {
                if self.language()[0] != 0 {
                    let packed = pack_language_or_region(part, b'0');
                    self.set_field(10, &packed);
                } else {
                    let packed = pack_language_or_region(part, b'a');
                    self.set_field(8, &packed);
                }
                (state, unicode)
            }
            4 if !part.first().is_some_and(u8::is_ascii_digit) => {
                let mut script = [0_u8; 4];
                for (i, (o, c)) in script.iter_mut().zip(part).enumerate() {
                    *o = if i == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    };
                }
                self.set_field(36, &script);
                (state, unicode)
            }
            4..=8 => {
                let value = lower(part);
                self.set_field(40, value.get(..part.len()).unwrap_or(&value));
                (state, unicode)
            }
            _ => (LocaleState::IgnoreTheRest, unicode),
        }
    }

    /// Writes the locale as a BCP 47 tag (`getBcp47Locale`, not
    /// canonicalized): `en-US`, `sr-Latn-RS`, `ar-u-nu-latn`; nothing for no
    /// locale.
    ///
    /// # Errors
    ///
    /// The errors of `out`.
    pub fn write_bcp47_locale(&self, out: &mut impl Write) -> fmt::Result {
        if self.language()[0] == 0 && self.country()[0] == 0 {
            return Ok(());
        }
        let mut any = false;
        let mut sep = |out: &mut dyn Write| -> fmt::Result {
            if any {
                out.write_char('-')?;
            }
            any = true;
            Ok(())
        };
        let text = |b: &[u8]| -> String { b.iter().map(|&c| char::from(c)).collect() };
        if self.language()[0] != 0 {
            let (lang, len) = self.unpacked_language();
            sep(out)?;
            out.write_str(&text(lang.get(..len).unwrap_or(&[])))?;
        }
        let script = self.locale_script();
        if script[0] != 0 && !self.locale_script_was_computed() {
            sep(out)?;
            out.write_str(&text(c_str(&script)))?;
        }
        if self.country()[0] != 0 {
            let (region, len) = self.unpacked_region();
            sep(out)?;
            out.write_str(&text(region.get(..len).unwrap_or(&[])))?;
        }
        let variant = self.locale_variant();
        if variant[0] != 0 {
            sep(out)?;
            out.write_str(&text(c_str(&variant)))?;
        }
        let numbering = self.locale_numbering_system();
        if numbering[0] != 0 && any {
            write!(out, "-u-nu-{}", text(c_str(&numbering)))?;
        }
        Ok(())
    }

    /// Returns the language, unpacked (`unpackLanguage`).
    pub fn unpacked_language(&self) -> ([u8; 3], usize) {
        unpack_language_or_region(self.language(), b'a')
    }

    /// Returns the region, unpacked (`unpackRegion`).
    pub fn unpacked_region(&self) -> ([u8; 3], usize) {
        unpack_language_or_region(self.country(), b'0')
    }

    /// Orders configurations as the runtime and `aapt2` do
    /// (`ResTable_config::compare`).
    pub fn compare(&self, o: &Config) -> Ordering {
        let by = |a: u32, b: u32| a.cmp(&b);
        by(self.imsi(), o.imsi())
            .then_with(|| compare_locales(self, o))
            .then_with(|| {
                self.grammatical_inflection()
                    .cmp(&o.grammatical_inflection())
            })
            .then_with(|| by(self.screen_type(), o.screen_type()))
            .then_with(|| by(self.input(), o.input()))
            .then_with(|| by(self.screen_size(), o.screen_size()))
            .then_with(|| self.sdk_version().cmp(&o.sdk_version()))
            .then_with(|| self.minor_version().cmp(&o.minor_version()))
            .then_with(|| self.screen_layout().cmp(&o.screen_layout()))
            .then_with(|| self.screen_layout2().cmp(&o.screen_layout2()))
            .then_with(|| self.color_mode().cmp(&o.color_mode()))
            .then_with(|| self.ui_mode().cmp(&o.ui_mode()))
            .then_with(|| {
                self.smallest_screen_width_dp()
                    .cmp(&o.smallest_screen_width_dp())
            })
            .then_with(|| by(self.screen_size_dp(), o.screen_size_dp()))
    }

    /// Returns the `CONFIG_*` bits of the fields that differ (`diff`).
    pub fn diff(&self, o: &Config) -> u32 {
        let mut d = 0;
        let mut set = |c: bool, bit: u32| {
            if c {
                d |= bit;
            }
        };
        set(self.mcc() != o.mcc(), CONFIG_MCC);
        set(self.mnc() != o.mnc(), CONFIG_MNC);
        set(self.orientation() != o.orientation(), CONFIG_ORIENTATION);
        set(self.density() != o.density(), CONFIG_DENSITY);
        set(self.touchscreen() != o.touchscreen(), CONFIG_TOUCHSCREEN);
        set(
            (self.input_flags() ^ o.input_flags()) & (MASK_KEYSHIDDEN | MASK_NAVHIDDEN) != 0,
            CONFIG_KEYBOARD_HIDDEN,
        );
        set(self.keyboard() != o.keyboard(), CONFIG_KEYBOARD);
        set(self.navigation() != o.navigation(), CONFIG_NAVIGATION);
        set(self.screen_size() != o.screen_size(), CONFIG_SCREEN_SIZE);
        set(self.version() != o.version(), CONFIG_VERSION);
        set(
            self.screen_layout() & MASK_LAYOUTDIR != o.screen_layout() & MASK_LAYOUTDIR,
            CONFIG_LAYOUTDIR,
        );
        set(
            self.screen_layout() & !MASK_LAYOUTDIR != o.screen_layout() & !MASK_LAYOUTDIR,
            CONFIG_SCREEN_LAYOUT,
        );
        set(
            self.screen_layout2() & MASK_SCREENROUND != o.screen_layout2() & MASK_SCREENROUND,
            CONFIG_SCREEN_ROUND,
        );
        set(
            self.color_mode() & MASK_WIDE_COLOR_GAMUT != o.color_mode() & MASK_WIDE_COLOR_GAMUT,
            CONFIG_COLOR_MODE,
        );
        set(
            self.color_mode() & MASK_HDR != o.color_mode() & MASK_HDR,
            CONFIG_COLOR_MODE,
        );
        set(self.ui_mode() != o.ui_mode(), CONFIG_UI_MODE);
        set(
            self.smallest_screen_width_dp() != o.smallest_screen_width_dp(),
            CONFIG_SMALLEST_SCREEN_SIZE,
        );
        set(
            self.screen_size_dp() != o.screen_size_dp(),
            CONFIG_SCREEN_SIZE,
        );
        set(
            self.grammatical_inflection() != o.grammatical_inflection(),
            CONFIG_GRAMMATICAL_GENDER,
        );
        set(compare_locales(self, o) != Ordering::Equal, CONFIG_LOCALE);
        d
    }

    /// Returns the weight of the locale's variant, given script and
    /// numbering system (`getImportanceScoreOfLocale`).
    fn locale_importance(&self) -> i32 {
        let variant: i32 = if self.locale_variant()[0] != 0 { 4 } else { 0 };
        let script = if self.locale_script()[0] != 0 && !self.locale_script_was_computed() {
            2
        } else {
            0
        };
        let numbering = i32::from(self.locale_numbering_system()[0] != 0);
        variant.saturating_add(script).saturating_add(numbering)
    }

    /// `isLocaleMoreSpecificThan`.
    fn locale_more_specific(&self, o: &Config) -> i32 {
        if self.locale() != 0 || o.locale() != 0 {
            let (l, ol) = (self.language(), o.language());
            if l[0] != ol[0] {
                if l[0] == 0 {
                    return -1;
                }
                if ol[0] == 0 {
                    return 1;
                }
            }
            let (c, oc) = (self.country(), o.country());
            if c[0] != oc[0] {
                if c[0] == 0 {
                    return -1;
                }
                if oc[0] == 0 {
                    return 1;
                }
            }
        }
        self.locale_importance()
            .saturating_sub(o.locale_importance())
    }

    /// Returns whether this configuration names more qualifiers than `o`, in
    /// the platform's order of importance (`isMoreSpecificThan`).
    pub fn is_more_specific_than(&self, o: &Config) -> bool {
        // `Some(answer)` when the two differ in the presence of a field.
        fn present<T: PartialEq + Default + Copy>(a: T, b: T) -> Option<bool> {
            if a == b {
                return None;
            }
            if a == T::default() {
                return Some(false);
            }
            if b == T::default() {
                return Some(true);
            }
            None
        }
        let steps: [&dyn Fn() -> Option<bool>; 12] = [
            &|| {
                if self.imsi() != 0 || o.imsi() != 0 {
                    present(self.mcc(), o.mcc()).or_else(|| present(self.mnc(), o.mnc()))
                } else {
                    None
                }
            },
            &|| {
                if self.locale() != 0 || o.locale() != 0 {
                    match self.locale_more_specific(o) {
                        d if d < 0 => Some(false),
                        d if d > 0 => Some(true),
                        _ => None,
                    }
                } else {
                    None
                }
            },
            &|| present(self.grammatical_inflection(), o.grammatical_inflection()),
            &|| {
                present(
                    self.screen_layout() & MASK_LAYOUTDIR,
                    o.screen_layout() & MASK_LAYOUTDIR,
                )
            },
            &|| {
                present(
                    self.smallest_screen_width_dp(),
                    o.smallest_screen_width_dp(),
                )
            },
            &|| {
                if self.screen_size_dp() != 0 || o.screen_size_dp() != 0 {
                    present(self.screen_width_dp(), o.screen_width_dp())
                        .or_else(|| present(self.screen_height_dp(), o.screen_height_dp()))
                } else {
                    None
                }
            },
            &|| {
                present(
                    self.screen_layout() & MASK_SCREENSIZE,
                    o.screen_layout() & MASK_SCREENSIZE,
                )
                .or_else(|| {
                    present(
                        self.screen_layout() & MASK_SCREENLONG,
                        o.screen_layout() & MASK_SCREENLONG,
                    )
                })
            },
            &|| {
                present(
                    self.screen_layout2() & MASK_SCREENROUND,
                    o.screen_layout2() & MASK_SCREENROUND,
                )
            },
            &|| {
                present(self.color_mode() & MASK_HDR, o.color_mode() & MASK_HDR).or_else(|| {
                    present(
                        self.color_mode() & MASK_WIDE_COLOR_GAMUT,
                        o.color_mode() & MASK_WIDE_COLOR_GAMUT,
                    )
                })
            },
            &|| present(self.orientation(), o.orientation()),
            &|| {
                present(
                    self.ui_mode() & MASK_UI_MODE_TYPE,
                    o.ui_mode() & MASK_UI_MODE_TYPE,
                )
                .or_else(|| {
                    present(
                        self.ui_mode() & MASK_UI_MODE_NIGHT,
                        o.ui_mode() & MASK_UI_MODE_NIGHT,
                    )
                })
            },
            &|| {
                present(self.touchscreen(), o.touchscreen())
                    .or_else(|| {
                        if self.input() != 0 || o.input() != 0 {
                            present(
                                self.input_flags() & MASK_KEYSHIDDEN,
                                o.input_flags() & MASK_KEYSHIDDEN,
                            )
                            .or_else(|| {
                                present(
                                    self.input_flags() & MASK_NAVHIDDEN,
                                    o.input_flags() & MASK_NAVHIDDEN,
                                )
                            })
                            .or_else(|| present(self.keyboard(), o.keyboard()))
                            .or_else(|| present(self.navigation(), o.navigation()))
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        if self.screen_size() != 0 || o.screen_size() != 0 {
                            present(self.screen_width(), o.screen_width())
                                .or_else(|| present(self.screen_height(), o.screen_height()))
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        if self.version() != 0 || o.version() != 0 {
                            present(self.sdk_version(), o.sdk_version())
                                .or_else(|| present(self.minor_version(), o.minor_version()))
                        } else {
                            None
                        }
                    })
            },
        ];
        steps.iter().find_map(|s| s()).unwrap_or(false)
    }

    /// `isLocaleBetterThan`.
    fn is_locale_better_than(&self, o: &Config, requested: &Config) -> bool {
        if requested.locale() == 0 {
            return false;
        }
        if self.locale() == 0 && o.locale() == 0 {
            return false;
        }
        let (lang, olang) = (self.language(), o.language());
        let (country, ocountry) = (self.country(), o.country());
        if !langs_equivalent(lang, olang) {
            if requested.language() == ENGLISH {
                if requested.country() == UNITED_STATES {
                    return if lang[0] != 0 {
                        country[0] == 0 || country == UNITED_STATES
                    } else {
                        !(ocountry[0] == 0 || ocountry == UNITED_STATES)
                    };
                } else if locale::is_close_to_us_english(requested.country()) {
                    return if lang[0] != 0 {
                        locale::is_close_to_us_english(country)
                    } else {
                        !locale::is_close_to_us_english(ocountry)
                    };
                }
            }
            return lang[0] != 0;
        }
        let regions = locale::compare_regions(
            country,
            ocountry,
            requested.language(),
            requested.locale_script(),
            requested.country(),
        );
        if regions != 0 {
            return regions > 0;
        }
        let variant = self.locale_variant() == requested.locale_variant();
        let ovariant = o.locale_variant() == requested.locale_variant();
        if variant != ovariant {
            return variant;
        }
        let nums = c_str_eq(
            &self.locale_numbering_system(),
            &requested.locale_numbering_system(),
        );
        let onums = c_str_eq(
            &o.locale_numbering_system(),
            &requested.locale_numbering_system(),
        );
        if nums != onums {
            return nums;
        }
        lang == requested.language() && olang != requested.language()
    }

    /// Returns whether this configuration is a better match than `o` for
    /// `requested`, or, without a request, more specific
    /// (`isBetterThan`).
    pub fn is_better_than(&self, o: &Config, requested: Option<&Config>) -> bool {
        let Some(r) = requested else {
            return self.is_more_specific_than(o);
        };
        if self.imsi() != 0 || o.imsi() != 0 {
            if self.mcc() != o.mcc() && r.mcc() != 0 {
                return self.mcc() != 0;
            }
            if self.mnc() != o.mnc() && r.mnc() != 0 {
                return self.mnc() != 0;
            }
        }
        if r.locale() != 0
            && (self.locale() != 0 || o.locale() != 0)
            && self.is_locale_better_than(o, r)
        {
            return true;
        }
        let (gi, ogi) = (self.grammatical_inflection(), o.grammatical_inflection());
        if (gi != 0 || ogi != 0) && gi != ogi && r.grammatical_inflection() != 0 {
            return gi != 0;
        }
        let (sl, osl, rsl) = (self.screen_layout(), o.screen_layout(), r.screen_layout());
        if (sl != 0 || osl != 0) && (sl ^ osl) & MASK_LAYOUTDIR != 0 && rsl & MASK_LAYOUTDIR != 0 {
            return sl & MASK_LAYOUTDIR > osl & MASK_LAYOUTDIR;
        }
        let (sw, osw) = (
            self.smallest_screen_width_dp(),
            o.smallest_screen_width_dp(),
        );
        if (sw != 0 || osw != 0) && sw != osw {
            return sw > osw;
        }
        if self.screen_size_dp() != 0 || o.screen_size_dp() != 0 {
            let (mut mine, mut other) = (0_i32, 0_i32);
            if r.screen_width_dp() != 0 {
                let rw = i32::from(r.screen_width_dp());
                mine = mine.saturating_add(rw.saturating_sub(i32::from(self.screen_width_dp())));
                other = other.saturating_add(rw.saturating_sub(i32::from(o.screen_width_dp())));
            }
            if r.screen_height_dp() != 0 {
                let rh = i32::from(r.screen_height_dp());
                mine = mine.saturating_add(rh.saturating_sub(i32::from(self.screen_height_dp())));
                other = other.saturating_add(rh.saturating_sub(i32::from(o.screen_height_dp())));
            }
            if mine != other {
                return mine < other;
            }
        }
        if sl != 0 || osl != 0 {
            if (sl ^ osl) & MASK_SCREENSIZE != 0 && rsl & MASK_SCREENSIZE != 0 {
                let (my, oth) = (sl & MASK_SCREENSIZE, osl & MASK_SCREENSIZE);
                let (mut fixed_my, mut fixed_oth) = (my, oth);
                if rsl & MASK_SCREENSIZE >= SCREENSIZE_NORMAL {
                    if fixed_my == 0 {
                        fixed_my = SCREENSIZE_NORMAL;
                    }
                    if fixed_oth == 0 {
                        fixed_oth = SCREENSIZE_NORMAL;
                    }
                }
                if fixed_my == fixed_oth {
                    return my != 0;
                }
                return fixed_my > fixed_oth;
            }
            if (sl ^ osl) & MASK_SCREENLONG != 0 && rsl & MASK_SCREENLONG != 0 {
                return sl & MASK_SCREENLONG != 0;
            }
        }
        let (s2, os2) = (self.screen_layout2(), o.screen_layout2());
        if (s2 != 0 || os2 != 0)
            && (s2 ^ os2) & MASK_SCREENROUND != 0
            && r.screen_layout2() & MASK_SCREENROUND != 0
        {
            return s2 & MASK_SCREENROUND != 0;
        }
        let (cm, ocm, rcm) = (self.color_mode(), o.color_mode(), r.color_mode());
        if cm != 0 || ocm != 0 {
            if (cm ^ ocm) & MASK_WIDE_COLOR_GAMUT != 0 && rcm & MASK_WIDE_COLOR_GAMUT != 0 {
                return cm & MASK_WIDE_COLOR_GAMUT != 0;
            }
            if (cm ^ ocm) & MASK_HDR != 0 && rcm & MASK_HDR != 0 {
                return cm & MASK_HDR != 0;
            }
        }
        if self.orientation() != o.orientation() && r.orientation() != 0 {
            return self.orientation() != 0;
        }
        let (ui, oui, rui) = (self.ui_mode(), o.ui_mode(), r.ui_mode());
        if ui != 0 || oui != 0 {
            if (ui ^ oui) & MASK_UI_MODE_TYPE != 0 && rui & MASK_UI_MODE_TYPE != 0 {
                return ui & MASK_UI_MODE_TYPE != 0;
            }
            if (ui ^ oui) & MASK_UI_MODE_NIGHT != 0 && rui & MASK_UI_MODE_NIGHT != 0 {
                return ui & MASK_UI_MODE_NIGHT != 0;
            }
        }
        if self.screen_type() != 0 || o.screen_type() != 0 {
            if self.density() != o.density() {
                return better_density(self.density(), o.density(), r.density());
            }
            if self.touchscreen() != o.touchscreen() && r.touchscreen() != 0 {
                return self.touchscreen() != 0;
            }
        }
        if self.input() != 0 || o.input() != 0 {
            let (kh, okh) = (
                self.input_flags() & MASK_KEYSHIDDEN,
                o.input_flags() & MASK_KEYSHIDDEN,
            );
            if kh != okh {
                let rkh = r.input_flags() & MASK_KEYSHIDDEN;
                if rkh != 0 {
                    if kh == 0 {
                        return false;
                    }
                    if okh == 0 {
                        return true;
                    }
                    if rkh == kh {
                        return true;
                    }
                    if rkh == okh {
                        return false;
                    }
                }
            }
            let (nh, onh) = (
                self.input_flags() & MASK_NAVHIDDEN,
                o.input_flags() & MASK_NAVHIDDEN,
            );
            if nh != onh && r.input_flags() & MASK_NAVHIDDEN != 0 {
                if nh == 0 {
                    return false;
                }
                if onh == 0 {
                    return true;
                }
            }
            if self.keyboard() != o.keyboard() && r.keyboard() != 0 {
                return self.keyboard() != 0;
            }
            if self.navigation() != o.navigation() && r.navigation() != 0 {
                return self.navigation() != 0;
            }
        }
        if self.screen_size() != 0 || o.screen_size() != 0 {
            let (mut mine, mut other) = (0_i32, 0_i32);
            if r.screen_width() != 0 {
                let rw = i32::from(r.screen_width());
                mine = mine.saturating_add(rw.saturating_sub(i32::from(self.screen_width())));
                other = other.saturating_add(rw.saturating_sub(i32::from(o.screen_width())));
            }
            if r.screen_height() != 0 {
                let rh = i32::from(r.screen_height());
                mine = mine.saturating_add(rh.saturating_sub(i32::from(self.screen_height())));
                other = other.saturating_add(rh.saturating_sub(i32::from(o.screen_height())));
            }
            if mine != other {
                return mine < other;
            }
        }
        if (self.version() != 0 || o.version() != 0) && r.version() != 0 {
            if self.sdk_version() != o.sdk_version() {
                return self.sdk_version() > o.sdk_version();
            }
            if self.minor_version() != o.minor_version() {
                return self.minor_version() > o.minor_version();
            }
        }
        false
    }

    /// Returns whether a value of this configuration may be used on a device
    /// configured as `settings` (`match`).
    pub fn matches(&self, settings: &Config) -> bool {
        if self.imsi() != 0 {
            if self.mcc() != 0 && self.mcc() != settings.mcc() {
                return false;
            }
            if self.mnc() != 0 && self.mnc() != settings.mnc() {
                return false;
            }
        }
        if self.locale() != 0 {
            if !langs_equivalent(self.language(), settings.language()) {
                return false;
            }
            let mut countries_must_match = false;
            let mut script = self.locale_script();
            if settings.locale_script()[0] == 0 {
                countries_must_match = true;
            } else if script[0] == 0 && !self.locale_script_was_computed() {
                script = locale::compute_script(self.language(), self.country());
                if script[0] == 0 {
                    countries_must_match = true;
                }
            }
            if countries_must_match {
                if self.country()[0] != 0 && self.country() != settings.country() {
                    return false;
                }
            } else if script != settings.locale_script() {
                return false;
            }
        }
        let gi = self.grammatical_inflection();
        if gi != 0 && gi != settings.grammatical_inflection() {
            return false;
        }
        if self.screen_config() != 0 {
            let (sl, ssl) = (self.screen_layout(), settings.screen_layout());
            let dir = sl & MASK_LAYOUTDIR;
            if dir != 0 && dir != ssl & MASK_LAYOUTDIR {
                return false;
            }
            let size = sl & MASK_SCREENSIZE;
            if size != 0 && size > ssl & MASK_SCREENSIZE {
                return false;
            }
            let long = sl & MASK_SCREENLONG;
            if long != 0 && long != ssl & MASK_SCREENLONG {
                return false;
            }
            let (ui, sui) = (self.ui_mode(), settings.ui_mode());
            let ty = ui & MASK_UI_MODE_TYPE;
            if ty != 0 && ty != sui & MASK_UI_MODE_TYPE {
                return false;
            }
            let night = ui & MASK_UI_MODE_NIGHT;
            if night != 0 && night != sui & MASK_UI_MODE_NIGHT {
                return false;
            }
            let sw = self.smallest_screen_width_dp();
            if sw != 0 && sw > settings.smallest_screen_width_dp() {
                return false;
            }
        }
        if self.screen_config2() != 0 {
            let round = self.screen_layout2() & MASK_SCREENROUND;
            if round != 0 && round != settings.screen_layout2() & MASK_SCREENROUND {
                return false;
            }
            let hdr = self.color_mode() & MASK_HDR;
            if hdr != 0 && hdr != settings.color_mode() & MASK_HDR {
                return false;
            }
            let wide = self.color_mode() & MASK_WIDE_COLOR_GAMUT;
            if wide != 0 && wide != settings.color_mode() & MASK_WIDE_COLOR_GAMUT {
                return false;
            }
        }
        if self.screen_size_dp() != 0 {
            let w = self.screen_width_dp();
            if w != 0 && w > settings.screen_width_dp() {
                return false;
            }
            let h = self.screen_height_dp();
            if h != 0 && h > settings.screen_height_dp() {
                return false;
            }
        }
        if self.screen_type() != 0 {
            let o = self.orientation();
            if o != 0 && o != settings.orientation() {
                return false;
            }
            let t = self.touchscreen();
            if t != 0 && t != settings.touchscreen() {
                return false;
            }
        }
        if self.input() != 0 {
            let kh = self.input_flags() & MASK_KEYSHIDDEN;
            let skh = settings.input_flags() & MASK_KEYSHIDDEN;
            if kh != 0 && kh != skh && (kh != KEYSHIDDEN_NO || skh != KEYSHIDDEN_SOFT) {
                return false;
            }
            let nh = self.input_flags() & MASK_NAVHIDDEN;
            if nh != 0 && nh != settings.input_flags() & MASK_NAVHIDDEN {
                return false;
            }
            if self.keyboard() != 0 && self.keyboard() != settings.keyboard() {
                return false;
            }
            if self.navigation() != 0 && self.navigation() != settings.navigation() {
                return false;
            }
        }
        if self.screen_size() != 0 {
            let w = self.screen_width();
            if w != 0 && w > settings.screen_width() {
                return false;
            }
            let h = self.screen_height();
            if h != 0 && h > settings.screen_height() {
                return false;
            }
        }
        if self.sdk_version() != 0 && self.sdk_version() > settings.sdk_version() {
            return false;
        }
        if self.minor_version() != 0 {
            if self.sdk_version() == 0 {
                return false;
            }
            if self.sdk_version() == settings.sdk_version()
                && self.minor_version() > settings.minor_version()
            {
                return false;
            }
        }
        true
    }

    /// Writes the qualifiers as `aapt2` and the platform print them
    /// (`toString`): `en-rUS-sw600dp-land-xhdpi-v21`, empty for none.
    ///
    /// # Errors
    ///
    /// The errors of `out`.
    pub fn write_qualifiers(&self, out: &mut impl Write) -> fmt::Result {
        let mut q = Qualifiers { out, any: false };
        if self.mcc() != 0 {
            q.next()?;
            write!(q.out, "mcc{}", self.mcc())?;
        }
        if self.mnc() != 0 {
            q.next()?;
            write!(q.out, "mnc{}", self.mnc())?;
        }
        self.write_dir_locale(&mut q)?;
        let gender = self.grammatical_inflection() & GRAMMATICAL_GENDER_MASK;
        if gender != 0 {
            q.word(match gender {
                1 => "neuter",
                2 => "feminine",
                _ => "masculine",
            })?;
        }
        let sl = self.screen_layout();
        match sl & MASK_LAYOUTDIR {
            0 => {}
            0x40 => q.word("ldltr")?,
            0x80 => q.word("ldrtl")?,
            d => {
                q.next()?;
                write!(q.out, "layoutDir={d}")?;
            }
        }
        for (v, unit) in [
            (self.smallest_screen_width_dp(), "sw"),
            (self.screen_width_dp(), "w"),
            (self.screen_height_dp(), "h"),
        ] {
            if v != 0 {
                q.next()?;
                write!(q.out, "{unit}{v}dp")?;
            }
        }
        if sl & MASK_SCREENSIZE != 0 {
            named(
                &mut q,
                sl & MASK_SCREENSIZE,
                &["small", "normal", "large", "xlarge"],
                "screenLayoutSize",
            )?;
        }
        let long = sl & MASK_SCREENLONG;
        if long != 0 {
            q.next()?;
            match long >> 4 {
                1 => q.out.write_str("notlong")?,
                2 => q.out.write_str("long")?,
                _ => write!(q.out, "screenLayoutLong={long}")?,
            }
        }
        let s2 = self.screen_layout2() & MASK_SCREENROUND;
        if s2 != 0 {
            named(&mut q, s2, &["notround", "round"], "screenRound")?;
        }
        let wide = self.color_mode() & MASK_WIDE_COLOR_GAMUT;
        if wide != 0 {
            named(&mut q, wide, &["nowidecg", "widecg"], "wideColorGamut")?;
        }
        let hdr = self.color_mode() & MASK_HDR;
        if hdr != 0 {
            q.next()?;
            match hdr >> 2 {
                1 => q.out.write_str("lowdr")?,
                2 => q.out.write_str("highdr")?,
                _ => write!(q.out, "hdr={hdr}")?,
            }
        }
        if self.orientation() != 0 {
            named(
                &mut q,
                self.orientation(),
                &["port", "land", "square"],
                "orientation",
            )?;
        }
        let ui_type = self.ui_mode() & MASK_UI_MODE_TYPE;
        if ui_type != 0 {
            q.next()?;
            match ui_type {
                2 => q.out.write_str("desk")?,
                3 => q.out.write_str("car")?,
                4 => q.out.write_str("television")?,
                5 => q.out.write_str("appliance")?,
                6 => q.out.write_str("watch")?,
                7 => q.out.write_str("vrheadset")?,
                // The platform prints the screen layout's low bits here.
                _ => write!(q.out, "uiModeType={}", sl & MASK_UI_MODE_TYPE)?,
            }
        }
        let night = self.ui_mode() & MASK_UI_MODE_NIGHT;
        if night != 0 {
            q.next()?;
            match night >> 4 {
                1 => q.out.write_str("notnight")?,
                2 => q.out.write_str("night")?,
                _ => write!(q.out, "uiModeNight={night}")?,
            }
        }
        let density = self.density();
        if density != DENSITY_DEFAULT {
            q.next()?;
            match density {
                DENSITY_LOW => q.out.write_str("ldpi")?,
                DENSITY_MEDIUM => q.out.write_str("mdpi")?,
                DENSITY_TV => q.out.write_str("tvdpi")?,
                DENSITY_HIGH => q.out.write_str("hdpi")?,
                DENSITY_XHIGH => q.out.write_str("xhdpi")?,
                DENSITY_XXHIGH => q.out.write_str("xxhdpi")?,
                DENSITY_XXXHIGH => q.out.write_str("xxxhdpi")?,
                DENSITY_NONE => q.out.write_str("nodpi")?,
                DENSITY_ANY => q.out.write_str("anydpi")?,
                d => write!(q.out, "{d}dpi")?,
            }
        }
        if self.touchscreen() != 0 {
            q.next()?;
            match self.touchscreen() {
                TOUCHSCREEN_NOTOUCH => q.out.write_str("notouch")?,
                TOUCHSCREEN_FINGER => q.out.write_str("finger")?,
                TOUCHSCREEN_STYLUS => q.out.write_str("stylus")?,
                t => write!(q.out, "touchscreen={t}")?,
            }
        }
        let keys = self.input_flags() & MASK_KEYSHIDDEN;
        if keys != 0 {
            q.word(match keys {
                KEYSHIDDEN_NO => "keysexposed",
                KEYSHIDDEN_YES => "keyshidden",
                _ => "keyssoft",
            })?;
        }
        if self.keyboard() != 0 {
            named(
                &mut q,
                self.keyboard(),
                &["nokeys", "qwerty", "12key"],
                "keyboard",
            )?;
        }
        let nav = self.input_flags() & MASK_NAVHIDDEN;
        if nav != 0 {
            q.next()?;
            match nav {
                NAVHIDDEN_NO => q.out.write_str("navexposed")?,
                NAVHIDDEN_YES => q.out.write_str("navhidden")?,
                _ => write!(q.out, "inputFlagsNavHidden={nav}")?,
            }
        }
        if self.navigation() != 0 {
            named(
                &mut q,
                self.navigation(),
                &["nonav", "dpad", "trackball", "wheel"],
                "navigation",
            )?;
        }
        if self.screen_size() != 0 {
            q.next()?;
            write!(q.out, "{}x{}", self.screen_width(), self.screen_height())?;
        }
        if self.version() != 0 {
            q.next()?;
            write!(q.out, "v{}", self.sdk_version())?;
            if self.minor_version() != 0 {
                write!(q.out, ".{}", self.minor_version())?;
            }
        }
        Ok(())
    }

    /// Writes the locale as a resource directory names it
    /// (`appendDirLocale`): `en-rUS`, or `b+sr+Latn+RS` when a script,
    /// variant or numbering system is given.
    fn write_dir_locale<W: Write>(&self, q: &mut Qualifiers<'_, W>) -> fmt::Result {
        if self.language()[0] == 0 {
            return Ok(());
        }
        let script = self.locale_script();
        let script_given = script[0] != 0 && !self.locale_script_was_computed();
        let variant = self.locale_variant();
        let numbering = self.locale_numbering_system();
        let (lang, lang_len) = self.unpacked_language();
        let (region, region_len) = self.unpacked_region();
        let text = |b: &[u8]| -> String { b.iter().map(|&c| char::from(c)).collect() };
        if !script_given && variant[0] == 0 && numbering[0] == 0 {
            q.next()?;
            q.out
                .write_str(&text(lang.get(..lang_len).unwrap_or(&[])))?;
            if self.country()[0] != 0 {
                write!(q.out, "-r{}", text(region.get(..region_len).unwrap_or(&[])))?;
            }
            return Ok(());
        }
        q.next()?;
        write!(q.out, "b+{}", text(lang.get(..lang_len).unwrap_or(&[])))?;
        if script_given {
            write!(q.out, "+{}", text(&script))?;
        }
        if self.country()[0] != 0 {
            write!(q.out, "+{}", text(region.get(..region_len).unwrap_or(&[])))?;
        }
        if variant[0] != 0 {
            write!(q.out, "+{}", text(c_str(&variant)))?;
        }
        if numbering[0] != 0 {
            write!(q.out, "+u+nu+{}", text(c_str(&numbering)))?;
        }
        Ok(())
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_qualifiers(f)
    }
}

/// Where the reading of a BCP 47 tag is (`LocaleParserState::State`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocaleState {
    /// Language, script, region, variant.
    Base,
    /// After `u`.
    UnicodeExtension,
    /// The rest is not read.
    IgnoreTheRest,
}

/// Where the reading of a Unicode extension is
/// (`LocaleParserState::UnicodeState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnicodeState {
    /// A key or an attribute is expected.
    NoKey,
    /// A key is expected.
    ExpectKey,
    /// The value of an unsupported key is skipped.
    IgnoreKey,
    /// The value of `nu` comes next.
    NumberingSystem,
}

/// A qualifier list being written: `-` between items.
struct Qualifiers<'o, W: Write> {
    /// The output.
    out: &'o mut W,
    /// Whether an item was written.
    any: bool,
}

impl<W: Write> Qualifiers<'_, W> {
    /// Writes the separator before an item.
    fn next(&mut self) -> fmt::Result {
        if self.any {
            self.out.write_char('-')?;
        }
        self.any = true;
        Ok(())
    }

    /// Writes one fixed item.
    fn word(&mut self, w: &str) -> fmt::Result {
        self.next()?;
        self.out.write_str(w)
    }
}

/// Writes a qualifier with one name per value from 1, or `other=value`.
fn named<W: Write>(q: &mut Qualifiers<'_, W>, v: u8, names: &[&str], other: &str) -> fmt::Result {
    q.next()?;
    match usize::from(v).checked_sub(1).and_then(|i| names.get(i)) {
        Some(n) => q.out.write_str(n),
        None => write!(q.out, "{other}={v}"),
    }
}

/// Returns `bytes` up to its first NUL.
fn c_str(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes.get(..end).unwrap_or(bytes)
}

/// `strncmp(a, b, n) == 0` for two fixed buffers.
fn c_str_eq(a: &[u8], b: &[u8]) -> bool {
    c_str(a) == c_str(b)
}

/// `langsAreEquivalent`: equal, or `tl` and `fil`.
fn langs_equivalent(a: [u8; 2], b: [u8; 2]) -> bool {
    a == b || (a == TAGALOG && b == FILIPINO) || (a == FILIPINO && b == TAGALOG)
}

/// `compareLocales`: language and country as a word, then the script
/// (empty when computed), variant and numbering system bytewise.
fn compare_locales(l: &Config, r: &Config) -> Ordering {
    if l.locale() != r.locale() {
        return l.locale().cmp(&r.locale());
    }
    let script = |c: &Config| {
        if c.locale_script_was_computed() {
            [0; 4]
        } else {
            c.locale_script()
        }
    };
    script(l)
        .cmp(&script(r))
        .then_with(|| l.locale_variant().cmp(&r.locale_variant()))
        .then_with(|| {
            l.locale_numbering_system()
                .cmp(&r.locale_numbering_system())
        })
}

/// The density rule of `isBetterThan`: a missing density counts as medium,
/// `anydpi` wins, and of two densities the one closest above the request
/// wins, else the larger.
fn better_density(mine: u16, other: u16, requested: u16) -> bool {
    let this = if mine != 0 {
        i32::from(mine)
    } else {
        i32::from(DENSITY_MEDIUM)
    };
    let that = if other != 0 {
        i32::from(other)
    } else {
        i32::from(DENSITY_MEDIUM)
    };
    if this == i32::from(DENSITY_ANY) {
        return true;
    }
    if that == i32::from(DENSITY_ANY) {
        return false;
    }
    let req = if requested == 0 || requested == DENSITY_ANY {
        i32::from(DENSITY_MEDIUM)
    } else {
        i32::from(requested)
    };
    let (h, l, i_am_bigger) = if that > this {
        (that, this, false)
    } else {
        (this, that, true)
    };
    if h == req {
        i_am_bigger
    } else if l >= req {
        !i_am_bigger
    } else {
        i_am_bigger
    }
}

/// Unpacks a language (`base` `a`) or region (`base` `0`) code: two
/// letters as stored, or three packed into five-bit fields under the high
/// bit (`unpackLanguageOrRegion`).
pub fn unpack_language_or_region(packed: [u8; 2], base: u8) -> ([u8; 3], usize) {
    let [a, b] = packed;
    if a & 0x80 != 0 {
        let first = b & 0x1f;
        let second = ((b & 0xe0) >> 5) | ((a & 0x03) << 3);
        let third = (a & 0x7c) >> 2;
        return (
            [
                first.wrapping_add(base),
                second.wrapping_add(base),
                third.wrapping_add(base),
            ],
            3,
        );
    }
    if a != 0 {
        return ([a, b, 0], 2);
    }
    ([0; 3], 0)
}

/// Packs a two- or three-character language or region code
/// (`packLanguageOrRegion`).
pub fn pack_language_or_region(code: &[u8], base: u8) -> [u8; 2] {
    let at = |i: usize| code.get(i).copied().unwrap_or(0);
    if at(2) == 0 || at(2) == b'-' {
        return [at(0), at(1)];
    }
    let first = at(0).wrapping_sub(base) & 0x7f;
    let second = at(1).wrapping_sub(base) & 0x7f;
    let third = at(2).wrapping_sub(base) & 0x7f;
    [
        0x80 | third.wrapping_shl(2) | (second >> 3),
        second.wrapping_shl(5) | first,
    ]
}

#[cfg(test)]
mod tests;
