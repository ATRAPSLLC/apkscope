use super::*;

fn q(c: &Config) -> String {
    c.to_string()
}

fn bcp47(c: &Config) -> String {
    let mut s = String::new();
    c.write_bcp47_locale(&mut s).unwrap();
    s
}

#[test]
fn view_reads_by_declared_size() {
    // A 28-byte configuration: fields past it read as zero.
    let mut d = vec![0_u8; 64];
    d[0..4].copy_from_slice(&28_u32.to_le_bytes());
    d[14..16].copy_from_slice(&320_u16.to_le_bytes());
    d[24..26].copy_from_slice(&21_u16.to_le_bytes());
    d[32..34].copy_from_slice(&600_u16.to_le_bytes());
    let v = ConfigView::parse(&d, 0, d.len()).unwrap();
    assert_eq!(
        (v.declared_size(), v.bytes().len(), v.offset()),
        (28, 28, 0)
    );
    let c = v.config();
    assert_eq!(
        (c.density(), c.sdk_version(), c.screen_width_dp()),
        (320, 21, 0)
    );
    assert_eq!(q(&c), "xhdpi-v21");
    assert!(ConfigView::parse(&d[..3], 0, 3).is_err());
}

#[test]
fn every_field_reads_its_offset() {
    let mut b = [0_u8; SIZE];
    for (i, x) in b.iter_mut().enumerate() {
        *x = i as u8;
    }
    let c = Config::from_bytes(b);
    assert_eq!(c.mcc(), 0x0504);
    assert_eq!(c.mnc(), 0x0706);
    assert_eq!((c.language(), c.country()), ([8, 9], [10, 11]));
    assert_eq!(
        (c.orientation(), c.touchscreen(), c.density()),
        (12, 13, 0x0f0e)
    );
    assert_eq!(
        (
            c.keyboard(),
            c.navigation(),
            c.input_flags(),
            c.grammatical_inflection()
        ),
        (16, 17, 18, 19)
    );
    assert_eq!((c.screen_width(), c.screen_height()), (0x1514, 0x1716));
    assert_eq!((c.sdk_version(), c.minor_version()), (0x1918, 0x1b1a));
    assert_eq!(
        (c.screen_layout(), c.ui_mode(), c.smallest_screen_width_dp()),
        (28, 29, 0x1f1e)
    );
    assert_eq!(
        (c.screen_width_dp(), c.screen_height_dp()),
        (0x2120, 0x2322)
    );
    assert_eq!(c.locale_script(), [36, 37, 38, 39]);
    assert_eq!(c.locale_variant(), [40, 41, 42, 43, 44, 45, 46, 47]);
    assert_eq!((c.screen_layout2(), c.color_mode()), (48, 49));
    assert!(c.locale_script_was_computed());
    assert_eq!(
        c.locale_numbering_system(),
        [53, 54, 55, 56, 57, 58, 59, 60]
    );
    assert_eq!(c.bytes()[63], 63);
    let set = Config::default()
        .with_density(480)
        .with_sdk_version(26)
        .with_mnc(0xffff);
    assert_eq!(
        (set.density(), set.sdk_version(), set.mnc()),
        (480, 26, 0xffff)
    );
}

#[test]
fn qualifier_text_as_aapt2_prints_it() {
    let d = Config::default();
    assert_eq!(q(&d), "");
    assert_eq!(q(&d.with_locale("en", Some("US"))), "en-rUS");
    assert_eq!(q(&d.with_bcp47_locale("fr")), "fr");
    assert_eq!(q(&d.with_bcp47_locale("sr-Latn")), "b+sr+Latn");
    assert_eq!(q(&d.with_bcp47_locale("zh-TW")), "zh-rTW");
    assert_eq!(q(&d.with_bcp47_locale("es-419")), "es-r419");
    assert_eq!(q(&d.with_bcp47_locale("ar-u-nu-latn")), "b+ar+u+nu+latn");
    assert_eq!(q(&d.with_bcp47_locale("de-DE-1996")), "b+de+DE+1996");
    assert_eq!(q(&d.with_mcc(310).with_mnc(4)), "mcc310-mnc4");
    assert_eq!(q(&d.with_mnc(0xffff)), "mnc65535");
    assert_eq!(
        q(&d.with_smallest_screen_width_dp(600)
            .with_screen_width_dp(720)
            .with_screen_height_dp(1024)),
        "sw600dp-w720dp-h1024dp"
    );
    assert_eq!(
        q(&d.with_screen_layout(0x40 | 0x02 | 0x20)),
        "ldltr-normal-long"
    );
    assert_eq!(
        q(&d.with_screen_layout(0x80 | 0x04 | 0x10)),
        "ldrtl-xlarge-notlong"
    );
    assert_eq!(q(&d.with_screen_layout(0x30)), "screenLayoutLong=48");
    assert_eq!(
        q(&d.with_screen_layout2(2).with_color_mode(2 | 8)),
        "round-widecg-highdr"
    );
    assert_eq!(
        q(&d.with_orientation(ORIENTATION_LAND)
            .with_ui_mode(0x04 | 0x20)),
        "land-television-night"
    );
    // The platform prints the screen layout's low bits for an unknown type.
    assert_eq!(
        q(&d.with_ui_mode(0x09).with_screen_layout(0x03)),
        "large-uiModeType=3"
    );
    for (dpi, text) in [
        (DENSITY_LOW, "ldpi"),
        (DENSITY_MEDIUM, "mdpi"),
        (DENSITY_TV, "tvdpi"),
        (DENSITY_HIGH, "hdpi"),
        (DENSITY_XHIGH, "xhdpi"),
        (DENSITY_XXHIGH, "xxhdpi"),
        (DENSITY_XXXHIGH, "xxxhdpi"),
        (DENSITY_ANY, "anydpi"),
        (DENSITY_NONE, "nodpi"),
        (300, "300dpi"),
    ] {
        assert_eq!(q(&d.with_density(dpi)), text);
    }
    assert_eq!(
        q(&d.with_touchscreen(TOUCHSCREEN_FINGER)
            .with_input_flags(KEYSHIDDEN_SOFT | NAVHIDDEN_YES)
            .with_keyboard(2)
            .with_navigation(3)),
        "finger-keyssoft-qwerty-navhidden-trackball"
    );
    assert_eq!(
        q(&d.with_screen_width(800).with_screen_height(480)),
        "800x480"
    );
    assert_eq!(q(&d.with_sdk_version(34).with_minor_version(1)), "v34.1");
    assert_eq!(q(&d.with_grammatical_inflection(2)), "feminine");
    assert_eq!(format!("{:?}", d.with_density(160)), "Config(\"mdpi\")");
}

#[test]
fn bcp47_reading_and_writing() {
    let d = Config::default();
    let sr = d.with_bcp47_locale("sr-Latn-RS");
    assert_eq!(bcp47(&sr), "sr-Latn-RS");
    assert!(!sr.locale_script_was_computed());
    let us = d.with_bcp47_locale("en-US");
    assert_eq!(
        (
            bcp47(&us),
            us.locale_script(),
            us.locale_script_was_computed()
        ),
        ("en-US".into(), *b"Latn", true)
    );
    assert_eq!(bcp47(&d.with_bcp47_locale("ar-u-nu-latn")), "ar-u-nu-latn");
    assert_eq!(bcp47(&d.with_bcp47_locale("EN-us")), "EN-us");
    // An unknown extension ends the reading; the rest is dropped.
    assert_eq!(bcp47(&d.with_bcp47_locale("en-x-private-US")), "en");
    assert_eq!(bcp47(&d), "");
    // Three-letter codes pack under the high bit.
    let fil = d.with_bcp47_locale("fil-PH");
    assert_eq!(fil.language(), [0xad, 0x05]);
    assert_eq!(fil.unpacked_language(), (*b"fil", 3));
    assert_eq!(bcp47(&fil), "fil-PH");
    let region = d.with_bcp47_locale("es-419");
    assert_eq!(region.unpacked_region(), (*b"419", 3));
    assert_eq!(pack_language_or_region(b"en-US", b'a'), *b"en");
    assert_eq!(unpack_language_or_region([0, 0], b'a'), ([0; 3], 0));
}

#[test]
fn ordering_and_differences() {
    let d = Config::default();
    let fr = d.with_bcp47_locale("fr");
    let de = d.with_bcp47_locale("de-DE");
    // Locales order by their packed word: "fr" before "de-DE" (aapt2's
    // dump order).
    assert_eq!(d.compare(&fr), Ordering::Less);
    assert_eq!(fr.compare(&de), Ordering::Less);
    assert_eq!(fr.compare(&fr), Ordering::Equal);
    // A computed script is not compared.
    assert_eq!(
        d.with_locale("en", None)
            .compare(&d.with_locale("en", None)),
        Ordering::Equal
    );
    let land = d.with_orientation(ORIENTATION_LAND);
    let sw = d.with_smallest_screen_width_dp(600);
    assert_eq!(sw.compare(&land), Ordering::Less);
    assert_eq!(d.diff(&land), CONFIG_ORIENTATION);
    assert_eq!(d.diff(&fr), CONFIG_LOCALE);
    assert_eq!(
        d.diff(&d.with_density(240).with_sdk_version(21)),
        CONFIG_DENSITY | CONFIG_VERSION
    );
    assert_eq!(d.diff(&d.with_screen_layout(0x80)), CONFIG_LAYOUTDIR);
    assert_eq!(d.diff(&d.with_screen_layout(0x02)), CONFIG_SCREEN_LAYOUT);
    assert_eq!(
        d.diff(&d.with_input_flags(KEYSHIDDEN_YES)),
        CONFIG_KEYBOARD_HIDDEN
    );
    assert!(
        d.with_locale("en", Some("US"))
            .is_more_specific_than(&d.with_locale("en", None))
    );
    assert!(land.is_more_specific_than(&d));
    assert!(!d.is_more_specific_than(&land));
    assert!(d.with_mcc(310).is_more_specific_than(&fr));
    assert!(fr.is_better_than(&d, None));
}

#[test]
fn matching() {
    let request = Config::default()
        .with_locale("en", Some("US"))
        .with_density(320)
        .with_sdk_version(30)
        .with_smallest_screen_width_dp(360)
        .with_orientation(ORIENTATION_PORT);
    let d = Config::default();
    assert!(d.matches(&request));
    // Same script: en-GB is a match for en-US.
    assert!(d.with_bcp47_locale("en-GB").matches(&request));
    assert!(!d.with_bcp47_locale("de").matches(&request));
    // tl and fil are one language.
    assert!(
        d.with_bcp47_locale("tl")
            .matches(&Config::default().with_bcp47_locale("fil"))
    );
    assert!(!d.with_smallest_screen_width_dp(600).matches(&request));
    assert!(!d.with_sdk_version(31).matches(&request));
    assert!(d.with_sdk_version(30).matches(&request));
    assert!(!d.with_minor_version(1).matches(&request));
    assert!(!d.with_orientation(ORIENTATION_LAND).matches(&request));
    assert!(d.with_density(120).matches(&request));
    // Keys exposed matches a request with soft keys.
    let soft = Config::default().with_input_flags(KEYSHIDDEN_SOFT);
    assert!(d.with_input_flags(KEYSHIDDEN_NO).matches(&soft));
    assert!(!d.with_input_flags(KEYSHIDDEN_YES).matches(&soft));
    // A value whose script is empty though marked computed: only the
    // countries decide, for a request without a script.
    let gb_no_script = Config::from_bytes({
        let mut b = *Config::default().bytes();
        b[8..12].copy_from_slice(b"enGB");
        b[52] = 1;
        b
    });
    let us_no_script = Config::from_bytes({
        let mut b = *Config::default().bytes();
        b[8..12].copy_from_slice(b"enUS");
        b
    });
    assert!(!gb_no_script.matches(&us_no_script));
    // A computed script counts as none when ordering.
    assert_eq!(
        Config::default()
            .with_locale("en", Some("US"))
            .compare(&us_no_script),
        Ordering::Equal
    );
    // Without a script in the request, countries must match.
    let bare = Config::from_bytes({
        let mut b = *Config::default().bytes();
        b[8..12].copy_from_slice(b"enUS");
        b
    });
    assert!(!d.with_bcp47_locale("en-GB").matches(&bare));
}

#[test]
fn best_match_by_density_locale_and_version() {
    let at = |dpi: u16| Config::default().with_density(dpi);
    let request = |dpi: u16| Config::default().with_density(dpi);
    // The closest density at or above the request wins, else the larger.
    assert!(at(480).is_better_than(&at(240), Some(&request(320))));
    assert!(at(240).is_better_than(&at(120), Some(&request(160))));
    assert!(at(320).is_better_than(&at(160), Some(&request(240))));
    assert!(at(160).is_better_than(&at(240), Some(&request(120))));
    assert!(at(DENSITY_ANY).is_better_than(&at(640), Some(&request(640))));
    // No density counts as medium.
    assert!(at(320).is_better_than(&Config::default(), Some(&request(320))));
    // en beats en-GB for en-US; en-GB beats en-US for en-AU.
    let us = Config::default().with_bcp47_locale("en-US");
    let en = Config::default().with_bcp47_locale("en");
    let gb = Config::default().with_bcp47_locale("en-GB");
    let en_us = Config::default().with_bcp47_locale("en-US");
    assert!(en.is_better_than(&gb, Some(&us)));
    assert!(en_us.is_better_than(&en, Some(&us)));
    assert!(gb.is_better_than(&en_us, Some(&Config::default().with_bcp47_locale("en-AU"))));
    let v = |s: u16| Config::default().with_sdk_version(s);
    assert!(v(26).is_better_than(&v(21), Some(&v(30))));
    assert!(!v(21).is_better_than(&v(26), Some(&v(30))));
    // A request without the qualifier does not prefer it.
    let land = Config::default().with_orientation(ORIENTATION_LAND);
    assert!(!land.is_better_than(&Config::default(), Some(&Config::default())));
    assert!(land.is_better_than(
        &Config::default(),
        Some(&Config::default().with_orientation(ORIENTATION_LAND))
    ));
}

/// **aapt2 reads a protobuf table's locale its own way.** One subtag is the
/// language; of two, the second is a region, a script or a variant by its
/// length; of three, script or region then region or variant; of four,
/// all. Regions are uppercased, scripts capitalised, nothing computed; a
/// subtag of no length aapt2 knows is refused.
#[test]
fn bcp47_tags_read_as_aapt2_reads_them() {
    let d = Config::default();
    let tag = |t: &str| d.with_bcp47_tag(t).map(|c| bcp47(&c));
    assert_eq!(tag("fr").as_deref(), Some("fr"));
    assert_eq!(tag("EN-us").as_deref(), Some("en-US"));
    assert_eq!(tag("es-419").as_deref(), Some("es-419"));
    assert_eq!(tag("sr-latn").as_deref(), Some("sr-Latn"));
    assert_eq!(tag("de-1996").as_deref(), Some("de-1996"));
    assert_eq!(tag("de-POSIX").as_deref(), Some("de-posix"));
    assert_eq!(tag("sr-Latn-RS").as_deref(), Some("sr-Latn-RS"));
    assert_eq!(tag("de-DE-1901").as_deref(), Some("de-DE-1901"));
    assert_eq!(tag("de-Latn-DE-1901").as_deref(), Some("de-Latn-DE-1901"));
    assert_eq!(tag("fil").map(|_| ()), Some(()));
    assert_eq!(
        d.with_bcp47_tag("fil").unwrap().unpacked_language(),
        (*b"fil", 3)
    );
    let us = d.with_bcp47_tag("en-US").unwrap();
    assert_eq!(
        (us.locale_script(), us.locale_script_was_computed()),
        ([0; 4], false)
    );
    assert_eq!(tag("en-abcdefghi"), None);
    assert_eq!(tag("en-a"), None);
    assert_eq!(tag("en-abcde-US"), None);
    assert_eq!(tag("a-b-c-d-e"), None);
    // Replacing an existing locale clears script, variant and numbering system.
    let prior = d.with_bcp47_tag("de-Latn-DE-1901").unwrap();
    let replaced = prior.with_bcp47_tag("fr").unwrap();
    assert_eq!(bcp47(&replaced), "fr");
    assert_eq!(replaced.locale_script(), [0; 4]);
    assert_eq!(replaced.locale_variant(), [0; 8]);
}
