//! The Android release whose behaviour a question is asked about.
//!
//! Releases disagree on some inputs: an entry with an unknown compression
//! method is inflated by the resource reader of Android 5 to 8 and read as
//! stored from Android 9 on; ZIP64 archives open from Android 12 on. Where
//! releases disagree the readers never pick silently: they return every
//! fact, and the accessors that answer "what does Android do" take a
//! [`Platform`].

/// An Android release, by API level.
///
/// ```
/// use apkscope::Platform;
///
/// let p = Platform::api(29);
/// assert!(p < Platform::LATEST);
/// assert_eq!(p.level(), 29);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Platform {
    /// The API level (`Build.VERSION.SDK_INT`).
    level: u32,
}

impl Platform {
    /// The oldest release whose sources this crate was checked against:
    /// Android 5, API level 21 (`android-5.0.0_r1`).
    pub const OLDEST: Platform = Platform::api(21);

    /// The newest release whose sources this crate was checked against:
    /// Android 17, API level 37 (`android17-release`).
    pub const LATEST: Platform = Platform::api(37);

    /// Returns every release from [`Platform::OLDEST`] to
    /// [`Platform::LATEST`], oldest first: the releases a question "does any
    /// release accept this" ranges over.
    ///
    /// ```
    /// use apkscope::Platform;
    ///
    /// let mut all = Platform::studied();
    /// assert_eq!(all.next(), Some(Platform::OLDEST));
    /// assert_eq!(all.last(), Some(Platform::LATEST));
    /// ```
    pub fn studied() -> impl DoubleEndedIterator<Item = Platform> + ExactSizeIterator {
        (Self::OLDEST.level..Self::LATEST.level.saturating_add(1)).map(Platform::api)
    }

    /// Returns the release with API level `level`.
    pub const fn api(level: u32) -> Self {
        Platform { level }
    }

    /// Returns the API level.
    pub const fn level(self) -> u32 {
        self.level
    }

    /// Returns whether this release is `level` or newer.
    pub const fn at_least(self, level: u32) -> bool {
        self.level >= level
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_order() {
        assert!(Platform::api(21) < Platform::api(22));
        assert_eq!(Platform::LATEST.level(), 37);
        assert!(Platform::api(30).at_least(30));
        assert!(!Platform::api(29).at_least(30));
        assert_eq!(Platform::studied().len(), 17);
        assert!(Platform::studied().all(|p| Platform::OLDEST <= p && p <= Platform::LATEST));
    }
}
