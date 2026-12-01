//! A `Debug` wrapper for byte ranges held by views.

use core::{fmt, ops::Deref};

/// Byte count up to which [`Blob`]'s `Debug` output shows every byte.
const BLOB_DEBUG_FULL: usize = 32;

/// Number of leading bytes [`Blob`]'s `Debug` output shows for a longer blob.
const BLOB_DEBUG_PREVIEW: usize = 16;

/// Wraps a byte buffer so a derived `Debug` prints a summary, not every byte.
///
/// Without it, deriving `Debug` on a view that holds a whole DEX file prints
/// megabytes of decimal numbers. The wrapper prints the length and a short hex
/// preview instead, so small structures stay fully visible and large buffers
/// stay readable.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Blob<B>(pub B);

impl<B: AsRef<[u8]>> Deref for Blob<B> {
    type Target = [u8];

    /// Returns the wrapped bytes.
    #[inline]
    fn deref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for Blob<B> {
    /// Prints the length and up to [`BLOB_DEBUG_FULL`] bytes in hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0.as_ref();
        write!(f, "Blob({} bytes", bytes.len())?;
        let shown = if bytes.len() <= BLOB_DEBUG_FULL {
            bytes
        } else {
            bytes.get(..BLOB_DEBUG_PREVIEW).unwrap_or(bytes)
        };
        for (i, byte) in shown.iter().enumerate() {
            let sep = if i == 0 { ": " } else { " " };
            write!(f, "{sep}{byte:02x}")?;
        }
        if shown.len() < bytes.len() {
            f.write_str(" ..")?;
        }
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_blob_shows_every_byte() {
        let b = Blob(&[0xde_u8, 0xad][..]);
        assert_eq!(format!("{b:?}"), "Blob(2 bytes: de ad)");
        assert_eq!(&*b, &[0xde, 0xad]);
    }

    #[test]
    fn empty_blob() {
        let b = Blob(&[][..]);
        assert_eq!(format!("{b:?}"), "Blob(0 bytes)");
    }

    #[test]
    fn long_blob_shows_a_preview() {
        let data = [7_u8; 33];
        let b = Blob(&data[..]);
        let s = format!("{b:?}");
        assert!(s.starts_with("Blob(33 bytes: 07 07"));
        assert!(s.ends_with(" ..)"));
        assert_eq!(s.matches("07").count(), BLOB_DEBUG_PREVIEW);
    }
}
