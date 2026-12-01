//! Writing bytes as text with invalid UTF-8 replaced.

use core::fmt::{self, Write};

/// Writes `bytes` as text, each invalid UTF-8 sequence as U+FFFD, as
/// `String::from_utf8_lossy` does, without allocating.
///
/// # Errors
///
/// The errors of `out`.
pub fn write(out: &mut impl Write, bytes: &[u8]) -> fmt::Result {
    for chunk in bytes.utf8_chunks() {
        out.write_str(chunk.valid())?;
        if !chunk.invalid().is_empty() {
            out.write_str("\u{fffd}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn replaces_invalid_sequences() {
        let mut s = String::new();
        super::write(&mut s, b"a\xffb\xe2\x82").unwrap();
        assert_eq!(s, "a\u{fffd}b\u{fffd}");
    }
}
