//! Base64 decoding as `java.util.Base64.getDecoder()` decodes: the basic
//! alphabet, padding optional, nothing after padding, no line breaks.

/// Returns the value of Base64 digit `c`.
fn digit(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
        b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).saturating_add(26)),
        b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes `text` into `out`; returns the decoded length, or `None` where
/// the decoder throws or the result does not fit in `out`.
pub fn decode(text: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut bits = 0_u32;
    let mut count = 0_u32;
    let mut len = 0_usize;
    let mut i = 0_usize;
    let mut push = |b: u32, len: &mut usize| -> Option<()> {
        *out.get_mut(*len)? = (b & 0xff) as u8;
        *len = len.checked_add(1)?;
        Some(())
    };
    while let Some(&c) = text.get(i) {
        i = i.saturating_add(1);
        if c == b'=' {
            // Padding: one '=' after three digits, two after two; then the
            // end.
            match count {
                2 => {
                    if text.get(i) != Some(&b'=') {
                        return None;
                    }
                    i = i.saturating_add(1);
                }
                3 => {}
                _ => return None,
            }
            if i != text.len() {
                return None;
            }
            break;
        }
        let d = digit(c)?;
        bits = (bits << 6) | d;
        count = count.saturating_add(1);
        if count == 4 {
            push(bits >> 16, &mut len)?;
            push(bits >> 8, &mut len)?;
            push(bits, &mut len)?;
            bits = 0;
            count = 0;
        }
    }
    match count {
        0 => {}
        1 => return None,
        2 => push(bits >> 4, &mut len)?,
        _ => {
            push(bits >> 10, &mut len)?;
            push(bits >> 2, &mut len)?;
        }
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Option<Vec<u8>> {
        let mut out = [0_u8; 64];
        decode(s.as_bytes(), &mut out).map(|n| out[..n].to_vec())
    }

    #[test]
    fn decodes_as_java() {
        assert_eq!(d("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(d("aGVsbG8"), Some(b"hello".to_vec()));
        assert_eq!(d("aGVsbA=="), Some(b"hell".to_vec()));
        assert_eq!(d("aGVsbA"), Some(b"hell".to_vec()));
        assert_eq!(d(""), Some(vec![]));
        assert_eq!(d("aGVsbA="), None);
        // One '=' after two digits, then more: refused, not read as "hell".
        assert_eq!(d("aGVsbA=x"), None);
        assert_eq!(d("a==="), None);
        assert_eq!(d("aGVsbG8=x"), None);
        assert_eq!(d("aGVs bG8="), None);
        assert_eq!(d("a"), None);
        assert_eq!(d("a-b_"), None);
        let mut small = [0_u8; 2];
        assert_eq!(decode(b"aGVsbG8=", &mut small), None);
    }
}
