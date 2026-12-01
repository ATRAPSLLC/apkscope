//! A minimal JSON reader (RFC 8259): the members of an object and the items
//! of an array, as spans of the input. Nested values are skipped by counting
//! brackets, so nothing recurses; strings are compared and written with
//! their escapes resolved, without copying.

use core::{
    fmt::{self, Write as _},
    iter::FusedIterator,
};

use crate::error::{Error, Result};

/// A JSON value: its kind and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonValue<'a> {
    /// The value's bytes (a string's include its quotes).
    pub bytes: &'a [u8],
    /// Offset of the value.
    pub offset: usize,
}

/// Returns the offset after the white space at `at`.
fn skip_ws(data: &[u8], mut at: usize) -> usize {
    while matches!(data.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        at = at.saturating_add(1);
    }
    at
}

/// Returns the offset after the string starting (at its quote) at `at`.
fn string_end(data: &[u8], at: usize) -> Result<usize> {
    let mut i = at.saturating_add(1);
    loop {
        match data.get(i) {
            None => {
                return Err(Error::Truncated {
                    what: "json string",
                    offset: at,
                    needed: i.saturating_sub(at).saturating_add(1),
                    available: data.len().saturating_sub(at),
                });
            }
            Some(b'"') => return Ok(i.saturating_add(1)),
            Some(b'\\') => i = i.saturating_add(2),
            Some(c) if *c < 0x20 => {
                return Err(Error::Malformed {
                    what: "json control character in a string",
                    offset: i,
                });
            }
            Some(_) => i = i.saturating_add(1),
        }
    }
}

/// Returns the offset after the value starting at `at` (white space
/// skipped), counting brackets for nested values.
fn value_end(data: &[u8], at: usize, max_depth: u32) -> Result<usize> {
    let mut i = at;
    let mut depth = 0_u32;
    loop {
        let Some(&c) = data.get(i) else {
            return Err(Error::Truncated {
                what: "json value",
                offset: at,
                needed: i.saturating_sub(at).saturating_add(1),
                available: data.len().saturating_sub(at),
            });
        };
        match c {
            b'"' => i = string_end(data, i)?,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(Error::LimitExceeded {
                        what: "value_depth",
                        limit: u64::from(max_depth),
                    });
                }
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(Error::Malformed {
                        what: "json closing bracket",
                        offset: i,
                    });
                }
                depth = depth.saturating_sub(1);
                i = i.saturating_add(1);
            }
            b',' | b':' | b' ' | b'\t' | b'\n' | b'\r' if depth > 0 => i = i.saturating_add(1),
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' | b'+' | b'.' | b'e' | b'E' | b'a'..=b'z' => {
                // A number or a literal runs to the next delimiter.
                while data.get(i).is_some_and(|c| {
                    !matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r' | b':')
                }) {
                    i = i.saturating_add(1);
                }
            }
            _ => {
                return Err(Error::Malformed {
                    what: "json value",
                    offset: i,
                });
            }
        }
        if depth == 0 {
            return Ok(i);
        }
    }
}

impl<'a> JsonValue<'a> {
    /// Returns the value at the start of `data` (after white space).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] or [`Error::Truncated`] for a value that does not
    /// read; [`Error::LimitExceeded`] past `max_depth` nested brackets.
    pub fn parse(data: &'a [u8], max_depth: u32) -> Result<Self> {
        let at = skip_ws(data, 0);
        let end = value_end(data, at, max_depth)?;
        Ok(JsonValue {
            bytes: data.get(at..end).unwrap_or(&[]),
            offset: at,
        })
    }

    /// Returns whether the value is an object.
    pub fn is_object(&self) -> bool {
        self.bytes.first() == Some(&b'{')
    }

    /// Returns the members of an object (none for another value).
    pub fn members(&self, max_depth: u32) -> Members<'a> {
        Members {
            data: self.bytes,
            base: self.offset,
            at: if self.is_object() {
                1
            } else {
                self.bytes.len()
            },
            max_depth,
            done: !self.is_object(),
        }
    }

    /// Returns the value of member `key` of an object (the first).
    ///
    /// # Errors
    ///
    /// The error of a member before it that does not read.
    pub fn get(&self, key: &str, max_depth: u32) -> Result<Option<JsonValue<'a>>> {
        for m in self.members(max_depth) {
            let (k, v) = m?;
            if k.eq_str(key) {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    /// Returns the items of an array (none for another value).
    pub fn items(&self, max_depth: u32) -> Items<'a> {
        let array = self.bytes.first() == Some(&b'[');
        Items {
            data: self.bytes,
            base: self.offset,
            at: if array { 1 } else { self.bytes.len() },
            max_depth,
            done: !array,
        }
    }

    /// Returns the value as a string, if it is one.
    pub fn as_str(&self) -> Option<JsonStr<'a>> {
        (self.bytes.first() == Some(&b'"') && self.bytes.len() >= 2).then(|| JsonStr {
            raw: self
                .bytes
                .get(1..self.bytes.len().saturating_sub(1))
                .unwrap_or(&[]),
        })
    }

    /// Returns the value's text: a string's content, or a number's or
    /// literal's bytes.
    pub fn text(&self) -> JsonStr<'a> {
        self.as_str().unwrap_or(JsonStr { raw: self.bytes })
    }
}

/// Reads the next value of a list from `at` of `data` (relative to `base`):
/// returns it and the offset after its separator.
fn next_value<'a>(
    data: &'a [u8],
    base: usize,
    at: usize,
    max_depth: u32,
) -> Result<(JsonValue<'a>, usize)> {
    let start = skip_ws(data, at);
    let end = value_end(data, start, max_depth)?;
    let after = skip_ws(data, end);
    let next = match data.get(after) {
        Some(b',') => after.saturating_add(1),
        Some(b'}' | b']') => after,
        _ => {
            return Err(Error::Malformed {
                what: "json separator",
                offset: base.saturating_add(after),
            });
        }
    };
    Ok((
        JsonValue {
            bytes: data.get(start..end).unwrap_or(&[]),
            offset: base.saturating_add(start),
        },
        next,
    ))
}

/// The members of an object. Stream: an error ends it.
#[derive(Debug, Clone)]
pub struct Members<'a> {
    /// The object's bytes.
    data: &'a [u8],
    /// Offset of the object.
    base: usize,
    /// Offset of the next member.
    at: usize,
    /// The most nested brackets.
    max_depth: u32,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Iterator for Members<'a> {
    type Item = Result<(JsonStr<'a>, JsonValue<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let at = skip_ws(self.data, self.at);
        if matches!(self.data.get(at), Some(b'}') | None) {
            self.done = true;
            return None;
        }
        let member = (|| {
            if self.data.get(at) != Some(&b'"') {
                return Err(Error::Malformed {
                    what: "json member name",
                    offset: self.base.saturating_add(at),
                });
            }
            let key_end = string_end(self.data, at)?;
            let colon = skip_ws(self.data, key_end);
            if self.data.get(colon) != Some(&b':') {
                return Err(Error::Malformed {
                    what: "json member colon",
                    offset: self.base.saturating_add(colon),
                });
            }
            let (value, next) = next_value(
                self.data,
                self.base,
                colon.saturating_add(1),
                self.max_depth,
            )?;
            let key = JsonStr {
                raw: self
                    .data
                    .get(at.saturating_add(1)..key_end.saturating_sub(1))
                    .unwrap_or(&[]),
            };
            Ok((key, value, next))
        })();
        match member {
            Ok((k, v, next)) => {
                self.at = next;
                Some(Ok((k, v)))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Members<'_> {}

/// The items of an array. Stream: an error ends it.
#[derive(Debug, Clone)]
pub struct Items<'a> {
    /// The array's bytes.
    data: &'a [u8],
    /// Offset of the array.
    base: usize,
    /// Offset of the next item.
    at: usize,
    /// The most nested brackets.
    max_depth: u32,
    /// Whether the walk has ended.
    done: bool,
}

impl<'a> Iterator for Items<'a> {
    type Item = Result<JsonValue<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let at = skip_ws(self.data, self.at);
        if matches!(self.data.get(at), Some(b']') | None) {
            self.done = true;
            return None;
        }
        match next_value(self.data, self.base, at, self.max_depth) {
            Ok((v, next)) => {
                self.at = next;
                Some(Ok(v))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Items<'_> {}

/// A string's content, escapes unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonStr<'a> {
    /// The bytes between the quotes.
    raw: &'a [u8],
}

impl JsonStr<'_> {
    /// Returns the characters, escapes resolved (an invalid escape or
    /// lone surrogate as U+FFFD).
    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        let mut i = 0_usize;
        let raw = self.raw;
        let hex4 = move |at: usize| -> Option<u32> {
            let s = core::str::from_utf8(raw.get(at..at.checked_add(4)?)?).ok()?;
            u32::from_str_radix(s, 16).ok()
        };
        core::iter::from_fn(move || {
            let &b = raw.get(i)?;
            if b != b'\\' {
                // One UTF-8 character.
                let len = match b {
                    0x00..=0x7f => 1,
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    _ => 4,
                };
                let c = raw
                    .get(i..i.saturating_add(len))
                    .and_then(|s| core::str::from_utf8(s).ok())
                    .and_then(|s| s.chars().next());
                i = i.saturating_add(if c.is_some() { len } else { 1 });
                return Some(c.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            let e = raw.get(i.saturating_add(1)).copied().unwrap_or(0);
            i = i.saturating_add(2);
            Some(match e {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let hi = hex4(i);
                    i = i.saturating_add(4);
                    match hi {
                        Some(h @ 0xd800..=0xdbff) => {
                            let lo = (raw.get(i) == Some(&b'\\')
                                && raw.get(i.saturating_add(1)) == Some(&b'u'))
                            .then(|| hex4(i.saturating_add(2)))
                            .flatten()
                            .filter(|l| (0xdc00..=0xdfff).contains(l));
                            match lo {
                                Some(l) => {
                                    i = i.saturating_add(6);
                                    let cp = 0x1_0000_u32
                                        .saturating_add((h.saturating_sub(0xd800)) << 10)
                                        .saturating_add(l.saturating_sub(0xdc00));
                                    char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER)
                                }
                                None => char::REPLACEMENT_CHARACTER,
                            }
                        }
                        Some(cp) => char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER),
                        None => char::REPLACEMENT_CHARACTER,
                    }
                }
                _ => char::REPLACEMENT_CHARACTER,
            })
        })
    }

    /// Returns whether the content equals `s`.
    pub fn eq_str(&self, s: &str) -> bool {
        self.chars().eq(s.chars())
    }
}

impl fmt::Display for JsonStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.chars() {
            f.write_char(c)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_arrays_and_strings() {
        let d = br#" {"a": "x\"y\u00e9\ud83d\ude00", "n": 12, "arr": [ {"file": "b.apk", "id": "base"}, {"file":"c.apk"} ], "t": true} "#;
        let v = JsonValue::parse(d, 8).unwrap();
        assert!(v.is_object());
        let a = v.get("a", 8).unwrap().unwrap().as_str().unwrap();
        assert_eq!(a.to_string(), "x\"y\u{e9}\u{1f600}");
        assert!(a.eq_str("x\"y\u{e9}\u{1f600}"));
        assert_eq!(v.get("n", 8).unwrap().unwrap().text().to_string(), "12");
        let items: Vec<_> = v
            .get("arr", 8)
            .unwrap()
            .unwrap()
            .items(8)
            .map(|i| i.unwrap())
            .collect();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].get("id", 8).unwrap().unwrap().text().to_string(),
            "base"
        );
        assert_eq!(items[1].get("id", 8).unwrap(), None);
        assert_eq!(v.members(8).count(), 4);
        assert_eq!(v.get("t", 8).unwrap().unwrap().bytes, b"true");
        assert_eq!(
            &d[items[1].offset..][..items[1].bytes.len()],
            items[1].bytes
        );
    }

    #[test]
    fn hostile_json() {
        assert!(JsonValue::parse(b"{\"a\": [1, 2", 8).is_err());
        assert!(JsonValue::parse(b"[[[[[[[[[1]]]]]]]]]", 8).is_err());
        assert!(
            JsonValue::parse(b"{\"a\" 1}", 8)
                .unwrap()
                .members(8)
                .next()
                .unwrap()
                .is_err()
        );
        assert!(
            JsonValue::parse(b"{\"a\": 1 \"b\": 2}", 8)
                .unwrap()
                .members(8)
                .next()
                .unwrap()
                .is_err()
        );
        assert!(JsonValue::parse(b"\"a\x01\"", 8).is_err());
        assert!(JsonValue::parse(b"}", 8).is_err());
        // A lone surrogate and a bad escape read as U+FFFD.
        let v = JsonValue::parse(br#""\ud800x\q""#, 8).unwrap();
        assert_eq!(v.as_str().unwrap().to_string(), "\u{fffd}x\u{fffd}");
    }
}
