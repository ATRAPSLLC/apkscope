//! The error type of every reader in the crate.
//!
//! An [`Error`] means a structure could not be read at all: the bytes end too
//! early, a magic value is wrong, an offset points nowhere. A structure that
//! reads but disagrees with itself (a stored checksum that does not match, a
//! count larger than the table) is not an error; it is a
//! [`Note`](crate::note::Note).
//!
//! No variant carries a `String`, so errors are `Copy`-cheap to build inside
//! the per-item `Result`s of a walk. Each names the structure and field it
//! concerns in `what`, a constant such as `"dex code_item.insns"`.

use core::{error, fmt, result};

/// Result alias of the crate.
pub type Result<T> = result::Result<T, Error>;

/// Why a structure could not be read.
///
/// `#[non_exhaustive]`: a match on it needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A structure needs more bytes than the input holds at that offset.
    Truncated {
        /// The structure and field being read.
        what: &'static str,
        /// Offset at which the read started.
        offset: usize,
        /// Number of bytes the read needs from `offset`.
        needed: usize,
        /// Number of bytes the input holds from `offset` (zero past its end).
        available: usize,
    },
    /// A magic or signature value is not the one the structure requires.
    BadMagic {
        /// The structure whose magic is wrong.
        what: &'static str,
        /// Offset of the magic value.
        offset: usize,
    },
    /// An offset stored in the file points outside the range it must lie in.
    OutOfBounds {
        /// The structure and field holding the offset.
        what: &'static str,
        /// The offset (or offset plus size) as stored or computed.
        offset: u64,
        /// The end of the range it must lie in.
        limit: u64,
    },
    /// An index stored in the file is not below the size of its table.
    BadIndex {
        /// The structure and field holding the index.
        what: &'static str,
        /// The index as stored.
        index: u32,
        /// The number of items in the table it indexes.
        count: u32,
    },
    /// A value cannot be decoded (bad MUTF-8, a chunk size below its header).
    Malformed {
        /// The structure and field that cannot be decoded.
        what: &'static str,
        /// Offset of the value.
        offset: usize,
    },
    /// A valid value this crate does not read (a reversed endian tag, a DEX
    /// version above 041).
    Unsupported {
        /// The structure and field holding the value.
        what: &'static str,
        /// The value.
        value: u64,
    },
    /// A limit set by the caller was reached.
    LimitExceeded {
        /// The limit, by the name of its [`Limits`](crate::limits::Limits) field.
        what: &'static str,
        /// The value of the limit.
        limit: u64,
    },
    /// A compressed stream could not be decoded.
    Decompress {
        /// The stream (an entry, an assembly).
        what: &'static str,
        /// Offset of the compressed data.
        offset: usize,
    },
    /// The structure is absent (no end-of-central-directory record, no
    /// manifest entry).
    NotFound {
        /// The structure looked for.
        what: &'static str,
    },
    /// The output a text writer was given refused a write.
    Write,
}

impl Error {
    /// Returns the structure and field the error concerns.
    pub fn what(&self) -> &'static str {
        match *self {
            Error::Truncated { what, .. }
            | Error::BadMagic { what, .. }
            | Error::OutOfBounds { what, .. }
            | Error::BadIndex { what, .. }
            | Error::Malformed { what, .. }
            | Error::Unsupported { what, .. }
            | Error::LimitExceeded { what, .. }
            | Error::Decompress { what, .. }
            | Error::NotFound { what } => what,
            Error::Write => "output",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Error::Truncated {
                what,
                offset,
                needed,
                available,
            } => write!(
                f,
                "{what}: needs {needed} bytes at offset {offset:#x}, {available} available"
            ),
            Error::BadMagic { what, offset } => {
                write!(f, "{what}: bad magic at offset {offset:#x}")
            }
            Error::OutOfBounds {
                what,
                offset,
                limit,
            } => write!(
                f,
                "{what}: offset {offset:#x} is outside the limit {limit:#x}"
            ),
            Error::BadIndex { what, index, count } => {
                write!(f, "{what}: index {index} is not below the count {count}")
            }
            Error::Malformed { what, offset } => {
                write!(f, "{what}: malformed value at offset {offset:#x}")
            }
            Error::Unsupported { what, value } => {
                write!(f, "{what}: unsupported value {value:#x}")
            }
            Error::LimitExceeded { what, limit } => {
                write!(f, "{what}: the caller's limit of {limit} was reached")
            }
            Error::Decompress { what, offset } => {
                write!(
                    f,
                    "{what}: compressed data at offset {offset:#x} cannot be decoded"
                )
            }
            Error::NotFound { what } => write!(f, "{what}: not found"),
            Error::Write => f.write_str("output: the writer refused a write"),
        }
    }
}

impl error::Error for Error {}

impl From<fmt::Error> for Error {
    /// Returns [`Error::Write`].
    fn from(_: fmt::Error) -> Self {
        Error::Write
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_truncated() {
        let e = Error::Truncated {
            what: "dex header",
            offset: 0x10,
            needed: 112,
            available: 7,
        };
        assert_eq!(
            e.to_string(),
            "dex header: needs 112 bytes at offset 0x10, 7 available"
        );
    }

    #[test]
    fn display_bad_magic() {
        let e = Error::BadMagic {
            what: "zip eocd",
            offset: 0x2143,
        };
        assert_eq!(e.to_string(), "zip eocd: bad magic at offset 0x2143");
    }

    #[test]
    fn display_out_of_bounds() {
        let e = Error::OutOfBounds {
            what: "dex string_ids_off",
            offset: 0x1000,
            limit: 0x470,
        };
        assert_eq!(
            e.to_string(),
            "dex string_ids_off: offset 0x1000 is outside the limit 0x470"
        );
    }

    #[test]
    fn display_bad_index() {
        let e = Error::BadIndex {
            what: "dex type_id.descriptor_idx",
            index: 40,
            count: 21,
        };
        assert_eq!(
            e.to_string(),
            "dex type_id.descriptor_idx: index 40 is not below the count 21"
        );
    }

    #[test]
    fn display_malformed() {
        let e = Error::Malformed {
            what: "uleb128",
            offset: 3,
        };
        assert_eq!(e.to_string(), "uleb128: malformed value at offset 0x3");
    }

    #[test]
    fn display_unsupported() {
        let e = Error::Unsupported {
            what: "dex endian_tag",
            value: 0x7856_3412,
        };
        assert_eq!(
            e.to_string(),
            "dex endian_tag: unsupported value 0x78563412"
        );
    }

    #[test]
    fn display_limit_exceeded() {
        let e = Error::LimitExceeded {
            what: "inflate_bytes",
            limit: 4096,
        };
        assert_eq!(
            e.to_string(),
            "inflate_bytes: the caller's limit of 4096 was reached"
        );
    }

    #[test]
    fn display_decompress() {
        let e = Error::Decompress {
            what: "zip entry",
            offset: 0x40,
        };
        assert_eq!(
            e.to_string(),
            "zip entry: compressed data at offset 0x40 cannot be decoded"
        );
    }

    #[test]
    fn display_not_found() {
        let e = Error::NotFound { what: "zip eocd" };
        assert_eq!(e.to_string(), "zip eocd: not found");
    }

    #[test]
    fn what_names_every_variant() {
        let all = [
            Error::Truncated {
                what: "a",
                offset: 0,
                needed: 0,
                available: 0,
            },
            Error::BadMagic {
                what: "a",
                offset: 0,
            },
            Error::OutOfBounds {
                what: "a",
                offset: 0,
                limit: 0,
            },
            Error::BadIndex {
                what: "a",
                index: 0,
                count: 0,
            },
            Error::Malformed {
                what: "a",
                offset: 0,
            },
            Error::Unsupported {
                what: "a",
                value: 0,
            },
            Error::LimitExceeded {
                what: "a",
                limit: 0,
            },
            Error::Decompress {
                what: "a",
                offset: 0,
            },
            Error::NotFound { what: "a" },
        ];
        for e in all {
            assert_eq!(e.what(), "a");
        }
    }

    #[test]
    fn display_write() {
        assert_eq!(
            Error::Write.to_string(),
            "output: the writer refused a write"
        );
        assert_eq!(Error::Write.what(), "output");
    }
}
