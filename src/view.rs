//! The fixed-view macro shared by every format.
//!
//! `fixed_view!` declares a view of a structure of constant size in the
//! crate's view shape: it holds exactly the structure's bytes and their
//! offset, validates the length once in `parse`, and reads its fields at
//! constant offsets with infallible accessors (see the contract in
//! `reader.rs`). It also makes the view readable from a
//! [`Table`](crate::table::Table). The module is declared first in the crate
//! root with `#[macro_use]`, so the macro is in scope in every later module.

/// Declares a fixed view: the struct, `SIZE`, `parse`, `offset`, `bytes`,
/// the private field readers, and the [`FixedView`](crate::table::FixedView)
/// implementation.
///
/// The doc comment passed in carries the field table and the source of the
/// layout; the generated items document themselves.
macro_rules! fixed_view {
    ($(#[$doc:meta])* $vis:vis struct $name:ident, $size:expr, $what:literal;) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis struct $name<'a> {
            /// Exactly [`Self::SIZE`] bytes: the structure.
            bytes: $crate::blob::Blob<&'a [u8]>,
            /// Offset of the structure in the data it was read from.
            offset: usize,
        }

        impl<'a> $name<'a> {
            /// The size of the structure in bytes.
            pub const SIZE: usize = $size;

            /// Returns the view of the structure at `offset` of `data`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`](crate::error::Error::Truncated) if the
            /// structure does not lie entirely in `data`.
            pub fn parse(data: &'a [u8], offset: usize) -> $crate::error::Result<Self> {
                let bytes = $crate::reader::bytes_at(data, offset, $size, $what)?;
                Ok($name {
                    bytes: $crate::blob::Blob(bytes),
                    offset,
                })
            }

            /// Returns the offset of the structure in the data it was read from.
            pub fn offset(&self) -> usize {
                self.offset
            }

            /// Returns the bytes of the structure.
            pub fn bytes(&self) -> &'a [u8] {
                self.bytes.0
            }

            /// Reads the byte at `at` within the structure.
            #[allow(dead_code, reason = "not every view has a field of every width")]
            fn field_u8(&self, at: usize) -> u8 {
                $crate::reader::u8_at(self.bytes.0, at).unwrap_or(0)
            }

            /// Reads the little-endian `u16` at `at` within the structure.
            #[allow(dead_code, reason = "not every view has a field of every width")]
            fn field_u16(&self, at: usize) -> u16 {
                $crate::reader::u16_at(self.bytes.0, at).unwrap_or(0)
            }

            /// Reads the little-endian `u32` at `at` within the structure.
            #[allow(dead_code, reason = "not every view has a field of every width")]
            fn field_u32(&self, at: usize) -> u32 {
                $crate::reader::u32_at(self.bytes.0, at).unwrap_or(0)
            }

            /// Reads the little-endian `u64` at `at` within the structure.
            #[allow(dead_code, reason = "not every view has a field of every width")]
            fn field_u64(&self, at: usize) -> u64 {
                $crate::reader::u64_at(self.bytes.0, at).unwrap_or(0)
            }

            /// Returns the fixed view `V` embedded at `at` within the
            /// structure, with its offset in the data the structure was read
            /// from.
            #[allow(dead_code, reason = "not every view embeds another")]
            fn field_view<V: $crate::table::FixedView<'a>>(&self, at: usize) -> V {
                let bytes = at
                    .checked_add(V::SIZE)
                    .and_then(|end| self.bytes.0.get(at..end))
                    .unwrap_or(&[]);
                <V as $crate::sealed::ViewAt<'a>>::from_parts(bytes, self.offset.saturating_add(at))
            }
        }

        impl<'a> $crate::sealed::ViewAt<'a> for $name<'a> {
            fn view_at(data: &'a [u8], offset: usize) -> Self {
                let bytes = offset
                    .checked_add($size)
                    .and_then(|end| data.get(offset..end))
                    .unwrap_or(&[]);
                $name {
                    bytes: $crate::blob::Blob(bytes),
                    offset,
                }
            }

            fn from_parts(bytes: &'a [u8], offset: usize) -> Self {
                $name {
                    bytes: $crate::blob::Blob(bytes),
                    offset,
                }
            }
        }

        impl<'a> $crate::table::FixedView<'a> for $name<'a> {
            const SIZE: usize = $size;
        }
    };
}
