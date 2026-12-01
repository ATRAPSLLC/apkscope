//! The sealed construction of fixed views.
//!
//! [`ViewAt`] builds a view over a range the caller has already checked. It
//! is public within a private module: every module of the crate can
//! implement and call it, and no other crate can name it, so
//! [`FixedView`](crate::table::FixedView), which requires it, cannot be
//! implemented outside the crate.

/// Builds a view over a range the caller has checked.
pub trait ViewAt<'a>: Sized {
    /// Returns the view of the bytes at `offset` of `data`.
    ///
    /// The caller guarantees that the view's whole size lies within `data`
    /// from `offset`.
    fn view_at(data: &'a [u8], offset: usize) -> Self;

    /// Returns the view over `bytes`, which are the structure's bytes, read
    /// at `offset` of the data they come from.
    ///
    /// The caller guarantees that `bytes` holds the view's whole size.
    fn from_parts(bytes: &'a [u8], offset: usize) -> Self;
}
