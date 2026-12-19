//! Bounds on the work and memory of a parse, set by the caller.
//!
//! The readers bound nothing on their own: the right bound depends on the
//! caller. Every reader whose work or memory
//! can grow beyond the size of its input takes a [`Limits`], and reaching one
//! of its bounds is [`Error::LimitExceeded`](crate::error::Error::LimitExceeded)
//! naming the field, or for a walk a note that the walk stopped there.
//!
//! [`Limits`] has no `Default`, on purpose: a caller states its bounds.
//! [`Limits::NONE`] exists for tests and trusted input and is named for what it
//! is.

/// Generates the `with_` setter of each [`Limits`] field.
macro_rules! setters {
    ($( $(#[$doc:meta])* $setter:ident => $field:ident: $ty:ty; )*) => {
        impl Limits {
            $(
                $(#[$doc])*
                #[must_use]
                pub const fn $setter(mut self, value: $ty) -> Self {
                    self.$field = value;
                    self
                }
            )*
        }
    };
}

/// Bounds on the work and memory one parse may use, set by the caller.
///
/// Build one from [`Limits::NONE`] with the `with_` setters:
///
/// ```
/// use apkscope::Limits;
///
/// let limits = Limits::NONE
///     .with_zip_entries(100_000)
///     .with_inflate_bytes(512 << 20)
///     .with_xml_depth(128);
/// assert_eq!(limits.xml_depth, 128);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Central directory records indexed by one ZIP parse.
    pub zip_entries: u32,
    /// Output bytes of one decompressed entry or stream, or of one
    /// resource table converted from protobuf
    /// ([`ProtoTable::flatten`](crate::proto::ProtoTable::flatten)).
    pub inflate_bytes: u64,
    /// Output bytes per input byte of one decompressed entry or stream.
    pub inflate_ratio: u32,
    /// Element nesting of one binary XML document.
    pub xml_depth: u32,
    /// Events yielded by one walk over a binary XML document.
    pub xml_nodes: u32,
    /// Nesting of DEX encoded values and annotations.
    pub value_depth: u32,
    /// Length of one resource reference chain.
    pub reference_depth: u32,
    /// Notes kept by one [`Notes`](crate::note::Notes) collector.
    pub notes: u32,
    /// Nodes of one v3 proof-of-rotation lineage.
    pub lineage_nodes: u32,
    /// Bytes searched for the end of one string (DEX string data).
    pub string_bytes: u32,
    /// Items one resource table chunk holds that are checked for duplicates
    /// (staged aliases, overlayable names), as Android checks them.
    pub table_items: u32,
    /// Bytes of one decoded Kotlin metadata message (`d1`).
    pub metadata_bytes: u32,
    /// List elements one [`Dex::audit`](crate::dex::Dex::audit) reads for the
    /// checks it makes per reference rather than per item: each class's
    /// interfaces (class order), each prototype's parameters and each
    /// string's characters compared with the previous one's (id order).
    /// Past it those checks stop and a
    /// [`NoteKind::AuditIncomplete`](crate::note::NoteKind::AuditIncomplete)
    /// says where.
    pub audit_steps: u64,
    /// Packages and type chunks one resource table indexes for lookups;
    /// past it the table is not indexed and each lookup walks its chunks.
    pub table_chunks: u32,
}

impl Limits {
    /// No bound on anything: for tests and for trusted input.
    pub const NONE: Limits = Limits {
        zip_entries: u32::MAX,
        inflate_bytes: u64::MAX,
        inflate_ratio: u32::MAX,
        xml_depth: u32::MAX,
        xml_nodes: u32::MAX,
        value_depth: u32::MAX,
        reference_depth: u32::MAX,
        notes: u32::MAX,
        lineage_nodes: u32::MAX,
        string_bytes: u32::MAX,
        table_items: u32::MAX,
        metadata_bytes: u32::MAX,
        audit_steps: u64::MAX,
        table_chunks: u32::MAX,
    };
}

setters! {
    /// Returns these limits with [`zip_entries`](Limits::zip_entries) set to `value`.
    with_zip_entries => zip_entries: u32;
    /// Returns these limits with [`inflate_bytes`](Limits::inflate_bytes) set to `value`.
    with_inflate_bytes => inflate_bytes: u64;
    /// Returns these limits with [`inflate_ratio`](Limits::inflate_ratio) set to `value`.
    with_inflate_ratio => inflate_ratio: u32;
    /// Returns these limits with [`xml_depth`](Limits::xml_depth) set to `value`.
    with_xml_depth => xml_depth: u32;
    /// Returns these limits with [`xml_nodes`](Limits::xml_nodes) set to `value`.
    with_xml_nodes => xml_nodes: u32;
    /// Returns these limits with [`value_depth`](Limits::value_depth) set to `value`.
    with_value_depth => value_depth: u32;
    /// Returns these limits with [`reference_depth`](Limits::reference_depth) set to `value`.
    with_reference_depth => reference_depth: u32;
    /// Returns these limits with [`notes`](Limits::notes) set to `value`.
    with_notes => notes: u32;
    /// Returns these limits with [`lineage_nodes`](Limits::lineage_nodes) set to `value`.
    with_lineage_nodes => lineage_nodes: u32;
    /// Returns these limits with [`string_bytes`](Limits::string_bytes) set to `value`.
    with_string_bytes => string_bytes: u32;
    /// Returns these limits with [`table_items`](Limits::table_items) set to `value`.
    with_table_items => table_items: u32;
    /// Returns these limits with [`metadata_bytes`](Limits::metadata_bytes) set to `value`.
    with_metadata_bytes => metadata_bytes: u32;
    /// Returns these limits with [`audit_steps`](Limits::audit_steps) set to `value`.
    with_audit_steps => audit_steps: u64;
    /// Returns these limits with [`table_chunks`](Limits::table_chunks) set to `value`.
    with_table_chunks => table_chunks: u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_is_unbounded() {
        let l = Limits::NONE;
        assert_eq!(l.zip_entries, u32::MAX);
        assert_eq!(l.inflate_bytes, u64::MAX);
        assert_eq!(l.notes, u32::MAX);
        assert_eq!(l.lineage_nodes, u32::MAX);
    }

    #[test]
    fn each_setter_sets_its_field_only() {
        let l = Limits::NONE
            .with_zip_entries(1)
            .with_inflate_bytes(2)
            .with_inflate_ratio(3)
            .with_xml_depth(4)
            .with_xml_nodes(5)
            .with_value_depth(6)
            .with_reference_depth(7)
            .with_notes(8)
            .with_lineage_nodes(9)
            .with_string_bytes(10)
            .with_table_items(11)
            .with_metadata_bytes(12)
            .with_audit_steps(13);
        assert_eq!(
            (
                l.zip_entries,
                l.inflate_bytes,
                l.inflate_ratio,
                l.xml_depth,
                l.xml_nodes,
                l.value_depth,
                l.reference_depth,
                l.notes,
                l.lineage_nodes,
                l.string_bytes,
                l.table_items,
                l.metadata_bytes
            ),
            (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
        );
        assert_eq!(l.audit_steps, 13);
        assert_eq!(Limits::NONE.with_table_chunks(14).table_chunks, 14);
        assert_eq!(Limits::NONE.with_xml_depth(4).zip_entries, u32::MAX);
    }
}
