//! Call sites and method handles (versions 038 and later).
//!
//! Sources: `art/libdexfile/dex/dex_file_structs.h` (`CallSiteIdItem`,
//! `MethodHandleItem`), `dex_file.h` (`MethodHandleType`),
//! `dex_file_verifier.cc` (`CheckInterCallSiteIdItem`: a call site's array
//! starts with the bootstrap method handle, the method name string and the
//! method type).

use crate::{error::Result, limits::Limits};

use super::{
    ids::{FieldIdx, MethodIdx},
    value::EncodedArray,
};

/// The kind of a method handle (`MethodHandleType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MethodHandleKind {
    /// A setter of a static field (0x00).
    StaticPut,
    /// A getter of a static field (0x01).
    StaticGet,
    /// A setter of an instance field (0x02).
    InstancePut,
    /// A getter of an instance field (0x03).
    InstanceGet,
    /// An invoker of a static method (0x04).
    InvokeStatic,
    /// An invoker of an instance method (0x05).
    InvokeInstance,
    /// An invoker of a constructor (0x06).
    InvokeConstructor,
    /// An invoker of a direct method (0x07).
    InvokeDirect,
    /// An invoker of an interface method (0x08).
    InvokeInterface,
    /// A kind ART does not define.
    Unknown(u16),
}

impl MethodHandleKind {
    /// Returns the kind of a stored value.
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            0 => MethodHandleKind::StaticPut,
            1 => MethodHandleKind::StaticGet,
            2 => MethodHandleKind::InstancePut,
            3 => MethodHandleKind::InstanceGet,
            4 => MethodHandleKind::InvokeStatic,
            5 => MethodHandleKind::InvokeInstance,
            6 => MethodHandleKind::InvokeConstructor,
            7 => MethodHandleKind::InvokeDirect,
            8 => MethodHandleKind::InvokeInterface,
            other => MethodHandleKind::Unknown(other),
        }
    }

    /// Returns whether the handle's target is a field (the four accessors).
    pub fn targets_field(self) -> bool {
        matches!(
            self,
            MethodHandleKind::StaticPut
                | MethodHandleKind::StaticGet
                | MethodHandleKind::InstancePut
                | MethodHandleKind::InstanceGet
        )
    }
}

/// The target of a method handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandleTarget {
    /// A field, for the accessor kinds.
    Field(FieldIdx),
    /// A method, for the invoker kinds (and unknown kinds).
    Method(MethodIdx),
}

fixed_view! {
    /// A `method_handle_item`. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 2 | `method_handle_type` |
    /// | 2 | 2 | reserved |
    /// | 4 | 2 | `field_or_method_id` |
    /// | 6 | 2 | reserved |
    ///
    /// Source: `dex_file_structs.h`, `MethodHandleItem`.
    pub struct MethodHandleItem, 8, "dex method_handle_item";
}

impl MethodHandleItem<'_> {
    /// Returns the handle's kind.
    pub fn kind(&self) -> MethodHandleKind {
        MethodHandleKind::from_raw(self.field_u16(0))
    }

    /// Returns the first reserved field, zero in a conforming file.
    pub fn reserved1(&self) -> u16 {
        self.field_u16(2)
    }

    /// Returns the stored field or method index.
    pub fn raw_target(&self) -> u16 {
        self.field_u16(4)
    }

    /// Returns the second reserved field, zero in a conforming file.
    pub fn reserved2(&self) -> u16 {
        self.field_u16(6)
    }

    /// Returns the target, a field or a method by the kind.
    pub fn target(&self) -> HandleTarget {
        if self.kind().targets_field() {
            HandleTarget::Field(FieldIdx::from(self.raw_target()))
        } else {
            HandleTarget::Method(MethodIdx::from(self.raw_target()))
        }
    }
}

fixed_view! {
    /// A `call_site_id_item`: where a call site's encoded array starts. Fixed view.
    ///
    /// | Offset | Size | Field |
    /// |---|---|---|
    /// | 0 | 4 | `call_site_off` |
    ///
    /// Source: `dex_file_structs.h`, `CallSiteIdItem`.
    pub struct CallSiteId, 4, "dex call_site_id_item";
}

impl<'a> CallSiteId<'a> {
    /// Returns the offset of the call site's `encoded_array_item`.
    pub fn call_site_off(&self) -> u32 {
        self.field_u32(0)
    }

    /// Returns the call site's array in `data`: the bootstrap method handle,
    /// the method name, the method type, then the extra arguments.
    ///
    /// # Errors
    ///
    /// The errors of [`EncodedArray::parse`].
    pub fn array(&self, data: &'a [u8], limits: &Limits) -> Result<EncodedArray<'a>> {
        EncodedArray::parse(
            data,
            usize::try_from(self.call_site_off()).unwrap_or(usize::MAX),
            limits,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::value::EncodedValue;

    #[test]
    fn method_handle_kinds_and_targets() {
        for raw in 0..=8 {
            let k = MethodHandleKind::from_raw(raw);
            assert_eq!(k.targets_field(), raw <= 3);
        }
        assert_eq!(MethodHandleKind::from_raw(9), MethodHandleKind::Unknown(9));
        let h = MethodHandleItem::parse(&[3, 0, 1, 0, 7, 0, 2, 0], 0).unwrap();
        assert_eq!(h.kind(), MethodHandleKind::InstanceGet);
        assert_eq!(h.target(), HandleTarget::Field(FieldIdx(7)));
        assert_eq!((h.reserved1(), h.reserved2(), h.raw_target()), (1, 2, 7));
        let h = MethodHandleItem::parse(&[6, 0, 0, 0, 9, 0, 0, 0], 0).unwrap();
        assert_eq!(h.target(), HandleTarget::Method(MethodIdx(9)));
        assert!(MethodHandleItem::parse(&[0; 7], 0).is_err());
    }

    #[test]
    fn call_site_reads_its_array() {
        let d = [4, 0, 0, 0, 3, 0x16, 0, 0x17, 1, 0x15, 2];
        let c = CallSiteId::parse(&d, 0).unwrap();
        assert_eq!(c.call_site_off(), 4);
        let a = c.array(&d, &Limits::NONE).unwrap();
        let v: Vec<_> = a.iter().map(|v| v.unwrap()).collect();
        assert!(matches!(v[0], EncodedValue::MethodHandle(_)));
        assert!(matches!(v[1], EncodedValue::String(_)));
        assert!(matches!(v[2], EncodedValue::MethodType(_)));
    }
}
