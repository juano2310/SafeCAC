//! Attribute values as PKCS #11 lays them out in memory, and templates.

use cryptoki_sys::*;

use crate::error::{fail, Result};

/// One attribute of a template, copied out of the caller's memory.
pub type Attr = (CK_ATTRIBUTE_TYPE, Vec<u8>);

pub fn ulong(value: CK_ULONG) -> Vec<u8> {
    value.to_ne_bytes().to_vec()
}

pub fn ulongs(values: &[CK_ULONG]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

pub fn flag(value: bool) -> Vec<u8> {
    vec![if value { CK_TRUE } else { CK_FALSE }]
}

/// A template from the caller.
#[derive(Clone, Debug, Default)]
pub struct Template(pub Vec<Attr>);

impl Template {
    pub fn get(&self, kind: CK_ATTRIBUTE_TYPE) -> Option<&[u8]> {
        self.0.iter().rev().find(|(t, _)| *t == kind).map(|(_, v)| v.as_slice())
    }

    pub fn ulong(&self, kind: CK_ATTRIBUTE_TYPE) -> Result<Option<CK_ULONG>> {
        match self.get(kind) {
            None => Ok(None),
            Some(bytes) => match <[u8; std::mem::size_of::<CK_ULONG>()]>::try_from(bytes) {
                Ok(raw) => Ok(Some(CK_ULONG::from_ne_bytes(raw))),
                Err(_) => fail(CKR_ATTRIBUTE_VALUE_INVALID),
            },
        }
    }

    pub fn flag(&self, kind: CK_ATTRIBUTE_TYPE) -> Result<Option<bool>> {
        match self.get(kind) {
            None => Ok(None),
            Some([value]) => Ok(Some(*value != CK_FALSE)),
            Some(_) => fail(CKR_ATTRIBUTE_VALUE_INVALID),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Attr> {
        self.0.iter()
    }
}
