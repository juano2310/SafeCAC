//! Test PKI for the SafeCAC demo.
//!
//! Three things live here: issuing certificates shaped like the ones on a
//! CAC, for both the classical and the post-quantum stack ([`issue`]),
//! deciding whether a presented chain is one we
//! accept ([`validate`]), and reading the holder's identity out of the leaf
//! ([`identity`]). The names in the issued certificates say "SafeCAC Demo":
//! they copy the layout of DoD certificates, not their identity.
#![forbid(unsafe_code)]

pub mod certify;
pub mod enrollment;
pub mod identity;
pub mod issue;
pub mod oids;
pub mod request;
pub mod scorecard;
pub mod store;
pub mod validate;

pub use identity::{extract_identity, CacIdentity};
pub use validate::{validate_chain, validate_classical_chain, ValidationError};
pub use x509_cert::Certificate;
