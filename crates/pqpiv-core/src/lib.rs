//! Post-quantum PIV card application.
//!
//! `no_std` + `alloc`. The crate knows the card protocol (ISO 7816-4 APDUs,
//! the PIV command set from SP 800-73) and nothing about how the cryptography
//! or the non-volatile memory is provided: both sit behind the [`Crypto`] and
//! [`Storage`] traits, so the same code runs in the simulator, on an open
//! development board and on a secure element.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod apdu;
pub mod app;
pub mod consts;
pub mod tlv;
pub mod traits;

pub use app::PivApp;
pub use consts::{Algorithm, Role, Slot};
pub use traits::{Crypto, CryptoError, KeyPair, PublicKey, Storage, StorageError};
