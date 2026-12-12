//! A PKCS #11 3.2 module for PIV cards.
//!
//! The classical slots (9A, 9C, 9D, 9E) work with any maker's PIV card; the
//! post-quantum slots (BA, BC, BD, BE) are SafeCAC's dual-stack profile with
//! ML-DSA-87 and ML-KEM-1024. Each reader is a PKCS #11 slot; the card's
//! certificates become certificate, public key and private key objects; the
//! card signs, decrypts, agrees keys and decapsulates, and the host pads,
//! hashes, verifies and encapsulates.
//!
//! Layout: [`ffi`] is the C API and the only unsafe code; `module` holds the
//! state and every operation; `readers` is the seam to PC/SC and to test
//! cards. See docs/pkcs11.md.
#![deny(unsafe_code)]

mod attr;
mod card;
mod cert;
mod crypto;
mod error;
#[allow(unsafe_code)]
pub mod ffi;
mod keys;
mod mechanism;
mod module;
mod object;
pub mod readers;
