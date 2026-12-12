//! SafeCAC's key storage provider for Windows.
//!
//! Windows applications reach keys through CNG. A key storage provider
//! (KSP) is a DLL that CNG loads and calls through a table of functions.
//! This one finds PIV cards in the readers, offers the keys whose slots
//! hold a certificate, and does the private-key operations on the card:
//! RSA, ECDSA and ECDH in the classical slots 9A, 9C, 9D and 9E of any
//! maker's card, and ML-DSA-87 in SafeCAC's post-quantum slots BA and BC.
//!
//! Most of the crate is portable and tested on Linux against cards in the
//! same process: key discovery, the mapping to CNG algorithm names and
//! properties, key blobs, RSA padding, the ECDSA signature format, the KDFs
//! for ECDH, and the PIN rules. The Windows layer (`windows`) only turns
//! NCrypt calls into calls on [`provider::Ksp`].
//!
//! See docs/windows.md for why this is a KSP and not a smart card minidriver.

pub mod blob;
pub mod card;
pub mod ec;
pub mod hash;
pub mod kdf;
pub mod key;
pub mod log;
pub mod pe;
pub mod pin;
pub mod provider;
pub mod rsa_pad;
pub mod status;
pub mod verify;

/// The Windows layer. `windows-check` compiles it elsewhere for checking only.
#[cfg(any(windows, feature = "windows-check"))]
pub mod windows;

pub use provider::{Ksp, PROVIDER_NAME};
pub use status::Status;
