//! The Windows layer: the table of functions CNG calls, the PIN dialog,
//! registration with CNG and the certificate store.
//!
//! Everything here converts between Windows calling conventions and the
//! portable core. All of the crate's unsafe code is in this module, and
//! each unsafe block says why it is sound.

pub mod ffi;
pub mod ksp;
pub mod prompt;
pub mod setup;

/// The DLL's file name, as cargo builds it and as it is registered.
pub const DLL_NAME: &str = "pqksp.dll";
