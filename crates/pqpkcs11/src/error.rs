//! Errors inside the module and the `CK_RV` each one becomes.

use cryptoki_sys::*;
use pqpiv_host::CardError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A PKCS #11 return value other than `CKR_OK`.
    Rv(CK_RV),
    /// The caller's buffer is too small: this many bytes are needed.
    BufferTooSmall(usize),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn rv(self) -> CK_RV {
        match self {
            Error::Rv(rv) => rv,
            Error::BufferTooSmall(_) => CKR_BUFFER_TOO_SMALL,
        }
    }
}

impl From<CK_RV> for Error {
    fn from(rv: CK_RV) -> Self {
        Error::Rv(rv)
    }
}

/// Shorthand for an error return.
pub fn fail<T>(rv: CK_RV) -> Result<T> {
    Err(Error::Rv(rv))
}

/// What a card status word means for a private-key operation.
pub fn card_error(e: &CardError) -> Error {
    Error::Rv(match e {
        CardError::Io(_) => CKR_DEVICE_REMOVED,
        CardError::WrongPin(_) | CardError::BadPinFormat => CKR_PIN_INCORRECT,
        CardError::PinBlocked => CKR_PIN_LOCKED,
        CardError::Status(0x6982) => CKR_USER_NOT_LOGGED_IN,
        CardError::Status(0x6983) => CKR_PIN_LOCKED,
        CardError::Status(0x6A80) => CKR_DATA_INVALID,
        CardError::Status(0x6985 | 0x6A81 | 0x6A86 | 0x6A88) => CKR_FUNCTION_FAILED,
        CardError::Status(_) | CardError::Malformed | CardError::CardNotAuthenticated => CKR_DEVICE_ERROR,
    })
}
