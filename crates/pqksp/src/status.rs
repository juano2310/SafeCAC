//! The status codes the provider returns.
//!
//! A key storage provider answers every call with a SECURITY_STATUS, which
//! is an HRESULT. The values here are the winerror.h ones, defined in this
//! module so the portable core and its tests can use them on any platform.

use std::fmt;

use pqpiv_host::CardError;

/// A SECURITY_STATUS (HRESULT) value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status(pub i32);

macro_rules! codes {
    ($($name:ident = $value:literal;)*) => {
        impl Status {
            $(pub const $name: Status = Status($value as u32 as i32);)*

            /// The winerror.h name, for logs and messages.
            pub fn name(self) -> &'static str {
                $(if self == Self::$name { return stringify!($name); })*
                "UNKNOWN_STATUS"
            }
        }
    };
}

codes! {
    SUCCESS = 0x0000_0000;
    NTE_BAD_KEY = 0x8009_0003;
    NTE_BAD_DATA = 0x8009_0005;
    NTE_BAD_SIGNATURE = 0x8009_0006;
    NTE_BAD_ALGID = 0x8009_0008;
    NTE_BAD_FLAGS = 0x8009_0009;
    NTE_BAD_TYPE = 0x8009_000A;
    NTE_BAD_KEY_STATE = 0x8009_000B;
    NTE_NO_KEY = 0x8009_000D;
    NTE_NO_MEMORY = 0x8009_000E;
    NTE_PERM = 0x8009_0010;
    NTE_NOT_FOUND = 0x8009_0011;
    NTE_BAD_KEYSET = 0x8009_0016;
    NTE_FAIL = 0x8009_0020;
    NTE_SILENT_CONTEXT = 0x8009_0022;
    NTE_INVALID_HANDLE = 0x8009_0026;
    NTE_INVALID_PARAMETER = 0x8009_0027;
    NTE_BUFFER_TOO_SMALL = 0x8009_0028;
    NTE_NOT_SUPPORTED = 0x8009_0029;
    NTE_NO_MORE_ITEMS = 0x8009_002A;
    NTE_INTERNAL_ERROR = 0x8009_002D;
    NTE_DEVICE_NOT_READY = 0x8009_0030;
    SCARD_E_NO_SMARTCARD = 0x8010_000C;
    SCARD_E_INVALID_CHV = 0x8010_002A;
    SCARD_E_NO_READERS_AVAILABLE = 0x8010_002E;
    SCARD_E_COMM_DATA_LOST = 0x8010_002F;
    SCARD_E_NO_KEY_CONTAINER = 0x8010_0030;
    SCARD_W_REMOVED_CARD = 0x8010_0069;
    SCARD_W_WRONG_CHV = 0x8010_006B;
    SCARD_W_CHV_BLOCKED = 0x8010_006C;
    SCARD_W_CANCELLED_BY_USER = 0x8010_006E;
    SCARD_W_CARD_NOT_AUTHENTICATED = 0x8010_006F;
}

impl Status {
    pub fn is_success(self) -> bool {
        self.0 >= 0
    }
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#010X})", self.name(), self.0 as u32)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Status {}

/// What a card answer means to a CNG caller.
impl From<CardError> for Status {
    fn from(error: CardError) -> Self {
        match error {
            CardError::WrongPin(_) => Status::SCARD_W_WRONG_CHV,
            CardError::PinBlocked => Status::SCARD_W_CHV_BLOCKED,
            CardError::BadPinFormat => Status::SCARD_E_INVALID_CHV,
            CardError::Status(0x6982) => Status::SCARD_W_CARD_NOT_AUTHENTICATED,
            CardError::Status(0x6983) => Status::SCARD_W_CHV_BLOCKED,
            CardError::Status(0x6A80) => Status::NTE_BAD_DATA,
            CardError::Status(0x6A82 | 0x6A88) => Status::SCARD_E_NO_KEY_CONTAINER,
            CardError::Status(_) => Status::NTE_FAIL,
            CardError::Malformed => Status::SCARD_E_COMM_DATA_LOST,
            CardError::CardNotAuthenticated => Status::NTE_FAIL,
            CardError::Io(_) => Status::SCARD_W_REMOVED_CARD,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_values_match_winerror() {
        assert_eq!(Status::NTE_BAD_FLAGS.0 as u32, 0x8009_0009);
        assert_eq!(Status::NTE_SILENT_CONTEXT.name(), "NTE_SILENT_CONTEXT");
        assert_eq!(
            format!("{}", Status::SCARD_W_WRONG_CHV),
            "SCARD_W_WRONG_CHV (0x8010006B)"
        );
        assert!(Status::SUCCESS.is_success());
        assert!(!Status::NTE_FAIL.is_success());
        assert_eq!(Status(1).name(), "UNKNOWN_STATUS");
    }

    #[test]
    fn card_errors_map_to_smart_card_codes() {
        assert_eq!(Status::from(CardError::WrongPin(2)), Status::SCARD_W_WRONG_CHV);
        assert_eq!(
            Status::from(CardError::Status(0x6982)),
            Status::SCARD_W_CARD_NOT_AUTHENTICATED
        );
        assert_eq!(Status::from(CardError::Status(0x6A80)), Status::NTE_BAD_DATA);
        assert_eq!(Status::from(CardError::Malformed), Status::SCARD_E_COMM_DATA_LOST);
    }
}
