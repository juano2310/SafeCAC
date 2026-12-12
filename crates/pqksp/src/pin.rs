//! The PIN: when a key needs it, where it comes from, and the prompt.

use std::fmt;

use pqpiv_core::{Role, Slot};
use zeroize::Zeroizing;

use crate::kdf::string_param;
use crate::status::Status;

/// A PIN held in memory only as long as needed, and wiped when dropped.
#[derive(Clone)]
pub struct Pin(Zeroizing<String>);

impl Pin {
    pub fn new(text: &str) -> Pin {
        Pin(Zeroizing::new(text.to_owned()))
    }

    /// The NCRYPT_PIN_PROPERTY value: a UTF-16LE string, NUL-terminated.
    pub fn from_property(bytes: &[u8]) -> Result<Pin, Status> {
        let text = Zeroizing::new(string_param(bytes)?);
        if text.is_empty() {
            return Err(Status::SCARD_E_INVALID_CHV);
        }
        Ok(Pin::new(&text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// When a slot's key wants the PIN (SP 800-73-4 part 1, table 4b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinPolicy {
    /// Card authentication: never.
    Never,
    /// PIV authentication and key management: once per session, so the
    /// provider may reuse a PIN it already verified for this card.
    Session,
    /// Digital signature: before every signature. The provider asks again
    /// each time unless the caller set the PIN on the key handle.
    Always,
}

impl PinPolicy {
    pub fn for_slot(slot: Slot) -> PinPolicy {
        match slot.role() {
            Role::CardAuthentication => PinPolicy::Never,
            Role::Signature => PinPolicy::Always,
            Role::Authentication | Role::KeyManagement => PinPolicy::Session,
        }
    }
}

/// What the prompt shows.
#[derive(Clone, Debug, Default)]
pub struct PinRequest {
    pub reader: String,
    /// "PIV authentication key 9A (ECC P-384)".
    pub key: String,
    /// The certificate's common name.
    pub holder: String,
    /// The key asks for the PIN before every signature.
    pub always: bool,
    /// The last PIN was refused: wrong, with `tries_left` remaining, or
    /// not 6 to 8 digits, with `tries_left` empty and no try spent.
    pub retry: bool,
    pub tries_left: Option<u8>,
    /// NCRYPT_WINDOW_HANDLE_PROPERTY: the parent window, or 0.
    pub window: usize,
    /// NCRYPT_USE_CONTEXT_PROPERTY: what the caller says the key is for.
    pub use_context: Option<String>,
}

impl PinRequest {
    /// The prompt's message text.
    pub fn message(&self) -> String {
        let mut text = format!("Enter the PIN for {}", self.holder);
        text.push_str(&format!("\nKey: {}", self.key));
        if let Some(context) = &self.use_context {
            text.push_str(&format!("\nFor: {context}"));
        }
        if self.always {
            text.push_str("\nThis key asks for the PIN for every signature.");
        }
        if self.retry {
            match self.tries_left {
                Some(1) => text.push_str("\nWrong PIN. One try left before the card locks."),
                Some(n) => text.push_str(&format!("\nWrong PIN. {n} tries left.")),
                None => text.push_str("\nThe PIN is 6 to 8 digits."),
            }
        }
        text
    }
}

pub enum PinAnswer {
    Pin(Pin),
    Cancelled,
}

/// Asks the user for the PIN. The Windows build shows a dialog; tests
/// script the answers.
pub trait PinPrompt: Send + Sync {
    fn ask(&self, request: &PinRequest) -> Result<PinAnswer, Status>;
}

/// For callers that must never show anything.
pub struct NoPrompt;

impl PinPrompt for NoPrompt {
    fn ask(&self, _request: &PinRequest) -> Result<PinAnswer, Status> {
        Err(Status::NTE_SILENT_CONTEXT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::utf16z;

    #[test]
    fn pins_come_from_utf16_properties() {
        assert_eq!(Pin::from_property(&utf16z("123456")).unwrap().as_str(), "123456");
        assert_eq!(
            Pin::from_property(&utf16z("")).unwrap_err(),
            Status::SCARD_E_INVALID_CHV
        );
        assert!(Pin::from_property(&[0x31]).is_err());
        assert_eq!(format!("{:?}", Pin::new("123456")), "Pin(..)");
    }

    #[test]
    fn policies_follow_the_slot_role() {
        assert_eq!(PinPolicy::for_slot(Slot::Authentication), PinPolicy::Session);
        assert_eq!(PinPolicy::for_slot(Slot::PqSignature), PinPolicy::Always);
        assert_eq!(PinPolicy::for_slot(Slot::KeyManagement), PinPolicy::Session);
        assert_eq!(PinPolicy::for_slot(Slot::PqCardAuthentication), PinPolicy::Never);
    }

    #[test]
    fn the_message_names_the_key_and_the_tries_left() {
        let request = PinRequest {
            holder: "DOE.JANE.1234567890".into(),
            key: "digital signature key 9C (RSA 2048)".into(),
            always: true,
            retry: true,
            tries_left: Some(1),
            ..Default::default()
        };
        let text = request.message();
        assert!(text.contains("DOE.JANE.1234567890"));
        assert!(text.contains("every signature"));
        assert!(text.contains("One try left"));
    }
}
