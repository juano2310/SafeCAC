//! Identifiers: AID, key slots, algorithm bytes, data objects, status words.

/// PIV card application AID (SP 800-73-4 part 1, 2.2). The right-truncated
/// nine-byte form must also select the application.
pub const PIV_AID: [u8; 11] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00];
pub const PIV_AID_TRUNCATED_LEN: usize = 9;

/// Algorithm identifiers.
///
/// The classical values are SP 800-78's. The two post-quantum values are
/// PROVISIONAL: NIST's working drafts (SP 800-78-6 iwd, June 2026) leave
/// them TBD. They are defined once, here, so they can be changed in one place.
pub const ALG_AES_256: u8 = 0x0C;
/// Card management key algorithms besides AES-256 (SP 800-78-5, table 5):
/// three-key Triple DES, which most cards ship with, and the other AES sizes.
pub const ALG_3DES: u8 = 0x03;
pub const ALG_AES_128: u8 = 0x08;
pub const ALG_AES_192: u8 = 0x0A;
pub const ALG_RSA_3072: u8 = 0x05;
pub const ALG_RSA_2048: u8 = 0x07;
pub const ALG_ECC_P256: u8 = 0x11;
pub const ALG_ECC_P384: u8 = 0x14;
pub const ALG_ML_DSA_87: u8 = 0xD5;
pub const ALG_ML_KEM_1024: u8 = 0xE5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rsa2048,
    Rsa3072,
    EccP256,
    EccP384,
    MlDsa87,
    MlKem1024,
}

impl Algorithm {
    pub const ALL: [Algorithm; 6] = [
        Self::Rsa2048,
        Self::Rsa3072,
        Self::EccP256,
        Self::EccP384,
        Self::MlDsa87,
        Self::MlKem1024,
    ];

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    pub fn id(self) -> u8 {
        match self {
            Self::Rsa2048 => ALG_RSA_2048,
            Self::Rsa3072 => ALG_RSA_3072,
            Self::EccP256 => ALG_ECC_P256,
            Self::EccP384 => ALG_ECC_P384,
            Self::MlDsa87 => ALG_ML_DSA_87,
            Self::MlKem1024 => ALG_ML_KEM_1024,
        }
    }

    pub fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa87 | Self::MlKem1024)
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072)
    }

    pub fn is_ecc(self) -> bool {
        matches!(self, Self::EccP256 | Self::EccP384)
    }

    /// Bytes in an RSA modulus or an ECC field element: the size of the
    /// input the card takes for RSA and ECDSA, and of an ECDH result.
    pub fn size(self) -> usize {
        match self {
            Self::Rsa2048 => 256,
            Self::Rsa3072 => 384,
            Self::EccP256 => 32,
            Self::EccP384 => 48,
            Self::MlDsa87 | Self::MlKem1024 => 0,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Rsa2048 => "RSA 2048",
            Self::Rsa3072 => "RSA 3072",
            Self::EccP256 => "ECC P-256",
            Self::EccP384 => "ECC P-384",
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

/// What a key is for. Each role has a classical and a post-quantum slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// PIV authentication. PIN once per session.
    Authentication,
    /// Digital signature. PIN before every use.
    Signature,
    /// Key management: decryption and key establishment. PIN once per session.
    KeyManagement,
    /// Card authentication. No PIN.
    CardAuthentication,
}

/// Asymmetric key slots: the dual stack.
///
/// The four classical slots are SP 800-73's 9A, 9C, 9D and 9E, holding RSA or
/// ECC keys exactly as on a CAC today, so existing middleware, operating
/// systems and relying parties keep working. The four post-quantum slots sit
/// beside them, as NIST's working drafts propose (new key references and
/// certificate containers next to the classical ones). Their values are
/// PROVISIONAL, since the drafts leave them TBD: BA, BC, BD and BE mirror
/// 9A, 9C, 9D and 9E.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// 9A, PIV authentication.
    Authentication,
    /// 9C, digital signature.
    Signature,
    /// 9D, key management.
    KeyManagement,
    /// 9E, card authentication.
    CardAuthentication,
    /// BA, post-quantum PIV authentication (provisional).
    PqAuthentication,
    /// BC, post-quantum digital signature (provisional).
    PqSignature,
    /// BD, post-quantum key management (provisional).
    PqKeyManagement,
    /// BE, post-quantum card authentication (provisional).
    PqCardAuthentication,
}

impl Slot {
    pub const ALL: [Slot; 8] = [
        Self::Authentication,
        Self::Signature,
        Self::KeyManagement,
        Self::CardAuthentication,
        Self::PqAuthentication,
        Self::PqSignature,
        Self::PqKeyManagement,
        Self::PqCardAuthentication,
    ];

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn id(self) -> u8 {
        match self {
            Self::Authentication => 0x9A,
            Self::Signature => 0x9C,
            Self::KeyManagement => 0x9D,
            Self::CardAuthentication => 0x9E,
            Self::PqAuthentication => 0xBA,
            Self::PqSignature => 0xBC,
            Self::PqKeyManagement => 0xBD,
            Self::PqCardAuthentication => 0xBE,
        }
    }

    pub fn role(self) -> Role {
        match self {
            Self::Authentication | Self::PqAuthentication => Role::Authentication,
            Self::Signature | Self::PqSignature => Role::Signature,
            Self::KeyManagement | Self::PqKeyManagement => Role::KeyManagement,
            Self::CardAuthentication | Self::PqCardAuthentication => Role::CardAuthentication,
        }
    }

    pub fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::PqAuthentication | Self::PqSignature | Self::PqKeyManagement | Self::PqCardAuthentication
        )
    }

    /// The slot with the same role in the other stack.
    pub fn counterpart(self) -> Self {
        match self {
            Self::Authentication => Self::PqAuthentication,
            Self::Signature => Self::PqSignature,
            Self::KeyManagement => Self::PqKeyManagement,
            Self::CardAuthentication => Self::PqCardAuthentication,
            Self::PqAuthentication => Self::Authentication,
            Self::PqSignature => Self::Signature,
            Self::PqKeyManagement => Self::KeyManagement,
            Self::PqCardAuthentication => Self::CardAuthentication,
        }
    }

    /// Which algorithm a slot may hold: RSA or ECC in the classical slots
    /// (SP 800-78 table 9), ML-DSA or ML-KEM in the post-quantum ones.
    pub fn allows(self, alg: Algorithm) -> bool {
        if !self.is_post_quantum() {
            return alg.is_rsa() || alg.is_ecc();
        }
        match self.role() {
            Role::Authentication | Role::Signature => alg == Algorithm::MlDsa87,
            Role::KeyManagement => alg == Algorithm::MlKem1024,
            Role::CardAuthentication => alg.is_post_quantum(),
        }
    }

    /// The data object that holds this slot's X.509 certificate.
    pub fn certificate_object(self) -> u32 {
        match self {
            Self::Authentication => OBJ_CERT_PIV_AUTH,
            Self::Signature => OBJ_CERT_SIGNATURE,
            Self::KeyManagement => OBJ_CERT_KEY_MGMT,
            Self::CardAuthentication => OBJ_CERT_CARD_AUTH,
            Self::PqAuthentication => OBJ_CERT_PQ_PIV_AUTH,
            Self::PqSignature => OBJ_CERT_PQ_SIGNATURE,
            Self::PqKeyManagement => OBJ_CERT_PQ_KEY_MGMT,
            Self::PqCardAuthentication => OBJ_CERT_PQ_CARD_AUTH,
        }
    }

    pub fn name(self) -> &'static str {
        match self.role() {
            Role::Authentication => "PIV authentication",
            Role::Signature => "digital signature",
            Role::KeyManagement => "key management",
            Role::CardAuthentication => "card authentication",
        }
    }
}

/// The card management key reference.
pub const KEY_MANAGEMENT_9B: u8 = 0x9B;
/// The PIV card application PIN reference.
pub const KEY_PIN: u8 = 0x80;

pub const OBJ_DISCOVERY: u32 = 0x7E;
pub const OBJ_CHUID: u32 = 0x5FC102;
pub const OBJ_CERT_PIV_AUTH: u32 = 0x5FC105;
pub const OBJ_CERT_SIGNATURE: u32 = 0x5FC10A;
pub const OBJ_CERT_KEY_MGMT: u32 = 0x5FC10B;
pub const OBJ_CERT_CARD_AUTH: u32 = 0x5FC101;
/// Post-quantum certificate containers. PROVISIONAL, like the post-quantum
/// key references: A5, AA, AB and A1 mirror the classical 05, 0A, 0B and 01.
pub const OBJ_CERT_PQ_PIV_AUTH: u32 = 0x5FC1A5;
pub const OBJ_CERT_PQ_SIGNATURE: u32 = 0x5FC1AA;
pub const OBJ_CERT_PQ_KEY_MGMT: u32 = 0x5FC1AB;
pub const OBJ_CERT_PQ_CARD_AUTH: u32 = 0x5FC1A1;

pub const PIN_MIN_DIGITS: usize = 6;
pub const PIN_LEN: usize = 8;
pub const PIN_RETRIES: u8 = 3;
pub const DEFAULT_PIN: &[u8; 8] = b"123456\xFF\xFF";
/// Default management key: the well-known PIV default, extended to 32 bytes.
pub const DEFAULT_MANAGEMENT_KEY: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];

/// Largest command data field accepted, after chaining is reassembled.
pub const MAX_COMMAND_DATA: usize = 16 * 1024;
/// Largest data object stored.
pub const MAX_OBJECT: usize = 12 * 1024;
/// Largest message accepted for signing in one GENERAL AUTHENTICATE.
pub const MAX_SIGN_MESSAGE: usize = 4 * 1024;

pub mod sw {
    pub const OK: u16 = 0x9000;
    pub const WRONG_LENGTH: u16 = 0x6700;
    pub const SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
    pub const AUTH_METHOD_BLOCKED: u16 = 0x6983;
    pub const CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
    pub const WRONG_DATA: u16 = 0x6A80;
    pub const FUNCTION_NOT_SUPPORTED: u16 = 0x6A81;
    pub const FILE_NOT_FOUND: u16 = 0x6A82;
    pub const NOT_ENOUGH_MEMORY: u16 = 0x6A84;
    pub const INCORRECT_P1P2: u16 = 0x6A86;
    pub const REFERENCE_NOT_FOUND: u16 = 0x6A88;
    pub const INS_NOT_SUPPORTED: u16 = 0x6D00;
    pub const CLA_NOT_SUPPORTED: u16 = 0x6E00;
    pub const UNKNOWN: u16 = 0x6F00;
    /// 63 Cx: verification failed, x retries left.
    pub fn retries(left: u8) -> u16 {
        0x63C0 | (left as u16 & 0x0F)
    }
    /// 61 xx: more response bytes available.
    pub fn more(remaining: usize) -> u16 {
        0x6100 | if remaining >= 256 { 0 } else { remaining as u16 }
    }
}
