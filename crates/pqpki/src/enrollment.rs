//! Remote enrollment against a hosted test CA.
//!
//! The card generates its keys, its post-quantum authentication key (BA)
//! signs a statement listing every public key and the holder's name, and the
//! CA issues certificates only when that signature verifies. Signing with BA
//! needs the PIN, so a request also shows that someone unlocked the card.
//! The statement is a fixed text layout, not signed JSON, so both sides
//! rebuild exactly the same bytes.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use pqpiv_core::{Algorithm, PublicKey, Slot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

/// How far a request's time may be from the CA's clock, in seconds.
pub const MAX_SKEW_SECONDS: i64 = 600;

/// The keys of a hosted enrollment: ECC in the classical slots, as a CAC
/// carries today, and the post-quantum keys beside them.
pub const KEY_PLAN: [(Slot, Algorithm); 8] = [
    (Slot::Authentication, Algorithm::EccP384),
    (Slot::Signature, Algorithm::EccP384),
    (Slot::KeyManagement, Algorithm::EccP384),
    (Slot::CardAuthentication, Algorithm::EccP256),
    (Slot::PqAuthentication, Algorithm::MlDsa87),
    (Slot::PqSignature, Algorithm::MlDsa87),
    (Slot::PqKeyManagement, Algorithm::MlKem1024),
    (Slot::PqCardAuthentication, Algorithm::MlKem1024),
];

/// What a hosted service publishes at `/hosted.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedInfo {
    /// `wss://…/pq`: the post-quantum listener, tunnelled over WebSocket.
    pub tunnel: String,
    /// The name in the identity provider's ML-DSA-87 TLS certificate.
    pub idp_name: String,
    /// Where to POST a [`Request`].
    pub enroll: String,
    /// The demo service provider's start page.
    pub demo: String,
    /// The loopback address the demo service provider sends browsers to.
    pub bridge_listen: String,
    /// PEM: the ML-DSA-87 root, then its intermediates.
    pub pq_root: String,
    pub pq_intermediates: String,
    /// PEM: the classical root, then its intermediate.
    pub classical_root: String,
    pub classical_intermediates: String,
    /// `wss://…/bridge/link`: where a bridge reports the cards it can sign
    /// in with. Empty from a service that has none.
    #[serde(default)]
    pub link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub surname: String,
    pub given_name: String,
    #[serde(default)]
    pub middle_name: Option<String>,
    /// Unix seconds.
    pub time: i64,
    pub keys: Vec<Key>,
    /// Base64 ML-DSA-87 signature by the BA key over [`Request::statement`].
    #[serde(default)]
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// Key reference, such as 0x9A or 0xBA.
    pub slot: u8,
    /// SP 800-78 algorithm identifier.
    pub algorithm: u8,
    /// Base64: the EC point or post-quantum key; the modulus for RSA.
    pub public: String,
    /// Base64 RSA public exponent; empty for everything else.
    #[serde(default)]
    pub exponent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub common_name: String,
    pub edipi: String,
    pub certificates: Vec<Issued>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    pub slot: u8,
    /// Base64 DER.
    pub der: String,
}

impl Key {
    pub fn new(slot: Slot, algorithm: Algorithm, public: &PublicKey) -> Self {
        let (public, exponent) = match public {
            PublicKey::Rsa { modulus, exponent } => (B64.encode(modulus), B64.encode(exponent)),
            PublicKey::Encoded(bytes) => (B64.encode(bytes), String::new()),
        };
        Self {
            slot: slot.id(),
            algorithm: algorithm.id(),
            public,
            exponent,
        }
    }

    /// The slot, the algorithm and the key, checked against each other.
    pub fn decode(&self) -> Result<(Slot, Algorithm, PublicKey), String> {
        let slot = Slot::from_id(self.slot).ok_or_else(|| format!("unknown key reference {:02X}", self.slot))?;
        let algorithm =
            Algorithm::from_id(self.algorithm).ok_or_else(|| format!("unknown algorithm {:02X}", self.algorithm))?;
        if !slot.allows(algorithm) {
            return Err(format!("{} does not take {}", slot.name(), algorithm.name()));
        }
        let bytes = |s: &str| B64.decode(s).map_err(|_| format!("{:02X}: bad base64", self.slot));
        let public = if algorithm.is_rsa() {
            PublicKey::Rsa {
                modulus: bytes(&self.public)?,
                exponent: bytes(&self.exponent)?,
            }
        } else {
            PublicKey::Encoded(bytes(&self.public)?)
        };
        Ok((slot, algorithm, public))
    }
}

impl Request {
    /// The bytes the BA key signs: the request's fields and a SHA-384
    /// digest of its keys. A card signs at most a few kilobytes, and eight
    /// keys with two ML-DSA-87 ones are more than that.
    pub fn statement(&self) -> Vec<u8> {
        let mut keys = Sha384::new();
        for key in &self.keys {
            keys.update(format!(
                "{:02X} {:02X} {} {}\n",
                key.slot, key.algorithm, key.public, key.exponent
            ));
        }
        format!(
            "SafeCAC enrollment v1\ntime {}\nsurname {}\ngiven name {}\nmiddle name {}\nkeys sha384 {}\n",
            self.time,
            self.surname,
            self.given_name,
            self.middle_name.as_deref().unwrap_or(""),
            hex::encode(keys.finalize())
        )
        .into_bytes()
    }

    /// The ML-DSA-87 public key in BA, if the request carries one.
    pub fn authentication_key(&self) -> Option<Vec<u8>> {
        self.keys
            .iter()
            .find(|k| k.slot == Slot::PqAuthentication.id() && k.algorithm == Algorithm::MlDsa87.id())
            .and_then(|k| B64.decode(&k.public).ok())
    }

    /// Whether the BA key signed this request.
    pub fn proof_verifies(&self) -> bool {
        let (Some(public), Ok(proof)) = (self.authentication_key(), B64.decode(&self.proof)) else {
            return false;
        };
        crate::validate::mldsa87_verify(&public, &self.statement(), &proof)
    }
}

/// A sign-in certificate on a card a bridge can reach, as it reports it over
/// the link. Public information only: what the card's certificate says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedKey {
    /// The certificate's subject common name.
    pub holder: String,
    /// "ML-DSA-87", "RSA 2048".
    pub algorithm: String,
    /// The key reference: 0xBA or 0x9A.
    pub key_reference: u8,
    pub post_quantum: bool,
    /// The issuing CA's common name.
    pub issuer: String,
    /// The certificate's last day, `YYYY-MM-DD`.
    pub expires: String,
}

/// Any key on a card, for its safety summary: what the key's certificate
/// says, as the bridge reads it. Public information only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedSlot {
    /// The key reference: 9A, 9C, 9D, 9E, or BA to BE.
    pub key_reference: u8,
    /// "ML-DSA-87", "ML-KEM-1024", "ECDSA P-384", "RSA 2048".
    pub algorithm: String,
    pub post_quantum: bool,
    /// The certificate's subject common name.
    pub holder: String,
    /// The issuing CA's common name.
    pub issuer: String,
    /// The certificate's last day, `YYYY-MM-DD`.
    pub expires: String,
    /// How the issuer signed the certificate: "ML-DSA-87", "ECDSA with
    /// SHA-384", "RSA with SHA-256".
    #[serde(default)]
    pub signed_with: String,
}

/// A card a bridge can reach: where it is, its sign-in certificates and,
/// from bridges that read them, every key it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedCard {
    /// The reader's name, or the simulator's address.
    pub place: String,
    pub keys: Vec<LinkedKey>,
    /// Every key the card holds, sign-in or not. Empty from older bridges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<LinkedSlot>,
    /// The PIV application's label, when the card gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl LinkedCard {
    /// Every key the card holds: its slots, or for an older bridge's report
    /// its sign-in certificates, which are all it sent.
    pub fn all_slots(&self) -> Vec<LinkedSlot> {
        if !self.slots.is_empty() {
            return self.slots.clone();
        }
        self.keys
            .iter()
            .map(|key| LinkedSlot {
                key_reference: key.key_reference,
                algorithm: key.algorithm.clone(),
                post_quantum: key.post_quantum,
                holder: key.holder.clone(),
                issuer: key.issuer.clone(),
                expires: key.expires.clone(),
                signed_with: String::new(),
            })
            .collect()
    }
}

/// A message on a bridge's link to a hosted service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMessage {
    /// Bridge to service, first: the bridge's own random identifier, which
    /// it keeps across reconnections.
    Hello { bridge: String },
    /// Bridge to service, whenever they change: the cards it can sign in
    /// with now. Empty when no card is connected.
    Cards(Vec<LinkedCard>),
    /// Service to bridge: a one-time code that links a browser to this
    /// bridge.
    Code(String),
    /// Service to bridge, after Hello: what reports it takes. A bridge sends
    /// a card without sign-in certificates only to a service that says it
    /// takes them; older services drop a link that does. Older bridges
    /// ignore this message.
    Accepts {
        /// Cards with no sign-in certificate, every key on a card
        /// ([`LinkedCard::slots`]) and [`LinkMessage::Reading`], for a
        /// card's safety summary.
        summaries: bool,
    },
    /// Bridge to service, only to a service that accepts summaries: a card
    /// just went into the reader `place` and is being read. Its report
    /// follows.
    Reading { place: String },
}
