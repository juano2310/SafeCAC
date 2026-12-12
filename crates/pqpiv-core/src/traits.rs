//! The two seams between the card application and the platform.

use alloc::vec::Vec;

use crate::consts::Algorithm;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The key blob is not one this backend produced.
    BadKey,
    /// The input (message, ciphertext) is malformed for the algorithm.
    BadInput,
    /// The backend failed (hardware fault, entropy failure).
    Failed,
}

/// A public key as GENERATE ASYMMETRIC KEY PAIR returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA modulus and public exponent, big-endian (tags 81 and 82).
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// An uncompressed EC point, `04 || X || Y`, or the FIPS 203 / FIPS 204
    /// encoding of an ML-KEM or ML-DSA key (tag 86).
    Encoded(Vec<u8>),
}

impl PublicKey {
    /// The tag 86 encoding (an EC point or a post-quantum key), if this is one.
    pub fn encoded(&self) -> Option<&[u8]> {
        match self {
            PublicKey::Encoded(bytes) => Some(bytes),
            PublicKey::Rsa { .. } => None,
        }
    }
}

/// A freshly generated key pair. `private` is an opaque blob that only the
/// backend interprets: a seed or scalar in the software backend, a key handle
/// or a wrapped key on a secure element. The card application stores it and
/// hands it back, nothing more.
pub struct KeyPair {
    pub private: Vec<u8>,
    pub public: PublicKey,
}

/// Cryptographic services the card application needs.
pub trait Crypto {
    /// Fill `out` from the platform's random bit generator.
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError>;

    /// One AES-256 block encryption, for management-key authentication.
    fn aes256_encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]);

    /// Generate a key pair for any [`Algorithm`].
    fn generate(&mut self, alg: Algorithm) -> Result<KeyPair, CryptoError>;

    /// A signature. ML-DSA: pure ML-DSA over `input` (the message) with an
    /// empty context string. ECC: ECDSA over `input`, a digest already sized
    /// to the curve, returned DER-encoded as SP 800-73 asks.
    fn sign(&mut self, alg: Algorithm, private: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// The raw RSA private-key operation on a block the size of the modulus:
    /// the host does the padding, so this serves both signing and decryption.
    fn rsa_private(&mut self, alg: Algorithm, private: &[u8], block: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// ECDH: the x-coordinate of the shared point with `peer`, an
    /// uncompressed point on the key's curve.
    fn ecdh(&mut self, alg: Algorithm, private: &[u8], peer: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// ML-KEM decapsulation. Returns the 32-byte shared secret.
    fn decapsulate(&mut self, alg: Algorithm, private: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageError {
    Full,
    Failed,
}

/// Non-volatile key-value storage. Keys are assigned by the application
/// (see `app::keys`); values are small (at most a certificate).
pub trait Storage {
    fn get(&self, key: u32) -> Option<Vec<u8>>;
    fn put(&mut self, key: u32, value: &[u8]) -> Result<(), StorageError>;
    fn remove(&mut self, key: u32) -> Result<(), StorageError>;
}
