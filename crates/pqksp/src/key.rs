//! What the provider knows about a key on a card, and how CNG names it.
//!
//! A PIV card has no command that returns a key's algorithm or public key
//! after generation, so everything comes from the slot's certificate: a
//! slot without a certificate is not offered to Windows.

use std::fmt;

use const_oid::ObjectIdentifier;
use der::Decode;
use pqpiv_core::{Algorithm, Role, Slot};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use crate::ec::Curve;

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// id-ml-dsa-87 (RFC 9881).
const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// id-alg-ml-kem-1024 (RFC 9936).
const ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
pub const ML_KEM_SHARED_SECRET_LEN: usize = 32;

/// NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_ALLOW_KEY_AGREEMENT_FLAG.
pub const ALLOW_DECRYPT: u32 = 0x1;
pub const ALLOW_SIGNING: u32 = 0x2;
pub const ALLOW_KEY_AGREEMENT: u32 = 0x4;

/// A public key as the certificate states it.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Big-endian modulus and exponent, without leading zeros.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// An uncompressed point, `04 || X || Y`.
    Ec { curve: Curve, point: Vec<u8> },
    /// The FIPS 204 encoding.
    MlDsa87(Vec<u8>),
    /// The FIPS 203 encoding.
    MlKem1024(Vec<u8>),
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublicKey::Rsa { modulus, .. } => write!(f, "Rsa({} bits)", modulus_bits(modulus)),
            PublicKey::Ec { curve, .. } => write!(f, "Ec({curve:?})"),
            PublicKey::MlDsa87(_) => f.write_str("MlDsa87"),
            PublicKey::MlKem1024(_) => f.write_str("MlKem1024"),
        }
    }
}

/// Bit length of a big-endian integer.
pub fn modulus_bits(n: &[u8]) -> usize {
    let n = strip_zeros(n);
    match n.first() {
        Some(&top) => n.len() * 8 - top.leading_zeros() as usize,
        None => 0,
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// One DER element with a length of up to two bytes: (tag, contents, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7F => (first as usize, rest),
        0x81 => (*rest.first()? as usize, &rest[1..]),
        0x82 if rest.len() >= 2 => (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..]),
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some((tag, value, rest))
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
fn parse_rsa_public_key(der: &[u8]) -> Option<PublicKey> {
    let (0x30, body, []) = tlv(der)? else { return None };
    let (0x02, n, body) = tlv(body)? else { return None };
    let (0x02, e, []) = tlv(body)? else { return None };
    let (modulus, exponent) = (strip_zeros(n), strip_zeros(e));
    if modulus.is_empty() || exponent.is_empty() {
        return None;
    }
    Some(PublicKey::Rsa {
        modulus: modulus.to_vec(),
        exponent: exponent.to_vec(),
    })
}

impl PublicKey {
    /// The key in a certificate, if it is one the provider can use.
    pub fn from_certificate(cert: &Certificate) -> Result<PublicKey, String> {
        let spki = cert.tbs_certificate().subject_public_key_info();
        let bits = spki
            .subject_public_key
            .as_bytes()
            .ok_or("the public key is not a whole number of bytes")?;
        let oid = spki.algorithm.oid;
        if oid == RSA_ENCRYPTION {
            return parse_rsa_public_key(bits).ok_or_else(|| "malformed RSA public key".to_owned());
        }
        if oid == EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .ok_or("EC key without a named curve")?;
            let curve = match curve {
                c if c == SECP256R1 => Curve::P256,
                c if c == SECP384R1 => Curve::P384,
                other => return Err(format!("unsupported curve {other}")),
            };
            if bits.len() != 1 + 2 * curve.field_len() || bits[0] != 0x04 {
                return Err("EC public key is not an uncompressed point".into());
            }
            return Ok(PublicKey::Ec {
                curve,
                point: bits.to_vec(),
            });
        }
        if oid == ML_DSA_87 {
            if bits.len() != ML_DSA_87_PUBLIC_KEY_LEN {
                return Err("ML-DSA-87 public key has the wrong size".into());
            }
            return Ok(PublicKey::MlDsa87(bits.to_vec()));
        }
        if oid == ML_KEM_1024 {
            if bits.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
                return Err("ML-KEM-1024 public key has the wrong size".into());
            }
            return Ok(PublicKey::MlKem1024(bits.to_vec()));
        }
        Err(format!("unsupported public key algorithm {oid}"))
    }

    /// The card algorithm this key needs, if the card has one for it.
    pub fn algorithm(&self) -> Option<Algorithm> {
        match self {
            // By whole bytes: a 2048-bit key whose modulus has its top bit
            // clear (2047 bits) is still a card's RSA 2048 key.
            PublicKey::Rsa { modulus, .. } => match modulus_bits(modulus).div_ceil(8) {
                256 => Some(Algorithm::Rsa2048),
                384 => Some(Algorithm::Rsa3072),
                _ => None,
            },
            PublicKey::Ec { curve: Curve::P256, .. } => Some(Algorithm::EccP256),
            PublicKey::Ec { curve: Curve::P384, .. } => Some(Algorithm::EccP384),
            PublicKey::MlDsa87(_) => Some(Algorithm::MlDsa87),
            PublicKey::MlKem1024(_) => Some(Algorithm::MlKem1024),
        }
    }

    pub fn curve(&self) -> Option<Curve> {
        match self {
            PublicKey::Ec { curve, .. } => Some(*curve),
            _ => None,
        }
    }
}

/// A key on a card: its slot, algorithm and certificate.
#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub slot: Slot,
    pub algorithm: Algorithm,
    pub public: PublicKey,
    pub certificate: Vec<u8>,
    /// SHA-256 over the DER certificate. It ties a key name to one card.
    pub cert_hash: [u8; 32],
    /// The certificate subject's common name, for prompts and listings.
    pub holder: String,
}

impl KeyInfo {
    /// Read a slot's certificate. Fails when the certificate cannot be
    /// parsed, names a key the card cannot hold in that slot, or uses an
    /// algorithm the provider does not support.
    pub fn from_certificate(slot: Slot, der: &[u8]) -> Result<KeyInfo, String> {
        let cert = Certificate::from_der(der).map_err(|e| format!("certificate: {e}"))?;
        let public = PublicKey::from_certificate(&cert)?;
        let algorithm = public
            .algorithm()
            .ok_or_else(|| format!("{public:?} is not a size a PIV card holds"))?;
        if !slot.allows(algorithm) {
            return Err(format!("slot {:02X} cannot hold {}", slot.id(), algorithm.name()));
        }
        let holder = cert
            .tbs_certificate()
            .subject()
            .common_name()
            .ok()
            .flatten()
            .map(|cn| cn.value().into_owned())
            .unwrap_or_else(|| cert.tbs_certificate().subject().to_string());
        Ok(KeyInfo {
            slot,
            algorithm,
            public,
            certificate: der.to_vec(),
            cert_hash: Sha256::digest(der).into(),
            holder,
        })
    }

    /// The name Windows uses to open the key: the slot and the first 16
    /// bytes of the certificate's SHA-256, `9A-0123...`.
    pub fn name(&self) -> String {
        format!("{:02X}-{}", self.slot.id(), hex::encode_upper(&self.cert_hash[..16]))
    }

    fn is_agreement_key(&self) -> bool {
        self.algorithm.is_ecc() && self.slot.role() == Role::KeyManagement
    }

    /// NCRYPT_ALGORITHM_GROUP_PROPERTY. "MLDSA" and "MLKEM" are the values
    /// Windows uses (NCRYPT_MLDSA_ALGORITHM_GROUP, NCRYPT_MLKEM_ALGORITHM_GROUP).
    pub fn cng_group(&self) -> &'static str {
        match self.algorithm {
            Algorithm::Rsa2048 | Algorithm::Rsa3072 => "RSA",
            Algorithm::EccP256 | Algorithm::EccP384 if self.is_agreement_key() => "ECDH",
            Algorithm::EccP256 | Algorithm::EccP384 => "ECDSA",
            Algorithm::MlDsa87 => "MLDSA",
            Algorithm::MlKem1024 => "MLKEM",
        }
    }

    /// NCRYPT_ALGORITHM_PROPERTY: a CNG algorithm identifier.
    pub fn cng_algorithm(&self) -> &'static str {
        let agree = self.is_agreement_key();
        match self.algorithm {
            Algorithm::Rsa2048 | Algorithm::Rsa3072 => "RSA",
            Algorithm::EccP256 if agree => "ECDH_P256",
            Algorithm::EccP384 if agree => "ECDH_P384",
            Algorithm::EccP256 => "ECDSA_P256",
            Algorithm::EccP384 => "ECDSA_P384",
            Algorithm::MlDsa87 => "ML-DSA",
            Algorithm::MlKem1024 => "ML-KEM",
        }
    }

    /// NCRYPT_LENGTH_PROPERTY in bits. For ML-DSA and ML-KEM this is the
    /// size of the encoded public key, as BCRYPT_PUBLIC_KEY_LENGTH defines
    /// it; Microsoft does not document a key length for them.
    pub fn bits(&self) -> u32 {
        match &self.public {
            PublicKey::Rsa { modulus, .. } => modulus_bits(modulus) as u32,
            PublicKey::Ec { curve, .. } => curve.bits(),
            PublicKey::MlDsa87(key) | PublicKey::MlKem1024(key) => key.len() as u32 * 8,
        }
    }

    /// Bytes in the RSA modulus.
    pub fn rsa_len(&self) -> Option<usize> {
        match &self.public {
            PublicKey::Rsa { modulus, .. } => Some(modulus_bits(modulus).div_ceil(8)),
            _ => None,
        }
    }

    /// NCRYPT_KEY_USAGE_PROPERTY. The role decides: key management keys
    /// decrypt or agree keys, the others sign.
    pub fn usage(&self) -> u32 {
        match self.algorithm {
            Algorithm::MlKem1024 => 0,
            Algorithm::MlDsa87 => ALLOW_SIGNING,
            Algorithm::Rsa2048 | Algorithm::Rsa3072 if self.slot.role() == Role::KeyManagement => ALLOW_DECRYPT,
            _ if self.is_agreement_key() => ALLOW_KEY_AGREEMENT,
            _ => ALLOW_SIGNING,
        }
    }

    /// Signature size in bytes, for keys that sign.
    pub fn signature_len(&self) -> Option<usize> {
        if self.usage() & ALLOW_SIGNING == 0 {
            return None;
        }
        match &self.public {
            PublicKey::Rsa { .. } => self.rsa_len(),
            PublicKey::Ec { curve, .. } => Some(2 * curve.field_len()),
            PublicKey::MlDsa87(_) => Some(ML_DSA_87_SIGNATURE_LEN),
            PublicKey::MlKem1024(_) => None,
        }
    }

    /// "PIV authentication key 9A (ECC P-384)".
    pub fn description(&self) -> String {
        let kind = if self.slot.is_post_quantum() {
            "post-quantum "
        } else {
            ""
        };
        format!(
            "{kind}{} key {:02X} ({})",
            self.slot.name(),
            self.slot.id(),
            self.algorithm.name()
        )
    }
}

/// A key name as a caller passes it to NCryptOpenKey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyName {
    /// From the smart card form `\\.\<reader>\<key>`.
    pub reader: Option<String>,
    pub slot: Slot,
    /// The certificate hash prefix. A bare slot (`9A`) means the key in
    /// that slot on the first card found.
    pub id: Option<[u8; 16]>,
}

impl KeyName {
    pub fn parse(name: &str) -> Option<KeyName> {
        let (reader, key) = match name.strip_prefix(r"\\.\") {
            Some(rest) => {
                let (reader, key) = rest.rsplit_once('\\')?;
                (Some(reader.to_owned()), key)
            }
            None => (None, name),
        };
        let (slot, id) = match key.split_once('-') {
            Some((slot, id)) => (slot, Some(id)),
            None => (key, None),
        };
        if slot.len() != 2 {
            return None;
        }
        let slot = Slot::from_id(u8::from_str_radix(slot, 16).ok()?)?;
        let id = match id {
            Some(hex_id) => Some(hex::decode(hex_id).ok()?.try_into().ok()?),
            None => None,
        };
        Some(KeyName { reader, slot, id })
    }

    pub fn matches(&self, reader: &str, info: &KeyInfo) -> bool {
        self.reader.as_deref().is_none_or(|r| r == reader)
            && info.slot == self.slot
            && self.id.is_none_or(|id| info.cert_hash[..16] == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_public_keys_parse_with_long_lengths() {
        let mut n = vec![0x00, 0xC3];
        n.resize(257, 0x11);
        let mut body = vec![0x02, 0x82, 0x01, 0x01];
        body.extend_from_slice(&n);
        body.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut der = vec![0x30, 0x82];
        der.extend_from_slice(&(body.len() as u16).to_be_bytes());
        der.extend_from_slice(&body);
        let PublicKey::Rsa { modulus, exponent } = parse_rsa_public_key(&der).unwrap() else {
            panic!("RSA key")
        };
        assert_eq!((modulus.len(), modulus_bits(&modulus)), (256, 2048));
        assert_eq!(exponent, [1, 0, 1]);
        assert!(parse_rsa_public_key(&der[..der.len() - 1]).is_none());
        assert_eq!(modulus_bits(&[0x00, 0x01, 0xFF]), 9);
        assert_eq!(modulus_bits(&[]), 0);
    }

    #[test]
    fn key_names_parse_in_every_form() {
        let name = KeyName::parse("9A-00112233445566778899AABBCCDDEEFF").unwrap();
        assert_eq!(name.slot, Slot::Authentication);
        assert_eq!(name.id.unwrap()[15], 0xFF);
        assert_eq!(name.reader, None);
        let lower = KeyName::parse("ba-00112233445566778899aabbccddeeff").unwrap();
        assert_eq!((lower.slot, lower.id), (Slot::PqAuthentication, name.id));
        let bare = KeyName::parse("9D").unwrap();
        assert_eq!((bare.slot, bare.id), (Slot::KeyManagement, None));
        let scard = KeyName::parse(r"\\.\Yubico YubiKey CCID 0\9C").unwrap();
        assert_eq!(scard.reader.as_deref(), Some("Yubico YubiKey CCID 0"));
        assert_eq!(scard.slot, Slot::Signature);
        for bad in [
            "",
            "9",
            "9B",
            "XX",
            "9A-12",
            "9A-zz112233445566778899AABBCCDDEEFF",
            r"\\.\reader",
        ] {
            assert!(KeyName::parse(bad).is_none(), "{bad}");
        }
    }
}
