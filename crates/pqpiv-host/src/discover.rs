//! What is on a card: which slots hold certificates, and the key each one
//! names, read from the certificate's SubjectPublicKeyInfo.
//!
//! The classical slots (9A, 9C, 9D, 9E) are the same on every PIV card. The
//! post-quantum ones are not standard yet: NIST's working drafts of
//! SP 800-73-6 and SP 800-78-6 leave their key references, certificate
//! containers and algorithm identifiers open, so each maker that ships
//! post-quantum PIV keys picks its own for now. A [`PqProfile`] describes one
//! maker's choice. SafeCAC's is [`SAFECAC`]; when another maker publishes
//! theirs, add it to [`PQ_PROFILES`] and discovery reads those containers
//! on the cards it recognises.

use pqpiv_core::consts::{ALG_ML_DSA_87, ALG_ML_KEM_1024};
use pqpiv_core::{Algorithm, Role, Slot};

use crate::{Application, CardError, PivClient, Transport};

/// One maker's post-quantum key layout.
pub struct PqProfile {
    pub name: &'static str,
    /// Whether a card follows this layout, from its answer to SELECT.
    pub detect: fn(&Application) -> bool,
    /// Its post-quantum key references and certificate containers.
    pub slots: fn() -> Vec<PqSlot>,
    /// The algorithm identifier the card takes for ML-DSA-87.
    pub ml_dsa_87: u8,
    /// The algorithm identifier the card takes for ML-KEM-1024.
    pub ml_kem_1024: u8,
}

/// A post-quantum key slot in a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSlot {
    pub key_reference: u8,
    pub object: u32,
    pub role: Role,
    /// The same slot as `pqpiv_core` names it, when the profile's
    /// identifiers are SafeCAC's and [`PivClient`]'s slot methods apply.
    pub slot: Option<Slot>,
}

impl PqProfile {
    /// The algorithm identifier this profile uses for `algorithm`.
    pub fn algorithm_id(&self, algorithm: Algorithm) -> u8 {
        match algorithm {
            Algorithm::MlDsa87 => self.ml_dsa_87,
            Algorithm::MlKem1024 => self.ml_kem_1024,
            classical => classical.id(),
        }
    }
}

/// SafeCAC: BA, BC, BD and BE beside 9A, 9C, 9D and 9E, with the
/// provisional identifiers of `pqpiv_core::consts`. A SafeCAC card lists
/// ML-DSA-87 or ML-KEM-1024 among its algorithms at SELECT.
pub const SAFECAC: PqProfile = PqProfile {
    name: "SafeCAC",
    detect: safecac_detect,
    slots: safecac_slots,
    ml_dsa_87: ALG_ML_DSA_87,
    ml_kem_1024: ALG_ML_KEM_1024,
};

fn safecac_detect(app: &Application) -> bool {
    app.algorithms.contains(&ALG_ML_DSA_87) || app.algorithms.contains(&ALG_ML_KEM_1024)
}

fn safecac_slots() -> Vec<PqSlot> {
    Slot::ALL
        .into_iter()
        .filter(|s| s.is_post_quantum())
        .map(|s| PqSlot {
            key_reference: s.id(),
            object: s.certificate_object(),
            role: s.role(),
            slot: Some(s),
        })
        .collect()
}

/// Every post-quantum layout discovery knows, tried in order. This is the
/// hook for other makers: add a profile once its key references,
/// certificate containers and algorithm identifiers are published.
pub const PQ_PROFILES: &[&PqProfile] = &[&SAFECAC];

/// The classical PIV slots, the same on every card.
const CLASSICAL: [Slot; 4] = [
    Slot::Authentication,
    Slot::Signature,
    Slot::KeyManagement,
    Slot::CardAuthentication,
];

/// A certificate on the card and the key it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardKey {
    pub key_reference: u8,
    /// The slot, when it is one this crate can drive by name.
    pub slot: Option<Slot>,
    /// The data object that holds the certificate.
    pub object: u32,
    pub role: Role,
    /// The post-quantum profile the slot belongs to; `None` for the
    /// classical slots.
    pub profile: Option<&'static str>,
    /// The key's algorithm, when it is one PIV (or the profile) defines.
    pub algorithm: Option<Algorithm>,
    /// The algorithm identifier to send for this key, when known.
    pub algorithm_id: Option<u8>,
    /// A readable name for the key: "ECC P-384", "RSA 4096", or the OID.
    pub key_name: String,
    /// The DER certificate, decompressed.
    pub certificate: Vec<u8>,
}

impl CardKey {
    pub fn is_post_quantum(&self) -> bool {
        self.algorithm.is_some_and(Algorithm::is_post_quantum)
    }
}

/// What discovery found.
#[derive(Clone, Debug, Default)]
pub struct Discovery {
    pub application: Application,
    /// The names of the post-quantum profiles the card follows.
    pub profiles: Vec<&'static str>,
    /// Every slot with a certificate, classical first.
    pub keys: Vec<CardKey>,
}

impl Discovery {
    pub fn key(&self, slot: Slot) -> Option<&CardKey> {
        self.keys.iter().find(|k| k.slot == Some(slot))
    }

    /// The keys a card signs in with, as [`sign_in_keys`] reads them, from
    /// what was already read: post-quantum ML-DSA-87 authentication keys,
    /// then the RSA or ECC key in 9A.
    pub fn sign_in_keys(&self) -> Vec<CardKey> {
        let pq = self.keys.iter().filter(|key| {
            key.profile.is_some() && key.role == Role::Authentication && key.algorithm == Some(Algorithm::MlDsa87)
        });
        let classical = self.keys.iter().filter(|key| {
            key.profile.is_none()
                && key.slot == Some(Slot::Authentication)
                && key.algorithm.is_some_and(|a| a.is_rsa() || a.is_ecc())
        });
        pq.chain(classical).cloned().collect()
    }
}

/// Read every certificate on the card: the four classical slots, and the
/// post-quantum slots of each profile the card follows.
pub fn discover<T: Transport>(card: &mut PivClient<T>) -> Result<Discovery, CardError> {
    let mut found = Discovery {
        application: card.application().clone(),
        ..Discovery::default()
    };
    for slot in CLASSICAL {
        if let Some(key) = read_classical(card, slot)? {
            found.keys.push(key);
        }
    }
    for profile in detected(card.application()) {
        found.profiles.push(profile.name);
        for slot in (profile.slots)() {
            if let Some(key) = read_pq(card, profile, slot)? {
                found.keys.push(key);
            }
        }
    }
    Ok(found)
}

/// The key to sign in with: the post-quantum PIV authentication key (ML-DSA-87)
/// when the card has one, otherwise the classical one in 9A when it is an
/// ECC P-256, P-384, RSA 2048 or RSA 3072 key. Reads only the containers it
/// needs.
pub fn sign_in_key<T: Transport>(card: &mut PivClient<T>) -> Result<Option<CardKey>, CardError> {
    for profile in detected(card.application()) {
        for slot in (profile.slots)().into_iter().filter(|s| s.role == Role::Authentication) {
            if let Some(key) = read_pq(card, profile, slot)? {
                if key.algorithm == Some(Algorithm::MlDsa87) {
                    return Ok(Some(key));
                }
            }
        }
    }
    Ok(read_classical(card, Slot::Authentication)?
        .filter(|key| key.algorithm.is_some_and(|a| a.is_rsa() || a.is_ecc())))
}

/// Every key the card could sign in with, for a certificate chooser: the
/// ML-DSA-87 authentication keys of the post-quantum profiles it follows,
/// then its classical PIV authentication key (9A). [`sign_in_key`] is the
/// first of these, and stops reading there.
pub fn sign_in_keys<T: Transport>(card: &mut PivClient<T>) -> Result<Vec<CardKey>, CardError> {
    let mut keys = Vec::new();
    for profile in detected(card.application()) {
        for slot in (profile.slots)().into_iter().filter(|s| s.role == Role::Authentication) {
            if let Some(key) = read_pq(card, profile, slot)? {
                if key.algorithm == Some(Algorithm::MlDsa87) {
                    keys.push(key);
                }
            }
        }
    }
    let classical = read_classical(card, Slot::Authentication)?
        .filter(|key| key.algorithm.is_some_and(|a| a.is_rsa() || a.is_ecc()));
    keys.extend(classical);
    Ok(keys)
}

/// The post-quantum profiles a card follows.
pub fn detected(app: &Application) -> Vec<&'static PqProfile> {
    PQ_PROFILES.iter().copied().filter(|p| (p.detect)(app)).collect()
}

/// The certificate in `object`, or `None` when the card has none there or
/// will not say: a card that refuses a container it does not know (6A80,
/// 6A86 and the like) simply has no key there.
fn read<T: Transport>(card: &mut PivClient<T>, object: u32) -> Result<Option<Vec<u8>>, CardError> {
    match card.certificate_in(object) {
        Ok(found) => Ok(found),
        Err(CardError::Status(_) | CardError::Malformed) => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_classical<T: Transport>(card: &mut PivClient<T>, slot: Slot) -> Result<Option<CardKey>, CardError> {
    let Some(certificate) = read(card, slot.certificate_object())? else {
        return Ok(None);
    };
    let key = certificate_key(&certificate);
    let algorithm = key.algorithm.filter(|a| !a.is_post_quantum());
    Ok(Some(CardKey {
        key_reference: slot.id(),
        slot: Some(slot),
        object: slot.certificate_object(),
        role: slot.role(),
        profile: None,
        algorithm,
        algorithm_id: algorithm.map(Algorithm::id),
        key_name: key.name,
        certificate,
    }))
}

fn read_pq<T: Transport>(
    card: &mut PivClient<T>,
    profile: &PqProfile,
    slot: PqSlot,
) -> Result<Option<CardKey>, CardError> {
    let Some(certificate) = read(card, slot.object)? else {
        return Ok(None);
    };
    let key = certificate_key(&certificate);
    let algorithm = key.algorithm.filter(|a| a.is_post_quantum());
    Ok(Some(CardKey {
        key_reference: slot.key_reference,
        slot: slot.slot,
        object: slot.object,
        role: slot.role,
        profile: Some(profile.name),
        algorithm,
        algorithm_id: algorithm.map(|a| profile.algorithm_id(a)),
        key_name: key.name,
        certificate,
    }))
}

/// The key a certificate names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateKey {
    /// The PIV algorithm, for the key types a PIV card holds.
    pub algorithm: Option<Algorithm>,
    /// "RSA 2048", "ECC P-384", "ML-DSA-87", "RSA 4096", "ECC P-521",
    /// "Ed25519", the OID of anything else, or "unreadable".
    pub name: String,
}

const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
/// id-ml-dsa-87 (RFC 9881).
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// id-alg-ml-kem-1024 (RFC 9936).
const OID_ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

/// The key in a DER certificate. The certificate is walked only as far as
/// its SubjectPublicKeyInfo, so encoding quirks elsewhere do not matter.
pub fn certificate_key(der: &[u8]) -> CertificateKey {
    spki_key(der).unwrap_or_else(|| CertificateKey {
        algorithm: None,
        name: "unreadable".into(),
    })
}

fn spki_key(der: &[u8]) -> Option<CertificateKey> {
    let (certificate, _) = der::expect(der, 0x30)?;
    let (tbs, _) = der::expect(certificate, 0x30)?;
    let mut rest = tbs;
    // version [0], serialNumber, signature, issuer, validity, subject.
    if rest.first() == Some(&0xA0) {
        rest = der::read(rest)?.2;
    }
    for _ in 0..5 {
        rest = der::read(rest)?.2;
    }
    let (spki, _) = der::expect(rest, 0x30)?;
    let (algorithm, after) = der::expect(spki, 0x30)?;
    let (oid, parameters) = der::expect(algorithm, 0x06)?;
    let (bits, _) = der::expect(after, 0x03)?;
    let known = |algorithm, name: &str| {
        Some(CertificateKey {
            algorithm,
            name: name.to_owned(),
        })
    };
    match oid {
        OID_RSA => {
            let (algorithm, name) = rsa_size(rsa_modulus_bits(bits)?);
            known(algorithm, &name)
        }
        OID_EC => match der::expect(parameters, 0x06)?.0 {
            OID_P256 => known(Some(Algorithm::EccP256), "ECC P-256"),
            OID_P384 => known(Some(Algorithm::EccP384), "ECC P-384"),
            OID_P521 => known(None, "ECC P-521"),
            curve => known(None, &format!("ECC {}", der::oid_string(curve))),
        },
        OID_ML_DSA_87 => known(Some(Algorithm::MlDsa87), "ML-DSA-87"),
        OID_ML_KEM_1024 => known(Some(Algorithm::MlKem1024), "ML-KEM-1024"),
        OID_ED25519 => known(None, "Ed25519"),
        other => known(None, &der::oid_string(other)),
    }
}

/// Bits in the modulus of an RSAPublicKey in a BIT STRING's contents.
/// An RSA key's PIV algorithm and name, by its modulus's length in bytes:
/// cards size RSA keys in whole blocks, and some generate a 2048-bit key
/// whose modulus happens to have its top bit clear (2047 bits). That is
/// still a 256-byte RSA 2048 key, and signs as one.
fn rsa_size(modulus_bits: usize) -> (Option<Algorithm>, String) {
    let nominal = modulus_bits.div_ceil(8) * 8;
    let algorithm = match nominal {
        2048 => Some(Algorithm::Rsa2048),
        3072 => Some(Algorithm::Rsa3072),
        _ => None,
    };
    (algorithm, format!("RSA {nominal}"))
}

fn rsa_modulus_bits(bit_string: &[u8]) -> Option<usize> {
    let (&unused, key) = bit_string.split_first()?;
    if unused != 0 {
        return None;
    }
    let (sequence, _) = der::expect(key, 0x30)?;
    let (modulus, _) = der::expect(sequence, 0x02)?;
    let start = modulus.iter().position(|&b| b != 0)?;
    let significant = &modulus[start..];
    Some(significant.len() * 8 - significant[0].leading_zeros() as usize)
}

/// Just enough DER to walk to a SubjectPublicKeyInfo.
mod der {
    /// One element: tag, contents, what follows. Single-byte tags, definite
    /// lengths up to four bytes.
    pub fn read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        if tag & 0x1F == 0x1F {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let length = match first {
            0..=0x7F => first as usize,
            0x81..=0x84 => {
                let count = (first & 0x7F) as usize;
                let bytes = rest.get(..count)?;
                rest = &rest[count..];
                bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize)
            }
            _ => return None,
        };
        let contents = rest.get(..length)?;
        Some((tag, contents, &rest[length..]))
    }

    /// The contents of an element that must have `tag`, and what follows.
    pub fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (found, contents, rest) = read(input)?;
        (found == tag).then_some((contents, rest))
    }

    /// Dotted form of an encoded OID, for keys with no name here.
    pub fn oid_string(encoded: &[u8]) -> String {
        let mut arcs = Vec::new();
        let mut value = 0u64;
        for &b in encoded {
            value = (value << 7) | u64::from(b & 0x7F);
            if b & 0x80 == 0 {
                if arcs.is_empty() {
                    let first = (value / 40).min(2);
                    arcs.push(first);
                    arcs.push(value - first * 40);
                } else {
                    arcs.push(value);
                }
                value = 0;
            }
        }
        arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate skeleton around a SubjectPublicKeyInfo: just the
    /// fields discovery walks over.
    fn wrap(spki: &[u8]) -> Vec<u8> {
        let tlv = |tag: u8, value: &[u8]| {
            let mut out = vec![tag];
            if value.len() < 0x80 {
                out.push(value.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(value);
            out
        };
        let mut tbs = tlv(0xA0, &tlv(0x02, &[2]));
        tbs.extend(tlv(0x02, &[1, 2, 3]));
        tbs.extend(tlv(0x30, &tlv(0x06, OID_EC)));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend_from_slice(spki);
        let mut cert = tlv(0x30, &tbs);
        cert.extend(tlv(0x30, &tlv(0x06, OID_EC)));
        cert.extend(tlv(0x03, &[0, 1, 2]));
        tlv(0x30, &cert)
    }

    fn spki(oid: &[u8], parameters: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
        let mut algorithm = vec![0x06, oid.len() as u8];
        algorithm.extend_from_slice(oid);
        if let Some(p) = parameters {
            algorithm.extend_from_slice(p);
        }
        let mut body = vec![0x30, algorithm.len() as u8];
        body.extend(algorithm);
        body.push(0x03);
        let bits_len = key.len() + 1;
        if bits_len < 0x80 {
            body.push(bits_len as u8);
        } else {
            body.push(0x82);
            body.extend_from_slice(&(bits_len as u16).to_be_bytes());
        }
        body.push(0);
        body.extend_from_slice(key);
        let mut out = vec![0x30, 0x82];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    fn rsa_key(modulus_bytes: usize, top: u8) -> Vec<u8> {
        let mut modulus = vec![0x00, top];
        modulus.resize(modulus_bytes + 1, 0xAB);
        let mut ints = vec![0x02, 0x82];
        ints.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        ints.extend(modulus);
        ints.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut key = vec![0x30, 0x82];
        key.extend_from_slice(&(ints.len() as u16).to_be_bytes());
        key.extend(ints);
        key
    }

    #[test]
    fn names_every_key_a_piv_card_holds() {
        let curve = |oid: &[u8]| {
            let mut p = vec![0x06, oid.len() as u8];
            p.extend_from_slice(oid);
            p
        };
        let cases: [(Vec<u8>, Option<Algorithm>, &str); 10] = [
            (
                spki(OID_RSA, Some(&[0x05, 0x00]), &rsa_key(256, 0xC1)),
                Some(Algorithm::Rsa2048),
                "RSA 2048",
            ),
            // A 2048-bit key whose modulus has its top bit clear, as a
            // Taglio PIVKey C915 made one: still 256 bytes, still RSA 2048.
            (
                spki(OID_RSA, Some(&[0x05, 0x00]), &rsa_key(256, 0x7F)),
                Some(Algorithm::Rsa2048),
                "RSA 2048",
            ),
            (
                spki(OID_RSA, Some(&[0x05, 0x00]), &rsa_key(384, 0x80)),
                Some(Algorithm::Rsa3072),
                "RSA 3072",
            ),
            (
                spki(OID_RSA, Some(&[0x05, 0x00]), &rsa_key(512, 0xF0)),
                None,
                "RSA 4096",
            ),
            (
                spki(OID_EC, Some(&curve(OID_P256)), &[4; 65]),
                Some(Algorithm::EccP256),
                "ECC P-256",
            ),
            (
                spki(OID_EC, Some(&curve(OID_P384)), &[4; 97]),
                Some(Algorithm::EccP384),
                "ECC P-384",
            ),
            (spki(OID_EC, Some(&curve(OID_P521)), &[4; 133]), None, "ECC P-521"),
            (
                spki(OID_ML_DSA_87, None, &[7; 2592]),
                Some(Algorithm::MlDsa87),
                "ML-DSA-87",
            ),
            (
                spki(OID_ML_KEM_1024, None, &[7; 1568]),
                Some(Algorithm::MlKem1024),
                "ML-KEM-1024",
            ),
            // id-ml-dsa-65: a key this card does not hold, named by its OID.
            (
                spki(
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
                    None,
                    &[7; 1952],
                ),
                None,
                "2.16.840.1.101.3.4.3.18",
            ),
        ];
        for (spki, algorithm, name) in cases {
            let key = certificate_key(&wrap(&spki));
            assert_eq!((key.algorithm, key.name.as_str()), (algorithm, name));
        }
        assert_eq!(certificate_key(b"\x30\x03\x02\x01").name, "unreadable");
    }
}
