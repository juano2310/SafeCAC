//! Is this chain one we accept? Path validation against trust anchors.
//!
//! Each stack is validated on its own: [`validate_chain`] accepts ML-DSA-87
//! only, [`validate_classical_chain`] ECDSA (P-256, P-384) and RSA only, so a
//! post-quantum listener can never be talked into a classical chain. The
//! checks are the RFC 5280 ones a
//! small closed PKI needs: signatures, validity windows, name chaining, CA
//! flags and path length, key usage, and no unrecognised critical extension.
//! Name constraints and policy processing are not implemented, so a
//! certificate that marks either critical is refused. Revocation is not
//! checked here.
//!
//! Every refusal carries a stable `reason` code that the identity provider
//! shows to the person and writes to its log.

use std::time::Duration;

use const_oid::AssociatedOid;
use der::asn1::ObjectIdentifier;
use der::Encode;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::Certificate;

use crate::oids;

pub const MAX_CHAIN_DEPTH: usize = 6;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}: {detail}")]
pub struct ValidationError {
    pub reason: &'static str,
    pub detail: String,
}

impl ValidationError {
    pub fn new(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

type Result<T> = std::result::Result<T, ValidationError>;

fn untrusted(detail: impl Into<String>) -> ValidationError {
    ValidationError::new("untrusted_chain", detail)
}

fn is_ca(cert: &Certificate) -> bool {
    matches!(cert.tbs_certificate().get_extension::<BasicConstraints>(), Ok(Some((_, bc))) if bc.ca)
}

fn in_validity(cert: &Certificate, now: Duration) -> std::result::Result<(), &'static str> {
    let validity = cert.tbs_certificate().validity();
    if now > validity.not_after.to_unix_duration() {
        return Err("certificate_expired");
    }
    if now < validity.not_before.to_unix_duration() {
        return Err("certificate_not_yet_valid");
    }
    Ok(())
}

/// The raw ML-DSA-87 public key in a certificate, if that is what it holds.
pub fn mldsa87_public_key(cert: &Certificate) -> Option<&[u8]> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    (spki.algorithm.oid == oids::ML_DSA_87 && spki.algorithm.parameters.is_none())
        .then(|| spki.subject_public_key.as_bytes())
        .flatten()
}

/// Pure ML-DSA-87 verification with an empty context string.
pub fn mldsa87_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(public) = EncodedVerifyingKey::<MlDsa87>::try_from(public) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public).verify_with_context(message, &[], &signature)
}

/// Which algorithms a chain may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stack {
    PostQuantum,
    Classical,
}

/// Does `issuer`'s key verify the signature on `cert`?
fn signed_by(cert: &Certificate, issuer: &Certificate, stack: Stack) -> bool {
    let alg = cert.signature_algorithm();
    if alg != cert.tbs_certificate().signature() {
        return false;
    }
    let (Some(signature), Ok(tbs)) = (cert.signature().as_bytes(), cert.tbs_certificate().to_der()) else {
        return false;
    };
    match stack {
        Stack::PostQuantum => {
            alg.oid == oids::ML_DSA_87
                && mldsa87_public_key(issuer).is_some_and(|pk| mldsa87_verify(pk, &tbs, signature))
        }
        Stack::Classical => classical_verify(issuer, alg.oid, &tbs, signature),
    }
}

/// The issuer's public key as DER SubjectPublicKeyInfo.
fn spki_der(cert: &Certificate) -> Option<Vec<u8>> {
    cert.tbs_certificate().subject_public_key_info().to_der().ok()
}

/// ECDSA with the hash that matches the curve, or RSA PKCS #1 v1.5 with SHA-256.
fn classical_verify(issuer: &Certificate, alg: ObjectIdentifier, tbs: &[u8], signature: &[u8]) -> bool {
    spki_der(issuer).is_some_and(|spki| classical_verify_key(&spki, alg, tbs, signature))
}

/// [`classical_verify`] with the signer's public key as DER
/// SubjectPublicKeyInfo, such as a certificate request's own.
pub(crate) fn classical_verify_key(spki: &[u8], alg: ObjectIdentifier, tbs: &[u8], signature: &[u8]) -> bool {
    use p384::pkcs8::DecodePublicKey;
    use sha2::Digest;
    match alg {
        oids::ECDSA_WITH_SHA384 => {
            use p384::ecdsa::signature::Verifier;
            let (Ok(key), Ok(sig)) = (
                p384::ecdsa::VerifyingKey::from_public_key_der(spki),
                p384::ecdsa::Signature::from_der(signature),
            ) else {
                return false;
            };
            key.verify(tbs, &sig).is_ok()
        }
        oids::ECDSA_WITH_SHA256 => {
            use p256::ecdsa::signature::Verifier;
            let (Ok(key), Ok(sig)) = (
                p256::ecdsa::VerifyingKey::from_public_key_der(spki),
                p256::ecdsa::Signature::from_der(signature),
            ) else {
                return false;
            };
            key.verify(tbs, &sig).is_ok()
        }
        oids::SHA256_WITH_RSA => {
            let Ok(key) = rsa::PublicKey::from_public_key_der(spki) else {
                return false;
            };
            rsa::traits::PublicKeyParts::size(&key) >= 256
                && key
                    .verify(
                        rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                        &sha2::Sha256::digest(tbs),
                        signature,
                    )
                    .is_ok()
        }
        _ => false,
    }
}

/// Is the certificate's key one the stack allows? Signing in needs a
/// signature key; `any_card_key` also admits the post-quantum KEM keys a
/// card holds for key management and card authentication.
fn leaf_key_allowed(cert: &Certificate, stack: Stack, any_card_key: bool) -> bool {
    let spki = cert.tbs_certificate().subject_public_key_info();
    match stack {
        Stack::PostQuantum => {
            mldsa87_public_key(cert).is_some()
                || (any_card_key && spki.algorithm.oid == oids::ML_KEM_1024 && spki.algorithm.parameters.is_none())
        }
        Stack::Classical => match spki.algorithm.oid {
            oids::EC_PUBLIC_KEY => spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .is_some_and(|curve| curve == oids::SECP256R1 || curve == oids::SECP384R1),
            oids::RSA_ENCRYPTION => spki_der(cert).is_some_and(|der| {
                use p384::pkcs8::DecodePublicKey;
                rsa::PublicKey::from_public_key_der(&der).is_ok_and(|k| rsa::traits::PublicKeyParts::size(&k) >= 256)
            }),
            _ => false,
        },
    }
}

const KNOWN_EXTENSIONS: [ObjectIdentifier; 6] = [
    BasicConstraints::OID,
    KeyUsage::OID,
    ExtendedKeyUsage::OID,
    SubjectAltName::OID,
    SubjectKeyIdentifier::OID,
    AuthorityKeyIdentifier::OID,
];

fn check_critical_extensions(cert: &Certificate) -> Result<()> {
    for ext in cert
        .tbs_certificate()
        .extensions()
        .map(|e| e.iter())
        .into_iter()
        .flatten()
    {
        if ext.critical && !KNOWN_EXTENSIONS.contains(&ext.extn_id) {
            return Err(untrusted(format!("unrecognised critical extension {}", ext.extn_id)));
        }
    }
    Ok(())
}

/// Checks on a certificate used as an issuer, `below` CA certificates under it.
fn check_issuer(cert: &Certificate, now: Duration, below: usize) -> Result<()> {
    let subject = cert.tbs_certificate().subject();
    let bc = match cert.tbs_certificate().get_extension::<BasicConstraints>() {
        Ok(Some((_, bc))) if bc.ca => bc,
        _ => return Err(ValidationError::new("not_a_ca", format!("{subject} is not a CA"))),
    };
    if bc.path_len_constraint.is_some_and(|max| below > max as usize) {
        return Err(untrusted(format!("path length constraint of {subject} exceeded")));
    }
    if let Ok(Some((_, usage))) = cert.tbs_certificate().get_extension::<KeyUsage>() {
        if !usage.0.contains(KeyUsages::KeyCertSign) {
            return Err(untrusted(format!("{subject} may not sign certificates")));
        }
    }
    in_validity(cert, now).map_err(|why| untrusted(format!("{subject}: {why}")))?;
    check_critical_extensions(cert)
}

/// Validate an ML-DSA-87 `leaf` up to one of `anchors`, using
/// `intermediates` (from the peer or from configuration; none of them is
/// trusted) to build the path. `now` is the time since the Unix epoch.
/// Returns the path, leaf first.
pub fn validate_chain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    now: Duration,
    required_ekus: &[ObjectIdentifier],
) -> Result<Vec<Certificate>> {
    validate(
        leaf,
        intermediates,
        anchors,
        now,
        required_ekus,
        Stack::PostQuantum,
        false,
    )
}

/// The same for the classical stack: ECDSA P-256/P-384 and RSA (2048 bits or
/// more) keys and signatures, and nothing post-quantum.
pub fn validate_classical_chain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    now: Duration,
    required_ekus: &[ObjectIdentifier],
) -> Result<Vec<Certificate>> {
    validate(
        leaf,
        intermediates,
        anchors,
        now,
        required_ekus,
        Stack::Classical,
        false,
    )
}

/// Validate any of a card's certificates (signature, key management or card
/// authentication keys included) to the anchors of its stack. For reports
/// such as `pqpki show`, not for deciding who signs in.
pub fn validate_card_certificate(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    now: Duration,
    stack: Stack,
) -> Result<Vec<Certificate>> {
    validate(leaf, intermediates, anchors, now, &[], stack, true)
}

fn validate(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    now: Duration,
    required_ekus: &[ObjectIdentifier],
    stack: Stack,
    any_card_key: bool,
) -> Result<Vec<Certificate>> {
    if anchors.is_empty() {
        return Err(ValidationError::new(
            "no_trust_anchors",
            "no trust anchor is configured",
        ));
    }
    in_validity(leaf, now)
        .map_err(|reason| ValidationError::new(reason, leaf.tbs_certificate().subject().to_string()))?;
    if is_ca(leaf) {
        return Err(ValidationError::new("leaf_is_ca", "a CA certificate cannot sign in"));
    }
    if !required_ekus.is_empty() {
        let present = match leaf.tbs_certificate().get_extension::<ExtendedKeyUsage>() {
            Ok(Some((_, eku))) => eku.0,
            _ => Vec::new(),
        };
        let missing: Vec<String> = required_ekus
            .iter()
            .filter(|o| !present.contains(o))
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            return Err(ValidationError::new(
                "missing_eku",
                format!("certificate lacks {}", missing.join(", ")),
            ));
        }
    }
    if !leaf_key_allowed(leaf, stack, any_card_key) {
        return Err(ValidationError::new(
            "unsupported_algorithm",
            match stack {
                Stack::PostQuantum => "the certificate key is not ML-DSA-87",
                Stack::Classical => "the certificate key is not ECC P-256, P-384 or RSA",
            },
        ));
    }
    check_critical_extensions(leaf)?;

    let mut path = vec![leaf.clone()];
    loop {
        let current = path.last().expect("path starts with the leaf");
        let issuer_name = current.tbs_certificate().issuer();
        let issued = |c: &&Certificate| c.tbs_certificate().subject() == issuer_name && signed_by(current, c, stack);
        // CA certificates already in the path, not counting the one being added.
        let below = path.len() - 1;
        if let Some(anchor) = anchors.iter().find(issued) {
            check_issuer(anchor, now, below)?;
            path.push(anchor.clone());
            return Ok(path);
        }
        if path.len() >= MAX_CHAIN_DEPTH {
            return Err(untrusted("chain too long"));
        }
        let Some(next) = intermediates.iter().find(issued) else {
            return Err(untrusted(format!(
                "no trusted issuer found for {}",
                current.tbs_certificate().subject()
            )));
        };
        check_issuer(next, now, below)?;
        path.push(next.clone());
    }
}

/// Does the certificate's SAN name this host (a DNS name or an IP address)?
pub fn matches_host(cert: &Certificate, host: &str) -> bool {
    let Ok(Some((_, san))) = cert.tbs_certificate().get_extension::<SubjectAltName>() else {
        return false;
    };
    let ip = host.parse::<std::net::IpAddr>().ok();
    san.0.iter().any(|name| match (name, ip) {
        (GeneralName::DnsName(dns), None) => dns.as_str().eq_ignore_ascii_case(host),
        (GeneralName::IpAddress(octets), Some(ip)) => match ip {
            std::net::IpAddr::V4(v4) => octets.as_bytes() == v4.octets(),
            std::net::IpAddr::V6(v6) => octets.as_bytes() == v6.octets(),
        },
        _ => false,
    })
}

/// Seconds since the Unix epoch, now.
pub fn now() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}
