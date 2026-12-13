//! TLS 1.3 with ML-DSA-87 certificates, and classical client certificates
//! whose keys are on a PIV card.
//!
//! rustls knows the ML-DSA-87 code point (0x0906, draft-ietf-tls-mldsa) but
//! its providers do not sign or verify with it, so this crate supplies both:
//! a [`SigningKey`] over anything that can produce a pure ML-DSA-87
//! signature (a card, a software key), and verifiers built on `pqpki`.
//!
//! A card without a post-quantum key still signs in with its classical PIV
//! authentication key: ECDSA P-256 or P-384, or RSA, with RSA-PSS padding
//! built here over the card's raw RSA operation ([`classical_certified_key`]).
//! The key exchange stays ML-KEM-1024 and the server stays ML-DSA-87; only
//! the client's signature is classical.
//!
//! Settings follow CNSA 2.0 where rustls allows: TLS 1.3 only,
//! TLS_AES_256_GCM_SHA384, ML-KEM-1024 key establishment (X25519MLKEM768 is
//! offered second, for peers without ML-KEM-1024).
#![forbid(unsafe_code)]

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, CommonState, DigitallySignedStruct, DistinguishedName, Error, OtherError,
    ServerConfig, SignatureAlgorithm, SignatureScheme,
};

pub use rustls;

use pqpki::validate::{matches_host, mldsa87_public_key, mldsa87_verify};
use pqpki::{oids, Certificate};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The ML-DSA-87 TLS code point.
pub const ML_DSA_87: SignatureScheme = SignatureScheme::ML_DSA_87;

/// Anything that can produce a pure ML-DSA-87 signature with an empty
/// context string: a PIV card, a token, a software key.
pub trait MlDsa87Signer: Send + Sync + fmt::Debug {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

#[derive(Debug)]
struct Key(Arc<dyn MlDsa87Signer>);

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&ML_DSA_87)
            .then(|| Box::new(SchemeSigner(self.0.clone())) as Box<dyn Signer>)
    }

    /// TLS 1.2 notion with no ML-DSA value; never consulted in TLS 1.3.
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct SchemeSigner(Arc<dyn MlDsa87Signer>);

impl Signer for SchemeSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        ML_DSA_87
    }
}

/// A certificate chain (leaf first) and the signer for the leaf's key.
pub fn certified_key(chain: Vec<CertificateDer<'static>>, signer: Arc<dyn MlDsa87Signer>) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(chain, Arc::new(Key(signer))))
}

/// An ML-DSA-87 key held in memory (the server's key). Hedged signing.
pub struct SoftwareSigner {
    seed: [u8; 32],
}

impl SoftwareSigner {
    pub fn new(seed: [u8; 32]) -> Self {
        Self { seed }
    }
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareSigner(ML-DSA-87)")
    }
}

impl MlDsa87Signer for SoftwareSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).map_err(|e| Error::General(format!("randomness: {e}")))?;
        Ok(pqpiv_soft::mldsa87_sign(&self.seed, message, &rnd))
    }
}

/// A classical key whose private half stays on a card. The card signs a
/// digest the host computed (ECDSA) or exponentiates a block the host padded
/// (RSA): one PIV GENERAL AUTHENTICATE either way, with the input in the
/// challenge (81) and the result in the response (82).
pub trait ClassicalCardKey: Send + Sync + fmt::Debug {
    fn private_operation(&self, input: &[u8]) -> Result<Vec<u8>, Error>;
}

/// The classical keys a client certificate may hold here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassicalKeyType {
    EcdsaP256,
    EcdsaP384,
    Rsa { modulus_bits: usize },
}

/// TLS 1.3 schemes for classical client keys, in order of preference. RSA
/// signs with PSS only: TLS 1.3 has no PKCS #1 v1.5 handshake signatures.
pub const CLASSICAL_SCHEMES: [SignatureScheme; 5] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA512,
];

impl ClassicalKeyType {
    /// The key in a DER certificate, if it is ECC P-256, P-384 or RSA with a
    /// modulus of 256 bytes or more. Some cards make 2048-bit keys whose
    /// modulus has its top bit clear (2047 bits); those are RSA 2048 too.
    pub fn of_certificate(der: &[u8]) -> Option<Self> {
        let cert = pqpki::store::cert_from_der(der).ok()?;
        let spki = cert.tbs_certificate().subject_public_key_info();
        match spki.algorithm.oid {
            oids::EC_PUBLIC_KEY => {
                let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as().ok());
                if curve == Some(oids::SECP256R1) {
                    Some(Self::EcdsaP256)
                } else if curve == Some(oids::SECP384R1) {
                    Some(Self::EcdsaP384)
                } else {
                    None
                }
            }
            oids::RSA_ENCRYPTION => {
                let key = rsa::PublicKey::from_pkcs1_der(spki.subject_public_key.as_bytes()?).ok()?;
                let modulus_bits = key.n().bit_width() as usize;
                (modulus_bits.div_ceil(8) >= 256).then_some(Self::Rsa { modulus_bits })
            }
            _ => None,
        }
    }

    /// The schemes this key can sign with, best first.
    pub fn schemes(self) -> &'static [SignatureScheme] {
        match self {
            Self::EcdsaP256 => &CLASSICAL_SCHEMES[1..2],
            Self::EcdsaP384 => &CLASSICAL_SCHEMES[..1],
            Self::Rsa { .. } => &CLASSICAL_SCHEMES[2..],
        }
    }

    /// "ECDSA P-384", "RSA 2048".
    pub fn name(self) -> String {
        match self {
            Self::EcdsaP256 => "ECDSA P-256".into(),
            Self::EcdsaP384 => "ECDSA P-384".into(),
            // By whole bytes, as cards size their keys.
            Self::Rsa { modulus_bits } => format!("RSA {}", modulus_bits.div_ceil(8) * 8),
        }
    }
}

#[derive(Debug)]
struct ClassicalKey {
    kind: ClassicalKeyType,
    card: Arc<dyn ClassicalCardKey>,
}

impl SigningKey for ClassicalKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.kind.schemes().iter().copied().find(|s| offered.contains(s))?;
        Some(Box::new(ClassicalSigner {
            kind: self.kind,
            scheme,
            card: self.card.clone(),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.kind {
            ClassicalKeyType::Rsa { .. } => SignatureAlgorithm::RSA,
            _ => SignatureAlgorithm::ECDSA,
        }
    }
}

#[derive(Debug)]
struct ClassicalSigner {
    kind: ClassicalKeyType,
    scheme: SignatureScheme,
    card: Arc<dyn ClassicalCardKey>,
}

impl Signer for ClassicalSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let modulus_bits = match self.kind {
            ClassicalKeyType::Rsa { modulus_bits } => modulus_bits,
            _ => 0,
        };
        let input = match self.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => Sha256::digest(message).to_vec(),
            SignatureScheme::ECDSA_NISTP384_SHA384 => Sha384::digest(message).to_vec(),
            SignatureScheme::RSA_PSS_SHA256 => pss_block::<Sha256>(message, modulus_bits)?,
            SignatureScheme::RSA_PSS_SHA384 => pss_block::<Sha384>(message, modulus_bits)?,
            SignatureScheme::RSA_PSS_SHA512 => pss_block::<Sha512>(message, modulus_bits)?,
            other => return Err(Error::General(format!("no card signer for {other:?}"))),
        };
        self.card.private_operation(&input)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// The block the card exponentiates for an RSA-PSS signature: EMSA-PSS
/// (RFC 8017, 9.1.1) with MGF1 and a salt as long as the hash, as TLS 1.3
/// requires, left-padded to the modulus length.
pub fn pss_block<D: Digest>(message: &[u8], modulus_bits: usize) -> Result<Vec<u8>, Error> {
    let mut salt = vec![0u8; <D as Digest>::output_size()];
    getrandom::fill(&mut salt).map_err(|e| Error::General(format!("randomness: {e}")))?;
    let em = emsa_pss_encode::<D>(message, modulus_bits.saturating_sub(1), &salt)?;
    let mut block = vec![0u8; modulus_bits.div_ceil(8) - em.len()];
    block.extend_from_slice(&em);
    Ok(block)
}

/// EMSA-PSS-ENCODE (RFC 8017, 9.1.1) with MGF1 over the same hash.
pub fn emsa_pss_encode<D: Digest>(message: &[u8], em_bits: usize, salt: &[u8]) -> Result<Vec<u8>, Error> {
    let h_len = <D as Digest>::output_size();
    let em_len = em_bits.div_ceil(8);
    if em_len < h_len + salt.len() + 2 {
        return Err(Error::General("RSA key too small for RSA-PSS with this hash".into()));
    }
    let mut prime = D::new();
    prime.update([0u8; 8]);
    prime.update(D::digest(message));
    prime.update(salt);
    let h = prime.finalize();
    let db_len = em_len - h_len - 1;
    let mut db = vec![0u8; db_len];
    db[db_len - salt.len() - 1] = 0x01;
    db[db_len - salt.len()..].copy_from_slice(salt);
    for (byte, mask) in db.iter_mut().zip(mgf1::<D>(&h, db_len)) {
        *byte ^= mask;
    }
    db[0] &= 0xFF >> (8 * em_len - em_bits);
    db.extend_from_slice(&h);
    db.push(0xBC);
    Ok(db)
}

fn mgf1<D: Digest>(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + <D as Digest>::output_size());
    let mut counter = 0u32;
    while out.len() < len {
        let mut d = D::new();
        d.update(seed);
        d.update(counter.to_be_bytes());
        out.extend_from_slice(&d.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// A client certificate chain (leaf first) whose classical key is on a card.
/// The key type comes from the leaf, so the scheme always matches what the
/// server will verify against.
pub fn classical_certified_key(
    chain: Vec<CertificateDer<'static>>,
    card: Arc<dyn ClassicalCardKey>,
) -> Result<Arc<CertifiedKey>, Error> {
    let leaf = chain
        .first()
        .ok_or_else(|| Error::General("no client certificate".into()))?;
    let kind =
        ClassicalKeyType::of_certificate(leaf).ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(Arc::new(CertifiedKey::new(
        chain,
        Arc::new(ClassicalKey { kind, card }),
    )))
}

/// aws-lc-rs, narrowed to TLS_AES_256_GCM_SHA384 and the ML-KEM groups.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024, aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

fn parse(der: &CertificateDer<'_>) -> Result<Certificate, Error> {
    pqpki::store::cert_from_der(der.as_ref()).map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
}

fn other(err: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(err))))
}

fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if dss.scheme != ML_DSA_87 {
        return Err(Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ));
    }
    let cert = parse(cert)?;
    let public = mldsa87_public_key(&cert).ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if mldsa87_verify(public, message, dss.signature()) {
        Ok(HandshakeSignatureValid::assertion())
    } else {
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    }
}

/// A client's handshake signature: ML-DSA-87 here, the classical schemes
/// through rustls and aws-lc-rs.
fn verify_client_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if dss.scheme == ML_DSA_87 {
        return verify_signature(message, cert, dss);
    }
    if !CLASSICAL_SCHEMES.contains(&dss.scheme) {
        return Err(Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ));
    }
    let algorithms = aws_lc_rs::default_provider().signature_verification_algorithms;
    rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms)
}

/// Is this a key a client may sign in with: ML-DSA-87, or a classical PIV
/// authentication key?
fn client_key_allowed(cert: &Certificate) -> bool {
    if mldsa87_public_key(cert).is_some() {
        return true;
    }
    pqpki::store::cert_to_der(cert).is_ok_and(|der| ClassicalKeyType::of_certificate(&der).is_some())
}

fn no_tls12() -> Error {
    Error::General("TLS 1.2 is not supported".into())
}

/// Server side: requires a client certificate with an ML-DSA-87 key, or a
/// classical one (ECC P-256, P-384, RSA) from a card without a post-quantum
/// key, and checks the handshake signature, which proves the client holds
/// the key.
///
/// It does not decide whether the certificate is trusted, nor whether
/// classical keys may sign in at all. The identity provider does that after
/// the handshake, with `pqpki::validate_chain` or
/// `pqpki::validate_classical_chain` and its own settings, so that a refusal
/// reaches the person as a page with a reason code rather than as a TLS
/// alert. Nothing may treat a connection as authenticated before that check.
#[derive(Debug)]
pub struct ProofOfPossession {
    hints: Vec<DistinguishedName>,
}

impl ProofOfPossession {
    /// `anchors` only feed the CertificateRequest's list of acceptable CAs.
    pub fn new(anchors: &[Certificate]) -> Self {
        let hints = anchors
            .iter()
            .filter_map(subject_der)
            .map(DistinguishedName::from)
            .collect();
        Self { hints }
    }
}

fn subject_der(cert: &Certificate) -> Option<Vec<u8>> {
    pqpki::issue::der_of_name(cert.tbs_certificate().subject())
}

impl ClientCertVerifier for ProofOfPossession {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let cert = parse(end_entity)?;
        if !client_key_allowed(&cert) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_client_signature(message, cert, dss)
    }

    /// ML-DSA-87 first; the classical schemes for cards without it.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = vec![ML_DSA_87];
        schemes.extend(CLASSICAL_SCHEMES);
        schemes
    }
}

/// Client side: full path validation of the server's ML-DSA-87 chain, the
/// serverAuth purpose and the host name.
#[derive(Debug)]
pub struct ServerVerifier {
    anchors: Vec<Certificate>,
    intermediates: Vec<Certificate>,
}

impl ServerVerifier {
    pub fn new(anchors: Vec<Certificate>, intermediates: Vec<Certificate>) -> Self {
        Self { anchors, intermediates }
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = parse(end_entity)?;
        let mut pool = self.intermediates.clone();
        pool.extend(intermediates.iter().filter_map(|c| parse(c).ok()));
        let now = Duration::from_secs(now.as_secs());
        pqpki::validate_chain(&leaf, &pool, &self.anchors, now, &[oids::EKU_SERVER_AUTH]).map_err(other)?;
        let host = match server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            ServerName::IpAddress(ip) => IpAddr::from(*ip).to_string(),
            _ => return Err(Error::InvalidCertificate(CertificateError::NotValidForName)),
        };
        if !matches_host(&leaf, &host) {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![ML_DSA_87]
    }
}

#[derive(Debug)]
struct FixedServerCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedServerCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    /// The card's certificate, when its key can sign with a scheme the
    /// server offered.
    fn resolve(&self, _hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(schemes).map(|_| self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The identity provider's listener: our ML-DSA-87 certificate, a mandatory
/// client certificate (ML-DSA-87, or classical for cards without it).
/// `anchors` feed the list of acceptable CAs in the CertificateRequest.
pub fn server_config(server_key: Arc<CertifiedKey>, anchors: &[Certificate]) -> Result<ServerConfig, Error> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(ProofOfPossession::new(anchors)))
        .with_cert_resolver(Arc::new(FixedServerCert(server_key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The bridge's connection: verify the server, sign with the card's key,
/// post-quantum ([`certified_key`]) or classical ([`classical_certified_key`]).
pub fn client_config(verifier: ServerVerifier, client_key: Arc<CertifiedKey>) -> Result<ClientConfig, Error> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(Arc::new(FixedClientCert(client_key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// "TLSv1_3 MLKEM1024 TLS13_AES_256_GCM_SHA384" for logs.
pub fn describe(conn: &CommonState) -> String {
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "?".into());
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "?".into());
    let suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "?".into());
    format!("{version} {group} {suite}")
}
