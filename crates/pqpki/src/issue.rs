//! Certificate issuance for the test PKI.
//!
//! Two hierarchies, one per stack: ML-DSA-87 CAs certify the card's
//! post-quantum keys, ECDSA P-384 CAs certify its classical keys. Each
//! classical chain is classical end to end, so a relying party that knows
//! nothing of ML-DSA (Windows logon, a browser, GitHub) can validate it.

use std::net::IpAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use const_oid::AssociatedOid;
use der::asn1::{Any, BitString, Ia5String, ObjectIdentifier, OctetString, Utf8StringRef};
use der::{Decode, Encode};
use ml_dsa::{MlDsa87, SigningKey};
use pqpiv_core::{Algorithm, PublicKey, Role, Slot};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, EncodePublicKey, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::ext::pkix::name::{GeneralName, OtherName};
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate;

use crate::oids;

pub type MlDsaKey = SigningKey<MlDsa87>;
/// The classical CAs' key type: ECDSA P-384 (CNSA 1.0).
pub type EccCaKey = p384::ecdsa::SigningKey;
pub type Error = Box<dyn std::error::Error + Send + Sync>;

const DAY: Duration = Duration::from_secs(86_400);

/// The distinguished-name suffix of every certificate in the test PKI.
pub const DN_SUFFIX: &str = "OU=Test PKI,O=SafeCAC Demo,C=US";

/// A new ML-DSA-87 private key from the operating system's generator.
pub fn generate_key() -> Result<MlDsaKey, Error> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    Ok(MlDsaKey::from_seed(&seed.into()))
}

fn spki_of_key(key: &MlDsaKey) -> Result<SubjectPublicKeyInfoOwned, Error> {
    let der = key.expanded_key().verifying_key().to_public_key_der()?;
    Ok(SubjectPublicKeyInfoOwned::from_der(der.as_bytes())?)
}

fn spki_of_ecc_key(key: &EccCaKey) -> Result<SubjectPublicKeyInfoOwned, Error> {
    let der = key.verifying_key().to_public_key_der()?;
    Ok(SubjectPublicKeyInfoOwned::from_der(der.as_bytes())?)
}

/// A new ECDSA P-384 CA key from the operating system's generator.
pub fn generate_ecc_key() -> EccCaKey {
    use p384::elliptic_curve::Generate;
    EccCaKey::from(p384::SecretKey::generate_from_rng(&mut rand::rng()))
}

/// SubjectPublicKeyInfo for a public key as the card returned it.
pub fn spki_from_card(alg: Algorithm, public: &PublicKey) -> Result<SubjectPublicKeyInfoOwned, Error> {
    let der = match (alg, public) {
        (Algorithm::MlDsa87, PublicKey::Encoded(raw)) => return spki_from_raw(oids::ML_DSA_87, raw),
        (Algorithm::MlKem1024, PublicKey::Encoded(raw)) => return spki_from_raw(oids::ML_KEM_1024, raw),
        (Algorithm::EccP256, PublicKey::Encoded(point)) => {
            p256::PublicKey::from_sec1_bytes(point)?.to_public_key_der()?
        }
        (Algorithm::EccP384, PublicKey::Encoded(point)) => {
            p384::PublicKey::from_sec1_bytes(point)?.to_public_key_der()?
        }
        (Algorithm::Rsa2048 | Algorithm::Rsa3072, PublicKey::Rsa { modulus, exponent }) => rsa::PublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(modulus),
            rsa::BoxedUint::from_be_slice_vartime(exponent),
        )?
        .to_public_key_der()?,
        _ => return Err(format!("the card's public key is not a {} key", alg.name()).into()),
    };
    Ok(SubjectPublicKeyInfoOwned::from_der(der.as_bytes())?)
}

/// SubjectPublicKeyInfo for a raw FIPS 203 or FIPS 204 public key, as a card returns it.
pub fn spki_from_raw(algorithm: ObjectIdentifier, public: &[u8]) -> Result<SubjectPublicKeyInfoOwned, Error> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: algorithm,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(public)?,
    })
}

fn extension<T: Encode + AssociatedOid>(value: &T, critical: bool) -> Result<Extension, der::Error> {
    Ok(Extension {
        extn_id: T::OID,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

/// RFC 7093 method 1: the leftmost 160 bits of SHA-256 over the key bits.
fn key_id(spki: SubjectPublicKeyInfoRef<'_>) -> Result<OctetString, der::Error> {
    let digest = Sha256::digest(spki.subject_public_key.raw_bytes());
    OctetString::new(&digest[..20])
}

struct Profile {
    issuer: Option<Name>,
    subject: Name,
    extensions: Vec<Extension>,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, subject: &Name) -> Name {
        self.issuer.clone().unwrap_or_else(|| subject.clone())
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = self.extensions.clone();
        extensions.push(extension(&SubjectKeyIdentifier(key_id(spk)?), false)?);
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(key_id(issuer_spk)?),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        extensions.push(extension(&aki, false)?);
        Ok(extensions)
    }
}

/// Who signs a certificate: a CA key and, unless self-signed, its certificate.
#[derive(Clone, Copy)]
pub enum Issuer<'a> {
    PostQuantum(&'a MlDsaKey, &'a Certificate),
    Classical(&'a EccCaKey, &'a Certificate),
}

impl Issuer<'_> {
    fn certificate(&self) -> &Certificate {
        match self {
            Issuer::PostQuantum(_, cert) | Issuer::Classical(_, cert) => cert,
        }
    }

    fn signer(&self) -> CaSigner<'_> {
        match *self {
            Issuer::PostQuantum(key, _) => CaSigner::MlDsa(key),
            Issuer::Classical(key, _) => CaSigner::Ecc(key),
        }
    }
}

#[derive(Clone, Copy)]
enum CaSigner<'a> {
    MlDsa(&'a MlDsaKey),
    Ecc(&'a EccCaKey),
}

fn sign(
    issuer: Option<&Certificate>,
    signer: CaSigner<'_>,
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    days: u64,
    extensions: Vec<Extension>,
) -> Result<Certificate, Error> {
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial)?;
    serial[0] = (serial[0] & 0x7F) | 0x01;
    // Backdated five minutes so a verifier with a slightly slow clock accepts it.
    let now = SystemTime::now();
    let validity = Validity::new(
        Time::try_from(now - Duration::from_secs(300))?,
        Time::try_from(now + DAY * days as u32)?,
    );
    let profile = Profile {
        issuer: issuer.map(|cert| cert.tbs_certificate().subject().clone()),
        subject,
        extensions,
    };
    let builder = CertificateBuilder::new(profile, SerialNumber::new(&serial)?, validity, spki)?;
    Ok(match signer {
        CaSigner::MlDsa(key) => builder.build::<_, ml_dsa::Signature<MlDsa87>>(key)?,
        CaSigner::Ecc(key) => builder.build::<_, p384::ecdsa::DerSignature>(key)?,
    })
}

fn ca_extensions(path_len: Option<u8>) -> Result<Vec<Extension>, Error> {
    Ok(vec![
        extension(
            &BasicConstraints {
                ca: true,
                path_len_constraint: path_len,
            },
            true,
        )?,
        extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign), true)?,
    ])
}

/// A self-signed root.
pub fn new_root(common_name: &str, days: u64) -> Result<(MlDsaKey, Certificate), Error> {
    let key = generate_key()?;
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    let cert = sign(
        None,
        CaSigner::MlDsa(&key),
        subject,
        spki_of_key(&key)?,
        days,
        ca_extensions(None)?,
    )?;
    Ok((key, cert))
}

/// A self-signed classical root: ECDSA P-384.
pub fn new_classical_root(common_name: &str, days: u64) -> Result<(EccCaKey, Certificate), Error> {
    let key = generate_ecc_key();
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    let cert = sign(
        None,
        CaSigner::Ecc(&key),
        subject,
        spki_of_ecc_key(&key)?,
        days,
        ca_extensions(None)?,
    )?;
    Ok((key, cert))
}

/// A classical issuing CA under a classical root.
pub fn new_classical_intermediate(
    issuer: (&EccCaKey, &Certificate),
    common_name: &str,
    days: u64,
) -> Result<(EccCaKey, Certificate), Error> {
    let key = generate_ecc_key();
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    let cert = sign(
        Some(issuer.1),
        CaSigner::Ecc(issuer.0),
        subject,
        spki_of_ecc_key(&key)?,
        days,
        ca_extensions(Some(0))?,
    )?;
    Ok((key, cert))
}

/// An issuing CA under `issuer`, allowed to sign end-entity certificates only.
pub fn new_intermediate(
    issuer: (&MlDsaKey, &Certificate),
    common_name: &str,
    days: u64,
) -> Result<(MlDsaKey, Certificate), Error> {
    let key = generate_key()?;
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    let cert = sign(
        Some(issuer.1),
        CaSigner::MlDsa(issuer.0),
        subject,
        spki_of_key(&key)?,
        days,
        ca_extensions(Some(0))?,
    )?;
    Ok((key, cert))
}

/// Who a card certificate is issued to.
#[derive(Clone, Debug)]
pub struct CardHolder {
    pub surname: String,
    pub given_name: String,
    pub middle_name: Option<String>,
    /// Ten digits.
    pub edipi: String,
    pub email: Option<String>,
}

impl CardHolder {
    /// `LAST.FIRST.MIDDLE.EDIPI`, the CAC common name.
    pub fn common_name(&self) -> String {
        let mut parts = vec![self.surname.as_str(), self.given_name.as_str()];
        parts.extend(self.middle_name.as_deref());
        parts.push(&self.edipi);
        parts.join(".")
    }

    fn check(&self) -> Result<(), Error> {
        if self.edipi.len() != 10 || !self.edipi.bytes().all(|b| b.is_ascii_digit()) {
            return Err("the EDIPI must be ten digits".into());
        }
        let name_ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'\'');
        if !name_ok(&self.surname)
            || !name_ok(&self.given_name)
            || self.middle_name.as_deref().is_some_and(|m| !name_ok(m))
        {
            return Err("names must be ASCII letters, hyphens or apostrophes".into());
        }
        Ok(())
    }

    fn subject_alt_name(&self) -> Result<SubjectAltName, Error> {
        let upn = format!("{}@mil", self.edipi);
        let mut names = vec![GeneralName::OtherName(OtherName {
            type_id: oids::UPN,
            value: Any::encode_from(&Utf8StringRef::new(&upn)?)?,
        })];
        if let Some(email) = &self.email {
            names.push(GeneralName::Rfc822Name(Ia5String::new(email)?));
        }
        Ok(SubjectAltName(names))
    }
}

/// A certificate for the key in `slot` of a card.
///
/// The extensions follow the role, as on a CAC: authentication keys can sign
/// in (client authentication, smart card logon); signature keys sign mail and
/// documents (non-repudiation, email protection); key management keys only
/// decrypt or agree keys, so they cannot be used to sign in; card
/// authentication keys carry id-PIV-cardAuth and no personal name, since
/// they work without the PIN. The issuer must be of the slot's stack.
pub fn issue_card_cert(
    issuer: Issuer<'_>,
    holder: &CardHolder,
    slot: Slot,
    alg: Algorithm,
    public: &PublicKey,
    days: u64,
) -> Result<Certificate, Error> {
    issue_card_cert_for_key(issuer, holder, slot, alg, spki_from_card(alg, public)?, days)
}

/// [`issue_card_cert`] for a key given as SubjectPublicKeyInfo, such as a
/// certificate request's.
pub fn issue_card_cert_for_key(
    issuer: Issuer<'_>,
    holder: &CardHolder,
    slot: Slot,
    alg: Algorithm,
    public: SubjectPublicKeyInfoOwned,
    days: u64,
) -> Result<Certificate, Error> {
    holder.check()?;
    if !slot.allows(alg) {
        return Err(format!("slot {:02X} cannot hold {}", slot.id(), alg.name()).into());
    }
    if slot.is_post_quantum() != matches!(issuer, Issuer::PostQuantum(..)) {
        return Err("a slot's certificate comes from the CA of its own stack".into());
    }
    let mut extensions = vec![extension(
        &BasicConstraints {
            ca: false,
            path_len_constraint: None,
        },
        true,
    )?];
    let common_name = match slot.role() {
        Role::Authentication => {
            extensions.push(extension(&KeyUsage(KeyUsages::DigitalSignature.into()), true)?);
            extensions.push(extension(
                &ExtendedKeyUsage(vec![oids::EKU_CLIENT_AUTH, oids::EKU_SMARTCARD_LOGON]),
                false,
            )?);
            extensions.push(extension(&holder.subject_alt_name()?, false)?);
            holder.common_name()
        }
        Role::Signature => {
            extensions.push(extension(
                &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
                true,
            )?);
            extensions.push(extension(&ExtendedKeyUsage(vec![oids::EKU_EMAIL_PROTECTION]), false)?);
            extensions.push(extension(&holder.subject_alt_name()?, false)?);
            holder.common_name()
        }
        Role::KeyManagement => {
            let usage = if alg.is_ecc() {
                KeyUsages::KeyAgreement
            } else {
                KeyUsages::KeyEncipherment
            };
            extensions.push(extension(&KeyUsage(usage.into()), true)?);
            extensions.push(extension(&holder.subject_alt_name()?, false)?);
            holder.common_name()
        }
        Role::CardAuthentication => {
            let usage = if alg == Algorithm::MlKem1024 {
                KeyUsages::KeyEncipherment
            } else {
                KeyUsages::DigitalSignature
            };
            extensions.push(extension(&KeyUsage(usage.into()), true)?);
            extensions.push(extension(&ExtendedKeyUsage(vec![oids::EKU_PIV_CARD_AUTH]), false)?);
            "Card Authentication".to_owned()
        }
    };
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    sign(
        Some(issuer.certificate()),
        issuer.signer(),
        subject,
        public,
        days,
        extensions,
    )
}

/// The post-quantum PIV authentication certificate (slot BA) for a raw
/// ML-DSA-87 key: client authentication and smart card logon.
pub fn issue_authentication_cert(
    issuer: (&MlDsaKey, &Certificate),
    holder: &CardHolder,
    card_public_key: &[u8],
    days: u64,
) -> Result<Certificate, Error> {
    issue_card_cert(
        Issuer::PostQuantum(issuer.0, issuer.1),
        holder,
        Slot::PqAuthentication,
        Algorithm::MlDsa87,
        &PublicKey::Encoded(card_public_key.to_vec()),
        days,
    )
}

/// The post-quantum key management certificate (slot BD) for a raw
/// ML-KEM-1024 key. No extended key usage, so it cannot be used to sign in.
pub fn issue_key_management_cert(
    issuer: (&MlDsaKey, &Certificate),
    holder: &CardHolder,
    card_public_key: &[u8],
    days: u64,
) -> Result<Certificate, Error> {
    issue_card_cert(
        Issuer::PostQuantum(issuer.0, issuer.1),
        holder,
        Slot::PqKeyManagement,
        Algorithm::MlKem1024,
        &PublicKey::Encoded(card_public_key.to_vec()),
        days,
    )
}

/// A TLS server certificate with a software ML-DSA-87 key.
pub fn issue_server_cert(
    issuer: (&MlDsaKey, &Certificate),
    dns_names: &[String],
    ips: &[IpAddr],
    days: u64,
) -> Result<(MlDsaKey, Certificate), Error> {
    let key = generate_key()?;
    let common_name = dns_names.first().map(String::as_str).unwrap_or("safecac-idp");
    let subject = Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?;
    let mut names = Vec::new();
    for dns in dns_names {
        names.push(GeneralName::DnsName(Ia5String::new(dns)?));
    }
    names.extend(ips.iter().copied().map(GeneralName::from));
    let extensions = vec![
        extension(
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
            true,
        )?,
        extension(&KeyUsage(KeyUsages::DigitalSignature.into()), true)?,
        extension(&ExtendedKeyUsage(vec![oids::EKU_SERVER_AUTH]), false)?,
        extension(&SubjectAltName(names), false)?,
    ];
    let cert = sign(
        Some(issuer.1),
        CaSigner::MlDsa(issuer.0),
        subject,
        spki_of_key(&key)?,
        days,
        extensions,
    )?;
    Ok((key, cert))
}

/// An RSA key and a self-signed certificate for SAML assertion signing.
///
/// RSA, not ML-DSA: the assertion is verified by the service provider, and
/// Keycloak's XML signature stack has no post-quantum algorithm.
pub fn new_saml_signing_pair(
    common_name: &str,
    bits: usize,
    days: u64,
) -> Result<(rsa::PrivateKey, Certificate), Error> {
    let key = rsa::PrivateKey::new(&mut rand::rng(), bits)?;
    let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
    let spki = SubjectPublicKeyInfoOwned::from_der(key.to_public_key().to_public_key_der()?.as_bytes())?;
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial)?;
    serial[0] = (serial[0] & 0x7F) | 0x01;
    let now = SystemTime::now();
    let validity = Validity::new(
        Time::try_from(now - Duration::from_secs(300))?,
        Time::try_from(now + DAY * days as u32)?,
    );
    let profile = Profile {
        issuer: None,
        subject: Name::from_str(&format!("CN={common_name},{DN_SUFFIX}"))?,
        extensions: vec![
            extension(
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
                true,
            )?,
            extension(&KeyUsage(KeyUsages::DigitalSignature.into()), true)?,
        ],
    };
    let builder = CertificateBuilder::new(profile, SerialNumber::new(&serial)?, validity, spki)?;
    Ok((key, builder.build::<_, rsa::pkcs1v15::Signature>(&signer)?))
}

/// DER encoding of a distinguished name, for TLS CA hints.
pub fn der_of_name(name: &Name) -> Option<Vec<u8>> {
    name.to_der().ok()
}
