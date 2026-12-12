//! What the module reads out of a slot's certificate: the names, the key and
//! what the key may be used for.

use der::{Decode, Encode};
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::time::Time;
use x509_cert::Certificate;

use crate::keys::KeyMaterial;

/// The KeyUsage bits that decide what a private key may do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub digital_signature: bool,
    pub non_repudiation: bool,
    pub key_encipherment: bool,
    pub data_encipherment: bool,
    pub key_agreement: bool,
}

pub struct CertInfo {
    pub der: Vec<u8>,
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
    /// The DER INTEGER, tag and length included, as CKA_SERIAL_NUMBER wants.
    pub serial: Vec<u8>,
    pub spki: Vec<u8>,
    pub key: KeyMaterial,
    /// `None` when the certificate has no KeyUsage extension.
    pub usage: Option<Usage>,
    /// CK_DATE values: YYYYMMDD.
    pub not_before: Vec<u8>,
    pub not_after: Vec<u8>,
    pub common_name: Option<String>,
}

fn ck_date(time: &Time) -> Vec<u8> {
    let t = time.to_date_time();
    format!("{:04}{:02}{:02}", t.year(), t.month(), t.day()).into_bytes()
}

/// Parse a certificate. `None` if it is not one, or if its key is not one
/// this module handles.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let cert = Certificate::from_der(der).ok()?;
    let tbs = cert.tbs_certificate();
    let spki = tbs.subject_public_key_info();
    let key = KeyMaterial::from_spki(spki)?;
    let usage = match tbs.get_extension::<KeyUsage>() {
        Ok(Some((_, ku))) => Some(Usage {
            digital_signature: ku.digital_signature(),
            non_repudiation: ku.non_repudiation(),
            key_encipherment: ku.key_encipherment(),
            data_encipherment: ku.data_encipherment(),
            key_agreement: ku.key_agreement(),
        }),
        Ok(None) => None,
        Err(_) => return None,
    };
    let common_name = tbs
        .subject()
        .common_name()
        .ok()
        .flatten()
        .map(|cn| cn.value().into_owned());
    Some(CertInfo {
        der: der.to_vec(),
        subject: tbs.subject().to_der().ok()?,
        issuer: tbs.issuer().to_der().ok()?,
        serial: tbs.serial_number().to_der().ok()?,
        spki: spki.to_der().ok()?,
        key,
        usage,
        not_before: ck_date(&tbs.validity().not_before),
        not_after: ck_date(&tbs.validity().not_after),
        common_name,
    })
}
