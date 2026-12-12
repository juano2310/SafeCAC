//! What a CAC-shaped authentication certificate says about its holder.
//!
//! The subject CN is `LAST.FIRST.MIDDLE.EDIPI` (middle optional, EDIPI ten
//! digits). The SAN carries a Microsoft UPN otherName whose local part is the
//! EDIPI, alone or followed by a six-digit affiliation code, and often an
//! rfc822Name. The two sources must agree on the EDIPI.

use der::asn1::Utf8StringRef;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

use crate::oids;
use crate::validate::ValidationError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacIdentity {
    pub edipi: String,
    pub cn: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub middle_name: Option<String>,
}

fn is_edipi(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit())
}

/// The EDIPI in a UPN: the first ten digits of a ten- or sixteen-digit local part.
fn edipi_of_upn(upn: &str) -> Option<&str> {
    let (local, _) = upn.split_once('@')?;
    let digits = local.bytes().all(|b| b.is_ascii_digit());
    (digits && (local.len() == 10 || local.len() == 16)).then(|| &local[..10])
}

pub fn extract_identity(cert: &Certificate) -> Result<CacIdentity, ValidationError> {
    let tbs = cert.tbs_certificate();
    let cn = match tbs.subject().common_name() {
        Ok(Some(cn)) => cn.value().into_owned(),
        _ => String::new(),
    };

    let (mut upn, mut email) = (None, None);
    if let Ok(Some((_, san))) = tbs.get_extension::<SubjectAltName>() {
        for name in &san.0 {
            match name {
                GeneralName::OtherName(other) if other.type_id == oids::UPN && upn.is_none() => {
                    upn = other
                        .value
                        .decode_as::<Utf8StringRef<'_>>()
                        .ok()
                        .map(|s| s.as_str().to_owned());
                }
                GeneralName::Rfc822Name(addr) if email.is_none() => email = Some(addr.to_string()),
                _ => {}
            }
        }
    }

    let parts: Vec<&str> = cn.split('.').collect();
    let (mut edipi, mut surname, mut given_name, mut middle_name) = (None, None, None, None);
    if parts.len() >= 3 && is_edipi(parts[parts.len() - 1]) {
        edipi = Some(parts[parts.len() - 1].to_owned());
        surname = Some(parts[0].to_owned());
        given_name = Some(parts[1].to_owned());
        let middle: Vec<&str> = parts[2..parts.len() - 1]
            .iter()
            .copied()
            .filter(|p| !p.is_empty())
            .collect();
        middle_name = (!middle.is_empty()).then(|| middle.join(" "));
    }
    let upn_edipi = upn.as_deref().and_then(edipi_of_upn).map(str::to_owned);
    let edipi = edipi
        .or_else(|| upn_edipi.clone())
        .ok_or_else(|| ValidationError::new("no_edipi", format!("subject CN {cn:?} and SAN carry no EDIPI")))?;
    if upn_edipi.is_some_and(|u| u != edipi) {
        return Err(ValidationError::new(
            "edipi_mismatch",
            "subject CN and UPN name different EDIPIs",
        ));
    }

    Ok(CacIdentity {
        edipi,
        cn,
        subject_dn: tbs.subject().to_string(),
        issuer_dn: tbs.issuer().to_string(),
        serial_hex: hex::encode_upper(tbs.serial_number().as_bytes()),
        upn,
        email,
        given_name,
        surname,
        middle_name,
    })
}
