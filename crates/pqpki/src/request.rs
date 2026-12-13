//! A certificate for a key another program made on a card, from its PKCS #10
//! certificate request.
//!
//! Some cards only let their maker's software generate keys and load
//! certificates: the Taglio PIVKey C915 refuses the PIV card management key
//! outright. On Windows their driver still generates a key on the card for
//! `certreq -new`, and loads the certificate for it with `certreq -accept`.
//! In between, this module checks the request, by its own signature, and
//! issues the same PIV authentication certificate that `pqpki certify` puts
//! in 9A: from the classical ID CA, for client authentication and smart card
//! logon, with the holder's name from the command line, not the request.

use der::{Decode, DecodePem, Encode};
use pqpiv_core::{Algorithm, Slot};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::request::CertReq;
use x509_cert::Certificate;

use crate::issue::Error;
use crate::issue::{self, CardHolder, Issuer};
use crate::{oids, validate};

/// A request read from PEM, as `certreq` and OpenSSL write it, or DER.
pub fn read(bytes: &[u8]) -> Result<CertReq, Error> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN") {
        // certreq writes "NEW CERTIFICATE REQUEST"; the standard label is
        // "CERTIFICATE REQUEST".
        let pem = text
            .replace("BEGIN NEW CERTIFICATE REQUEST", "BEGIN CERTIFICATE REQUEST")
            .replace("END NEW CERTIFICATE REQUEST", "END CERTIFICATE REQUEST");
        let start = pem
            .find("-----BEGIN CERTIFICATE REQUEST-----")
            .ok_or("no certificate request in that file")?;
        return Ok(CertReq::from_pem(pem[start..].trim_end())?);
    }
    Ok(CertReq::from_der(bytes)?)
}

/// The key's algorithm, once the request's signature checks out with its own
/// key: that proves whoever made the request holds the private key. Only the
/// keys 9A can hold are taken.
pub fn check(request: &CertReq) -> Result<Algorithm, Error> {
    let public = request.info.public_key.to_der()?;
    let info = request.info.to_der()?;
    let signature = request
        .signature
        .as_bytes()
        .ok_or("the request's signature is not whole bytes")?;
    if !validate::classical_verify_key(&public, request.algorithm.oid, &info, signature) {
        return Err(format!(
            "the request's signature does not check out with its own key, or uses {}; sign it with SHA-256 (certreq: HashAlgorithm = sha256)",
            crate::scorecard::signature_name(&request.algorithm.oid.to_string())
        )
        .into());
    }
    algorithm_of(&request.info.public_key)
}

/// What kind of key a request holds, if 9A can hold it.
fn algorithm_of(public: &SubjectPublicKeyInfoOwned) -> Result<Algorithm, Error> {
    use p384::pkcs8::DecodePublicKey;
    match public.algorithm.oid {
        oids::RSA_ENCRYPTION => {
            let key = rsa::PublicKey::from_public_key_der(&public.to_der()?)?;
            match rsa::traits::PublicKeyParts::size(&key) * 8 {
                2048 => Ok(Algorithm::Rsa2048),
                3072 => Ok(Algorithm::Rsa3072),
                bits => Err(format!("an RSA {bits} key cannot go in 9A; use 2048 or 3072").into()),
            }
        }
        oids::EC_PUBLIC_KEY => {
            let curve = public
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok());
            match curve {
                Some(oids::SECP256R1) => Ok(Algorithm::EccP256),
                Some(oids::SECP384R1) => Ok(Algorithm::EccP384),
                _ => Err("only P-256 and P-384 EC keys can go in 9A".into()),
            }
        }
        other => Err(format!("a key of type {other} cannot go in 9A").into()),
    }
}

/// The PIV authentication certificate for a checked request's key.
pub fn issue(issuer: Issuer<'_>, holder: &CardHolder, request: &CertReq, days: u64) -> Result<Certificate, Error> {
    let algorithm = check(request)?;
    issue::issue_card_cert_for_key(
        issuer,
        holder,
        Slot::Authentication,
        algorithm,
        request.info.public_key.clone(),
        days,
    )
}

#[cfg(test)]
mod tests {
    use der::EncodePem;
    use x509_cert::builder::{Builder, RequestBuilder};
    use x509_cert::name::Name;

    use super::*;

    fn holder() -> CardHolder {
        CardHolder {
            surname: "RISSO".into(),
            given_name: "JUAN".into(),
            middle_name: None,
            edipi: "1234567890".into(),
            email: None,
        }
    }

    /// A request the way certreq makes one: RSA 2048, signed with SHA-256,
    /// a subject that is not the one the certificate gets.
    fn rsa_request() -> Vec<u8> {
        let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key);
        let subject: Name = "CN=Whatever the tool put".parse().unwrap();
        let builder = RequestBuilder::new(subject).unwrap();
        let request: CertReq = builder.build(&signer).unwrap();
        request.to_der().unwrap()
    }

    #[test]
    fn a_request_becomes_a_9a_certificate_that_validates() {
        let (root_key, root) = issue::new_classical_root("Test Classical Root", 30).unwrap();
        let (ca_key, ca) = issue::new_classical_intermediate((&root_key, &root), "Test Classical ID CA", 30).unwrap();
        let der = rsa_request();
        // certreq's PEM label, with Windows line ends.
        let pem = CertReq::from_der(&der)
            .unwrap()
            .to_pem(der::pem::LineEnding::CRLF)
            .unwrap()
            .replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST");
        for bytes in [der.clone(), pem.into_bytes()] {
            let request = read(&bytes).unwrap();
            assert_eq!(check(&request).unwrap(), Algorithm::Rsa2048);
            let cert = issue(Issuer::Classical(&ca_key, &ca), &holder(), &request, 30).unwrap();
            assert_eq!(
                cert.tbs_certificate().subject_public_key_info(),
                &request.info.public_key
            );
            assert!(cert
                .tbs_certificate()
                .subject()
                .to_string()
                .contains("RISSO.JUAN.1234567890"));
            validate::validate_classical_chain(
                &cert,
                std::slice::from_ref(&ca),
                std::slice::from_ref(&root),
                validate::now(),
                &[oids::EKU_CLIENT_AUTH],
            )
            .unwrap();
        }
    }

    #[test]
    fn a_request_whose_signature_fails_is_refused() {
        let mut request = CertReq::from_der(&rsa_request()).unwrap();
        // Someone else's key in an otherwise good request.
        let other = CertReq::from_der(&rsa_request()).unwrap();
        request.info.public_key = other.info.public_key;
        assert!(check(&request).unwrap_err().to_string().contains("does not check out"));
        assert!(read(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err());
    }
}
