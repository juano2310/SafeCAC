//! PEM files: certificates, and private keys in PKCS #8 (ML-DSA in seed form,
//! ECDSA P-384, RSA).

use std::fs;
use std::io;
use std::path::Path;

use der::pem::LineEnding;
use der::{Decode, Encode, EncodePem};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use x509_cert::Certificate;

use crate::issue::{EccCaKey, Error, MlDsaKey};

pub fn write_certs(path: &Path, certs: &[&Certificate]) -> Result<(), Error> {
    let mut pem = String::new();
    for cert in certs {
        pem.push_str(&cert.to_pem(LineEnding::LF)?);
    }
    Ok(fs::write(path, pem)?)
}

pub fn read_certs(path: &Path) -> Result<Vec<Certificate>, Error> {
    let certs = Certificate::load_pem_chain(&fs::read(path)?)?;
    if certs.is_empty() {
        return Err(format!("{} holds no certificate", path.display()).into());
    }
    Ok(certs)
}

/// Certificates from PEM text, such as a chain fetched over the network.
pub fn certs_from_pem(pem: &[u8]) -> Result<Vec<Certificate>, Error> {
    let certs = Certificate::load_pem_chain(pem)?;
    if certs.is_empty() {
        return Err("no certificate in the PEM text".into());
    }
    Ok(certs)
}

/// Write a private key file readable by its owner only.
pub fn write_private(path: &Path, pem: &str) -> io::Result<()> {
    fs::write(path, pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn write_mldsa_key(path: &Path, key: &MlDsaKey) -> Result<(), Error> {
    Ok(write_private(path, &key.to_pkcs8_pem(LineEnding::LF)?)?)
}

pub fn read_mldsa_key(path: &Path) -> Result<MlDsaKey, Error> {
    Ok(MlDsaKey::from_pkcs8_pem(&fs::read_to_string(path)?)?)
}

pub fn write_ecc_key(path: &Path, key: &EccCaKey) -> Result<(), Error> {
    Ok(write_private(path, &key.to_pkcs8_pem(LineEnding::LF)?)?)
}

pub fn read_ecc_key(path: &Path) -> Result<EccCaKey, Error> {
    Ok(EccCaKey::from_pkcs8_pem(&fs::read_to_string(path)?)?)
}

pub fn write_rsa_key(path: &Path, key: &rsa::PrivateKey) -> Result<(), Error> {
    Ok(write_private(path, &key.to_pkcs8_pem(LineEnding::LF)?)?)
}

pub fn read_rsa_key(path: &Path) -> Result<rsa::PrivateKey, Error> {
    Ok(rsa::PrivateKey::from_pkcs8_pem(&fs::read_to_string(path)?)?)
}

pub fn cert_to_der(cert: &Certificate) -> Result<Vec<u8>, Error> {
    Ok(cert.to_der()?)
}

pub fn cert_from_der(der: &[u8]) -> Result<Certificate, Error> {
    Ok(Certificate::from_der(der)?)
}
