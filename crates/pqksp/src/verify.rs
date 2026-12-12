//! NCryptVerifySignature. Verifying needs no private key, so it is done
//! in software against the public key from the certificate.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use rsa::BoxedUint;

use crate::ec::{fit_digest, Curve};
use crate::hash::HashAlg;
use crate::key::PublicKey;
use crate::provider::SignPadding;
use crate::status::Status;

fn rsa_key(modulus: &[u8], exponent: &[u8]) -> Result<rsa::PublicKey, Status> {
    rsa::PublicKey::new(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(exponent),
    )
    .map_err(|_| Status::NTE_BAD_KEY)
}

fn bad<E>(_: E) -> Status {
    Status::NTE_BAD_SIGNATURE
}

fn named_hash(name: &str) -> Result<HashAlg, Status> {
    HashAlg::from_cng(name).ok_or(Status::NTE_NOT_SUPPORTED)
}

fn mldsa_verify(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Status> {
    let public = EncodedVerifyingKey::<MlDsa87>::try_from(public).map_err(|_| Status::NTE_BAD_KEY)?;
    let signature = EncodedSignature::<MlDsa87>::try_from(signature).map_err(|_| Status::NTE_BAD_SIGNATURE)?;
    let signature = Signature::<MlDsa87>::decode(&signature).ok_or(Status::NTE_BAD_SIGNATURE)?;
    if VerifyingKey::<MlDsa87>::decode(&public).verify_with_context(message, context, &signature) {
        Ok(())
    } else {
        Err(Status::NTE_BAD_SIGNATURE)
    }
}

pub fn verify(public: &PublicKey, padding: &SignPadding, input: &[u8], signature: &[u8]) -> Result<(), Status> {
    match (public, padding) {
        (PublicKey::Rsa { modulus, exponent }, SignPadding::Pkcs1 { hash }) => {
            let hash = hash.as_deref().map(named_hash).transpose()?;
            let scheme = rsa::Pkcs1v15Sign {
                hash_len: hash.map(HashAlg::size),
                prefix: hash.map(HashAlg::digest_info_prefix).unwrap_or_default().into(),
            };
            rsa_key(modulus, exponent)?
                .verify(scheme, input, signature)
                .map_err(bad)
        }
        (PublicKey::Rsa { modulus, exponent }, SignPadding::Pss { hash, salt }) => {
            let key = rsa_key(modulus, exponent)?;
            let hash = named_hash(hash.as_deref().ok_or(Status::NTE_INVALID_PARAMETER)?)?;
            let result = match hash {
                HashAlg::Md5 => return Err(Status::NTE_NOT_SUPPORTED),
                HashAlg::Sha1 => key.verify(rsa::Pss::<sha1::Sha1>::new_with_salt(*salt), input, signature),
                HashAlg::Sha256 => key.verify(rsa::Pss::<sha2::Sha256>::new_with_salt(*salt), input, signature),
                HashAlg::Sha384 => key.verify(rsa::Pss::<sha2::Sha384>::new_with_salt(*salt), input, signature),
                HashAlg::Sha512 => key.verify(rsa::Pss::<sha2::Sha512>::new_with_salt(*salt), input, signature),
            };
            result.map_err(bad)
        }
        (PublicKey::Ec { curve, point }, SignPadding::None) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            let digest = fit_digest(input, *curve);
            match curve {
                Curve::P256 => {
                    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| Status::NTE_BAD_KEY)?;
                    let sig = p256::ecdsa::Signature::from_slice(signature).map_err(bad)?;
                    key.verify_prehash(&digest, &sig).map_err(bad)
                }
                Curve::P384 => {
                    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| Status::NTE_BAD_KEY)?;
                    let sig = p384::ecdsa::Signature::from_slice(signature).map_err(bad)?;
                    key.verify_prehash(&digest, &sig).map_err(bad)
                }
            }
        }
        (PublicKey::MlDsa87(key), SignPadding::None) => mldsa_verify(key, input, &[], signature),
        (PublicKey::MlDsa87(key), SignPadding::Pqdsa { context, prehash: None }) => {
            if context.len() > 255 {
                return Err(Status::NTE_INVALID_PARAMETER);
            }
            mldsa_verify(key, input, context, signature)
        }
        (PublicKey::MlDsa87(_), SignPadding::Pqdsa { .. }) => Err(Status::NTE_NOT_SUPPORTED),
        (PublicKey::MlKem1024(_), _) => Err(Status::NTE_BAD_ALGID),
        (PublicKey::Rsa { .. }, SignPadding::None) => Err(Status::NTE_INVALID_PARAMETER),
        _ => Err(Status::NTE_BAD_FLAGS),
    }
}
