//! CNG key blobs: the public key formats NCryptExportKey returns and the
//! peer keys NCryptImportKey takes for ECDH.
//!
//! Every blob starts with a little-endian header. RSA: BCRYPT_RSAKEY_BLOB,
//! then the exponent and the modulus, big-endian. ECC: BCRYPT_ECCKEY_BLOB,
//! then X and Y. ML-DSA and ML-KEM: BCRYPT_PQDSA_KEY_BLOB and
//! BCRYPT_MLKEM_KEY_BLOB, then the parameter set as a NUL-terminated
//! UTF-16 string ("87", "1024"), then the encoded key.

use crate::ec::Curve;
use crate::key::PublicKey;
use crate::status::Status;

pub const BCRYPT_PUBLIC_KEY_BLOB: &str = "PUBLICBLOB";
pub const BCRYPT_RSAPUBLIC_BLOB: &str = "RSAPUBLICBLOB";
pub const BCRYPT_ECCPUBLIC_BLOB: &str = "ECCPUBLICBLOB";
pub const BCRYPT_PQDSA_PUBLIC_BLOB: &str = "PQDSAPUBLICBLOB";
pub const BCRYPT_MLKEM_PUBLIC_BLOB: &str = "MLKEMPUBLICBLOB";

/// Private key formats. A card never gives up a private key.
const PRIVATE_BLOBS: [&str; 10] = [
    "PRIVATEBLOB",
    "RSAPRIVATEBLOB",
    "RSAFULLPRIVATEBLOB",
    "ECCPRIVATEBLOB",
    "PQDSAPRIVATEBLOB",
    "PQDSAPRIVATESEEDBLOB",
    "MLKEMPRIVATEBLOB",
    "MLKEMPRIVATESEEDBLOB",
    "PKCS8_PRIVATEKEY",
    "CAPIPRIVATEBLOB",
];

pub const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
pub const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
pub const BCRYPT_ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345;
pub const BCRYPT_ECDH_PUBLIC_P256_MAGIC: u32 = 0x314B_4345;
pub const BCRYPT_ECDH_PUBLIC_P384_MAGIC: u32 = 0x334B_4345;
pub const BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC: u32 = 0x5044_4345;
pub const BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC: u32 = 0x504B_4345;
pub const BCRYPT_MLDSA_PUBLIC_MAGIC: u32 = 0x4B50_5344;
pub const BCRYPT_MLKEM_PUBLIC_MAGIC: u32 = 0x504B_4C4D;

/// BCRYPT_MLDSA_PARAMETER_SET_87 and BCRYPT_MLKEM_PARAMETER_SET_1024.
pub const MLDSA_PARAMETER_SET_87: &str = "87";
pub const MLKEM_PARAMETER_SET_1024: &str = "1024";

fn header(fields: &[u32]) -> Vec<u8> {
    fields.iter().flat_map(|f| f.to_le_bytes()).collect()
}

/// A NUL-terminated UTF-16LE string.
pub fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn pq_blob(magic: u32, parameter_set: &str, key: &[u8]) -> Vec<u8> {
    let name = utf16z(parameter_set);
    let mut blob = header(&[magic, name.len() as u32, key.len() as u32]);
    blob.extend_from_slice(&name);
    blob.extend_from_slice(key);
    blob
}

/// The public key in the blob format `blob_type`. An EC key exports with
/// the ECDH magic when it is a key agreement key, ECDSA otherwise.
pub fn export(public: &PublicKey, agreement: bool, blob_type: &str) -> Result<Vec<u8>, Status> {
    if PRIVATE_BLOBS.contains(&blob_type) {
        return Err(Status::NTE_PERM);
    }
    match (public, blob_type) {
        (PublicKey::Rsa { modulus, exponent }, BCRYPT_RSAPUBLIC_BLOB | BCRYPT_PUBLIC_KEY_BLOB) => {
            let bits = crate::key::modulus_bits(modulus) as u32;
            let mut blob = header(&[
                BCRYPT_RSAPUBLIC_MAGIC,
                bits,
                exponent.len() as u32,
                modulus.len() as u32,
                0,
                0,
            ]);
            blob.extend_from_slice(exponent);
            blob.extend_from_slice(modulus);
            Ok(blob)
        }
        (PublicKey::Ec { curve, point }, BCRYPT_ECCPUBLIC_BLOB | BCRYPT_PUBLIC_KEY_BLOB) => {
            let magic = match (curve, agreement) {
                (Curve::P256, false) => BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
                (Curve::P384, false) => BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
                (Curve::P256, true) => BCRYPT_ECDH_PUBLIC_P256_MAGIC,
                (Curve::P384, true) => BCRYPT_ECDH_PUBLIC_P384_MAGIC,
            };
            let mut blob = header(&[magic, curve.field_len() as u32]);
            blob.extend_from_slice(&point[1..]);
            Ok(blob)
        }
        (PublicKey::MlDsa87(key), BCRYPT_PQDSA_PUBLIC_BLOB | BCRYPT_PUBLIC_KEY_BLOB) => {
            Ok(pq_blob(BCRYPT_MLDSA_PUBLIC_MAGIC, MLDSA_PARAMETER_SET_87, key))
        }
        (PublicKey::MlKem1024(key), BCRYPT_MLKEM_PUBLIC_BLOB | BCRYPT_PUBLIC_KEY_BLOB) => {
            Ok(pq_blob(BCRYPT_MLKEM_PUBLIC_MAGIC, MLKEM_PARAMETER_SET_1024, key))
        }
        _ => Err(Status::NTE_BAD_TYPE),
    }
}

/// A peer's EC public key from an ECCPUBLICBLOB (or PUBLICBLOB holding
/// one), as an uncompressed point. The point must be on the curve.
pub fn import_ec_public(blob_type: &str, blob: &[u8]) -> Result<PublicKey, Status> {
    if blob_type != BCRYPT_ECCPUBLIC_BLOB && blob_type != BCRYPT_PUBLIC_KEY_BLOB {
        return Err(Status::NTE_NOT_SUPPORTED);
    }
    if blob.len() < 8 {
        return Err(Status::NTE_BAD_DATA);
    }
    let magic = u32::from_le_bytes(blob[..4].try_into().unwrap());
    let len = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let curve = match (magic, len) {
        (BCRYPT_ECDH_PUBLIC_P256_MAGIC | BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32) => Curve::P256,
        (BCRYPT_ECDH_PUBLIC_P384_MAGIC | BCRYPT_ECDSA_PUBLIC_P384_MAGIC, 48) => Curve::P384,
        (BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC | BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC, 32) => Curve::P256,
        (BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC | BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC, 48) => Curve::P384,
        _ => return Err(Status::NTE_BAD_DATA),
    };
    if blob.len() != 8 + 2 * len {
        return Err(Status::NTE_BAD_DATA);
    }
    let mut point = vec![0x04];
    point.extend_from_slice(&blob[8..]);
    let on_curve = match curve {
        Curve::P256 => p256::PublicKey::from_sec1_bytes(&point).is_ok(),
        Curve::P384 => p384::PublicKey::from_sec1_bytes(&point).is_ok(),
    };
    if !on_curve {
        return Err(Status::NTE_BAD_DATA);
    }
    Ok(PublicKey::Ec { curve, point })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_and_ec_blobs_have_the_documented_headers() {
        let rsa = PublicKey::Rsa {
            modulus: vec![0xC0; 256],
            exponent: vec![1, 0, 1],
        };
        let blob = export(&rsa, false, BCRYPT_RSAPUBLIC_BLOB).unwrap();
        assert_eq!(&blob[..4], b"RSA1");
        assert_eq!(u32::from_le_bytes(blob[4..8].try_into().unwrap()), 2048);
        assert_eq!(u32::from_le_bytes(blob[8..12].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(blob[12..16].try_into().unwrap()), 256);
        assert_eq!(&blob[24..27], &[1, 0, 1]);
        assert_eq!(blob.len(), 24 + 3 + 256);
        assert_eq!(export(&rsa, false, BCRYPT_PUBLIC_KEY_BLOB).unwrap(), blob);
        assert_eq!(export(&rsa, false, "RSAPRIVATEBLOB"), Err(Status::NTE_PERM));
        assert_eq!(export(&rsa, false, BCRYPT_ECCPUBLIC_BLOB), Err(Status::NTE_BAD_TYPE));

        let point = [vec![0x04], vec![0x11; 48], vec![0x22; 48]].concat();
        let ec = PublicKey::Ec {
            curve: Curve::P384,
            point,
        };
        let blob = export(&ec, false, BCRYPT_ECCPUBLIC_BLOB).unwrap();
        assert_eq!(&blob[..4], b"ECS3");
        assert_eq!(u32::from_le_bytes(blob[4..8].try_into().unwrap()), 48);
        assert_eq!(blob.len(), 8 + 96);
        assert_eq!(&export(&ec, true, BCRYPT_ECCPUBLIC_BLOB).unwrap()[..4], b"ECK3");
    }

    #[test]
    fn post_quantum_blobs_carry_the_parameter_set() {
        let blob = export(&PublicKey::MlDsa87(vec![0x5A; 2592]), false, BCRYPT_PQDSA_PUBLIC_BLOB).unwrap();
        assert_eq!(&blob[..4], b"DSPK");
        assert_eq!(u32::from_le_bytes(blob[4..8].try_into().unwrap()), 6);
        assert_eq!(u32::from_le_bytes(blob[8..12].try_into().unwrap()), 2592);
        assert_eq!(&blob[12..18], &[b'8', 0, b'7', 0, 0, 0]);
        assert_eq!(blob.len(), 12 + 6 + 2592);
        assert_eq!(
            export(&PublicKey::MlDsa87(vec![0; 2592]), false, "PQDSAPRIVATESEEDBLOB"),
            Err(Status::NTE_PERM)
        );

        let blob = export(&PublicKey::MlKem1024(vec![0xA5; 1568]), false, BCRYPT_MLKEM_PUBLIC_BLOB).unwrap();
        assert_eq!(&blob[..4], b"MLKP");
        assert_eq!(u32::from_le_bytes(blob[4..8].try_into().unwrap()), 10);
        assert_eq!(&blob[12..22], &utf16z("1024")[..]);
        assert_eq!(blob.len(), 12 + 10 + 1568);
    }

    #[test]
    fn peer_keys_must_be_points_on_the_curve() {
        use p256::elliptic_curve::Generate;
        let peer = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let point = peer.to_sec1_bytes();
        let mut blob = header(&[BCRYPT_ECDH_PUBLIC_P256_MAGIC, 32]);
        blob.extend_from_slice(&point[1..]);
        let PublicKey::Ec { curve, point: got } = import_ec_public(BCRYPT_ECCPUBLIC_BLOB, &blob).unwrap() else {
            panic!("EC key")
        };
        assert_eq!((curve, &got[..]), (Curve::P256, &point[..]));
        let mut off_curve = blob.clone();
        off_curve[40] ^= 1;
        assert_eq!(
            import_ec_public(BCRYPT_ECCPUBLIC_BLOB, &off_curve),
            Err(Status::NTE_BAD_DATA)
        );
        assert!(import_ec_public(BCRYPT_ECCPUBLIC_BLOB, &blob[..70]).is_err());
        assert!(import_ec_public(BCRYPT_RSAPUBLIC_BLOB, &blob).is_err());
        let mut wrong_size = header(&[BCRYPT_ECDH_PUBLIC_P384_MAGIC, 32]);
        wrong_size.extend_from_slice(&point[1..]);
        assert!(import_ec_public(BCRYPT_ECCPUBLIC_BLOB, &wrong_size).is_err());
    }
}
