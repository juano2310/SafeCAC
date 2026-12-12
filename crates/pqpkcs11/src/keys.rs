//! Public key material: what a certificate or an application gives us, in
//! the shapes PKCS #11 and the card need.

use cryptoki_sys::*;
use der::asn1::{BitString, ObjectIdentifier};
use der::{Any, Decode, Encode};
use pqpiv_core::Algorithm;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

pub const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// id-ml-dsa-87 (RFC 9881).
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// id-alg-ml-kem-1024 (RFC 9936).
pub const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

pub const ML_DSA_87_PUBLIC_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const ML_KEM_1024_PUBLIC_LEN: usize = 1568;
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
pub const ML_KEM_SHARED_LEN: usize = 32;

/// The two curves PIV cards use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

impl Curve {
    /// Bytes in a field element and in the group order.
    pub fn size(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Curve::P256 => OID_P256,
            Curve::P384 => OID_P384,
        }
    }

    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        [Curve::P256, Curve::P384].into_iter().find(|c| c.oid() == *oid)
    }

    /// CKA_EC_PARAMS: the DER-encoded named curve OID.
    pub fn params(self) -> Vec<u8> {
        self.oid().to_der().unwrap_or_default()
    }

    pub fn from_params(params: &[u8]) -> Option<Self> {
        Self::from_oid(&ObjectIdentifier::from_der(params).ok()?)
    }

    pub fn algorithm(self) -> Algorithm {
        match self {
            Curve::P256 => Algorithm::EccP256,
            Curve::P384 => Algorithm::EccP384,
        }
    }

    /// The uncompressed form of a point in any SEC1 encoding, or `None` if
    /// it is not a point on the curve.
    pub fn uncompressed(self, point: &[u8]) -> Option<Vec<u8>> {
        match self {
            Curve::P256 => p256::PublicKey::from_sec1_bytes(point)
                .ok()
                .map(|k| k.to_sec1_bytes().to_vec()),
            Curve::P384 => p384::PublicKey::from_sec1_bytes(point)
                .ok()
                .map(|k| k.to_sec1_bytes().to_vec()),
        }
    }
}

/// A public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyMaterial {
    /// Big-endian modulus and public exponent, without leading zeros.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// An uncompressed point, `04 || X || Y`.
    Ec { curve: Curve, point: Vec<u8> },
    /// The FIPS 204 encoding.
    MlDsa87(Vec<u8>),
    /// The FIPS 203 encapsulation key.
    MlKem1024(Vec<u8>),
}

impl KeyMaterial {
    pub fn key_type(&self) -> CK_KEY_TYPE {
        match self {
            KeyMaterial::Rsa { .. } => CKK_RSA,
            KeyMaterial::Ec { .. } => CKK_EC,
            KeyMaterial::MlDsa87(_) => CKK_ML_DSA,
            KeyMaterial::MlKem1024(_) => CKK_ML_KEM,
        }
    }

    /// The PIV algorithm a card key of this shape uses, if a PIV card can
    /// hold it.
    pub fn card_algorithm(&self) -> Option<Algorithm> {
        match self {
            KeyMaterial::Rsa { modulus, .. } => match modulus.len() {
                256 => Some(Algorithm::Rsa2048),
                384 => Some(Algorithm::Rsa3072),
                _ => None,
            },
            KeyMaterial::Ec { curve, .. } => Some(curve.algorithm()),
            KeyMaterial::MlDsa87(_) => Some(Algorithm::MlDsa87),
            KeyMaterial::MlKem1024(_) => Some(Algorithm::MlKem1024),
        }
    }

    /// RSA: the modulus length in bytes (k in RFC 8017).
    pub fn modulus_len(&self) -> usize {
        match self {
            KeyMaterial::Rsa { modulus, .. } => modulus.len(),
            _ => 0,
        }
    }

    /// RSA: the modulus length in bits.
    pub fn modulus_bits(&self) -> usize {
        match self {
            KeyMaterial::Rsa { modulus, .. } => match modulus.first() {
                Some(&top) => modulus.len() * 8 - top.leading_zeros() as usize,
                None => 0,
            },
            _ => 0,
        }
    }

    /// Read a key out of a SubjectPublicKeyInfo. `None` for algorithms and
    /// sizes this module does not handle.
    pub fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Option<Self> {
        let bits = spki.subject_public_key.as_bytes()?;
        let oid = spki.algorithm.oid;
        if oid == OID_RSA {
            let key = rsa::pkcs1::RsaPublicKeyRef::try_from(bits).ok()?;
            return Some(KeyMaterial::Rsa {
                modulus: key.modulus.as_bytes().to_vec(),
                exponent: key.public_exponent.as_bytes().to_vec(),
            });
        }
        if oid == OID_EC {
            let params = spki.algorithm.parameters.as_ref()?;
            let curve = Curve::from_oid(&params.decode_as::<ObjectIdentifier>().ok()?)?;
            let point = curve.uncompressed(bits)?;
            return Some(KeyMaterial::Ec { curve, point });
        }
        if oid == OID_ML_DSA_87 && spki.algorithm.parameters.is_none() && bits.len() == ML_DSA_87_PUBLIC_LEN {
            return Some(KeyMaterial::MlDsa87(bits.to_vec()));
        }
        if oid == OID_ML_KEM_1024 && spki.algorithm.parameters.is_none() && bits.len() == ML_KEM_1024_PUBLIC_LEN {
            return Some(KeyMaterial::MlKem1024(bits.to_vec()));
        }
        None
    }

    /// The DER SubjectPublicKeyInfo, for CKA_PUBLIC_KEY_INFO.
    pub fn spki(&self) -> Option<Vec<u8>> {
        let (oid, parameters, bits) = match self {
            KeyMaterial::Rsa { modulus, exponent } => {
                let key = rsa::pkcs1::RsaPublicKeyRef {
                    modulus: der::asn1::UintRef::new(modulus).ok()?,
                    public_exponent: der::asn1::UintRef::new(exponent).ok()?,
                };
                (OID_RSA, Some(Any::null()), key.to_der().ok()?)
            }
            KeyMaterial::Ec { curve, point } => (OID_EC, Some(Any::encode_from(&curve.oid()).ok()?), point.clone()),
            KeyMaterial::MlDsa87(key) => (OID_ML_DSA_87, None, key.clone()),
            KeyMaterial::MlKem1024(key) => (OID_ML_KEM_1024, None, key.clone()),
        };
        SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned { oid, parameters },
            subject_public_key: BitString::from_bytes(&bits).ok()?,
        }
        .to_der()
        .ok()
    }
}

/// CKA_EC_POINT: the point wrapped in a DER OCTET STRING, as X9.62 asks.
pub fn ec_point_attribute(point: &[u8]) -> Vec<u8> {
    der::asn1::OctetStringRef::new(point)
        .and_then(|octets| octets.to_der())
        .unwrap_or_default()
}

/// A peer's EC point as an application hands it over: raw (`04 || X || Y`
/// or compressed) or wrapped in a DER OCTET STRING. Returns the
/// uncompressed point.
pub fn peer_point(curve: Curve, data: &[u8]) -> Option<Vec<u8>> {
    if let Some(point) = curve.uncompressed(data) {
        return Some(point);
    }
    let inner = <&der::asn1::OctetStringRef as Decode>::from_der(data).ok()?;
    curve.uncompressed(inner.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_parameters_are_the_named_curve_oids() {
        assert_eq!(
            Curve::P256.params(),
            [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        );
        assert_eq!(Curve::P384.params(), [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]);
        assert_eq!(Curve::from_params(&Curve::P384.params()), Some(Curve::P384));
        assert_eq!(Curve::from_params(&[0x05, 0x00]), None);
    }

    #[test]
    fn peer_points_come_raw_compressed_or_wrapped() {
        use p256::elliptic_curve::Generate;
        let key = p256::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let raw = key.to_sec1_bytes().to_vec();
        assert_eq!(raw.len(), 65);
        assert_eq!(peer_point(Curve::P256, &raw), Some(raw.clone()));
        let wrapped = ec_point_attribute(&raw);
        assert_eq!(&wrapped[..2], &[0x04, 0x41]);
        assert_eq!(peer_point(Curve::P256, &wrapped), Some(raw.clone()));
        let compressed = {
            let mut c = raw[..33].to_vec();
            c[0] = 0x02 | (raw[64] & 1);
            c
        };
        assert_eq!(peer_point(Curve::P256, &compressed), Some(raw.clone()));
        assert_eq!(peer_point(Curve::P384, &raw), None);
    }

    #[test]
    fn spki_round_trips() {
        let modulus = {
            let mut m = vec![0xC5u8; 256];
            m[255] |= 1;
            m
        };
        let rsa = KeyMaterial::Rsa {
            modulus,
            exponent: vec![1, 0, 1],
        };
        let der = rsa.spki().unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_der(&der).unwrap();
        assert_eq!(KeyMaterial::from_spki(&spki), Some(rsa.clone()));
        assert_eq!(rsa.modulus_bits(), 2048);
        assert_eq!(rsa.card_algorithm(), Some(Algorithm::Rsa2048));

        let kem = KeyMaterial::MlKem1024(vec![7; ML_KEM_1024_PUBLIC_LEN]);
        let spki = SubjectPublicKeyInfoOwned::from_der(&kem.spki().unwrap()).unwrap();
        assert_eq!(KeyMaterial::from_spki(&spki), Some(kem));
    }
}
