//! The mechanisms the module offers, their parameters and what they need
//! from a key.

use cryptoki_sys::*;

use crate::crypto::Hash;
use crate::error::{fail, Result};
use crate::keys::{KeyMaterial, ML_DSA_87_PUBLIC_LEN, ML_KEM_1024_PUBLIC_LEN};

/// A mechanism parameter as the FFI layer found it, before any check.
#[derive(Clone, Debug)]
pub enum Param {
    None,
    Pss {
        hash: CK_MECHANISM_TYPE,
        mgf: CK_ULONG,
        salt_len: CK_ULONG,
    },
    Oaep {
        hash: CK_MECHANISM_TYPE,
        mgf: CK_ULONG,
        source: CK_ULONG,
        label: Vec<u8>,
    },
    Ecdh1 {
        kdf: CK_EC_KDF_TYPE,
        shared: Vec<u8>,
        public: Vec<u8>,
    },
    SignContext {
        hedge: CK_HEDGE_TYPE,
        context: Vec<u8>,
    },
    /// A parameter of a shape the mechanism does not take.
    Unexpected,
}

/// Which parameter structure a mechanism takes, so the FFI layer knows what
/// to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamShape {
    None,
    Pss,
    Oaep,
    Ecdh1,
    SignContext,
}

pub fn param_shape(kind: CK_MECHANISM_TYPE) -> ParamShape {
    match kind {
        CKM_RSA_PKCS_PSS | CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS | CKM_SHA512_RSA_PKCS_PSS => {
            ParamShape::Pss
        }
        CKM_RSA_PKCS_OAEP => ParamShape::Oaep,
        CKM_ECDH1_DERIVE => ParamShape::Ecdh1,
        CKM_ML_DSA => ParamShape::SignContext,
        _ => ParamShape::None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParams {
    pub hash: Hash,
    pub mgf: Hash,
    pub salt_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OaepParams {
    pub hash: Hash,
    pub mgf: Hash,
    pub label: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    /// The raw shared secret.
    Null,
    /// ANSI X9.63: Hash(Z || counter || SharedInfo).
    X963(Hash),
    /// NIST SP 800-56A single-step: Hash(counter || Z || OtherInfo).
    Sp800(Hash),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdhParams {
    pub kdf: Kdf,
    pub shared: Vec<u8>,
    pub public: Vec<u8>,
}

/// ML-DSA signing parameters: the FIPS 204 context string and whether the
/// caller wants a hedged or a deterministic signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignContext {
    pub hedge: CK_HEDGE_TYPE,
    pub context: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mechanism {
    RsaPkcs,
    RsaX509,
    RsaPkcsPss(PssParams),
    RsaPkcsOaep(OaepParams),
    /// CKM_SHAxxx_RSA_PKCS: hash on the host, PKCS #1 v1.5 padding, raw RSA on the card.
    HashRsaPkcs(Hash),
    HashRsaPkcsPss(Hash, PssParams),
    Ecdsa,
    HashEcdsa(Hash),
    EcdhDerive(EcdhParams),
    MlDsa(SignContext),
    MlKem,
}

fn hash_of(kind: CK_MECHANISM_TYPE) -> Option<Hash> {
    Some(match kind {
        CKM_SHA256_RSA_PKCS | CKM_SHA256_RSA_PKCS_PSS | CKM_ECDSA_SHA256 => Hash::Sha256,
        CKM_SHA384_RSA_PKCS | CKM_SHA384_RSA_PKCS_PSS | CKM_ECDSA_SHA384 => Hash::Sha384,
        CKM_SHA512_RSA_PKCS | CKM_SHA512_RSA_PKCS_PSS | CKM_ECDSA_SHA512 => Hash::Sha512,
        _ => return None,
    })
}

fn pss(param: Param) -> Result<PssParams> {
    let Param::Pss { hash, mgf, salt_len } = param else {
        return fail(CKR_MECHANISM_PARAM_INVALID);
    };
    Ok(PssParams {
        hash: Hash::from_mechanism(hash).ok_or(CKR_MECHANISM_PARAM_INVALID)?,
        mgf: Hash::from_mgf(mgf).ok_or(CKR_MECHANISM_PARAM_INVALID)?,
        salt_len: usize::try_from(salt_len).map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
    })
}

fn no_param(param: Param, mechanism: Mechanism) -> Result<Mechanism> {
    match param {
        Param::None => Ok(mechanism),
        _ => fail(CKR_MECHANISM_PARAM_INVALID),
    }
}

impl Mechanism {
    /// Check a mechanism and its parameter.
    pub fn new(kind: CK_MECHANISM_TYPE, param: Param) -> Result<Self> {
        match kind {
            CKM_RSA_PKCS => no_param(param, Mechanism::RsaPkcs),
            CKM_RSA_X_509 => no_param(param, Mechanism::RsaX509),
            CKM_RSA_PKCS_PSS => Ok(Mechanism::RsaPkcsPss(pss(param)?)),
            CKM_SHA256_RSA_PKCS | CKM_SHA384_RSA_PKCS | CKM_SHA512_RSA_PKCS => no_param(
                param,
                Mechanism::HashRsaPkcs(hash_of(kind).ok_or(CKR_MECHANISM_INVALID)?),
            ),
            CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS | CKM_SHA512_RSA_PKCS_PSS => {
                let hash = hash_of(kind).ok_or(CKR_MECHANISM_INVALID)?;
                let params = pss(param)?;
                // The parameter's hash must be the one the mechanism names.
                if params.hash != hash {
                    return fail(CKR_MECHANISM_PARAM_INVALID);
                }
                Ok(Mechanism::HashRsaPkcsPss(hash, params))
            }
            CKM_RSA_PKCS_OAEP => {
                let Param::Oaep {
                    hash,
                    mgf,
                    source,
                    label,
                } = param
                else {
                    return fail(CKR_MECHANISM_PARAM_INVALID);
                };
                if source != CKZ_DATA_SPECIFIED && !(source == 0 && label.is_empty()) {
                    return fail(CKR_MECHANISM_PARAM_INVALID);
                }
                Ok(Mechanism::RsaPkcsOaep(OaepParams {
                    hash: Hash::from_mechanism(hash).ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                    mgf: Hash::from_mgf(mgf).ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                    label,
                }))
            }
            CKM_ECDSA => no_param(param, Mechanism::Ecdsa),
            CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => {
                no_param(param, Mechanism::HashEcdsa(hash_of(kind).ok_or(CKR_MECHANISM_INVALID)?))
            }
            CKM_ECDH1_DERIVE => {
                let Param::Ecdh1 { kdf, shared, public } = param else {
                    return fail(CKR_MECHANISM_PARAM_INVALID);
                };
                let kdf = match kdf {
                    CKD_NULL => Kdf::Null,
                    CKD_SHA1_KDF => Kdf::X963(Hash::Sha1),
                    CKD_SHA224_KDF => Kdf::X963(Hash::Sha224),
                    CKD_SHA256_KDF => Kdf::X963(Hash::Sha256),
                    CKD_SHA384_KDF => Kdf::X963(Hash::Sha384),
                    CKD_SHA512_KDF => Kdf::X963(Hash::Sha512),
                    CKD_SHA1_KDF_SP800 => Kdf::Sp800(Hash::Sha1),
                    CKD_SHA224_KDF_SP800 => Kdf::Sp800(Hash::Sha224),
                    CKD_SHA256_KDF_SP800 => Kdf::Sp800(Hash::Sha256),
                    CKD_SHA384_KDF_SP800 => Kdf::Sp800(Hash::Sha384),
                    CKD_SHA512_KDF_SP800 => Kdf::Sp800(Hash::Sha512),
                    _ => return fail(CKR_MECHANISM_PARAM_INVALID),
                };
                // With CKD_NULL there is no shared data (PKCS #11 3.2, CK_ECDH1_DERIVE_PARAMS).
                if kdf == Kdf::Null && !shared.is_empty() {
                    return fail(CKR_MECHANISM_PARAM_INVALID);
                }
                Ok(Mechanism::EcdhDerive(EcdhParams { kdf, shared, public }))
            }
            CKM_ML_DSA => match param {
                Param::None => Ok(Mechanism::MlDsa(SignContext::default())),
                Param::SignContext { hedge, context } => {
                    if !matches!(
                        hedge,
                        CKH_HEDGE_PREFERRED | CKH_HEDGE_REQUIRED | CKH_DETERMINISTIC_REQUIRED
                    ) || context.len() > 255
                    {
                        return fail(CKR_MECHANISM_PARAM_INVALID);
                    }
                    Ok(Mechanism::MlDsa(SignContext { hedge, context }))
                }
                _ => fail(CKR_MECHANISM_PARAM_INVALID),
            },
            CKM_ML_KEM => no_param(param, Mechanism::MlKem),
            _ => fail(CKR_MECHANISM_INVALID),
        }
    }

    pub fn kind(&self) -> CK_MECHANISM_TYPE {
        match self {
            Mechanism::RsaPkcs => CKM_RSA_PKCS,
            Mechanism::RsaX509 => CKM_RSA_X_509,
            Mechanism::RsaPkcsPss(_) => CKM_RSA_PKCS_PSS,
            Mechanism::RsaPkcsOaep(_) => CKM_RSA_PKCS_OAEP,
            Mechanism::HashRsaPkcs(Hash::Sha256) => CKM_SHA256_RSA_PKCS,
            Mechanism::HashRsaPkcs(Hash::Sha384) => CKM_SHA384_RSA_PKCS,
            Mechanism::HashRsaPkcs(_) => CKM_SHA512_RSA_PKCS,
            Mechanism::HashRsaPkcsPss(Hash::Sha256, _) => CKM_SHA256_RSA_PKCS_PSS,
            Mechanism::HashRsaPkcsPss(Hash::Sha384, _) => CKM_SHA384_RSA_PKCS_PSS,
            Mechanism::HashRsaPkcsPss(..) => CKM_SHA512_RSA_PKCS_PSS,
            Mechanism::Ecdsa => CKM_ECDSA,
            Mechanism::HashEcdsa(Hash::Sha256) => CKM_ECDSA_SHA256,
            Mechanism::HashEcdsa(Hash::Sha384) => CKM_ECDSA_SHA384,
            Mechanism::HashEcdsa(_) => CKM_ECDSA_SHA512,
            Mechanism::EcdhDerive(_) => CKM_ECDH1_DERIVE,
            Mechanism::MlDsa(_) => CKM_ML_DSA,
            Mechanism::MlKem => CKM_ML_KEM,
        }
    }

    /// Whether C_xxxUpdate may be used: the hashing mechanisms and pure
    /// ML-DSA, which the module buffers.
    pub fn multi_part(&self) -> bool {
        matches!(
            self,
            Mechanism::HashRsaPkcs(_) | Mechanism::HashRsaPkcsPss(..) | Mechanism::HashEcdsa(_) | Mechanism::MlDsa(_)
        )
    }
}

/// One line of the mechanism table.
pub struct Info {
    pub kind: CK_MECHANISM_TYPE,
    pub key_type: CK_KEY_TYPE,
    pub min: CK_ULONG,
    pub max: CK_ULONG,
    pub flags: CK_FLAGS,
}

const EC_FLAGS: CK_FLAGS = CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS;
const RSA_SIGN: CK_FLAGS = CKF_HW | CKF_SIGN | CKF_VERIFY;
const EC_SIGN: CK_FLAGS = CKF_HW | CKF_SIGN | CKF_VERIFY | EC_FLAGS;

/// Every mechanism the module offers. Sizes are in bits for RSA and EC and
/// in bytes of public key for ML-DSA and ML-KEM, as PKCS #11 3.2 defines
/// them. Signing, decryption, key agreement and decapsulation happen on the
/// card (CKF_HW); hashing, padding, verification and encapsulation happen on
/// the host with public keys.
pub const MECHANISMS: &[Info] = &[
    Info {
        kind: CKM_RSA_PKCS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN | CKF_ENCRYPT | CKF_DECRYPT,
    },
    Info {
        kind: CKM_RSA_X_509,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN | CKF_ENCRYPT | CKF_DECRYPT,
    },
    Info {
        kind: CKM_RSA_PKCS_PSS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_RSA_PKCS_OAEP,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: CKF_HW | CKF_ENCRYPT | CKF_DECRYPT,
    },
    Info {
        kind: CKM_SHA256_RSA_PKCS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_SHA384_RSA_PKCS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_SHA512_RSA_PKCS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_SHA256_RSA_PKCS_PSS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_SHA384_RSA_PKCS_PSS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_SHA512_RSA_PKCS_PSS,
        key_type: CKK_RSA,
        min: 2048,
        max: 3072,
        flags: RSA_SIGN,
    },
    Info {
        kind: CKM_ECDSA,
        key_type: CKK_EC,
        min: 256,
        max: 384,
        flags: EC_SIGN,
    },
    Info {
        kind: CKM_ECDSA_SHA256,
        key_type: CKK_EC,
        min: 256,
        max: 384,
        flags: EC_SIGN,
    },
    Info {
        kind: CKM_ECDSA_SHA384,
        key_type: CKK_EC,
        min: 256,
        max: 384,
        flags: EC_SIGN,
    },
    Info {
        kind: CKM_ECDSA_SHA512,
        key_type: CKK_EC,
        min: 256,
        max: 384,
        flags: EC_SIGN,
    },
    Info {
        kind: CKM_ECDH1_DERIVE,
        key_type: CKK_EC,
        min: 256,
        max: 384,
        flags: CKF_HW | CKF_DERIVE | EC_FLAGS,
    },
    Info {
        kind: CKM_ML_DSA,
        key_type: CKK_ML_DSA,
        min: ML_DSA_87_PUBLIC_LEN as CK_ULONG,
        max: ML_DSA_87_PUBLIC_LEN as CK_ULONG,
        flags: CKF_HW | CKF_SIGN | CKF_VERIFY,
    },
    Info {
        kind: CKM_ML_KEM,
        key_type: CKK_ML_KEM,
        min: ML_KEM_1024_PUBLIC_LEN as CK_ULONG,
        max: ML_KEM_1024_PUBLIC_LEN as CK_ULONG,
        flags: CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE,
    },
];

pub fn info(kind: CK_MECHANISM_TYPE) -> Option<&'static Info> {
    MECHANISMS.iter().find(|m| m.kind == kind)
}

/// What a key may be used for, as its CKA_SIGN, CKA_DECRYPT, ... say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub sign: bool,
    pub decrypt: bool,
    pub derive: bool,
    pub decapsulate: bool,
}

/// The mechanisms a key with these uses accepts: its CKA_ALLOWED_MECHANISMS.
pub fn allowed_for(key: &KeyMaterial, uses: Uses) -> Vec<CK_MECHANISM_TYPE> {
    let key_type = key.key_type();
    MECHANISMS
        .iter()
        .filter(|m| m.key_type == key_type)
        .filter(|m| {
            (uses.sign && m.flags & CKF_SIGN != 0)
                || (uses.decrypt && m.flags & CKF_DECRYPT != 0)
                || (uses.derive && m.flags & CKF_DERIVE != 0)
                || (uses.decapsulate && m.flags & CKF_DECAPSULATE != 0)
        })
        .map(|m| m.kind)
        .collect()
}

/// The mechanisms a public key accepts: verification, encryption and
/// encapsulation in software.
pub fn allowed_for_public(key: &KeyMaterial, verify: bool, encrypt: bool, encapsulate: bool) -> Vec<CK_MECHANISM_TYPE> {
    let key_type = key.key_type();
    MECHANISMS
        .iter()
        .filter(|m| m.key_type == key_type)
        .filter(|m| {
            (verify && m.flags & CKF_VERIFY != 0)
                || (encrypt && m.flags & CKF_ENCRYPT != 0)
                || (encapsulate && m.flags & CKF_ENCAPSULATE != 0)
        })
        .map(|m| m.kind)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_checked() {
        assert_eq!(Mechanism::new(CKM_ECDSA, Param::None), Ok(Mechanism::Ecdsa));
        assert!(Mechanism::new(CKM_ECDSA, Param::Unexpected).is_err());
        assert!(Mechanism::new(CKM_RSA_PKCS_PSS, Param::None).is_err());
        let pss = Param::Pss {
            hash: CKM_SHA384,
            mgf: CKG_MGF1_SHA384,
            salt_len: 48,
        };
        assert!(Mechanism::new(CKM_SHA256_RSA_PKCS_PSS, pss.clone()).is_err());
        assert!(Mechanism::new(CKM_SHA384_RSA_PKCS_PSS, pss).is_ok());
        assert_eq!(
            Mechanism::new(CKM_ML_DSA, Param::None),
            Ok(Mechanism::MlDsa(SignContext::default()))
        );
        let long = Param::SignContext {
            hedge: CKH_HEDGE_PREFERRED,
            context: vec![0; 256],
        };
        assert!(Mechanism::new(CKM_ML_DSA, long).is_err());
        assert_eq!(
            Mechanism::new(CKM_SHA_1, Param::None).unwrap_err(),
            crate::error::Error::Rv(CKR_MECHANISM_INVALID)
        );
        let ecdh = Param::Ecdh1 {
            kdf: CKD_NULL,
            shared: vec![1],
            public: vec![4],
        };
        assert!(Mechanism::new(CKM_ECDH1_DERIVE, ecdh).is_err());
    }

    #[test]
    fn every_mechanism_round_trips_its_type() {
        for info in MECHANISMS {
            let param = match param_shape(info.kind) {
                ParamShape::None | ParamShape::SignContext => Param::None,
                ParamShape::Pss => Param::Pss {
                    hash: match info.kind {
                        CKM_SHA384_RSA_PKCS_PSS => CKM_SHA384,
                        CKM_SHA512_RSA_PKCS_PSS => CKM_SHA512,
                        _ => CKM_SHA256,
                    },
                    mgf: CKG_MGF1_SHA256,
                    salt_len: 32,
                },
                ParamShape::Oaep => Param::Oaep {
                    hash: CKM_SHA256,
                    mgf: CKG_MGF1_SHA256,
                    source: CKZ_DATA_SPECIFIED,
                    label: Vec::new(),
                },
                ParamShape::Ecdh1 => Param::Ecdh1 {
                    kdf: CKD_NULL,
                    shared: Vec::new(),
                    public: Vec::new(),
                },
            };
            let mechanism = Mechanism::new(info.kind, param).unwrap();
            assert_eq!(mechanism.kind(), info.kind);
        }
    }
}
