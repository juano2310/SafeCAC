//! Key derivation for NCryptDeriveKey after an ECDH secret agreement.
//!
//! The functions and their parameters follow BCryptDeriveKey: HASH, HMAC,
//! TRUNCATE (the raw secret, little-endian) and SP800_56A_CONCAT. The
//! shared secret Z goes in big-endian, as the card returns it.

use zeroize::Zeroizing;

use crate::hash::HashAlg;
use crate::status::Status;

pub const BCRYPT_KDF_HASH: &str = "HASH";
pub const BCRYPT_KDF_HMAC: &str = "HMAC";
pub const BCRYPT_KDF_RAW_SECRET: &str = "TRUNCATE";
pub const BCRYPT_KDF_SP80056A_CONCAT: &str = "SP800_56A_CONCAT";

/// BCryptBuffer types (bcrypt.h).
pub const KDF_HASH_ALGORITHM: u32 = 0;
pub const KDF_SECRET_PREPEND: u32 = 1;
pub const KDF_SECRET_APPEND: u32 = 2;
pub const KDF_HMAC_KEY: u32 = 3;
pub const KDF_ALGORITHMID: u32 = 8;
pub const KDF_PARTYUINFO: u32 = 9;
pub const KDF_PARTYVINFO: u32 = 10;
pub const KDF_SUPPPUBINFO: u32 = 11;
pub const KDF_SUPPPRIVINFO: u32 = 12;

pub const KDF_USE_SECRET_AS_HMAC_KEY_FLAG: u32 = 0x1;

/// A string parameter: UTF-16LE, with or without its terminating NUL.
pub fn string_param(bytes: &[u8]) -> Result<String, Status> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| Status::NTE_INVALID_PARAMETER)
}

/// The parameters of one derivation, gathered from the buffer list.
#[derive(Default)]
struct Params<'a> {
    hash: Option<HashAlg>,
    prepend: Vec<u8>,
    append: Vec<u8>,
    hmac_key: Option<&'a [u8]>,
    algorithm_id: Option<&'a [u8]>,
    party_u: Option<&'a [u8]>,
    party_v: Option<&'a [u8]>,
    supp_pub: Vec<u8>,
    supp_priv: Vec<u8>,
}

impl<'a> Params<'a> {
    /// Buffers of a type the function does not use are ignored. Several
    /// prepend or append buffers are joined in order, as BCryptDeriveKey does.
    fn gather(buffers: &[(u32, &'a [u8])]) -> Result<Self, Status> {
        let mut params = Params::default();
        for &(kind, value) in buffers {
            match kind {
                KDF_HASH_ALGORITHM => {
                    let name = string_param(value)?;
                    params.hash = Some(HashAlg::from_cng(&name).ok_or(Status::NTE_NOT_SUPPORTED)?);
                }
                KDF_SECRET_PREPEND => params.prepend.extend_from_slice(value),
                KDF_SECRET_APPEND => params.append.extend_from_slice(value),
                KDF_HMAC_KEY => params.hmac_key = Some(value),
                KDF_ALGORITHMID => params.algorithm_id = Some(value),
                KDF_PARTYUINFO => params.party_u = Some(value),
                KDF_PARTYVINFO => params.party_v = Some(value),
                KDF_SUPPPUBINFO => params.supp_pub.extend_from_slice(value),
                KDF_SUPPPRIVINFO => params.supp_priv.extend_from_slice(value),
                _ => {}
            }
        }
        Ok(params)
    }

    /// SHA-1 when the caller names no hash, as BCryptDeriveKey does.
    fn hash(&self) -> HashAlg {
        self.hash.unwrap_or(HashAlg::Sha1)
    }
}

/// Derive key material from the shared secret `z`. `want` is the caller's
/// buffer size: the concatenation KDF produces exactly that much (a hash
/// length when it is not given); the others produce their natural size
/// and the caller copies what fits.
pub fn derive(
    kdf: &str,
    buffers: &[(u32, &[u8])],
    z: &[u8],
    want: Option<usize>,
    flags: u32,
) -> Result<Zeroizing<Vec<u8>>, Status> {
    if flags & !KDF_USE_SECRET_AS_HMAC_KEY_FLAG != 0 {
        return Err(Status::NTE_BAD_FLAGS);
    }
    if flags != 0 && kdf != BCRYPT_KDF_HMAC {
        return Err(Status::NTE_BAD_FLAGS);
    }
    let params = Params::gather(buffers)?;
    let out = match kdf {
        BCRYPT_KDF_RAW_SECRET => z.iter().rev().copied().collect(),
        BCRYPT_KDF_HASH => params.hash().digest(&[&params.prepend, z, &params.append])?,
        BCRYPT_KDF_HMAC => {
            let key = if flags & KDF_USE_SECRET_AS_HMAC_KEY_FLAG != 0 {
                if params.hmac_key.is_some() {
                    return Err(Status::NTE_INVALID_PARAMETER);
                }
                z
            } else {
                params.hmac_key.unwrap_or_default()
            };
            params.hash().hmac(key, &[&params.prepend, z, &params.append])?
        }
        BCRYPT_KDF_SP80056A_CONCAT => {
            let (Some(id), Some(u), Some(v)) = (params.algorithm_id, params.party_u, params.party_v) else {
                return Err(Status::NTE_INVALID_PARAMETER);
            };
            let hash = params.hash();
            let len = want.unwrap_or(hash.size());
            if len == 0 || len > 1 << 20 {
                return Err(Status::NTE_INVALID_PARAMETER);
            }
            // SP 800-56C one-step KDF: Hash(counter || Z || OtherInfo) until
            // there is enough, counter from 1, big-endian.
            let mut out = Vec::with_capacity(len + hash.size());
            let mut counter = 1u32;
            while out.len() < len {
                out.extend_from_slice(&hash.digest(&[
                    &counter.to_be_bytes(),
                    z,
                    id,
                    u,
                    v,
                    &params.supp_pub,
                    &params.supp_priv,
                ])?);
                counter += 1;
            }
            out.truncate(len);
            out
        }
        _ => return Err(Status::NTE_NOT_SUPPORTED),
    };
    Ok(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::utf16z;

    #[test]
    fn raw_secret_is_little_endian() {
        let out = derive(BCRYPT_KDF_RAW_SECRET, &[], &[1, 2, 3], None, 0).unwrap();
        assert_eq!(&out[..], &[3, 2, 1]);
    }

    #[test]
    fn hash_kdf_joins_prepend_secret_append() {
        let sha256 = utf16z("SHA256");
        let buffers = [
            (KDF_SECRET_APPEND, &[0x01][..]),
            (KDF_SECRET_PREPEND, &[0x04, 0x05][..]),
            (KDF_HASH_ALGORITHM, &sha256[..]),
            (KDF_SECRET_APPEND, &[0x10][..]),
        ];
        let out = derive(BCRYPT_KDF_HASH, &buffers, b"zz", None, 0).unwrap();
        let expected = HashAlg::Sha256.digest(&[&[0x04, 0x05], b"zz", &[0x01, 0x10]]).unwrap();
        assert_eq!(&out[..], &expected[..]);
        // SHA-1 by default.
        assert_eq!(derive(BCRYPT_KDF_HASH, &[], b"zz", None, 0).unwrap().len(), 20);
        let md4 = utf16z("MD4");
        assert_eq!(
            derive(BCRYPT_KDF_HASH, &[(KDF_HASH_ALGORITHM, &md4)], b"zz", None, 0).unwrap_err(),
            Status::NTE_NOT_SUPPORTED
        );
    }

    #[test]
    fn hmac_kdf_with_a_key_or_the_secret_as_key() {
        let sha384 = utf16z("SHA384");
        let with_key = [(KDF_HASH_ALGORITHM, &sha384[..]), (KDF_HMAC_KEY, &b"key"[..])];
        let out = derive(BCRYPT_KDF_HMAC, &with_key, b"secret", None, 0).unwrap();
        assert_eq!(&out[..], &HashAlg::Sha384.hmac(b"key", &[b"secret"]).unwrap()[..]);
        let own = [(KDF_HASH_ALGORITHM, &sha384[..])];
        let out = derive(BCRYPT_KDF_HMAC, &own, b"secret", None, KDF_USE_SECRET_AS_HMAC_KEY_FLAG).unwrap();
        assert_eq!(&out[..], &HashAlg::Sha384.hmac(b"secret", &[b"secret"]).unwrap()[..]);
        assert!(derive(BCRYPT_KDF_HMAC, &with_key, b"s", None, KDF_USE_SECRET_AS_HMAC_KEY_FLAG).is_err());
        assert_eq!(
            derive(BCRYPT_KDF_HASH, &[], b"s", None, KDF_USE_SECRET_AS_HMAC_KEY_FLAG).unwrap_err(),
            Status::NTE_BAD_FLAGS
        );
    }

    #[test]
    fn concat_kdf_runs_the_counter_over_whole_blocks() {
        let sha256 = utf16z("SHA256");
        let buffers = [
            (KDF_HASH_ALGORITHM, &sha256[..]),
            (KDF_ALGORITHMID, &b"alg"[..]),
            (KDF_PARTYUINFO, &b"u"[..]),
            (KDF_PARTYVINFO, &b"v"[..]),
            (KDF_SUPPPUBINFO, &[0, 0, 1, 0][..]),
        ];
        let out = derive(BCRYPT_KDF_SP80056A_CONCAT, &buffers, b"Z", Some(40), 0).unwrap();
        let block = |i: u32| {
            HashAlg::Sha256
                .digest(&[&i.to_be_bytes(), b"Z", b"alg", b"u", b"v", &[0, 0, 1, 0]])
                .unwrap()
        };
        assert_eq!(&out[..32], &block(1)[..]);
        assert_eq!(&out[32..], &block(2)[..8]);
        assert_eq!(
            derive(BCRYPT_KDF_SP80056A_CONCAT, &buffers[..2], b"Z", Some(32), 0).unwrap_err(),
            Status::NTE_INVALID_PARAMETER
        );
        assert_eq!(
            derive("TLS_PRF", &[], b"Z", None, 0).unwrap_err(),
            Status::NTE_NOT_SUPPORTED
        );
    }

    #[test]
    fn string_parameters_decode() {
        assert_eq!(string_param(&utf16z("SHA512")).unwrap(), "SHA512");
        assert_eq!(string_param(&utf16z("SHA512")[..12]).unwrap(), "SHA512");
        assert!(string_param(&[0x41]).is_err());
    }
}
