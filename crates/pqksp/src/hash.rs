//! The hash algorithms a CNG caller names in padding and KDF parameters.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Digest;

use crate::status::Status;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    /// The CNG algorithm identifier (BCRYPT_SHA256_ALGORITHM is "SHA256").
    pub fn from_cng(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "MD5" => Some(Self::Md5),
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA384" => Some(Self::Sha384),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn cng_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    /// Output size in bytes.
    pub fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The DER DigestInfo prefix that EMSA-PKCS1-v1_5 puts before the hash
    /// (RFC 8017, section 9.2, note 1).
    pub fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Md5 => &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00, 0x04,
                0x10,
            ],
            Self::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
                0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
                0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
                0x04, 0x40,
            ],
        }
    }

    /// Hash the concatenation of `parts`. MD5 is only ever named, never
    /// computed, so it is refused here.
    pub fn digest(self, parts: &[&[u8]]) -> Result<Vec<u8>, Status> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hasher = D::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
        Ok(match self {
            Self::Md5 => return Err(Status::NTE_NOT_SUPPORTED),
            Self::Sha1 => run::<sha1::Sha1>(parts),
            Self::Sha256 => run::<sha2::Sha256>(parts),
            Self::Sha384 => run::<sha2::Sha384>(parts),
            Self::Sha512 => run::<sha2::Sha512>(parts),
        })
    }

    /// HMAC over the concatenation of `parts`.
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, Status> {
        fn run<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, Status> {
            let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| Status::NTE_INVALID_PARAMETER)?;
            for part in parts {
                mac.update(part);
            }
            Ok(mac.finalize().into_bytes().to_vec())
        }
        match self {
            Self::Md5 => Err(Status::NTE_NOT_SUPPORTED),
            Self::Sha1 => run::<Hmac<sha1::Sha1>>(key, parts),
            Self::Sha256 => run::<Hmac<sha2::Sha256>>(key, parts),
            Self::Sha384 => run::<Hmac<sha2::Sha384>>(key, parts),
            Self::Sha512 => run::<Hmac<sha2::Sha512>>(key, parts),
        }
    }

    /// MGF1 (RFC 8017, appendix B.2.1).
    pub fn mgf1(self, seed: &[u8], len: usize) -> Result<Vec<u8>, Status> {
        let mut out = Vec::with_capacity(len + self.size());
        let mut counter = 0u32;
        while out.len() < len {
            out.extend_from_slice(&self.digest(&[seed, &counter.to_be_bytes()])?);
            counter += 1;
        }
        out.truncate(len);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_sizes_match_the_prefixes() {
        for alg in [
            HashAlg::Md5,
            HashAlg::Sha1,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ] {
            assert_eq!(HashAlg::from_cng(alg.cng_name()), Some(alg));
            let prefix = alg.digest_info_prefix();
            // The prefix ends with OCTET STRING of the hash length, and its
            // outer SEQUENCE covers the rest of the DigestInfo.
            assert_eq!(prefix[prefix.len() - 1] as usize, alg.size());
            assert_eq!(prefix[1] as usize, prefix.len() - 2 + alg.size());
        }
        assert_eq!(HashAlg::from_cng("sha256"), Some(HashAlg::Sha256));
        assert_eq!(HashAlg::from_cng("SHA3-256"), None);
    }

    #[test]
    fn digests_match_known_answers() {
        // FIPS 180 "abc" vectors.
        assert_eq!(
            hex::encode(HashAlg::Sha1.digest(&[b"ab", b"c"]).unwrap()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(HashAlg::Sha256.digest(&[b"abc"]).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(HashAlg::Md5.digest(&[b"abc"]), Err(Status::NTE_NOT_SUPPORTED));
        // RFC 4231 test case 2.
        assert_eq!(
            hex::encode(
                HashAlg::Sha256
                    .hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])
                    .unwrap()
            ),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn mgf1_is_counter_mode_hashing() {
        let mask = HashAlg::Sha256.mgf1(b"seed", 70).unwrap();
        assert_eq!(mask.len(), 70);
        let first = HashAlg::Sha256.digest(&[b"seed", &[0, 0, 0, 0]]).unwrap();
        let third = HashAlg::Sha256.digest(&[b"seed", &[0, 0, 0, 2]]).unwrap();
        assert_eq!(&mask[..32], &first[..]);
        assert_eq!(&mask[64..], &third[..6]);
    }
}
