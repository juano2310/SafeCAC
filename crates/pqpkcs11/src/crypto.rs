//! Host-side cryptography: hashing, RSA paddings around the card's raw RSA
//! operation, ECDSA signature encodings, key derivation, and the public key
//! operations (verification, encryption, encapsulation) the module does in
//! software.

use cryptoki_sys::*;
use sha2::Digest;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

use crate::error::{fail, Result};
use crate::keys::{Curve, KeyMaterial};
use crate::mechanism::{Kdf, OaepParams, PssParams};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn from_mechanism(kind: CK_MECHANISM_TYPE) -> Option<Self> {
        Some(match kind {
            CKM_SHA_1 => Hash::Sha1,
            CKM_SHA224 => Hash::Sha224,
            CKM_SHA256 => Hash::Sha256,
            CKM_SHA384 => Hash::Sha384,
            CKM_SHA512 => Hash::Sha512,
            _ => return None,
        })
    }

    pub fn from_mgf(mgf: CK_ULONG) -> Option<Self> {
        Some(match mgf {
            CKG_MGF1_SHA1 => Hash::Sha1,
            CKG_MGF1_SHA224 => Hash::Sha224,
            CKG_MGF1_SHA256 => Hash::Sha256,
            CKG_MGF1_SHA384 => Hash::Sha384,
            CKG_MGF1_SHA512 => Hash::Sha512,
            _ => return None,
        })
    }

    pub fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub fn hasher(self) -> Hasher {
        match self {
            Hash::Sha1 => Hasher::Sha1(sha1::Sha1::new()),
            Hash::Sha224 => Hasher::Sha224(sha2::Sha224::new()),
            Hash::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Hash::Sha384 => Hasher::Sha384(sha2::Sha384::new()),
            Hash::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
        }
    }

    /// The hash of the concatenation of `parts`.
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        let mut hasher = self.hasher();
        for part in parts {
            hasher.update(part);
        }
        hasher.finish()
    }

    /// The DER DigestInfo prefix for EMSA-PKCS1-v1_5 (RFC 8017, 9.2).
    pub fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Hash::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
            ],
            Hash::Sha224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00,
                0x04, 0x1c,
            ],
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
                0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
                0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
                0x04, 0x40,
            ],
        }
    }

    /// The DigestInfo for a hash value.
    pub fn digest_info(self, digest: &[u8]) -> Vec<u8> {
        let mut out = self.digest_info_prefix().to_vec();
        out.extend_from_slice(digest);
        out
    }
}

/// A running hash, for the multi-part mechanisms.
#[derive(Clone)]
pub enum Hasher {
    Sha1(sha1::Sha1),
    Sha224(sha2::Sha224),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Hasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha224(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Hasher::Sha1(h) => h.finalize().to_vec(),
            Hasher::Sha224(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha384(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

pub fn random(len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out).map_err(|_| CKR_FUNCTION_FAILED)?;
    Ok(out)
}

/// MGF1 (RFC 8017, B.2.1).
pub fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + hash.len());
    let mut counter = 0u32;
    while out.len() < len {
        out.extend_from_slice(&hash.digest(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}

fn xor_into(target: &mut [u8], mask: &[u8]) {
    for (t, m) in target.iter_mut().zip(mask) {
        *t ^= m;
    }
}

/// `data` left-padded with zeros to `len` bytes. `None` if it is longer.
pub fn left_pad(data: &[u8], len: usize) -> Option<Vec<u8>> {
    let pad = len.checked_sub(data.len())?;
    let mut out = vec![0u8; pad];
    out.extend_from_slice(data);
    Some(out)
}

/// EMSA-PKCS1-v1_5 (RFC 8017, 9.2): `00 01 FF.. 00 || data` for a k-byte
/// modulus. `data` is a DigestInfo for CKM_RSA_PKCS.
pub fn pkcs1_sign_block(data: &[u8], k: usize) -> Result<Vec<u8>> {
    if data.len() + 11 > k {
        return fail(CKR_DATA_LEN_RANGE);
    }
    let mut block = vec![0xFF; k];
    block[0] = 0x00;
    block[1] = 0x01;
    let separator = k - data.len() - 1;
    block[separator] = 0x00;
    block[separator + 1..].copy_from_slice(data);
    Ok(block)
}

/// RSAES-PKCS1-v1_5 encoding (RFC 8017, 7.2.1): `00 02 PS 00 || message`
/// with PS random and non-zero.
pub fn pkcs1_encrypt_block(message: &[u8], k: usize) -> Result<Vec<u8>> {
    if message.len() + 11 > k {
        return fail(CKR_DATA_LEN_RANGE);
    }
    let mut padding = random(k - message.len() - 3)?;
    for byte in &mut padding {
        while *byte == 0 {
            *byte = random(1)?[0];
        }
    }
    let mut block = vec![0x00, 0x02];
    block.extend_from_slice(&padding);
    block.push(0x00);
    block.extend_from_slice(message);
    Ok(block)
}

/// Undo RSAES-PKCS1-v1_5 on a decrypted block, without branching on the
/// padding until the end.
pub fn pkcs1_decrypt_unpad(block: &[u8]) -> Result<Vec<u8>> {
    if block.len() < 11 {
        return fail(CKR_ENCRYPTED_DATA_INVALID);
    }
    let mut good = block[0].ct_eq(&0) & block[1].ct_eq(&2);
    let mut found = Choice::from(0);
    let mut separator = 0u64;
    for (i, byte) in block.iter().enumerate().skip(2) {
        let zero = byte.ct_eq(&0);
        separator.conditional_assign(&(i as u64), zero & !found);
        found |= zero;
    }
    // At least eight bytes of padding.
    good &= found & separator.ct_gt(&9);
    if !bool::from(good) {
        return fail(CKR_ENCRYPTED_DATA_INVALID);
    }
    Ok(block[separator as usize + 1..].to_vec())
}

/// EME-OAEP encoding (RFC 8017, 7.1.1) for a k-byte modulus.
pub fn oaep_encode(message: &[u8], params: &OaepParams, k: usize) -> Result<Vec<u8>> {
    let h = params.hash.len();
    if k < 2 * h + 2 || message.len() > k - 2 * h - 2 {
        return fail(CKR_DATA_LEN_RANGE);
    }
    let mut db = params.hash.digest(&[&params.label]);
    db.resize(k - message.len() - h - 2, 0);
    db.push(0x01);
    db.extend_from_slice(message);
    let seed = random(h)?;
    xor_into(&mut db, &mgf1(params.mgf, &seed, k - h - 1));
    let mut masked_seed = seed;
    xor_into(&mut masked_seed, &mgf1(params.mgf, &db, h));
    let mut block = vec![0u8];
    block.extend_from_slice(&masked_seed);
    block.extend_from_slice(&db);
    Ok(block)
}

/// EME-OAEP decoding (RFC 8017, 7.1.2) of a decrypted k-byte block, with
/// the checks folded together so the failure does not say which one failed.
pub fn oaep_decode(block: &[u8], params: &OaepParams) -> Result<Vec<u8>> {
    let k = block.len();
    let h = params.hash.len();
    if k < 2 * h + 2 {
        return fail(CKR_ENCRYPTED_DATA_INVALID);
    }
    let label_hash = params.hash.digest(&[&params.label]);
    let (masked_seed, masked_db) = block[1..].split_at(h);
    let mut seed = Zeroizing::new(masked_seed.to_vec());
    xor_into(&mut seed, &mgf1(params.mgf, masked_db, h));
    let mut db = Zeroizing::new(masked_db.to_vec());
    xor_into(&mut db, &mgf1(params.mgf, &seed, k - h - 1));
    let (found_hash, rest) = db.split_at(h);
    let mut good = block[0].ct_eq(&0) & found_hash.ct_eq(&label_hash);
    let mut looking = Choice::from(1);
    let mut index = 0u64;
    for (i, byte) in rest.iter().enumerate() {
        let one = byte.ct_eq(&1);
        let zero = byte.ct_eq(&0);
        index.conditional_assign(&(i as u64), looking & one);
        good &= !(looking & !zero & !one);
        looking &= !one;
    }
    good &= !looking;
    if !bool::from(good) {
        return fail(CKR_ENCRYPTED_DATA_INVALID);
    }
    Ok(rest[index as usize + 1..].to_vec())
}

/// EMSA-PSS encoding (RFC 8017, 9.1.1) of a message hash for a modulus of
/// `mod_bits` bits. Returns the k-byte block for the raw RSA operation.
pub fn pss_encode(m_hash: &[u8], params: &PssParams, mod_bits: usize) -> Result<Vec<u8>> {
    let h = params.hash.len();
    if m_hash.len() != h {
        return fail(CKR_DATA_LEN_RANGE);
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < h + params.salt_len + 2 {
        return fail(CKR_MECHANISM_PARAM_INVALID);
    }
    let salt = random(params.salt_len)?;
    let digest = params.hash.digest(&[&[0u8; 8], m_hash, &salt]);
    let mut db = vec![0u8; em_len - h - 1];
    let one = em_len - params.salt_len - h - 2;
    db[one] = 0x01;
    db[one + 1..].copy_from_slice(&salt);
    xor_into(&mut db, &mgf1(params.mgf, &digest, em_len - h - 1));
    db[0] &= 0xFF >> (8 * em_len - em_bits);
    let mut em = db;
    em.extend_from_slice(&digest);
    em.push(0xBC);
    left_pad(&em, mod_bits.div_ceil(8)).ok_or(CKR_GENERAL_ERROR.into())
}

/// EMSA-PSS verification (RFC 8017, 9.1.2). `block` is the k-byte result
/// of the public RSA operation on the signature.
pub fn pss_verify(m_hash: &[u8], block: &[u8], params: &PssParams, mod_bits: usize) -> bool {
    let h = params.hash.len();
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if m_hash.len() != h || em_len < h + params.salt_len + 2 || block.len() < em_len {
        return false;
    }
    let (zeros, em) = block.split_at(block.len() - em_len);
    if zeros.iter().any(|&b| b != 0) || em[em_len - 1] != 0xBC {
        return false;
    }
    let (masked_db, rest) = em.split_at(em_len - h - 1);
    let digest = &rest[..h];
    let top_bits = 8 * em_len - em_bits;
    if masked_db[0] & !(0xFF >> top_bits) != 0 {
        return false;
    }
    let mut db = masked_db.to_vec();
    xor_into(&mut db, &mgf1(params.mgf, digest, em_len - h - 1));
    db[0] &= 0xFF >> top_bits;
    let ps_len = em_len - h - params.salt_len - 2;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];
    params.hash.digest(&[&[0u8; 8], m_hash, salt]) == digest
}

/// An ECDSA input fitted to the curve: the leftmost bytes of a longer hash,
/// a shorter one left-padded with zeros (same integer).
pub fn ecdsa_input(hash: &[u8], curve: Curve) -> Vec<u8> {
    let n = curve.size();
    if hash.len() >= n {
        hash[..n].to_vec()
    } else {
        left_pad(hash, n).unwrap_or_default()
    }
}

/// A DER ECDSA-Sig-Value, as a PIV card returns it, to the `r || s` form
/// PKCS #11 uses.
pub fn ecdsa_der_to_raw(der: &[u8], curve: Curve) -> Option<Vec<u8>> {
    let n = curve.size();
    let sequence = pqpiv_core::tlv::read(der).filter(|t| t.tag == 0x30 && t.rest.is_empty())?;
    let r = pqpiv_core::tlv::read(sequence.value).filter(|t| t.tag == 0x02)?;
    let s = pqpiv_core::tlv::read(r.rest).filter(|t| t.tag == 0x02 && t.rest.is_empty())?;
    let mut out = Vec::with_capacity(2 * n);
    for integer in [r.value, s.value] {
        let start = integer.iter().take_while(|&&b| b == 0).count();
        out.extend_from_slice(&left_pad(&integer[start..], n)?);
    }
    Some(out)
}

/// Software ECDSA verification of a fitted input.
pub fn ecdsa_verify(curve: Curve, point: &[u8], input: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let n = curve.size();
    // A shorter signature is allowed: equal halves, each padded to n.
    if signature.is_empty() || signature.len() & 1 == 1 || signature.len() > 2 * n {
        return false;
    }
    let half = signature.len() / 2;
    let mut raw = left_pad(&signature[..half], n).unwrap_or_default();
    raw.extend(left_pad(&signature[half..], n).unwrap_or_default());
    match curve {
        Curve::P256 => {
            let (Ok(key), Ok(sig)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p256::ecdsa::Signature::from_slice(&raw),
            ) else {
                return false;
            };
            key.verify_prehash(input, &sig).is_ok()
        }
        Curve::P384 => {
            let (Ok(key), Ok(sig)) = (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p384::ecdsa::Signature::from_slice(&raw),
            ) else {
                return false;
            };
            key.verify_prehash(input, &sig).is_ok()
        }
    }
}

/// The public RSA operation, `block^e mod n`, on a k-byte block.
pub fn rsa_public(key: &KeyMaterial, block: &[u8]) -> Result<Vec<u8>> {
    use rsa::traits::PublicKeyParts;
    let KeyMaterial::Rsa { modulus, exponent } = key else {
        return fail(CKR_KEY_TYPE_INCONSISTENT);
    };
    let k = modulus.len();
    let n = rsa::BoxedUint::from_be_slice_vartime(modulus);
    let e = rsa::BoxedUint::from_be_slice_vartime(exponent);
    let public = rsa::PublicKey::new(n, e).map_err(|_| CKR_KEY_SIZE_RANGE)?;
    let padded = below_modulus(block, modulus).ok_or(CKR_DATA_INVALID)?;
    let precision = public.n().as_ref().bits_precision();
    let m = rsa::BoxedUint::from_be_slice(&padded, precision).map_err(|_| CKR_DATA_INVALID)?;
    let c = rsa::hazmat::rsa_encrypt(&public, &m).map_err(|_| CKR_FUNCTION_FAILED)?;
    left_pad(&c.to_be_bytes_trimmed_vartime(), k).ok_or(CKR_FUNCTION_FAILED.into())
}

/// Whether a block is a valid input to the raw RSA operation: below the
/// modulus once padded to its length.
pub fn below_modulus(block: &[u8], modulus: &[u8]) -> Option<Vec<u8>> {
    let padded = left_pad(block, modulus.len())?;
    (padded.as_slice() < modulus).then_some(padded)
}

/// ML-DSA-87 verification with a context string (FIPS 204, algorithm 3).
pub fn mldsa87_verify(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let Ok(public) = EncodedVerifyingKey::<MlDsa87>::try_from(public) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public).verify_with_context(message, context, &signature)
}

/// Key derivation for ECDH: the raw secret, X9.63 or SP 800-56A single-step.
pub fn kdf(kdf: Kdf, z: &[u8], shared: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let (hash, z_first) = match kdf {
        Kdf::Null => return Zeroizing::new(z.to_vec()),
        Kdf::X963(hash) => (hash, true),
        Kdf::Sp800(hash) => (hash, false),
    };
    let mut out = Zeroizing::new(Vec::with_capacity(len + hash.len()));
    let mut counter = 1u32;
    while out.len() < len {
        let c = counter.to_be_bytes();
        let block = if z_first {
            hash.digest(&[z, &c, shared])
        } else {
            hash.digest(&[&c, z, shared])
        };
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(hash: Hash) -> OaepParams {
        OaepParams {
            hash,
            mgf: hash,
            label: b"label".to_vec(),
        }
    }

    #[test]
    fn oaep_round_trips_and_rejects_tampering() {
        let p = params(Hash::Sha256);
        let block = oaep_encode(b"secret", &p, 256).unwrap();
        assert_eq!(block.len(), 256);
        assert_eq!(oaep_decode(&block, &p).unwrap(), b"secret");
        let mut bad = block.clone();
        bad[100] ^= 1;
        assert!(oaep_decode(&bad, &p).is_err());
        let other_label = OaepParams {
            label: Vec::new(),
            ..p.clone()
        };
        assert!(oaep_decode(&block, &other_label).is_err());
        // At most k - 2 hLen - 2 bytes.
        assert!(oaep_encode(&[0; 190], &p, 256).is_ok());
        assert!(oaep_encode(&[0; 191], &p, 256).is_err());
        // An empty message survives too.
        let empty = oaep_encode(b"", &params(Hash::Sha1), 256).unwrap();
        assert_eq!(oaep_decode(&empty, &params(Hash::Sha1)).unwrap(), b"");
    }

    #[test]
    fn pkcs1_padding_round_trips() {
        let block = pkcs1_encrypt_block(b"key", 256).unwrap();
        assert_eq!(&block[..2], &[0, 2]);
        assert!(block[2..252].iter().all(|&b| b != 0));
        assert_eq!(pkcs1_decrypt_unpad(&block).unwrap(), b"key");
        let mut short_padding = vec![0u8, 2, 1, 1, 1, 0];
        short_padding.resize(256, 7);
        assert!(pkcs1_decrypt_unpad(&short_padding).is_err());
        let signature_block = pkcs1_sign_block(b"digest info", 256).unwrap();
        assert!(pkcs1_decrypt_unpad(&signature_block).is_err());
        assert_eq!(&signature_block[..3], &[0, 1, 0xFF]);
        assert!(pkcs1_sign_block(&[0; 246], 256).is_err());
    }

    #[test]
    fn pss_encoding_verifies() {
        for (hash, salt_len) in [(Hash::Sha256, 32), (Hash::Sha384, 0), (Hash::Sha512, 64)] {
            let p = PssParams {
                hash,
                mgf: Hash::Sha256,
                salt_len,
            };
            let m_hash = hash.digest(&[b"message"]);
            let block = pss_encode(&m_hash, &p, 2048).unwrap();
            assert_eq!(block.len(), 256);
            assert_eq!(block[0] & 0x80, 0);
            assert!(pss_verify(&m_hash, &block, &p, 2048));
            let other = hash.digest(&[b"massage"]);
            assert!(!pss_verify(&other, &block, &p, 2048));
        }
    }

    #[test]
    fn ecdsa_inputs_are_fitted_to_the_curve() {
        assert_eq!(ecdsa_input(&[1; 64], Curve::P384), vec![1; 48]);
        let short = ecdsa_input(&[1; 20], Curve::P256);
        assert_eq!((short.len(), &short[..12], short[12]), (32, &[0u8; 12][..], 1));
        let der = [0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x01, 0x02];
        let raw = ecdsa_der_to_raw(&der, Curve::P256).unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!((raw[31], raw[62], raw[63]), (0x80, 0x01, 0x02));
        assert!(ecdsa_der_to_raw(&der[..9], Curve::P256).is_none());
    }

    #[test]
    fn x963_kdf_matches_a_direct_computation() {
        let z = [7u8; 48];
        let out = kdf(Kdf::X963(Hash::Sha256), &z, b"info", 40);
        let first = Hash::Sha256.digest(&[&z, &[0, 0, 0, 1], b"info"]);
        let second = Hash::Sha256.digest(&[&z, &[0, 0, 0, 2], b"info"]);
        assert_eq!(&out[..32], &first[..]);
        assert_eq!(&out[32..], &second[..8]);
        let sp800 = kdf(Kdf::Sp800(Hash::Sha384), &z, b"", 48);
        assert_eq!(&sp800[..], &Hash::Sha384.digest(&[&[0, 0, 0, 1], &z])[..]);
        assert_eq!(&kdf(Kdf::Null, &z, b"", 10)[..], &z[..]);
    }

    #[test]
    fn digest_info_lengths_match_the_hashes() {
        for hash in [Hash::Sha1, Hash::Sha224, Hash::Sha256, Hash::Sha384, Hash::Sha512] {
            let info = hash.digest_info(&hash.digest(&[b"x"]));
            assert_eq!(info[1] as usize + 2, info.len());
        }
    }
}
