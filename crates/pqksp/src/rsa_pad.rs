//! RSA padding on the host side (RFC 8017).
//!
//! A PIV card does only the raw RSA private-key operation on a block the
//! size of the modulus. The host builds the signature block before it goes
//! to the card, and removes the encryption padding after the card has
//! exponentiated a ciphertext.

use zeroize::Zeroizing;

use crate::hash::HashAlg;
use crate::status::Status;

/// EMSA-PKCS1-v1_5: `00 01 FF..FF 00 || DigestInfo || hash` (section 9.2).
/// With no hash algorithm the digest goes in bare, as CNG does for a
/// BCRYPT_PKCS1_PADDING_INFO with a NULL algorithm (the TLS 1.0 MD5+SHA-1 case).
pub fn pkcs1v15_sign_block(hash: Option<HashAlg>, digest: &[u8], k: usize) -> Result<Vec<u8>, Status> {
    let prefix = match hash {
        Some(alg) if digest.len() != alg.size() => return Err(Status::NTE_INVALID_PARAMETER),
        Some(alg) => alg.digest_info_prefix(),
        None => &[],
    };
    let t_len = prefix.len() + digest.len();
    if digest.is_empty() || k < t_len + 11 {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    let mut em = Vec::with_capacity(k);
    em.extend_from_slice(&[0x00, 0x01]);
    em.resize(k - t_len - 1, 0xFF);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    Ok(em)
}

/// EMSA-PSS-ENCODE (section 9.1.1) for a modulus of `mod_bits` bits, MGF1
/// with the same hash, returned left-padded to the modulus size so the card
/// can take it as is.
pub fn pss_sign_block(hash: HashAlg, digest: &[u8], salt: &[u8], mod_bits: usize) -> Result<Vec<u8>, Status> {
    let h_len = hash.size();
    if digest.len() != h_len || mod_bits < 9 {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < h_len + salt.len() + 2 {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    let h = hash.digest(&[&[0u8; 8], digest, salt])?;
    let mut db = vec![0u8; em_len - h_len - 1];
    let ps_len = em_len - salt.len() - h_len - 2;
    db[ps_len] = 0x01;
    db[ps_len + 1..].copy_from_slice(salt);
    let mask = hash.mgf1(&h, db.len())?;
    for (byte, m) in db.iter_mut().zip(mask) {
        *byte ^= m;
    }
    db[0] &= 0xFF >> (8 * em_len - em_bits);
    let k = mod_bits.div_ceil(8);
    let mut em = vec![0u8; k - em_len];
    em.extend_from_slice(&db);
    em.extend_from_slice(&h);
    em.push(0xBC);
    Ok(em)
}

/// 0xFF if `a == b`, else 0x00, without a data-dependent branch.
fn eq_mask(a: u8, b: u8) -> u8 {
    let x = (a ^ b) as u16;
    ((x.wrapping_sub(1) >> 8) & 0xFF) as u8
}

/// Pick `a` where `mask` is 0xFF and `b` where it is 0x00.
fn select(mask: u8, a: usize, b: usize) -> usize {
    let wide = ((mask & 1) as usize).wrapping_neg();
    (a & wide) | (b & !wide)
}

/// 0xFF if `a >= b`, else 0x00, for values far below `usize::MAX / 2`.
fn ge_mask(a: usize, b: usize) -> u8 {
    let below = (a.wrapping_sub(b) >> (usize::BITS - 1)) as u8;
    below.wrapping_sub(1)
}

/// EME-PKCS1-v1_5 decoding (section 7.2.2): `00 02 PS 00 M` with at least
/// eight bytes of non-zero padding. The block is scanned whole, so the time
/// taken does not depend on where the padding goes wrong.
pub fn pkcs1v15_decrypt_unpad(em: &[u8]) -> Result<Zeroizing<Vec<u8>>, Status> {
    if em.len() < 11 {
        return Err(Status::NTE_BAD_DATA);
    }
    let mut good = eq_mask(em[0], 0x00) & eq_mask(em[1], 0x02);
    let mut looking = 0xFFu8;
    let mut separator = 0usize;
    for (i, &byte) in em.iter().enumerate().skip(2) {
        let zero = eq_mask(byte, 0x00);
        separator = select(looking & zero, i, separator);
        looking &= !zero;
    }
    good &= !looking;
    // At least eight bytes of padding: the separator sits at index 10 or later.
    good &= ge_mask(separator, 10);
    if good != 0xFF {
        return Err(Status::NTE_BAD_DATA);
    }
    Ok(Zeroizing::new(em[separator + 1..].to_vec()))
}

/// EME-OAEP decoding (section 7.1.2) with MGF1 and the same hash for the
/// label and the mask.
pub fn oaep_decrypt_unpad(hash: HashAlg, label: &[u8], em: &[u8]) -> Result<Zeroizing<Vec<u8>>, Status> {
    let h_len = hash.size();
    let k = em.len();
    if k < 2 * h_len + 2 {
        return Err(Status::NTE_BAD_DATA);
    }
    let l_hash = hash.digest(&[label])?;
    let (masked_seed, masked_db) = em[1..].split_at(h_len);
    let seed_mask = hash.mgf1(masked_db, h_len)?;
    let seed: Zeroizing<Vec<u8>> = Zeroizing::new(masked_seed.iter().zip(&seed_mask).map(|(a, b)| a ^ b).collect());
    let db_mask = hash.mgf1(&seed, k - h_len - 1)?;
    let db: Zeroizing<Vec<u8>> = Zeroizing::new(masked_db.iter().zip(&db_mask).map(|(a, b)| a ^ b).collect());

    let mut good = eq_mask(em[0], 0x00);
    for (a, b) in db[..h_len].iter().zip(&l_hash) {
        good &= eq_mask(*a, *b);
    }
    // After lHash: zero or more 00 bytes, then 01, then the message.
    let mut looking = 0xFFu8;
    let mut separator = 0usize;
    for (i, &byte) in db.iter().enumerate().skip(h_len) {
        let one = eq_mask(byte, 0x01);
        let zero = eq_mask(byte, 0x00);
        separator = select(looking & one, i, separator);
        // Anything other than 00 before the 01 is a padding error.
        good &= !(looking & !zero & !one);
        looking &= !one;
    }
    good &= !looking;
    if good != 0xFF {
        return Err(Status::NTE_BAD_DATA);
    }
    Ok(Zeroizing::new(db[separator + 1..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_are_all_or_nothing() {
        assert_eq!(eq_mask(7, 7), 0xFF);
        assert_eq!(eq_mask(7, 8), 0x00);
        assert_eq!(eq_mask(0, 0x80), 0x00);
        assert_eq!(select(0xFF, 3, 9), 3);
        assert_eq!(select(0x00, 3, 9), 9);
        assert_eq!(ge_mask(10, 10), 0xFF);
        assert_eq!(ge_mask(11, 10), 0xFF);
        assert_eq!(ge_mask(9, 10), 0x00);
        assert_eq!(ge_mask(0, 10), 0x00);
    }

    #[test]
    fn pkcs1v15_signature_block_layout() {
        let digest = [0xAB; 32];
        let block = pkcs1v15_sign_block(Some(HashAlg::Sha256), &digest, 256).unwrap();
        assert_eq!(block.len(), 256);
        assert_eq!(&block[..2], &[0x00, 0x01]);
        let t = [HashAlg::Sha256.digest_info_prefix(), &digest[..]].concat();
        assert_eq!(&block[256 - t.len()..], &t[..]);
        assert_eq!(block[256 - t.len() - 1], 0x00);
        assert!(block[2..256 - t.len() - 1].iter().all(|&b| b == 0xFF));
        // Bare digest (no DigestInfo), as TLS 1.0 signs MD5 || SHA-1.
        let bare = pkcs1v15_sign_block(None, &[1; 36], 256).unwrap();
        assert_eq!(&bare[256 - 37..], &[[0u8].as_slice(), &[1; 36]].concat()[..]);
        // Wrong digest size, or a key too small for the DigestInfo.
        assert!(pkcs1v15_sign_block(Some(HashAlg::Sha256), &[0; 20], 256).is_err());
        assert!(pkcs1v15_sign_block(Some(HashAlg::Sha512), &[0; 64], 64).is_err());
    }

    #[test]
    fn pss_block_has_the_trailer_and_a_cleared_top_bit() {
        let block = pss_sign_block(HashAlg::Sha256, &[5; 32], &[9; 32], 2048).unwrap();
        assert_eq!(block.len(), 256);
        assert_eq!(block[255], 0xBC);
        assert_eq!(block[0] & 0x80, 0);
        // A modulus of 2049 bits: emLen is 256 and the block is padded to 257.
        let block = pss_sign_block(HashAlg::Sha256, &[5; 32], &[], 2049).unwrap();
        assert_eq!((block.len(), block[0]), (257, 0));
        assert!(pss_sign_block(HashAlg::Sha512, &[5; 64], &[0; 200], 2048).is_err());
    }

    fn pkcs1v15_encryption_block(message: &[u8], k: usize) -> Vec<u8> {
        let mut em = vec![0x00, 0x02];
        em.resize(k - message.len() - 1, 0x5A);
        em.push(0x00);
        em.extend_from_slice(message);
        em
    }

    #[test]
    fn pkcs1v15_decryption_padding() {
        let em = pkcs1v15_encryption_block(b"session key", 128);
        assert_eq!(&pkcs1v15_decrypt_unpad(&em).unwrap()[..], b"session key");
        // An empty message is valid.
        let em = pkcs1v15_encryption_block(b"", 128);
        assert_eq!(pkcs1v15_decrypt_unpad(&em).unwrap().len(), 0);
        let mut bad = pkcs1v15_encryption_block(b"x", 128);
        bad[1] = 0x01;
        assert_eq!(pkcs1v15_decrypt_unpad(&bad).unwrap_err(), Status::NTE_BAD_DATA);
        let mut bad = pkcs1v15_encryption_block(b"x", 128);
        bad[0] = 0x01;
        assert!(pkcs1v15_decrypt_unpad(&bad).is_err());
        // Padding shorter than eight bytes.
        let mut short = vec![0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 0x00];
        short.extend_from_slice(&[0x42; 20]);
        assert!(pkcs1v15_decrypt_unpad(&short).is_err());
        // No separator at all.
        let none = [vec![0x00, 0x02], vec![0x11; 60]].concat();
        assert!(pkcs1v15_decrypt_unpad(&none).is_err());
    }

    fn oaep_block(hash: HashAlg, label: &[u8], message: &[u8], seed: &[u8], k: usize) -> Vec<u8> {
        let h_len = hash.size();
        let mut db = hash.digest(&[label]).unwrap();
        db.resize(k - message.len() - h_len - 2, 0x00);
        db.push(0x01);
        db.extend_from_slice(message);
        let db_mask = hash.mgf1(seed, db.len()).unwrap();
        let masked_db: Vec<u8> = db.iter().zip(&db_mask).map(|(a, b)| a ^ b).collect();
        let seed_mask = hash.mgf1(&masked_db, h_len).unwrap();
        let masked_seed: Vec<u8> = seed.iter().zip(&seed_mask).map(|(a, b)| a ^ b).collect();
        [vec![0x00], masked_seed, masked_db].concat()
    }

    #[test]
    fn oaep_decryption_padding() {
        let seed = [0x33; 32];
        let em = oaep_block(HashAlg::Sha256, b"label", b"secret", &seed, 256);
        assert_eq!(
            &oaep_decrypt_unpad(HashAlg::Sha256, b"label", &em).unwrap()[..],
            b"secret"
        );
        assert!(oaep_decrypt_unpad(HashAlg::Sha256, b"other", &em).is_err());
        assert!(oaep_decrypt_unpad(HashAlg::Sha1, b"label", &em).is_err());
        let mut bad = em.clone();
        bad[0] = 1;
        assert!(oaep_decrypt_unpad(HashAlg::Sha256, b"label", &bad).is_err());
        let mut flipped = em.clone();
        flipped[200] ^= 0x40;
        assert!(oaep_decrypt_unpad(HashAlg::Sha256, b"label", &flipped).is_err());
        let em = oaep_block(HashAlg::Sha1, b"", b"", &[7; 20], 128);
        assert_eq!(oaep_decrypt_unpad(HashAlg::Sha1, b"", &em).unwrap().len(), 0);
        assert!(oaep_decrypt_unpad(HashAlg::Sha512, b"", &[0; 100]).is_err());
    }
}
