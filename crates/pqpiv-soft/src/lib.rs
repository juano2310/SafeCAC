//! Software backend for the card application.
//!
//! Private key blobs are the FIPS seeds (32 bytes for ML-DSA-87, 64 bytes for
//! ML-KEM-1024), the private scalar for ECC, and the PKCS #1 encoding for RSA;
//! the expanded keys are rebuilt on each use. Signing is hedged: fresh
//! randomness goes into every ML-DSA (FIPS 204) and ECDSA (RFC 6979 with
//! added entropy) signature, and RSA private-key operations are blinded and
//! checked against the public key.
//!
//! This backend has no side-channel or fault protection. It is for the
//! simulator and for open development boards, not for a fielded token.
#![forbid(unsafe_code)]

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024, KeyExport};
use p256::elliptic_curve::Generate;
use pqpiv_core::{Algorithm, Crypto, CryptoError, KeyPair, PublicKey};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::traits::PublicKeyParts;
use rsa::BoxedUint;

pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;

#[derive(Default)]
pub struct SoftCrypto;

fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| CryptoError::Failed)?;
    Ok(out)
}

impl Crypto for SoftCrypto {
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(out).map_err(|_| CryptoError::Failed)
    }

    fn aes256_encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) {
        aes256_encrypt_block(key, block)
    }

    fn generate(&mut self, alg: Algorithm) -> Result<KeyPair, CryptoError> {
        match alg {
            Algorithm::MlDsa87 => {
                let seed = random::<32>()?;
                Ok(KeyPair {
                    private: seed.to_vec(),
                    public: PublicKey::Encoded(mldsa87_public(&seed)),
                })
            }
            Algorithm::MlKem1024 => {
                let seed = random::<64>()?;
                let key = DecapsulationKey1024::from_seed(seed.into());
                let public = key.encapsulation_key().to_bytes().to_vec();
                Ok(KeyPair {
                    private: seed.to_vec(),
                    public: PublicKey::Encoded(public),
                })
            }
            Algorithm::EccP256 => {
                let key = p256::SecretKey::generate_from_rng(&mut rand::rng());
                Ok(KeyPair {
                    private: key.to_bytes().to_vec(),
                    public: PublicKey::Encoded(key.public_key().to_sec1_bytes().to_vec()),
                })
            }
            Algorithm::EccP384 => {
                let key = p384::SecretKey::generate_from_rng(&mut rand::rng());
                Ok(KeyPair {
                    private: key.to_bytes().to_vec(),
                    public: PublicKey::Encoded(key.public_key().to_sec1_bytes().to_vec()),
                })
            }
            Algorithm::Rsa2048 | Algorithm::Rsa3072 => {
                let key = rsa::PrivateKey::new(&mut rand::rng(), alg.size() * 8).map_err(|_| CryptoError::Failed)?;
                let private = key.to_pkcs1_der().map_err(|_| CryptoError::Failed)?;
                Ok(KeyPair {
                    private: private.as_bytes().to_vec(),
                    public: PublicKey::Rsa {
                        modulus: key.n().to_be_bytes_trimmed_vartime().to_vec(),
                        exponent: key.e().to_be_bytes_trimmed_vartime().to_vec(),
                    },
                })
            }
        }
    }

    fn sign(&mut self, alg: Algorithm, private: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match alg {
            Algorithm::MlDsa87 => {
                let seed: [u8; 32] = private.try_into().map_err(|_| CryptoError::BadKey)?;
                Ok(mldsa87_sign(&seed, input, &random::<32>()?))
            }
            Algorithm::EccP256 => ecdsa_p256_sign(private, input),
            Algorithm::EccP384 => ecdsa_p384_sign(private, input),
            _ => Err(CryptoError::BadInput),
        }
    }

    fn rsa_private(&mut self, alg: Algorithm, private: &[u8], block: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !alg.is_rsa() {
            return Err(CryptoError::BadInput);
        }
        let key = rsa::PrivateKey::from_pkcs1_der(private).map_err(|_| CryptoError::BadKey)?;
        let k = alg.size();
        if key.size() != k || block.len() != k {
            return Err(CryptoError::BadInput);
        }
        let n = key.n().as_ref();
        let c = BoxedUint::from_be_slice(block, n.bits_precision()).map_err(|_| CryptoError::BadInput)?;
        if c >= *n {
            return Err(CryptoError::BadInput);
        }
        let m =
            rsa::hazmat::rsa_decrypt_and_check(&key, Some(&mut rand::rng()), &c).map_err(|_| CryptoError::Failed)?;
        left_pad(&m.to_be_bytes_trimmed_vartime(), k)
    }

    fn ecdh(&mut self, alg: Algorithm, private: &[u8], peer: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match alg {
            Algorithm::EccP256 => {
                let key = p256::SecretKey::from_slice(private).map_err(|_| CryptoError::BadKey)?;
                let peer = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| CryptoError::BadInput)?;
                Ok(p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec())
            }
            Algorithm::EccP384 => {
                let key = p384::SecretKey::from_slice(private).map_err(|_| CryptoError::BadKey)?;
                let peer = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| CryptoError::BadInput)?;
                Ok(p384::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec())
            }
            _ => Err(CryptoError::BadInput),
        }
    }

    fn decapsulate(&mut self, alg: Algorithm, private: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if alg != Algorithm::MlKem1024 {
            return Err(CryptoError::BadInput);
        }
        let seed: [u8; 64] = private.try_into().map_err(|_| CryptoError::BadKey)?;
        let key = DecapsulationKey1024::from_seed(seed.into());
        let shared = key.decapsulate_slice(ciphertext).map_err(|_| CryptoError::BadInput)?;
        Ok(shared.to_vec())
    }
}

/// Hedged ECDSA over a prehashed message (RFC 6979 with extra entropy),
/// DER-encoded as SP 800-73 returns it.
fn ecdsa_p256_sign(private: &[u8], digest: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use p256::ecdsa::signature::hazmat::RandomizedPrehashSigner;
    let key = p256::ecdsa::SigningKey::from_slice(private).map_err(|_| CryptoError::BadKey)?;
    let signature: p256::ecdsa::DerSignature = key
        .sign_prehash_with_rng(&mut rand::rng(), digest)
        .map_err(|_| CryptoError::BadInput)?;
    Ok(signature.as_bytes().to_vec())
}

fn ecdsa_p384_sign(private: &[u8], digest: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use p384::ecdsa::signature::hazmat::RandomizedPrehashSigner;
    let key = p384::ecdsa::SigningKey::from_slice(private).map_err(|_| CryptoError::BadKey)?;
    let signature: p384::ecdsa::DerSignature = key
        .sign_prehash_with_rng(&mut rand::rng(), digest)
        .map_err(|_| CryptoError::BadInput)?;
    Ok(signature.as_bytes().to_vec())
}

fn left_pad(bytes: &[u8], len: usize) -> Result<Vec<u8>, CryptoError> {
    if bytes.len() > len {
        return Err(CryptoError::Failed);
    }
    let mut out = vec![0u8; len - bytes.len()];
    out.extend_from_slice(bytes);
    Ok(out)
}

pub fn aes256_encrypt_block(key: &[u8; 32], block: &mut [u8; 16]) {
    aes::Aes256::new(key.into()).encrypt_block(block.into());
}

/// One AES block with a 16, 24 or 32 byte key: a card management key's
/// cipher for the challenges of SP 800-73-4 part 2, appendix A.
pub fn aes_block(key: &[u8], block: &mut [u8; 16], encrypt: bool) -> Result<(), CryptoError> {
    fn run<C>(key: &[u8], block: &mut [u8; 16], encrypt: bool) -> Result<(), CryptoError>
    where
        C: KeyInit
            + BlockCipherEncrypt
            + BlockCipherDecrypt
            + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
    {
        let cipher = C::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
        if encrypt {
            cipher.encrypt_block(block.into());
        } else {
            cipher.decrypt_block(block.into());
        }
        Ok(())
    }
    match key.len() {
        16 => run::<aes::Aes128>(key, block, encrypt),
        24 => run::<aes::Aes192>(key, block, encrypt),
        32 => run::<aes::Aes256>(key, block, encrypt),
        _ => Err(CryptoError::BadKey),
    }
}

/// One three-key Triple DES (EDE) block: the management key most PIV cards
/// ship with.
pub fn tdes_block(key: &[u8; 24], block: &mut [u8; 8], encrypt: bool) {
    let cipher = des::TdesEde3::new(key.into());
    if encrypt {
        cipher.encrypt_block(block.into());
    } else {
        cipher.decrypt_block(block.into());
    }
}

/// Bytes from the operating system's random generator.
pub fn fill_random(out: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(out).map_err(|_| CryptoError::Failed)
}

/// ML-DSA.Sign (FIPS 204, algorithm 2) with an empty context string:
/// Sign_internal over `0x00 || 0x00 || message` with randomness `rnd`.
pub fn mldsa87_sign(seed: &[u8; 32], message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    let key = SigningKey::<MlDsa87>::from_seed(&(*seed).into());
    let signature = key.expanded_key().sign_internal(&[&[0, 0], message], &(*rnd).into());
    signature.encode().to_vec()
}

/// ML-DSA.Verify with an empty context string.
pub fn mldsa87_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(public) = EncodedVerifyingKey::<MlDsa87>::try_from(public) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa87>::decode(&signature) else {
        return false;
    };
    VerifyingKey::<MlDsa87>::decode(&public).verify_with_context(message, &[], &signature)
}

/// The public key for a seed, in the FIPS 204 encoding.
pub fn mldsa87_public(seed: &[u8; 32]) -> Vec<u8> {
    SigningKey::<MlDsa87>::from_seed(&(*seed).into())
        .expanded_key()
        .verifying_key()
        .encode()
        .to_vec()
}

/// ML-KEM.Encaps against a FIPS 203 encapsulation key. Returns the
/// ciphertext and the shared secret, or `None` if the key fails the
/// FIPS 203 input check.
pub fn mlkem1024_encapsulate(public: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let key = EncapsulationKey1024::new(&public.try_into().ok()?).ok()?;
    let m = random::<32>().ok()?;
    let (ciphertext, shared) = key.encapsulate_deterministic(&m.into());
    Some((ciphertext.to_vec(), shared.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// Management key ciphers against published answers: SP 800-67's
    /// Triple DES example and FIPS 197 appendix C for each AES size.
    #[test]
    fn management_key_ciphers_match_known_answers() {
        let key: [u8; 24] = unhex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
        let mut block: [u8; 8] = *b"The qufc";
        tdes_block(&key, &mut block, true);
        assert_eq!(block, unhex::<8>("A826FD8CE53B855F"));
        tdes_block(&key, &mut block, false);
        assert_eq!(&block, b"The qufc");

        let plain: [u8; 16] = unhex("00112233445566778899aabbccddeeff");
        for (key, cipher) in [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "dda97ca4864cdfe06eaf70a0ec0d7191",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let key: Vec<u8> = (0..key.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap())
                .collect();
            let mut block = plain;
            aes_block(&key, &mut block, true).unwrap();
            assert_eq!(block, unhex::<16>(cipher));
            aes_block(&key, &mut block, false).unwrap();
            assert_eq!(block, plain);
        }
        assert!(aes_block(&[0; 20], &mut [0; 16], true).is_err());
    }

    #[test]
    fn mldsa87_signs_and_verifies_with_fips_sizes() {
        let mut crypto = SoftCrypto;
        let pair = crypto.generate(Algorithm::MlDsa87).unwrap();
        let PublicKey::Encoded(public) = pair.public else {
            panic!("ML-DSA key is encoded")
        };
        assert_eq!(public.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        let sig = crypto.sign(Algorithm::MlDsa87, &pair.private, b"message").unwrap();
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert!(mldsa87_verify(&public, b"message", &sig));
        assert!(!mldsa87_verify(&public, b"massage", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!mldsa87_verify(&public, b"message", &bad));
        // Hedged signing: two signatures over one message differ, both verify.
        let again = crypto.sign(Algorithm::MlDsa87, &pair.private, b"message").unwrap();
        assert_ne!(sig, again);
        assert!(mldsa87_verify(&public, b"message", &again));
    }

    #[test]
    fn mldsa87_matches_the_library_signer_on_the_same_message() {
        // Our Sign_internal framing must be what the library's own verifier
        // (and so any FIPS 204 verifier) accepts for an empty context.
        use ml_dsa::signature::Verifier;
        let seed = [7u8; 32];
        let sig = mldsa87_sign(&seed, b"abc", &[0u8; 32]);
        let key = SigningKey::<MlDsa87>::from_seed(&seed.into());
        let vk = key.expanded_key().verifying_key();
        let decoded = Signature::<MlDsa87>::decode(&sig.as_slice().try_into().unwrap()).unwrap();
        vk.verify(b"abc", &decoded).unwrap();
        let deterministic = key.expanded_key().sign_deterministic(b"abc", &[]).unwrap();
        assert_eq!(deterministic.encode().to_vec(), sig);
    }

    #[test]
    fn mlkem1024_shared_secret_agrees() {
        let mut crypto = SoftCrypto;
        let pair = crypto.generate(Algorithm::MlKem1024).unwrap();
        let PublicKey::Encoded(public) = &pair.public else {
            panic!("ML-KEM key is encoded")
        };
        assert_eq!(public.len(), ML_KEM_1024_PUBLIC_KEY_LEN);
        let (ct, shared) = mlkem1024_encapsulate(public).unwrap();
        assert_eq!(ct.len(), ML_KEM_1024_CIPHERTEXT_LEN);
        let got = crypto.decapsulate(Algorithm::MlKem1024, &pair.private, &ct).unwrap();
        assert_eq!(got, shared);
        assert_eq!(
            crypto.decapsulate(Algorithm::MlKem1024, &pair.private, &ct[..100]),
            Err(CryptoError::BadInput)
        );
    }

    #[test]
    fn ecdsa_signatures_verify_and_ecdh_agrees() {
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        use sha2::Digest;
        let mut crypto = SoftCrypto;
        let pair = crypto.generate(Algorithm::EccP384).unwrap();
        let PublicKey::Encoded(point) = &pair.public else {
            panic!("EC point")
        };
        assert_eq!((point.len(), point[0]), (97, 0x04));
        let digest = sha2::Sha384::digest(b"message");
        let der = crypto.sign(Algorithm::EccP384, &pair.private, &digest).unwrap();
        let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
        let signature = p384::ecdsa::Signature::from_der(&der).unwrap();
        key.verify_prehash(&digest, &signature).unwrap();
        assert!(key
            .verify_prehash(&sha2::Sha384::digest(b"massage"), &signature)
            .is_err());

        // ECDH: the card's answer matches the peer's view of the shared point.
        let peer = p384::SecretKey::generate_from_rng(&mut rand::rng());
        let peer_point = peer.public_key().to_sec1_bytes();
        let card = crypto.ecdh(Algorithm::EccP384, &pair.private, &peer_point).unwrap();
        let card_public = p384::PublicKey::from_sec1_bytes(point).unwrap();
        let expected = p384::ecdh::diffie_hellman(peer.to_nonzero_scalar(), card_public.as_affine());
        assert_eq!(card, expected.raw_secret_bytes().to_vec());
        assert_eq!(
            crypto.ecdh(Algorithm::EccP384, &pair.private, &[4; 10]),
            Err(CryptoError::BadInput)
        );

        let pair = crypto.generate(Algorithm::EccP256).unwrap();
        let PublicKey::Encoded(point) = &pair.public else {
            panic!("EC point")
        };
        assert_eq!(point.len(), 65);
        let digest = sha2::Sha256::digest(b"message");
        let der = crypto.sign(Algorithm::EccP256, &pair.private, &digest).unwrap();
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
        key.verify_prehash(&digest, &p256::ecdsa::Signature::from_der(&der).unwrap())
            .unwrap();
    }

    #[test]
    fn rsa_private_operation_is_the_inverse_of_the_public_one() {
        use rsa::traits::PublicKeyParts;
        let mut crypto = SoftCrypto;
        let pair = crypto.generate(Algorithm::Rsa2048).unwrap();
        let PublicKey::Rsa { modulus, exponent } = &pair.public else {
            panic!("RSA key")
        };
        assert_eq!((modulus.len(), exponent.as_slice()), (256, &[1, 0, 1][..]));
        // A PKCS #1 v1.5 SHA-256 signature block, padded on the host.
        let digest = <sha2::Sha256 as sha2::Digest>::digest(b"message");
        let prefix = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
            0x20,
        ];
        let mut block = vec![0x00, 0x01];
        block.resize(256 - prefix.len() - digest.len() - 1, 0xFF);
        block.push(0x00);
        block.extend_from_slice(&prefix);
        block.extend_from_slice(&digest);
        let signature = crypto.rsa_private(Algorithm::Rsa2048, &pair.private, &block).unwrap();
        assert_eq!(signature.len(), 256);
        let public = rsa::PublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(modulus),
            rsa::BoxedUint::from_be_slice_vartime(exponent),
        )
        .unwrap();
        assert_eq!(public.size(), 256);
        public
            .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &signature)
            .unwrap();
        assert_eq!(
            crypto.rsa_private(Algorithm::Rsa2048, &pair.private, &block[1..]),
            Err(CryptoError::BadInput)
        );
    }

    #[test]
    fn aes256_matches_fips_197_appendix_c3() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut block: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        aes256_encrypt_block(&key, &mut block);
        assert_eq!(
            block,
            [0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89]
        );
    }
}
