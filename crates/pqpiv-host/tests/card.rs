//! The client against the real card application and the software backend.

use std::collections::BTreeMap;

use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, PivApp, Slot, Storage, StorageError};
use pqpiv_host::{CardError, PivClient};
use pqpiv_soft::{mldsa87_verify, mlkem1024_encapsulate, SoftCrypto};

#[derive(Default)]
struct Mem(BTreeMap<u32, Vec<u8>>);

impl Storage for Mem {
    fn get(&self, key: u32) -> Option<Vec<u8>> {
        self.0.get(&key).cloned()
    }
    fn put(&mut self, key: u32, value: &[u8]) -> Result<(), StorageError> {
        self.0.insert(key, value.to_vec());
        Ok(())
    }
    fn remove(&mut self, key: u32) -> Result<(), StorageError> {
        self.0.remove(&key);
        Ok(())
    }
}

#[test]
fn personalise_then_sign_and_decapsulate() {
    let mut card = PivClient::select(PivApp::new(SoftCrypto, Mem::default())).unwrap();
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let auth_pk = card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    let auth_pk = auth_pk.encoded().unwrap().to_vec();
    let kem_pk = card.generate_key(Slot::PqKeyManagement, Algorithm::MlKem1024).unwrap();
    let kem_pk = kem_pk.encoded().unwrap().to_vec();
    let cert = vec![0x30u8; 7700];
    card.put_certificate(Slot::PqAuthentication, &cert).unwrap();
    assert_eq!(card.get_certificate(Slot::PqAuthentication).unwrap(), cert);

    // A new session: the private-key operations need the PIN.
    let mut card = PivClient::select(card.into_transport()).unwrap();
    assert!(matches!(
        card.sign(Slot::PqAuthentication, b"tls transcript"),
        Err(CardError::Status(0x6982))
    ));
    assert!(matches!(card.verify_pin("654321"), Err(CardError::WrongPin(2))));
    assert!(matches!(card.verify_pin("12"), Err(CardError::BadPinFormat)));
    card.verify_pin("123456").unwrap();

    let signature = card.sign(Slot::PqAuthentication, b"tls transcript").unwrap();
    assert!(mldsa87_verify(&auth_pk, b"tls transcript", &signature));

    let (ciphertext, shared) = mlkem1024_encapsulate(&kem_pk).unwrap();
    assert_eq!(card.decapsulate(Slot::PqKeyManagement, &ciphertext).unwrap(), shared);
}

/// The classical stack answers exactly as a CAC does today, beside the
/// post-quantum one, and neither stack takes the other's algorithms.
#[test]
fn classical_slots_work_like_a_cac_beside_the_post_quantum_ones() {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::elliptic_curve::Generate;
    use sha2::Digest;

    let mut card = PivClient::select(PivApp::new(SoftCrypto, Mem::default())).unwrap();
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    // Each stack keeps to its own algorithms.
    assert!(matches!(
        card.generate_key(Slot::Authentication, Algorithm::MlDsa87),
        Err(CardError::Status(0x6A80))
    ));
    assert!(matches!(
        card.generate_key(Slot::PqAuthentication, Algorithm::EccP384),
        Err(CardError::Status(0x6A80))
    ));
    let auth = card.generate_key(Slot::Authentication, Algorithm::EccP384).unwrap();
    let km = card.generate_key(Slot::KeyManagement, Algorithm::EccP384).unwrap();
    let sig = card.generate_key(Slot::Signature, Algorithm::Rsa2048).unwrap();
    let pq = card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();

    let mut card = PivClient::select(card.into_transport()).unwrap();
    card.verify_pin("123456").unwrap();

    // ECDSA P-384 in 9A over a SHA-384 digest: a plain DER ECDSA signature.
    let digest = sha2::Sha384::digest(b"logon challenge");
    let der = card
        .sign_prehash(Slot::Authentication, Algorithm::EccP384, &digest)
        .unwrap();
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(auth.encoded().unwrap()).unwrap();
    key.verify_prehash(&digest, &p384::ecdsa::Signature::from_der(&der).unwrap())
        .unwrap();
    // A digest of the wrong size is refused.
    assert!(matches!(
        card.sign_prehash(Slot::Authentication, Algorithm::EccP384, &digest[..32]),
        Err(CardError::Status(0x6A80))
    ));

    // ECDH in 9D agrees with the peer; 9A may not do key agreement.
    let peer = p384::SecretKey::generate_from_rng(&mut rand::rng());
    let shared = card
        .ecdh(
            Slot::KeyManagement,
            Algorithm::EccP384,
            &peer.public_key().to_sec1_bytes(),
        )
        .unwrap();
    let card_point = p384::PublicKey::from_sec1_bytes(km.encoded().unwrap()).unwrap();
    let expected = p384::ecdh::diffie_hellman(peer.to_nonzero_scalar(), card_point.as_affine());
    assert_eq!(shared, expected.raw_secret_bytes().to_vec());
    assert!(matches!(
        card.ecdh(
            Slot::Authentication,
            Algorithm::EccP384,
            &peer.public_key().to_sec1_bytes()
        ),
        Err(CardError::Status(0x6985))
    ));

    // The post-quantum key in BA works in the same session.
    let signature = card.sign(Slot::PqAuthentication, b"tls transcript").unwrap();
    assert!(mldsa87_verify(pq.encoded().unwrap(), b"tls transcript", &signature));

    // RSA 2048 in 9C: the host pads, the card exponentiates, and the
    // signature key wants the PIN again for its next use.
    let pqpiv_core::PublicKey::Rsa { modulus, exponent } = sig else {
        panic!("RSA key")
    };
    let digest = sha2::Sha256::digest(b"document");
    let prefix = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
        0x20,
    ];
    let mut block = vec![0x00, 0x01];
    block.resize(256 - prefix.len() - digest.len() - 1, 0xFF);
    block.push(0x00);
    block.extend_from_slice(&prefix);
    block.extend_from_slice(&digest);
    card.verify_pin("123456").unwrap();
    let rsa_sig = card.rsa_private(Slot::Signature, Algorithm::Rsa2048, &block).unwrap();
    let public = rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(&modulus),
        rsa::BoxedUint::from_be_slice_vartime(&exponent),
    )
    .unwrap();
    public
        .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &rsa_sig)
        .unwrap();
    assert!(matches!(
        card.rsa_private(Slot::Signature, Algorithm::Rsa2048, &block),
        Err(CardError::Status(0x6982))
    ));
}
