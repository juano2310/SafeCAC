//! Protocol tests against a fake backend: no real cryptography, so these
//! exercise only the card application's own logic.

use std::collections::BTreeMap;

use pqpiv_core::consts::*;
use pqpiv_core::{tlv, Algorithm, Crypto, CryptoError, KeyPair, PivApp, PublicKey, Storage, StorageError};

#[derive(Default)]
struct FakeCrypto {
    counter: u8,
}

impl Crypto for FakeCrypto {
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.counter = self.counter.wrapping_add(1);
        out.fill(self.counter);
        Ok(())
    }
    fn aes256_encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) {
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
    }
    fn generate(&mut self, alg: Algorithm) -> Result<KeyPair, CryptoError> {
        let public = match alg {
            Algorithm::MlDsa87 => PublicKey::Encoded(vec![0x42; 2592]),
            Algorithm::MlKem1024 => PublicKey::Encoded(vec![0x42; 1568]),
            Algorithm::EccP256 | Algorithm::EccP384 => PublicKey::Encoded(vec![0x04; 1 + 2 * alg.size()]),
            Algorithm::Rsa2048 | Algorithm::Rsa3072 => PublicKey::Rsa {
                modulus: vec![0xC3; alg.size()],
                exponent: vec![1, 0, 1],
            },
        };
        Ok(KeyPair {
            private: vec![alg.id(); 32],
            public,
        })
    }
    fn rsa_private(&mut self, alg: Algorithm, _: &[u8], block: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(block.iter().map(|b| b ^ alg.id()).collect())
    }
    fn ecdh(&mut self, alg: Algorithm, _: &[u8], peer: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if peer.len() != 1 + 2 * alg.size() {
            return Err(CryptoError::BadInput);
        }
        Ok(vec![peer[1]; alg.size()])
    }
    fn sign(&mut self, _: Algorithm, private: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![private[0]; 4627];
        sig[..message.len().min(64)].copy_from_slice(&message[..message.len().min(64)]);
        Ok(sig)
    }
    fn decapsulate(&mut self, _: Algorithm, _: &[u8], ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ct.len() != 1568 {
            return Err(CryptoError::BadInput);
        }
        Ok(vec![ct[0]; 32])
    }
}

#[derive(Default)]
struct MapStorage(BTreeMap<u32, Vec<u8>>);

impl Storage for MapStorage {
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

type Card = PivApp<FakeCrypto, MapStorage>;

fn card() -> Card {
    let mut card = PivApp::new(FakeCrypto::default(), MapStorage::default());
    assert_eq!(sw_of(&card.process(&select())), 0x9000);
    card
}

fn select() -> Vec<u8> {
    let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, PIV_AID.len() as u8];
    apdu.extend(PIV_AID);
    apdu
}

fn sw_of(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[resp.len() - 2], resp[resp.len() - 1]])
}

fn short(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0x00, ins, p1, p2, data.len() as u8];
    apdu.extend(data);
    apdu
}

fn extended(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0x00, ins, p1, p2, 0x00];
    apdu.extend((data.len() as u16).to_be_bytes());
    apdu.extend(data);
    apdu.extend([0x00, 0x00]);
    apdu
}

fn verify(card: &mut Card, pin: &[u8; 8]) -> u16 {
    sw_of(&card.process(&short(0x20, 0x00, 0x80, pin)))
}

fn admin(card: &mut Card) {
    let resp = card.process(&short(0x87, ALG_AES_256, 0x9B, &[0x7C, 0x02, 0x81, 0x00]));
    assert_eq!(sw_of(&resp), 0x9000);
    let template = tlv::read(&resp[..resp.len() - 2]).unwrap().value;
    let mut block: [u8; 16] = tlv::find(template, 0x81).unwrap().try_into().unwrap();
    FakeCrypto::default().aes256_encrypt_block(&DEFAULT_MANAGEMENT_KEY, &mut block);
    let body = tlv::encode(0x7C, &tlv::encode(0x82, &block));
    assert_eq!(sw_of(&card.process(&short(0x87, ALG_AES_256, 0x9B, &body))), 0x9000);
}

fn generate(card: &mut Card, slot: u8, alg: u8) -> Vec<u8> {
    card.process(&extended(0x47, 0x00, slot, &[0xAC, 0x03, 0x80, 0x01, alg]))
}

fn sign_apdu(slot: u8, message: &[u8]) -> Vec<u8> {
    let mut inner = tlv::encode(0x82, &[]);
    tlv::write(&mut inner, 0x81, message);
    extended(0x87, ALG_ML_DSA_87, slot, &tlv::encode(0x7C, &inner))
}

#[test]
fn select_reports_the_supported_algorithms() {
    let mut card = PivApp::new(FakeCrypto::default(), MapStorage::default());
    assert_eq!(
        sw_of(&card.process(&short(0xCB, 0x3F, 0xFF, &[0x5C, 0x01, 0x7E]))),
        0x6985
    );
    let resp = card.process(&select());
    let apt = tlv::read(&resp[..resp.len() - 2]).unwrap();
    assert_eq!(apt.tag, 0x61);
    let algs = tlv::find(apt.value, 0xAC).unwrap();
    assert!(algs.windows(3).any(|w| w == [0x80, 0x01, ALG_ML_DSA_87]));
    assert!(algs.windows(3).any(|w| w == [0x80, 0x01, ALG_ML_KEM_1024]));
    // The right-truncated AID selects too; another AID does not.
    assert_eq!(sw_of(&card.process(&short(0xA4, 0x04, 0x00, &PIV_AID[..9]))), 0x9000);
    assert_eq!(
        sw_of(&card.process(&short(0xA4, 0x04, 0x00, &[0xA0, 0, 0, 0, 3, 0, 0, 0, 0]))),
        0x6A82
    );
}

#[test]
fn selecting_piv_again_keeps_the_security_status() {
    let mut card = card();
    let pin_status = [0x00, 0x20, 0x00, 0x80];
    let put = extended(0xDB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x53, 0x01, 0xAA]);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    admin(&mut card);
    // SP 800-73-4 part 2, 3.1.1: the full or right-truncated AID again
    // changes no security status.
    assert_eq!(sw_of(&card.process(&select())), 0x9000);
    assert_eq!(sw_of(&card.process(&short(0xA4, 0x04, 0x00, &PIV_AID[..9]))), 0x9000);
    assert_eq!(sw_of(&card.process(&pin_status)), 0x9000);
    assert_eq!(sw_of(&card.process(&put)), 0x9000);
    // An application the card does not have is not found, and PIV stays
    // selected with its status (here a probe for the OpenPGP AID).
    let openpgp = short(0xA4, 0x04, 0x00, &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]);
    assert_eq!(sw_of(&card.process(&openpgp)), 0x6A82);
    assert_eq!(sw_of(&card.process(&pin_status)), 0x9000);
    assert_eq!(sw_of(&card.process(&put)), 0x9000);
    // VERIFY with P1 = FF or a reset still drops it.
    assert_eq!(sw_of(&card.process(&[0x00, 0x20, 0xFF, 0x80])), 0x9000);
    assert_eq!(sw_of(&card.process(&pin_status)), 0x63C3);
    card.reset();
    assert_eq!(sw_of(&card.process(&put)), 0x6985);
    card.process(&select());
    assert_eq!(sw_of(&card.process(&put)), 0x6982);
}

#[test]
fn pin_blocks_after_three_wrong_tries_and_malformed_pins_are_free() {
    let mut card = card();
    assert_eq!(sw_of(&card.process(&[0x00, 0x20, 0x00, 0x80])), 0x63C3);
    assert_eq!(verify(&mut card, b"12345\xFF\xFF\xFF"), 0x6A80);
    assert_eq!(verify(&mut card, b"1234567A"), 0x6A80);
    assert_eq!(sw_of(&card.process(&[0x00, 0x20, 0x00, 0x80])), 0x63C3);
    assert_eq!(verify(&mut card, b"000000\xFF\xFF"), 0x63C2);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    assert_eq!(sw_of(&card.process(&[0x00, 0x20, 0x00, 0x80])), 0x9000);
    for expected in [0x63C2, 0x63C1, 0x6983, 0x6983] {
        assert_eq!(verify(&mut card, b"000000\xFF\xFF"), expected);
    }
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x6983);
}

#[test]
fn key_generation_and_put_data_need_the_management_key() {
    let mut card = card();
    assert_eq!(sw_of(&generate(&mut card, 0xBA, ALG_ML_DSA_87)), 0x6982);
    let put = extended(0xDB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x53, 0x01, 0xAA]);
    assert_eq!(sw_of(&card.process(&put)), 0x6982);
    admin(&mut card);
    let resp = generate(&mut card, 0xBA, ALG_ML_DSA_87);
    assert_eq!(sw_of(&resp), 0x9000);
    let key = tlv::read(&resp[..resp.len() - 2]).unwrap();
    assert_eq!((key.tag, tlv::find(key.value, 0x86).unwrap().len()), (0x7F49, 2592));
    // Slot rules: no KEM key in a signature slot, no signature key in 9D.
    assert_eq!(sw_of(&generate(&mut card, 0xBA, ALG_ML_KEM_1024)), 0x6A80);
    assert_eq!(sw_of(&generate(&mut card, 0xBD, ALG_ML_DSA_87)), 0x6A80);
    assert_eq!(sw_of(&card.process(&put)), 0x9000);
    // A wrong management-key response is refused and leaves the card locked.
    card.reset();
    card.process(&select());
    card.process(&short(0x87, ALG_AES_256, 0x9B, &[0x7C, 0x02, 0x81, 0x00]));
    let bad = tlv::encode(0x7C, &tlv::encode(0x82, &[0u8; 16]));
    assert_eq!(sw_of(&card.process(&short(0x87, ALG_AES_256, 0x9B, &bad))), 0x6982);
    assert_eq!(sw_of(&card.process(&put)), 0x6982);
}

#[test]
fn signing_follows_the_pin_policy_of_each_slot() {
    let mut card = card();
    admin(&mut card);
    for slot in [0xBA, 0xBC, 0xBE] {
        assert_eq!(sw_of(&generate(&mut card, slot, ALG_ML_DSA_87)), 0x9000);
    }
    // BE never needs the PIN; BA and BC do.
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBE, b"hello"))), 0x9000);
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBA, b"hello"))), 0x6982);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    // 9A: PIN once per session.
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBA, b"hello"))), 0x9000);
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBA, b"again"))), 0x9000);
    // 9C: PIN before every signature.
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBC, b"contract"))), 0x9000);
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBC, b"contract"))), 0x6982);
    // An empty slot, and the wrong algorithm for a slot.
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBD, b"hello"))), 0x6A88);
    let mut wrong = sign_apdu(0xBE, b"hello");
    wrong[2] = ALG_ML_KEM_1024;
    assert_eq!(sw_of(&card.process(&wrong)), 0x6A86);
    // A reset drops the PIN status.
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    card.reset();
    card.process(&select());
    assert_eq!(sw_of(&card.process(&sign_apdu(0xBA, b"hello"))), 0x6982);
}

#[test]
fn large_responses_chain_with_get_response_or_fit_extended_length() {
    let mut card = card();
    admin(&mut card);
    generate(&mut card, 0xBE, ALG_ML_DSA_87);
    // Extended length: one response carries the whole signature.
    let whole = card.process(&sign_apdu(0xBE, b"message"));
    assert_eq!(sw_of(&whole), 0x9000);
    let sig = tlv::find(tlv::read(&whole[..whole.len() - 2]).unwrap().value, 0x82)
        .unwrap()
        .to_vec();
    assert_eq!(sig.len(), 4627);
    // Short APDUs: command chaining in, 61 xx response chaining out.
    let mut inner = tlv::encode(0x82, &[]);
    tlv::write(&mut inner, 0x81, &[0x5A; 600]);
    let body = tlv::encode(0x7C, &inner);
    let blocks: Vec<&[u8]> = body.chunks(255).collect();
    let mut resp = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        let mut apdu = short(0x87, ALG_ML_DSA_87, 0xBE, block);
        if i + 1 < blocks.len() {
            apdu[0] = 0x10;
        }
        resp = card.process(&apdu);
        if i + 1 < blocks.len() {
            assert_eq!(resp, [0x90, 0x00]);
        }
    }
    let mut collected = Vec::new();
    loop {
        let status = sw_of(&resp);
        collected.extend_from_slice(&resp[..resp.len() - 2]);
        if status == 0x9000 {
            break;
        }
        assert_eq!(status >> 8, 0x61);
        resp = card.process(&[0x00, 0xC0, 0x00, 0x00, status as u8]);
    }
    let chained = tlv::find(tlv::read(&collected).unwrap().value, 0x82).unwrap();
    assert_eq!(chained.len(), 4627);
    assert_eq!(&chained[..64], &[0x5A; 64]);
}

#[test]
fn data_objects_round_trip_and_key_management_decapsulates() {
    let mut card = card();
    admin(&mut card);
    let cert = vec![0x30; 7700];
    let mut body = tlv::encode(0x5C, &[0x5F, 0xC1, 0x05]);
    tlv::write(&mut body, 0x53, &cert);
    assert_eq!(sw_of(&card.process(&extended(0xDB, 0x3F, 0xFF, &body))), 0x9000);
    let resp = card.process(&extended(0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x05]));
    assert_eq!(tlv::read(&resp[..resp.len() - 2]).unwrap().value, &cert[..]);
    assert_eq!(
        sw_of(&card.process(&short(0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x0A]))),
        0x6A82
    );
    let resp = card.process(&short(0xCB, 0x3F, 0xFF, &[0x5C, 0x01, 0x7E]));
    assert_eq!((resp[0], sw_of(&resp)), (0x7E, 0x9000));
    // Generating a new key drops that slot's certificate, and only that one:
    // 5FC105 belongs to 9A, 5FC1A5 to its post-quantum twin BA.
    let mut body = tlv::encode(0x5C, &[0x5F, 0xC1, 0xA5]);
    tlv::write(&mut body, 0x53, &cert);
    assert_eq!(sw_of(&card.process(&extended(0xDB, 0x3F, 0xFF, &body))), 0x9000);
    generate(&mut card, 0xBA, ALG_ML_DSA_87);
    assert_eq!(
        sw_of(&card.process(&short(0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0xA5]))),
        0x6A82
    );
    assert_eq!(
        sw_of(&card.process(&extended(0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x05]))),
        0x9000
    );
    generate(&mut card, 0x9A, ALG_ECC_P384);
    assert_eq!(
        sw_of(&card.process(&short(0xCB, 0x3F, 0xFF, &[0x5C, 0x03, 0x5F, 0xC1, 0x05]))),
        0x6A82
    );

    assert_eq!(sw_of(&generate(&mut card, 0xBD, ALG_ML_KEM_1024)), 0x9000);
    let decap = |ct: &[u8]| {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x85, ct);
        extended(0x87, ALG_ML_KEM_1024, 0xBD, &tlv::encode(0x7C, &inner))
    };
    assert_eq!(sw_of(&card.process(&decap(&[7; 1568]))), 0x6982);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    let resp = card.process(&decap(&[7; 1568]));
    assert_eq!(
        tlv::find(tlv::read(&resp[..resp.len() - 2]).unwrap().value, 0x82).unwrap(),
        &[7; 32]
    );
    assert_eq!(sw_of(&card.process(&decap(&[7; 100]))), 0x6A80);
}

/// The classical slots take RSA and ECC only, with SP 800-73 input rules;
/// the post-quantum ones take ML-DSA and ML-KEM only.
#[test]
fn classical_slots_follow_sp_800_73() {
    let mut card = card();
    admin(&mut card);
    assert_eq!(sw_of(&generate(&mut card, 0x9A, ALG_ML_DSA_87)), 0x6A80);
    assert_eq!(sw_of(&generate(&mut card, 0xBA, ALG_ECC_P384)), 0x6A80);
    let resp = generate(&mut card, 0x9A, ALG_ECC_P384);
    assert_eq!(sw_of(&resp), 0x9000);
    // 7F49 { 86: 04 || X || Y }
    let template = tlv::read(&resp[..resp.len() - 2]).unwrap();
    assert_eq!(template.tag, 0x7F49);
    assert_eq!(tlv::find(template.value, 0x86).unwrap().len(), 97);
    let resp = generate(&mut card, 0x9C, ALG_RSA_2048);
    let template = tlv::read(&resp[..resp.len() - 2]).unwrap();
    assert_eq!(tlv::find(template.value, 0x81).unwrap().len(), 256);
    assert_eq!(tlv::find(template.value, 0x82).unwrap(), [1, 0, 1]);
    assert_eq!(sw_of(&generate(&mut card, 0x9D, ALG_ECC_P384)), 0x9000);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);

    let ga = |card: &mut Card, alg: u8, slot: u8, tag: u32, value: &[u8]| {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, tag, value);
        card.process(&extended(0x87, alg, slot, &tlv::encode(0x7C, &inner)))
    };
    // ECDSA wants a digest the size of the curve.
    assert_eq!(sw_of(&ga(&mut card, ALG_ECC_P384, 0x9A, 0x81, &[7; 48])), 0x9000);
    assert_eq!(sw_of(&ga(&mut card, ALG_ECC_P384, 0x9A, 0x81, &[7; 32])), 0x6A80);
    // Key agreement only on the key management key.
    let point = [4u8; 97];
    assert_eq!(sw_of(&ga(&mut card, ALG_ECC_P384, 0x9D, 0x85, &point)), 0x9000);
    assert_eq!(sw_of(&ga(&mut card, ALG_ECC_P384, 0x9A, 0x85, &point)), 0x6985);
    // RSA wants a block the size of the modulus, and 9C the PIN every time.
    assert_eq!(sw_of(&ga(&mut card, ALG_RSA_2048, 0x9C, 0x81, &[1; 255])), 0x6A80);
    assert_eq!(verify(&mut card, DEFAULT_PIN), 0x9000);
    assert_eq!(sw_of(&ga(&mut card, ALG_RSA_2048, 0x9C, 0x81, &[1; 256])), 0x9000);
    assert_eq!(sw_of(&ga(&mut card, ALG_RSA_2048, 0x9C, 0x81, &[1; 256])), 0x6982);
}
