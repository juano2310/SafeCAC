//! The provider against in-process cards: what Windows would get back
//! from each NCrypt call, checked with independent verifiers.

mod common;

use common::*;
use pqksp::blob;
use pqksp::kdf;
use pqksp::provider::{flags, property, DecryptPadding, KeyHandle, SignPadding};
use pqksp::Status;
use pqpiv_core::{PublicKey as CardPublicKey, Slot};
use sha2::Digest;

const PIN: Option<&str> = Some("123456");

fn open(ksp: &pqksp::Ksp, name: &str) -> KeyHandle {
    ksp.open_key(None, name, 0).unwrap()
}

fn card_key(handle: &KeyHandle) -> &pqksp::provider::CardKeyHandle {
    handle.card().unwrap()
}

fn rsa_public(key: &CardPublicKey) -> rsa::PublicKey {
    let CardPublicKey::Rsa { modulus, exponent } = key else {
        panic!("RSA key")
    };
    rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(modulus),
        rsa::BoxedUint::from_be_slice_vartime(exponent),
    )
    .unwrap()
}

#[test]
fn both_stacks_of_safecac_and_a_classical_card_are_listed() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    readers.insert("Reader B", classical().card());
    let (ksp, prompt) = ksp(&readers);
    let keys = ksp.enum_keys(None).unwrap();
    let summary: Vec<(String, u8, &str)> = keys
        .iter()
        .map(|(reader, info)| (reader.clone(), info.slot.id(), info.cng_group()))
        .collect();
    assert_eq!(
        summary,
        [
            ("Reader A".to_string(), 0x9A, "ECDSA"),
            ("Reader A".into(), 0x9C, "ECDSA"),
            ("Reader A".into(), 0x9D, "ECDH"),
            ("Reader A".into(), 0x9E, "ECDSA"),
            ("Reader A".into(), 0xBA, "MLDSA"),
            ("Reader A".into(), 0xBC, "MLDSA"),
            ("Reader A".into(), 0xBD, "MLKEM"),
            ("Reader A".into(), 0xBE, "MLDSA"),
            ("Reader B".into(), 0x9A, "RSA"),
            ("Reader B".into(), 0x9C, "RSA"),
            ("Reader B".into(), 0x9D, "RSA"),
            ("Reader B".into(), 0x9E, "ECDSA"),
        ]
    );
    for (_, info) in &keys {
        let name = info.name();
        assert_eq!(name.len(), 2 + 1 + 32);
        // Every listed name opens the same key again.
        let handle = open(&ksp, &name);
        assert_eq!(card_key(&handle).info.cert_hash, info.cert_hash);
    }
    // Listing and opening never need the PIN.
    assert_eq!(prompt.asked(), 0);
    // The provider can be pointed at one reader.
    let provider = provider();
    ksp.set_provider_property(&provider, property::READER, &wide("Reader B"), 0)
        .unwrap();
    assert_eq!(
        wide_string(&ksp.provider_property(&provider, property::READER).unwrap()),
        "Reader B"
    );
    let safecac_name = keys[0].1.name();
    assert_eq!(
        ksp.open_key(Some(&provider), &safecac_name, 0).err(),
        Some(Status::NTE_BAD_KEYSET)
    );
}

#[test]
fn properties_describe_each_key_as_cng_does() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    readers.insert("Reader B", classical().card());
    let (ksp, _) = ksp(&readers);
    let text = |key: &KeyHandle, name: &str| wide_string(&ksp.key_property(key, name).unwrap());
    let dword =
        |key: &KeyHandle, name: &str| u32::from_le_bytes(ksp.key_property(key, name).unwrap().try_into().unwrap());

    let ba = open(&ksp, r"\\.\Reader A\BA");
    assert_eq!(text(&ba, property::ALGORITHM_GROUP), "MLDSA");
    assert_eq!(text(&ba, property::ALGORITHM), "ML-DSA");
    assert_eq!(text(&ba, property::PARAMETER_SET_NAME), "87");
    assert_eq!(dword(&ba, property::SIGNATURE_LENGTH), 4627);
    assert_eq!(dword(&ba, property::LENGTH), 2592 * 8);
    assert_eq!(dword(&ba, property::KEY_USAGE), 0x2);
    assert_eq!(dword(&ba, property::EXPORT_POLICY), 0);
    assert_eq!(dword(&ba, property::IMPL_TYPE), 0x9);
    assert_eq!(text(&ba, property::READER), "Reader A");
    assert_eq!(text(&ba, property::NAME), card_key(&ba).info.name());
    assert_eq!(
        ksp.key_property(&ba, property::SMARTCARD_GUID).unwrap(),
        safecac().guid.unwrap()
    );
    assert_eq!(
        ksp.key_property(&ba, property::CERTIFICATE).unwrap(),
        card_key(&ba).info.certificate
    );
    assert!(card_key(&ba).info.holder.starts_with("DOE.JANE"));
    assert_eq!(
        ksp.key_property(&ba, property::ECC_CURVE_NAME).err(),
        Some(Status::NTE_NOT_SUPPORTED)
    );
    assert_eq!(
        ksp.key_property(&ba, "No Such Property").err(),
        Some(Status::NTE_NOT_SUPPORTED)
    );
    assert_eq!(
        ksp.key_property(&ba, property::USE_CONTEXT).err(),
        Some(Status::NTE_NOT_FOUND)
    );

    let km = open(&ksp, r"\\.\Reader A\9D");
    assert_eq!(text(&km, property::ALGORITHM), "ECDH_P384");
    assert_eq!(text(&km, property::ECC_CURVE_NAME), "nistP384");
    assert_eq!(dword(&km, property::KEY_USAGE), 0x4);
    assert_eq!(
        ksp.key_property(&km, property::SIGNATURE_LENGTH).err(),
        Some(Status::NTE_NOT_SUPPORTED)
    );

    let kem = open(&ksp, "BD");
    assert_eq!(text(&kem, property::ALGORITHM_GROUP), "MLKEM");
    assert_eq!(text(&kem, property::PARAMETER_SET_NAME), "1024");
    assert_eq!(dword(&kem, property::KEM_SHARED_SECRET_LENGTH), 32);
    assert_eq!(dword(&kem, property::KEM_CIPHERTEXT_LENGTH), 1568);

    let sig = open(&ksp, r"\\.\Reader B\9C");
    assert_eq!(text(&sig, property::ALGORITHM_GROUP), "RSA");
    assert_eq!(dword(&sig, property::LENGTH), 3072);
    assert_eq!(dword(&sig, property::BLOCK_LENGTH), 384);
    assert_eq!(ksp.key_property(&sig, property::LENGTHS).unwrap().len(), 16);
    // No CHUID on this card.
    assert_eq!(
        ksp.key_property(&sig, property::SMARTCARD_GUID).err(),
        Some(Status::NTE_NOT_FOUND)
    );

    // Settable handle properties come back.
    ksp.set_key_property(&sig, property::USE_CONTEXT, &wide("Sign the contract"), 0)
        .unwrap();
    assert_eq!(text(&sig, property::USE_CONTEXT), "Sign the contract");
    let hwnd = 0x1234usize.to_ne_bytes();
    ksp.set_key_property(&sig, property::WINDOW_HANDLE, &hwnd, 0).unwrap();
    assert_eq!(ksp.key_property(&sig, property::WINDOW_HANDLE).unwrap(), hwnd);
    assert_eq!(
        ksp.set_key_property(&sig, property::USE_CONTEXT, &wide("x"), flags::NCRYPT_PERSIST_FLAG)
            .err(),
        Some(Status::NTE_NOT_SUPPORTED)
    );

    let provider = provider();
    assert_eq!(
        wide_string(&ksp.provider_property(&provider, property::NAME).unwrap()),
        pqksp::PROVIDER_NAME
    );
    assert_eq!(
        ksp.provider_property(&provider, property::VERSION).unwrap(),
        0x0001_0000u32.to_le_bytes()
    );
}

#[test]
fn exported_public_keys_match_the_cards_keys() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    readers.insert("Reader B", classical().card());
    let (ksp, _) = ksp(&readers);

    let ba = open(&ksp, "BA");
    let blob = ksp.export_key(&ba, blob::BCRYPT_PQDSA_PUBLIC_BLOB).unwrap();
    assert_eq!(&blob[18..], safecac().key(Slot::PqAuthentication).encoded().unwrap());
    assert_eq!(
        ksp.export_key(&ba, "PQDSAPRIVATESEEDBLOB").err(),
        Some(Status::NTE_PERM)
    );

    let km = open(&ksp, r"\\.\Reader A\9D");
    let blob = ksp.export_key(&km, blob::BCRYPT_ECCPUBLIC_BLOB).unwrap();
    assert_eq!(&blob[..4], b"ECK3");
    assert_eq!(&blob[8..], &safecac().key(Slot::KeyManagement).encoded().unwrap()[1..]);

    let auth = open(&ksp, r"\\.\Reader B\9A");
    let blob = ksp.export_key(&auth, blob::BCRYPT_RSAPUBLIC_BLOB).unwrap();
    let CardPublicKey::Rsa { modulus, exponent } = classical().key(Slot::Authentication) else {
        panic!()
    };
    assert_eq!(&blob[24..24 + exponent.len()], &exponent[..]);
    assert_eq!(&blob[24 + exponent.len()..], &modulus[..]);

    let kem = open(&ksp, "BD");
    let blob = ksp.export_key(&kem, blob::BCRYPT_MLKEM_PUBLIC_BLOB).unwrap();
    assert_eq!(&blob[22..], safecac().key(Slot::PqKeyManagement).encoded().unwrap());
}

#[test]
fn ecdsa_signatures_come_back_raw_and_verify() {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let auth = open(&ksp, "9A");
    let key =
        p384::ecdsa::VerifyingKey::from_sec1_bytes(safecac().key(Slot::Authentication).encoded().unwrap()).unwrap();
    for digest in [
        sha2::Sha384::digest(b"logon").to_vec(),
        sha2::Sha256::digest(b"tls 1.2").to_vec(),
        sha2::Sha512::digest(b"long hash").to_vec(),
    ] {
        let sig = ksp.sign(None, card_key(&auth), &SignPadding::None, &digest, 0).unwrap();
        assert_eq!(sig.len(), 96);
        let parsed = p384::ecdsa::Signature::from_slice(&sig).unwrap();
        key.verify_prehash(&digest, &parsed).unwrap();
        ksp.verify(&auth, &SignPadding::None, &digest, &sig).unwrap();
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert_eq!(
            ksp.verify(&auth, &SignPadding::None, &digest, &bad).err(),
            Some(Status::NTE_BAD_SIGNATURE)
        );
    }
    // One prompt for the session key, however many signatures.
    assert_eq!(prompt.asked(), 1);
    assert_eq!(ksp.signature_len(&auth).unwrap(), 96);

    // Card authentication (9E, P-256) needs no PIN; a SHA-384 hash is cut to 256 bits.
    let card_auth = open(&ksp, "9E");
    let digest = sha2::Sha384::digest(b"door");
    let sig = ksp
        .sign(
            None,
            card_key(&card_auth),
            &SignPadding::None,
            &digest,
            flags::NCRYPT_SILENT_FLAG,
        )
        .unwrap();
    let key =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(safecac().key(Slot::CardAuthentication).encoded().unwrap()).unwrap();
    key.verify_prehash(&digest, &p256::ecdsa::Signature::from_slice(&sig).unwrap())
        .unwrap();
    assert_eq!(prompt.asked(), 1);

    // Padding flags make no sense for ECDSA, and the key agreement key does not sign.
    let pkcs1 = SignPadding::Pkcs1 {
        hash: Some("SHA256".into()),
    };
    assert_eq!(
        ksp.sign(None, card_key(&auth), &pkcs1, &digest[..32], 0).err(),
        Some(Status::NTE_BAD_FLAGS)
    );
    let km = open(&ksp, r"9D");
    assert_eq!(
        ksp.sign(None, card_key(&km), &SignPadding::None, &digest, 0).err(),
        Some(Status::NTE_BAD_ALGID)
    );
}

#[test]
fn rsa_signatures_with_pkcs1_and_pss_verify() {
    let readers = TestReaders::new(true);
    readers.insert("Reader B", classical().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN).answer(PIN).answer(PIN);
    let auth = open(&ksp, "9A");
    let public = rsa_public(classical().key(Slot::Authentication));

    let digest = sha2::Sha256::digest(b"document");
    let pkcs1 = SignPadding::Pkcs1 {
        hash: Some("SHA256".into()),
    };
    let sig = ksp.sign(None, card_key(&auth), &pkcs1, &digest, 0).unwrap();
    public
        .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &sig)
        .unwrap();
    ksp.verify(&auth, &pkcs1, &digest, &sig).unwrap();

    // No algorithm: the bare 36-byte MD5 || SHA-1 of TLS 1.0.
    let bare = [0x42u8; 36];
    let sig = ksp
        .sign(None, card_key(&auth), &SignPadding::Pkcs1 { hash: None }, &bare, 0)
        .unwrap();
    public.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &bare, &sig).unwrap();

    let pss = SignPadding::Pss {
        hash: Some("SHA256".into()),
        salt: 32,
    };
    let sig = ksp.sign(None, card_key(&auth), &pss, &digest, 0).unwrap();
    public
        .verify(rsa::Pss::<sha2::Sha256>::new_with_salt(32), &digest, &sig)
        .unwrap();
    ksp.verify(&auth, &pss, &digest, &sig).unwrap();
    assert_eq!(prompt.asked(), 1);

    // RSA 3072 in the signature slot asks for the PIN for each signature.
    let sign_key = open(&ksp, "9C");
    let public = rsa_public(classical().key(Slot::Signature));
    let digest = sha2::Sha512::digest(b"contract");
    let pss = SignPadding::Pss {
        hash: Some("SHA512".into()),
        salt: 64,
    };
    for _ in 0..2 {
        let sig = ksp.sign(None, card_key(&sign_key), &pss, &digest, 0).unwrap();
        assert_eq!(sig.len(), 384);
        public
            .verify(rsa::Pss::<sha2::Sha512>::new_with_salt(64), &digest, &sig)
            .unwrap();
    }
    assert_eq!(prompt.asked(), 3);
    assert!(prompt.last().always);

    // Bad requests fail before the card or the prompt is involved.
    let wrong_size = ksp.sign(None, card_key(&auth), &pkcs1, &digest, 0);
    assert_eq!(wrong_size.err(), Some(Status::NTE_INVALID_PARAMETER));
    let unknown = SignPadding::Pkcs1 {
        hash: Some("SHA3-256".into()),
    };
    assert_eq!(
        ksp.sign(None, card_key(&auth), &unknown, &digest, 0).err(),
        Some(Status::NTE_NOT_SUPPORTED)
    );
    assert_eq!(
        ksp.sign(None, card_key(&auth), &SignPadding::None, &digest, 0).err(),
        Some(Status::NTE_INVALID_PARAMETER)
    );
    let key_management = open(&ksp, "9D");
    assert_eq!(
        ksp.sign(None, card_key(&key_management), &pkcs1, &digest[..32], 0)
            .err(),
        Some(Status::NTE_BAD_ALGID)
    );
    assert_eq!(prompt.asked(), 3);
}

#[test]
fn ml_dsa_87_signs_pure_messages_and_refuses_what_the_card_cannot_do() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let ba = open(&ksp, "BA");
    let public = safecac().key(Slot::PqAuthentication).encoded().unwrap().to_vec();

    // NULL padding info and the PQDSA flag with an empty context both mean
    // pure ML-DSA with ctx = "", which is what the card computes.
    let message = b"TLS 1.3, client CertificateVerify".to_vec();
    let sig = ksp.sign(None, card_key(&ba), &SignPadding::None, &message, 0).unwrap();
    assert_eq!(sig.len(), 4627);
    assert!(pqpiv_soft::mldsa87_verify(&public, &message, &sig));
    let pure = SignPadding::Pqdsa {
        context: vec![],
        prehash: None,
    };
    let sig = ksp.sign(None, card_key(&ba), &pure, &message, 0).unwrap();
    assert!(pqpiv_soft::mldsa87_verify(&public, &message, &sig));
    ksp.verify(&ba, &pure, &message, &sig).unwrap();
    let with_context = SignPadding::Pqdsa {
        context: b"ctx".to_vec(),
        prehash: None,
    };
    assert_eq!(
        ksp.verify(&ba, &with_context, &message, &sig).err(),
        Some(Status::NTE_BAD_SIGNATURE)
    );

    // The largest message the card takes in one command.
    let big = vec![0x61; 4096];
    let sig = ksp.sign(None, card_key(&ba), &pure, &big, 0).unwrap();
    assert!(pqpiv_soft::mldsa87_verify(&public, &big, &sig));
    assert_eq!(prompt.asked(), 1);

    let refused = [
        (with_context, message.clone(), Status::NTE_NOT_SUPPORTED),
        (
            SignPadding::Pqdsa {
                context: vec![],
                prehash: Some("SHA512".into()),
            },
            vec![0; 64],
            Status::NTE_NOT_SUPPORTED,
        ),
        (
            SignPadding::Pqdsa {
                context: vec![0; 256],
                prehash: None,
            },
            message.clone(),
            Status::NTE_INVALID_PARAMETER,
        ),
        (pure.clone(), vec![0x61; 4097], Status::NTE_NOT_SUPPORTED),
        (pure.clone(), vec![], Status::NTE_INVALID_PARAMETER),
        (
            SignPadding::Pkcs1 { hash: None },
            message.clone(),
            Status::NTE_BAD_FLAGS,
        ),
    ];
    for (padding, input, expected) in refused {
        assert_eq!(
            ksp.sign(None, card_key(&ba), &padding, &input, 0).err(),
            Some(expected),
            "{padding:?}"
        );
    }
    assert_eq!(prompt.asked(), 1);

    // The ML-KEM key does not sign.
    let kem = open(&ksp, "BD");
    assert_eq!(
        ksp.sign(None, card_key(&kem), &pure, &message, 0).err(),
        Some(Status::NTE_BAD_ALGID)
    );
    assert_eq!(ksp.signature_len(&kem).err(), Some(Status::NTE_BAD_ALGID));
}

#[test]
fn session_keys_ask_once_and_signature_keys_every_time() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    for _ in 0..5 {
        prompt.answer(PIN);
    }
    let ba = open(&ksp, "BA");
    let bc = open(&ksp, "BC");
    let be = open(&ksp, "BE");
    ksp.sign(None, card_key(&ba), &SignPadding::None, b"one", 0).unwrap();
    ksp.sign(None, card_key(&ba), &SignPadding::None, b"two", 0).unwrap();
    assert_eq!(prompt.asked(), 1);
    assert!(!prompt.last().always);
    ksp.sign(None, card_key(&bc), &SignPadding::None, b"three", 0).unwrap();
    ksp.sign(None, card_key(&bc), &SignPadding::None, b"four", 0).unwrap();
    assert_eq!(prompt.asked(), 3);
    let request = prompt.last();
    assert!(request.always && request.key.contains("BC") && request.holder.starts_with("DOE.JANE"));
    assert_eq!(request.reader, "Reader A");
    // Another session key on the same card uses the PIN already verified.
    let auth = open(&ksp, "9A");
    ksp.sign(None, card_key(&auth), &SignPadding::None, &[1; 48], 0)
        .unwrap();
    assert_eq!(prompt.asked(), 3);
    // Card authentication never asks.
    ksp.sign(None, card_key(&be), &SignPadding::None, b"door", 0).unwrap();
    assert_eq!(prompt.asked(), 3);
}

#[test]
fn each_operation_holds_the_card_from_select_to_pin_reset() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN).answer(PIN);
    let bc = open(&ksp, "BC");
    readers.take_sent();
    for message in [&b"one"[..], b"two"] {
        ksp.sign(None, card_key(&bc), &SignPadding::None, message, 0).unwrap();
        let sent = readers.take_sent();
        // One transaction around the whole operation.
        let first = sent[0].held.expect("sent inside a transaction");
        assert!(sent.iter().all(|s| s.held == Some(first)), "{sent:?}");
        let ins: Vec<(u8, u8)> = sent.iter().map(|s| (s.ins, s.p1)).collect();
        // SELECT first, as another program may have selected something
        // else; then VERIFY, the signature, and the PIN reset.
        assert_eq!(ins.first(), Some(&(0xA4, 0x04)));
        let verify = ins.iter().position(|&i| i == (0x20, 0x00)).expect("VERIFY");
        let sign = ins.iter().position(|&(i, _)| i == 0x87).expect("GENERAL AUTHENTICATE");
        assert!(verify < sign);
        assert_eq!(ins.last(), Some(&(0x20, 0xFF)));
    }
    // Keys found by listing are read inside transactions too.
    ksp.enum_keys(None).unwrap();
    let sent = readers.take_sent();
    let reads: Vec<&Sent> = sent.iter().filter(|s| s.ins == 0xCB).collect();
    assert!(!reads.is_empty() && reads.iter().all(|s| s.held.is_some()));
}

#[test]
fn a_wrong_pin_at_the_prompt_is_asked_again_with_the_tries_left() {
    let readers = TestReaders::new(true);
    let card = safecac().card();
    readers.insert("Reader A", card.clone());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(Some("111111")).answer(PIN);
    let ba = open(&ksp, "BA");
    let provider = provider();
    ksp.set_key_property(&ba, property::USE_CONTEXT, &wide("Sign in to the portal"), 0)
        .unwrap();
    ksp.set_provider_property(&provider, property::WINDOW_HANDLE, &77usize.to_ne_bytes(), 0)
        .unwrap();
    ksp.sign(Some(&provider), card_key(&ba), &SignPadding::None, b"hello", 0)
        .unwrap();
    assert_eq!(prompt.asked(), 2);
    let request = prompt.last();
    assert!(request.retry);
    assert_eq!(request.tries_left, Some(2));
    assert_eq!(request.window, 77);
    assert_eq!(request.use_context.as_deref(), Some("Sign in to the portal"));
    assert!(request.message().contains("2 tries left"));
    // The right PIN restored the counter.
    assert_eq!(tries_left(&card), 3);

    // A PIN that is not 6 to 8 digits costs no try and is asked again.
    let bc = open(&ksp, "BC");
    prompt.answer(Some("12")).answer(PIN);
    ksp.sign(None, card_key(&bc), &SignPadding::None, b"hi", 0).unwrap();
    assert_eq!(prompt.asked(), 4);
    assert_eq!(prompt.last().tries_left, None);
    assert!(prompt.last().message().contains("6 to 8 digits"));
    assert_eq!(tries_left(&card), 3);

    // Cancel.
    prompt.answer(None);
    assert_eq!(
        ksp.sign(None, card_key(&bc), &SignPadding::None, b"hi", 0).err(),
        Some(Status::SCARD_W_CANCELLED_BY_USER)
    );
}

#[test]
fn a_pin_set_on_the_key_is_checked_at_once_and_then_used_silently() {
    let readers = TestReaders::new(true);
    let card = safecac().card();
    readers.insert("Reader A", card.clone());
    let (ksp, prompt) = ksp(&readers);
    let bc = open(&ksp, "BC");
    assert_eq!(
        ksp.set_key_property(&bc, property::PIN, &wide("654321"), 0).err(),
        Some(Status::SCARD_W_WRONG_CHV)
    );
    assert_eq!(tries_left(&card), 2);
    assert_eq!(
        ksp.set_key_property(&bc, property::PIN, &wide("12"), 0).err(),
        Some(Status::SCARD_E_INVALID_CHV)
    );
    ksp.set_key_property(&bc, property::PIN, &wide("123456"), 0).unwrap();
    // The caller gave the PIN for this key, so even the always-PIN key
    // signs without a prompt, as often as asked.
    for message in [&b"a"[..], b"b"] {
        let sig = ksp
            .sign(
                None,
                card_key(&bc),
                &SignPadding::None,
                message,
                flags::NCRYPT_SILENT_FLAG,
            )
            .unwrap();
        assert!(pqpiv_soft::mldsa87_verify(
            safecac().key(Slot::PqSignature).encoded().unwrap(),
            message,
            &sig
        ));
    }
    assert_eq!(prompt.asked(), 0);

    // A PIN set on the provider handle reaches its keys; a wrong one is
    // reported once and dropped, so it does not burn the other tries.
    let provider = provider();
    ksp.set_provider_property(&provider, property::PIN, &wide("999999"), 0)
        .unwrap();
    let ba = ksp.open_key(Some(&provider), "BA", flags::NCRYPT_SILENT_FLAG).unwrap();
    let ksp2 = pqksp::Ksp::new(Box::new(readers.clone()), Box::new(pqksp::pin::NoPrompt));
    let first = ksp2.sign(Some(&provider), card_key(&ba), &SignPadding::None, b"x", 0);
    assert_eq!(first.err(), Some(Status::SCARD_W_WRONG_CHV));
    let second = ksp2.sign(Some(&provider), card_key(&ba), &SignPadding::None, b"x", 0);
    assert_eq!(second.err(), Some(Status::NTE_SILENT_CONTEXT));
    assert_eq!(tries_left(&card), 2);
}

#[test]
fn silent_callers_get_no_prompt() {
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    let silent = ksp.open_key(None, "BA", flags::NCRYPT_SILENT_FLAG).unwrap();
    assert_eq!(
        ksp.sign(None, card_key(&silent), &SignPadding::None, b"m", 0).err(),
        Some(Status::NTE_SILENT_CONTEXT)
    );
    let loud = open(&ksp, "BA");
    assert_eq!(
        ksp.sign(
            None,
            card_key(&loud),
            &SignPadding::None,
            b"m",
            flags::NCRYPT_SILENT_FLAG
        )
        .err(),
        Some(Status::NTE_SILENT_CONTEXT)
    );
    assert_eq!(prompt.asked(), 0);
    // Once the PIN is known for the card, silent use of a session key works.
    prompt.answer(PIN);
    ksp.sign(None, card_key(&loud), &SignPadding::None, b"m", 0).unwrap();
    ksp.sign(None, card_key(&silent), &SignPadding::None, b"m", 0).unwrap();
    assert_eq!(prompt.asked(), 1);
    // But not of the signature key, which wants the PIN each time.
    let bc = ksp.open_key(None, "BC", flags::NCRYPT_SILENT_FLAG).unwrap();
    assert_eq!(
        ksp.sign(None, card_key(&bc), &SignPadding::None, b"m", 0).err(),
        Some(Status::NTE_SILENT_CONTEXT)
    );
}

#[test]
fn three_wrong_pins_block_the_card() {
    let readers = TestReaders::new(true);
    let card = classical().card();
    readers.insert("Reader B", card.clone());
    let (ksp, prompt) = ksp(&readers);
    let auth = open(&ksp, "9A");
    for expected in [
        Status::SCARD_W_WRONG_CHV,
        Status::SCARD_W_WRONG_CHV,
        Status::SCARD_W_CHV_BLOCKED,
    ] {
        assert_eq!(
            ksp.set_key_property(&auth, property::PIN, &wide("000000"), 0).err(),
            Some(expected)
        );
    }
    prompt.answer(PIN);
    let pkcs1 = SignPadding::Pkcs1 {
        hash: Some("SHA256".into()),
    };
    assert_eq!(
        ksp.sign(None, card_key(&auth), &pkcs1, &[0; 32], 0).err(),
        Some(Status::SCARD_W_CHV_BLOCKED)
    );
}

#[test]
fn rsa_decryption_with_pkcs1_oaep_and_no_padding() {
    let readers = TestReaders::new(true);
    readers.insert("Reader B", classical().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let km = open(&ksp, "9D");
    let public = rsa_public(classical().key(Slot::KeyManagement));
    let mut rng = rand::rng();

    let ciphertext = public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, b"content key").unwrap();
    let plain = ksp
        .decrypt(None, card_key(&km), &DecryptPadding::Pkcs1, &ciphertext, 0)
        .unwrap();
    assert_eq!(&plain[..], b"content key");
    assert_eq!(ksp.decrypt_len(&km, &DecryptPadding::Pkcs1).unwrap(), 256 - 11);

    let oaep = DecryptPadding::Oaep {
        hash: Some("SHA256".into()),
        label: b"label".to_vec(),
    };
    let ciphertext = public
        .encrypt(
            &mut rng,
            rsa::Oaep::<sha2::Sha256>::new_with_label(&b"label"[..]),
            b"wrapped",
        )
        .unwrap();
    assert_eq!(
        &ksp.decrypt(None, card_key(&km), &oaep, &ciphertext, 0).unwrap()[..],
        b"wrapped"
    );
    assert_eq!(ksp.decrypt_len(&km, &oaep).unwrap(), 256 - 66);
    let wrong_label = DecryptPadding::Oaep {
        hash: Some("SHA256".into()),
        label: b"other".to_vec(),
    };
    assert_eq!(
        ksp.decrypt(None, card_key(&km), &wrong_label, &ciphertext, 0).err(),
        Some(Status::NTE_BAD_DATA)
    );

    // No padding: the raw block, which here is the OAEP encoding.
    let raw = ksp
        .decrypt(None, card_key(&km), &DecryptPadding::None, &ciphertext, 0)
        .unwrap();
    assert_eq!((raw.len(), raw[0]), (256, 0x00));

    // A ciphertext with its leading zero stripped is accepted.
    let mut stripped = public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, b"k").unwrap();
    while stripped[0] != 0 {
        stripped = public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, b"k").unwrap();
    }
    let plain = ksp
        .decrypt(None, card_key(&km), &DecryptPadding::Pkcs1, &stripped[1..], 0)
        .unwrap();
    assert_eq!(&plain[..], b"k");
    assert_eq!(prompt.asked(), 1);

    // Out-of-range input, and keys that do not decrypt.
    assert_eq!(
        ksp.decrypt(None, card_key(&km), &DecryptPadding::None, &[0xFF; 256], 0)
            .err(),
        Some(Status::NTE_BAD_DATA)
    );
    assert_eq!(
        ksp.decrypt(None, card_key(&km), &DecryptPadding::None, &[1; 257], 0)
            .err(),
        Some(Status::NTE_INVALID_PARAMETER)
    );
    let auth = open(&ksp, "9A");
    assert_eq!(
        ksp.decrypt(None, card_key(&auth), &DecryptPadding::Pkcs1, &ciphertext, 0)
            .err(),
        Some(Status::NTE_BAD_ALGID)
    );
}

#[test]
fn ecdh_on_the_card_with_each_kdf() {
    use p384::elliptic_curve::Generate;
    let readers = TestReaders::new(true);
    readers.insert("Reader A", safecac().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let km = open(&ksp, "9D");

    let peer = p384::SecretKey::generate_from_rng(&mut rand::rng());
    let point = peer.public_key().to_sec1_bytes();
    let mut peer_blob = 0x334B_4345u32.to_le_bytes().to_vec();
    peer_blob.extend_from_slice(&48u32.to_le_bytes());
    peer_blob.extend_from_slice(&point[1..]);
    let peer_key = ksp.import_key(blob::BCRYPT_ECCPUBLIC_BLOB, &peer_blob).unwrap();
    assert_eq!(
        wide_string(&ksp.key_property(&peer_key, property::ALGORITHM).unwrap()),
        "ECDH_P384"
    );
    assert_eq!(
        ksp.export_key(&peer_key, blob::BCRYPT_ECCPUBLIC_BLOB).unwrap(),
        peer_blob
    );

    let secret = ksp.secret_agreement(None, card_key(&km), &peer_key, 0).unwrap();
    let card_point = p384::PublicKey::from_sec1_bytes(safecac().key(Slot::KeyManagement).encoded().unwrap()).unwrap();
    let z = p384::ecdh::diffie_hellman(peer.to_nonzero_scalar(), card_point.as_affine());
    let z = z.raw_secret_bytes().to_vec();

    let raw = ksp
        .derive_key(&secret, kdf::BCRYPT_KDF_RAW_SECRET, &[], None, 0)
        .unwrap();
    assert_eq!(raw.iter().rev().copied().collect::<Vec<_>>(), z);

    let sha256 = wide("SHA256");
    let hashed = ksp
        .derive_key(
            &secret,
            kdf::BCRYPT_KDF_HASH,
            &[
                (kdf::KDF_HASH_ALGORITHM, &sha256),
                (kdf::KDF_SECRET_PREPEND, b"pre"),
                (kdf::KDF_SECRET_APPEND, b"post"),
            ],
            None,
            0,
        )
        .unwrap();
    assert_eq!(
        &hashed[..],
        &sha2::Sha256::digest([&b"pre"[..], &z[..], &b"post"[..]].concat())[..]
    );

    let concat = ksp
        .derive_key(
            &secret,
            kdf::BCRYPT_KDF_SP80056A_CONCAT,
            &[
                (kdf::KDF_HASH_ALGORITHM, &sha256),
                (kdf::KDF_ALGORITHMID, b"A"),
                (kdf::KDF_PARTYUINFO, b"U"),
                (kdf::KDF_PARTYVINFO, b"V"),
            ],
            Some(16),
            0,
        )
        .unwrap();
    let expected = sha2::Sha256::digest([&[0u8, 0, 0, 1][..], &z[..], &b"AUV"[..]].concat());
    assert_eq!(&concat[..], &expected[..16]);
    assert_eq!(prompt.asked(), 1);

    // Only the key agreement key agrees, and only with a peer on its curve.
    let auth = open(&ksp, "9A");
    assert_eq!(
        ksp.secret_agreement(None, card_key(&auth), &peer_key, 0).err(),
        Some(Status::NTE_BAD_ALGID)
    );
    let other = p256::SecretKey::generate_from_rng(&mut rand::rng())
        .public_key()
        .to_sec1_bytes();
    let mut other_blob = 0x314B_4345u32.to_le_bytes().to_vec();
    other_blob.extend_from_slice(&32u32.to_le_bytes());
    other_blob.extend_from_slice(&other[1..]);
    let other = ksp.import_key(blob::BCRYPT_ECCPUBLIC_BLOB, &other_blob).unwrap();
    assert_eq!(
        ksp.secret_agreement(None, card_key(&km), &other, 0).err(),
        Some(Status::NTE_INVALID_PARAMETER)
    );
}

#[test]
fn a_swapped_card_never_gets_the_pin_and_a_moved_card_is_found() {
    let readers = TestReaders::new(true);
    let card = safecac().card();
    readers.insert("Reader A", card.clone());
    readers.insert("Reader B", classical().card());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let ba = open(&ksp, "BA");
    ksp.sign(None, card_key(&ba), &SignPadding::None, b"before", 0).unwrap();

    // Another SafeCAC card (other keys, other CHUID) goes into Reader A.
    let stranger = pqksp_stranger();
    readers.insert("Reader A", stranger.clone());
    assert_eq!(
        ksp.sign(None, card_key(&ba), &SignPadding::None, b"after", 0).err(),
        Some(Status::SCARD_E_NO_SMARTCARD)
    );
    // The stranger was never sent the cached PIN.
    assert_eq!(tries_left(&stranger), 3);

    // Our card turns up in a new reader; the key follows it.
    readers.insert("Reader C", card);
    ksp.sign(None, card_key(&ba), &SignPadding::None, b"moved", 0).unwrap();
    assert_eq!(
        wide_string(&ksp.key_property(&ba, property::READER).unwrap()),
        "Reader C"
    );
    assert_eq!(prompt.asked(), 1);
}

/// A second SafeCAC card with its own keys.
fn pqksp_stranger() -> Card {
    static STRANGER: std::sync::OnceLock<Template> = std::sync::OnceLock::new();
    STRANGER
        .get_or_init(|| {
            // Same layout as `safecac()`, new keys; only BA matters here.
            let template = safecac();
            let mut storage = template.storage.clone();
            // Regenerate BA by personalising a copy through the client.
            let app = pqpiv_core::PivApp::new(pqpiv_soft::SoftCrypto, std::mem::take(&mut storage));
            let mut client = pqpiv_host::PivClient::select(app).unwrap();
            client
                .authenticate_admin(&pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY)
                .unwrap();
            client
                .generate_key(Slot::PqAuthentication, pqpiv_core::Algorithm::MlDsa87)
                .unwrap();
            Template {
                storage: client.into_transport().storage().clone(),
                keys: Default::default(),
                guid: None,
            }
        })
        .card()
}

#[test]
fn kept_connections_are_reused_and_replaced_when_the_card_is_reinserted() {
    let readers = TestReaders::new(true);
    let card = safecac().card();
    readers.insert("Reader A", card.clone());
    let (ksp, prompt) = ksp(&readers);
    prompt.answer(PIN);
    let ba = open(&ksp, "BA");
    let after_open = readers.connects();
    for _ in 0..3 {
        ksp.sign(None, card_key(&ba), &SignPadding::None, b"m", 0).unwrap();
    }
    assert_eq!(
        readers.connects(),
        after_open,
        "signing reuses the connection that found the key"
    );

    // Pull and reinsert: the old connection fails and a new one is made.
    readers.pull("Reader A");
    assert_eq!(
        ksp.sign(None, card_key(&ba), &SignPadding::None, b"m", 0).err(),
        Some(Status::SCARD_E_NO_SMARTCARD)
    );
    readers.insert("Reader A", card);
    ksp.sign(None, card_key(&ba), &SignPadding::None, b"m", 0).unwrap();
    assert_eq!(readers.connects(), after_open + 1);
    ksp.release();
}

#[test]
fn keys_open_by_alias_reader_and_full_name() {
    let readers = TestReaders::new(false);
    readers.insert("Reader A", safecac().card());
    readers.insert("Reader B", classical().card());
    let (ksp, _) = ksp(&readers);
    let first = open(&ksp, "9A");
    assert_eq!(card_key(&first).reader(), "Reader A");
    let second = open(&ksp, r"\\.\Reader B\9A");
    assert_eq!(
        wide_string(&ksp.key_property(&second, property::ALGORITHM).unwrap()),
        "RSA"
    );
    let full = open(&ksp, &card_key(&second).info.name());
    assert_eq!(card_key(&full).reader(), "Reader B");
    assert_eq!(
        ksp.open_key(None, "9A-00000000000000000000000000000000", 0).err(),
        Some(Status::NTE_BAD_KEYSET)
    );
    assert_eq!(ksp.open_key(None, "not a key", 0).err(), Some(Status::NTE_BAD_KEYSET));
    assert_eq!(
        ksp.open_key(None, r"\\.\Reader B\BA", 0).err(),
        Some(Status::NTE_BAD_KEYSET)
    );

    let empty = TestReaders::new(false);
    empty.pull("Empty reader");
    let (ksp, _) = common::ksp(&empty);
    assert_eq!(ksp.open_key(None, "9A", 0).err(), Some(Status::SCARD_E_NO_SMARTCARD));
    assert!(ksp.enum_keys(None).unwrap().is_empty());
}

#[test]
fn the_algorithm_list() {
    use pqksp::provider::{algorithms, is_algorithm_supported, SECRET_AGREEMENT_OPERATION, SIGNATURE_OPERATION};
    assert_eq!(algorithms(0).len(), 6);
    let signing: Vec<_> = algorithms(SIGNATURE_OPERATION).iter().map(|a| a.name).collect();
    assert_eq!(signing, ["RSA", "ECDSA_P256", "ECDSA_P384", "ML-DSA"]);
    assert_eq!(algorithms(SECRET_AGREEMENT_OPERATION).len(), 2);
    assert!(is_algorithm_supported("ml-dsa"));
    assert!(!is_algorithm_supported("ML-KEM"));
}
