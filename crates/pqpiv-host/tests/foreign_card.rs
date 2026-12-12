//! The client against cards that are not SafeCAC's: one that takes short
//! APDUs only and stores its certificates gzip-compressed, as many makers'
//! cards do, and one that wants T=0's exact Le.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;

use pqpiv_core::consts::{DEFAULT_MANAGEMENT_KEY, OBJ_CERT_PIV_AUTH};
use pqpiv_core::{tlv, Algorithm, PivApp, Slot, Storage, StorageError};
use pqpiv_host::{container, discover, sign_in_key, sign_in_keys, ApduMode, CardError, PivClient, Transport};
use pqpiv_soft::{mldsa87_verify, SoftCrypto};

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

/// What the card saw.
#[derive(Default)]
struct Log {
    extended_refused: usize,
    chained: usize,
    get_response: usize,
    largest_command: usize,
    selects: usize,
}

/// The card application behind the habits of another maker's card.
struct ForeignCard {
    app: PivApp<SoftCrypto, Mem>,
    /// Refuse extended-length APDUs with 6700, as a short-only card does.
    short_only: bool,
    /// Answer SELECT like a classical PIV card: no post-quantum algorithms.
    classical_answer: bool,
    /// What the transport tells the client about extended length.
    hint: Option<bool>,
    log: Rc<RefCell<Log>>,
}

impl ForeignCard {
    fn new(short_only: bool, classical_answer: bool) -> (Self, Rc<RefCell<Log>>) {
        let log = Rc::new(RefCell::new(Log::default()));
        let card = Self {
            app: PivApp::new(SoftCrypto, Mem::default()),
            short_only,
            classical_answer,
            hint: None,
            log: log.clone(),
        };
        (card, log)
    }
}

fn is_extended(apdu: &[u8]) -> bool {
    apdu.len() >= 7 && apdu[4] == 0
}

impl Transport for ForeignCard {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let mut log = self.log.borrow_mut();
        log.largest_command = log.largest_command.max(command.len());
        if is_extended(command) && self.short_only {
            log.extended_refused += 1;
            return Ok(vec![0x67, 0x00]);
        }
        if command[0] & 0x10 != 0 {
            log.chained += 1;
        }
        if command[1] == 0xC0 {
            log.get_response += 1;
        }
        let mut response = self.app.process(command);
        if command[1] == 0xA4 {
            log.selects += 1;
            if self.classical_answer && response.ends_with(&[0x90, 0x00]) {
                // A YubiKey-like answer: the AID and classical algorithms only.
                let mut algorithms = Vec::new();
                for id in [0x07, 0x05, 0x11, 0x14] {
                    tlv::write(&mut algorithms, 0x80, &[id]);
                }
                let mut apt = tlv::encode(0x4F, &[0x00, 0x00, 0x10, 0x00, 0x01, 0x00]);
                tlv::write(&mut apt, 0xAC, &algorithms);
                response = tlv::encode(0x61, &apt);
                response.extend_from_slice(&[0x90, 0x00]);
            }
        }
        Ok(response)
    }

    fn extended_length(&self) -> Option<bool> {
        self.hint
    }
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        0..=0x7F => out.push(value.len() as u8),
        0x80..=0xFF => out.extend_from_slice(&[0x81, value.len() as u8]),
        n => {
            out.push(0x82);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

/// A certificate-shaped DER object around a P-384 public key, padded to
/// `size` with a compressible extension, as a real certificate is.
fn certificate_for_p384(point: &[u8], size: usize) -> Vec<u8> {
    let ec = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let p384 = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    let mut bits = vec![0x00];
    bits.extend_from_slice(point);
    let spki = der(
        0x30,
        &[der(0x30, &[&ec[..], &p384[..]].concat()), der(0x03, &bits)].concat(),
    );
    let mut tbs = der(0xA0, &der(0x02, &[2]));
    tbs.extend(der(0x02, &[0x4A, 0x11]));
    tbs.extend(der(0x30, &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]));
    tbs.extend(der(
        0x30,
        &der(0x31, &der(0x30, b"\x06\x03\x55\x04\x03\x0c\x07Some CA")),
    ));
    tbs.extend(der(0x30, b"\x17\x0d260101000000Z\x17\x0d360101000000Z"));
    tbs.extend(der(
        0x30,
        &der(0x31, &der(0x30, b"\x06\x03\x55\x04\x03\x0c\x07Holder.")),
    ));
    tbs.extend(spki);
    let padding = size.saturating_sub(tbs.len() + 120);
    tbs.extend(der(0xA3, &der(0x04, &b"policy ".repeat(padding / 7 + 1))));
    der(0x30, &[der(0x30, &tbs), der(0x30, &ec), der(0x03, &[0; 104])].concat())
}

struct Personalised {
    /// The 9A certificate and its ECC P-384 point.
    cert: Vec<u8>,
    point: Vec<u8>,
    /// The RSA 2048 key in 9C.
    rsa: pqpiv_core::PublicKey,
    /// The ML-DSA-87 key in BA.
    pq: Vec<u8>,
}

fn personalise(card: &mut PivClient<ForeignCard>) -> Personalised {
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let auth = card.generate_key(Slot::Authentication, Algorithm::EccP384).unwrap();
    let point = auth.encoded().unwrap().to_vec();
    let rsa = card.generate_key(Slot::Signature, Algorithm::Rsa2048).unwrap();
    let pq = card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    // The 9A certificate goes in compressed, as another maker's issuance
    // system writes it: chained PUT DATA, CertInfo bit 0 set.
    let cert = certificate_for_p384(&point, 1500);
    let stored = container::container(&container::gzip(&cert), true);
    card.put_data(OBJ_CERT_PIV_AUTH, &stored).unwrap();
    Personalised {
        cert,
        point,
        rsa,
        pq: pq.encoded().unwrap().to_vec(),
    }
}

#[test]
fn a_short_only_card_with_compressed_certificates_works_end_to_end() {
    let (foreign, log) = ForeignCard::new(true, true);
    let mut card = PivClient::select(foreign).unwrap();
    // The probe was refused, so the client fell back to short APDUs and
    // selected the application again.
    assert_eq!(card.apdu_mode(), ApduMode::Short);
    assert_eq!((log.borrow().extended_refused, log.borrow().selects), (1, 2));
    assert!(card.application().algorithms.contains(&0x14));
    assert_eq!(card.application().label, None);

    let keys = personalise(&mut card);

    // Discovery: one classical key, decompressed, and no post-quantum
    // profile, because the card does not list SafeCAC's algorithms.
    let found = discover(&mut card).unwrap();
    assert!(found.profiles.is_empty());
    assert_eq!(found.keys.len(), 1);
    let key = &found.keys[0];
    assert_eq!(
        (key.slot, key.algorithm, key.key_name.as_str(), key.algorithm_id),
        (
            Some(Slot::Authentication),
            Some(Algorithm::EccP384),
            "ECC P-384",
            Some(0x14)
        )
    );
    assert_eq!(key.certificate, keys.cert);
    assert_eq!(sign_in_key(&mut card).unwrap().unwrap().certificate, keys.cert);
    assert_eq!(found.sign_in_keys(), sign_in_keys(&mut card).unwrap());
    // A slot with nothing in it.
    assert_eq!(card.certificate(Slot::Signature).unwrap(), None);
    assert!(matches!(
        card.get_certificate(Slot::Signature),
        Err(CardError::Status(0x6A82))
    ));

    // ECDSA with the 9A key.
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use sha2::Digest;
    card.verify_pin("123456").unwrap();
    let digest = sha2::Sha384::digest(b"TLS 1.3 transcript");
    let signature = card
        .sign_prehash(Slot::Authentication, Algorithm::EccP384, &digest)
        .unwrap();
    p384::ecdsa::VerifyingKey::from_sec1_bytes(&keys.point)
        .unwrap()
        .verify_prehash(&digest, &p384::ecdsa::Signature::from_der(&signature).unwrap())
        .unwrap();

    // RSA 2048: a 256-byte block is more than one short APDU carries, so the
    // command is chained and the 256-byte answer comes back with 61 xx.
    let before = (log.borrow().chained, log.borrow().get_response);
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
    let raw = card.rsa_private(Slot::Signature, Algorithm::Rsa2048, &block).unwrap();
    let pqpiv_core::PublicKey::Rsa { modulus, exponent } = keys.rsa else {
        panic!("RSA key")
    };
    rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(&modulus),
        rsa::BoxedUint::from_be_slice_vartime(&exponent),
    )
    .unwrap()
    .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &raw)
    .unwrap();
    assert!(log.borrow().chained > before.0 && log.borrow().get_response > before.1);

    // An ML-DSA-87 signature, 4,627 bytes in 256-byte pieces. The 9C
    // signature used up the PIN.
    card.verify_pin("123456").unwrap();
    let signature = card.sign(Slot::PqAuthentication, b"message").unwrap();
    assert!(mldsa87_verify(&keys.pq, b"message", &signature));
    // Never more than a short APDU on the wire, after the probe.
    assert!(log.borrow().largest_command <= 5 + 255 + 1);
}

#[test]
fn a_short_only_safecac_card_shows_its_post_quantum_slots() {
    let (foreign, _) = ForeignCard::new(true, false);
    let mut card = PivClient::select(foreign).unwrap();
    assert_eq!(card.apdu_mode(), ApduMode::Short);
    assert_eq!(card.application().label.as_deref(), Some("PQ-PIV"));
    let keys = personalise(&mut card);
    // A 7.7 KB post-quantum certificate goes in chained and comes back in
    // pieces.
    let big = vec![0x30; 7707];
    card.put_certificate(Slot::PqAuthentication, &big).unwrap();
    assert_eq!(card.get_certificate(Slot::PqAuthentication).unwrap(), big);

    let found = discover(&mut card).unwrap();
    assert_eq!(found.profiles, ["SafeCAC"]);
    let pq = found.key(Slot::PqAuthentication).unwrap();
    assert_eq!((pq.profile, pq.key_name.as_str()), (Some("SafeCAC"), "unreadable"));
    // BA's certificate is not a real one here, so 9A is the key to sign in.
    assert_eq!(
        sign_in_key(&mut card).unwrap().unwrap().slot,
        Some(Slot::Authentication)
    );
    assert_eq!(found.sign_in_keys(), sign_in_keys(&mut card).unwrap());
    assert_eq!(keys.pq.len(), 2592);
}

#[test]
fn the_client_trusts_a_transport_that_knows_and_probes_otherwise() {
    // T=0, or an ATR without extended length: no probe at all.
    let (mut foreign, log) = ForeignCard::new(true, false);
    foreign.hint = Some(false);
    let card = PivClient::select(foreign).unwrap();
    assert_eq!(card.apdu_mode(), ApduMode::Short);
    assert_eq!((log.borrow().extended_refused, log.borrow().selects), (0, 1));

    // A card that takes extended length: one probe, then extended APDUs,
    // with long data still chained in 2 KiB blocks.
    let (foreign, log) = ForeignCard::new(false, false);
    let mut card = PivClient::select(foreign).unwrap();
    assert_eq!(card.apdu_mode(), ApduMode::Extended);
    card.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    card.generate_key(Slot::PqAuthentication, Algorithm::MlDsa87).unwrap();
    let get_response = log.borrow().get_response;
    let big = vec![0x30; 7707];
    card.put_certificate(Slot::PqAuthentication, &big).unwrap();
    assert_eq!(card.get_certificate(Slot::PqAuthentication).unwrap(), big);
    assert_eq!(log.borrow().chained, 3);
    assert!(log.borrow().largest_command <= 7 + 2048 + 2);
    assert_eq!(log.borrow().get_response, get_response, "the answer came whole");

    // A chosen mode needs no probe.
    let (foreign, log) = ForeignCard::new(true, false);
    let card = PivClient::select_with(foreign, ApduMode::Short).unwrap();
    assert_eq!(card.apdu_mode(), ApduMode::Short);
    assert_eq!(log.borrow().extended_refused, 0);
}

/// A T=0 card answers a case 2 command with the wrong Le by 6C xx, the
/// exact length; the client asks again with that Le.
#[test]
fn wrong_le_is_asked_again_with_the_length_the_card_gives() {
    struct T0Card(Vec<Vec<u8>>);
    impl Transport for T0Card {
        fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
            self.0.push(command.to_vec());
            let answer = match command {
                [_, 0xA4, ..] => vec![0x90, 0x00],
                [_, 0xCB, .., 0x05] => vec![0x53, 0x03, 1, 2, 3, 0x90, 0x00],
                [_, 0xCB, ..] => vec![0x6C, 0x05],
                _ => vec![0x6D, 0x00],
            };
            Ok(answer)
        }
        fn extended_length(&self) -> Option<bool> {
            Some(false)
        }
    }
    let mut card = PivClient::select(T0Card(Vec::new())).unwrap();
    assert_eq!(card.get_data(0x5FC102).unwrap(), [1, 2, 3]);
    let sent = &card.transport().0;
    assert_eq!(sent.len(), 3);
    assert_eq!(*sent[2].last().unwrap(), 0x05);
}
