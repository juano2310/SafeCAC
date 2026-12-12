//! Cards in the test process: a SafeCAC dual-stack card and a classical
//! card standing in for another maker's PIV card, behind readers that can
//! have cards pulled and swapped.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use pqksp::card::Readers;
use pqksp::pin::{Pin, PinAnswer, PinPrompt, PinRequest};
use pqksp::provider::{Ksp, ProviderHandle};
use pqksp::Status;
use pqpiv_core::consts::{DEFAULT_MANAGEMENT_KEY, OBJ_CHUID};
use pqpiv_core::{tlv, Algorithm, PivApp, PublicKey, Slot, Storage, StorageError};
use pqpiv_host::{PivClient, Transport};
use pqpiv_soft::SoftCrypto;
use pqpki::issue::{self, CardHolder, Issuer};

#[derive(Clone, Default)]
pub struct Mem(BTreeMap<u32, Vec<u8>>);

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

pub type Card = Arc<Mutex<PivApp<SoftCrypto, Mem>>>;

/// A personalised card image and the public keys it was given.
pub struct Template {
    pub storage: Mem,
    pub keys: HashMap<u8, PublicKey>,
    pub guid: Option<[u8; 16]>,
}

impl Template {
    /// A fresh card with this image: default PIN, three tries.
    pub fn card(&self) -> Card {
        Arc::new(Mutex::new(PivApp::new(SoftCrypto, self.storage.clone())))
    }

    pub fn key(&self, slot: Slot) -> &PublicKey {
        &self.keys[&slot.id()]
    }
}

struct Pki {
    classical: (issue::EccCaKey, x509_cert::Certificate),
    post_quantum: (issue::MlDsaKey, x509_cert::Certificate),
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let root = issue::new_classical_root("Test Classical Root", 30).unwrap();
        let classical = issue::new_classical_intermediate((&root.0, &root.1), "Test Classical ID CA", 30).unwrap();
        let root = issue::new_root("Test PQ Root", 30).unwrap();
        let post_quantum = issue::new_intermediate((&root.0, &root.1), "Test PQ ID CA", 30).unwrap();
        Pki {
            classical,
            post_quantum,
        }
    })
}

fn personalise(slots: &[(Slot, Algorithm)], holder: &CardHolder, chuid_guid: Option<[u8; 16]>) -> Template {
    let pki = pki();
    let mut client = PivClient::select(PivApp::new(SoftCrypto, Mem::default())).unwrap();
    client.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let mut keys = HashMap::new();
    for &(slot, alg) in slots {
        let public = client.generate_key(slot, alg).unwrap();
        let issuer = if slot.is_post_quantum() {
            Issuer::PostQuantum(&pki.post_quantum.0, &pki.post_quantum.1)
        } else {
            Issuer::Classical(&pki.classical.0, &pki.classical.1)
        };
        let cert = issue::issue_card_cert(issuer, holder, slot, alg, &public, 30).unwrap();
        client
            .put_certificate(slot, &pqpki::store::cert_to_der(&cert).unwrap())
            .unwrap();
        keys.insert(slot.id(), public);
    }
    if let Some(guid) = chuid_guid {
        let mut chuid = tlv::encode(0x30, &[0xD4; 25]);
        tlv::write(&mut chuid, 0x34, &guid);
        tlv::write(&mut chuid, 0x35, b"20301231");
        tlv::write(&mut chuid, 0x3E, &[]);
        tlv::write(&mut chuid, 0xFE, &[]);
        client.put_data(OBJ_CHUID, &chuid).unwrap();
    }
    let app = client.into_transport();
    Template {
        storage: app.storage().clone(),
        keys,
        guid: chuid_guid,
    }
}

pub fn holder(given: &str) -> CardHolder {
    CardHolder {
        surname: "DOE".into(),
        given_name: given.into(),
        middle_name: None,
        edipi: "1234567890".into(),
        email: Some("jane.doe@example.mil".into()),
    }
}

/// SafeCAC: ECC P-384 and P-256 in the classical slots, ML-DSA-87 and
/// ML-KEM-1024 in the post-quantum ones, and a CHUID.
pub fn safecac() -> &'static Template {
    static CARD: OnceLock<Template> = OnceLock::new();
    CARD.get_or_init(|| {
        personalise(
            &[
                (Slot::Authentication, Algorithm::EccP384),
                (Slot::Signature, Algorithm::EccP384),
                (Slot::KeyManagement, Algorithm::EccP384),
                (Slot::CardAuthentication, Algorithm::EccP256),
                (Slot::PqAuthentication, Algorithm::MlDsa87),
                (Slot::PqSignature, Algorithm::MlDsa87),
                (Slot::PqKeyManagement, Algorithm::MlKem1024),
                (Slot::PqCardAuthentication, Algorithm::MlDsa87),
            ],
            &holder("JANE"),
            Some([0x5A; 16]),
        )
    })
}

/// Another maker's card: classical keys only, RSA as most CACs carry, no CHUID.
pub fn classical() -> &'static Template {
    static CARD: OnceLock<Template> = OnceLock::new();
    CARD.get_or_init(|| {
        personalise(
            &[
                (Slot::Authentication, Algorithm::Rsa2048),
                (Slot::Signature, Algorithm::Rsa3072),
                (Slot::KeyManagement, Algorithm::Rsa2048),
                (Slot::CardAuthentication, Algorithm::EccP256),
            ],
            &holder("JOHN"),
            None,
        )
    })
}

type Bay = Arc<Mutex<BTreeMap<String, Option<Card>>>>;

/// One command a card got: whether it came inside a transaction, which
/// transaction (counted from 1), and its INS and P1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub held: Option<usize>,
    pub ins: u8,
    pub p1: u8,
}

#[derive(Default)]
struct Trace {
    sent: Vec<Sent>,
    transactions: usize,
}

/// Talks to the card in one reader, and fails once that card is pulled,
/// as a PC/SC handle does. Records every command, and the transactions
/// as PC/SC would hold them.
struct CardTransport {
    reader: String,
    card: Card,
    bay: Bay,
    trace: Arc<Mutex<Trace>>,
    held: Option<usize>,
}

impl Transport for CardTransport {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let present = matches!(self.bay.lock().unwrap().get(&self.reader), Some(Some(c)) if Arc::ptr_eq(c, &self.card));
        if !present {
            return Err(io::Error::other("card removed"));
        }
        if let [_, ins, p1, ..] = command {
            self.trace.lock().unwrap().sent.push(Sent {
                held: self.held,
                ins: *ins,
                p1: *p1,
            });
        }
        Ok(self.card.lock().unwrap().process(command))
    }

    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        assert!(self.held.is_none(), "a transaction inside a transaction");
        let number = {
            let mut trace = self.trace.lock().unwrap();
            trace.transactions += 1;
            trace.transactions
        };
        self.held = Some(number);
        let result = body(self);
        self.held = None;
        result
    }
}

/// Readers with in-process cards.
#[derive(Clone)]
pub struct TestReaders {
    bay: Bay,
    keep: bool,
    connects: Arc<AtomicUsize>,
    trace: Arc<Mutex<Trace>>,
}

impl TestReaders {
    pub fn new(keep_open: bool) -> Self {
        Self {
            bay: Arc::default(),
            keep: keep_open,
            connects: Arc::default(),
            trace: Arc::default(),
        }
    }

    /// The commands every card got since the last call, and clear them.
    pub fn take_sent(&self) -> Vec<Sent> {
        std::mem::take(&mut self.trace.lock().unwrap().sent)
    }

    pub fn insert(&self, reader: &str, card: Card) {
        self.bay.lock().unwrap().insert(reader.into(), Some(card));
    }

    /// Pull the card; the reader stays.
    pub fn pull(&self, reader: &str) {
        self.bay.lock().unwrap().insert(reader.into(), None);
    }

    pub fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
}

impl Readers for TestReaders {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(self.bay.lock().unwrap().keys().cloned().collect())
    }

    fn connect(&self, reader: &str) -> io::Result<Box<dyn Transport + Send>> {
        let card = match self.bay.lock().unwrap().get(reader) {
            Some(Some(card)) => card.clone(),
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "no card")),
        };
        self.connects.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(CardTransport {
            reader: reader.into(),
            card,
            bay: self.bay.clone(),
            trace: self.trace.clone(),
            held: None,
        }))
    }

    fn keep_open(&self) -> bool {
        self.keep
    }
}

/// A prompt that gives scripted answers (`None` is Cancel) and records
/// every request.
#[derive(Clone, Default)]
pub struct Prompt {
    answers: Arc<Mutex<VecDeque<Option<String>>>>,
    requests: Arc<Mutex<Vec<PinRequest>>>,
}

impl Prompt {
    pub fn answer(&self, pin: Option<&str>) -> &Self {
        self.answers.lock().unwrap().push_back(pin.map(str::to_owned));
        self
    }

    pub fn asked(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn last(&self) -> PinRequest {
        self.requests.lock().unwrap().last().cloned().expect("a prompt")
    }
}

impl PinPrompt for Prompt {
    fn ask(&self, request: &PinRequest) -> Result<PinAnswer, Status> {
        self.requests.lock().unwrap().push(request.clone());
        match self.answers.lock().unwrap().pop_front() {
            Some(Some(pin)) => Ok(PinAnswer::Pin(Pin::new(&pin))),
            Some(None) => Ok(PinAnswer::Cancelled),
            None => Err(Status::NTE_FAIL),
        }
    }
}

/// A provider over `readers` with a scripted prompt.
pub fn ksp(readers: &TestReaders) -> (Ksp, Prompt) {
    let prompt = Prompt::default();
    (Ksp::new(Box::new(readers.clone()), Box::new(prompt.clone())), prompt)
}

pub fn provider() -> ProviderHandle {
    ProviderHandle::default()
}

/// How many PIN tries a card has left, found by spending one (the next
/// right PIN restores them).
pub fn tries_left(card: &Card) -> u8 {
    struct Direct(Card);
    impl Transport for Direct {
        fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
            Ok(self.0.lock().unwrap().process(command))
        }
    }
    let mut client = PivClient::select(Direct(card.clone())).unwrap();
    let left = match client.verify_pin("00000000") {
        Err(pqpiv_host::CardError::WrongPin(n)) => n + 1,
        Err(pqpiv_host::CardError::PinBlocked) => 0,
        other => panic!("unexpected {other:?}"),
    };
    if left > 0 {
        client.verify_pin("123456").unwrap();
    }
    left
}

/// UTF-16LE with a NUL, as CNG passes strings.
pub fn wide(text: &str) -> Vec<u8> {
    pqksp::blob::utf16z(text)
}

pub fn wide_string(bytes: &[u8]) -> String {
    pqksp::kdf::string_param(bytes).unwrap()
}
