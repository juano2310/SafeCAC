//! One sign-in's use of the card: connect the reader, find the key to sign
//! in with, verify the PIN, sign the handshake, lock the card, disconnect.
//!
//! The card is the simulator (or the chip served like it) over the vpcd
//! protocol, or any maker's PIV card in a PC/SC reader. A card with a
//! post-quantum PIV authentication key (SafeCAC's BA) signs in with ML-DSA-87;
//! a card with only the classical one (9A) signs in with ECDSA or RSA.

use std::fmt;
use std::sync::{Arc, Mutex};

use pqpiv_host::vpcd::VpcdReader;
use pqpiv_host::{ApduMode, CardKey, PivClient, Transport};

/// Where the bridge finds the card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardReader {
    /// The card simulator, or the SafeCAC chip served like it, over the vpcd
    /// protocol at `host:port`.
    Simulator(String),
    /// A PC/SC reader: its name, a part of its name that only it has, its
    /// index in the reader list, or `auto` for the first reader with a card.
    Pcsc(String),
}

impl fmt::Display for CardReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Simulator(addr) => write!(f, "simulator at {addr}"),
            Self::Pcsc(reader) => write!(f, "PC/SC reader {reader}"),
        }
    }
}

#[derive(Debug)]
pub enum CardError {
    NoReader(String),
    NotEnrolled,
    WrongPin(u8),
    PinBlocked,
    BadPinFormat,
    Card(String),
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReader(e) => write!(f, "no card answered ({e})"),
            Self::NotEnrolled => f.write_str(
                "the card has no certificate to sign in with: no post-quantum key and no classical PIV authentication certificate (9A)",
            ),
            Self::WrongPin(n) => write!(f, "wrong PIN, {n} tries left"),
            Self::PinBlocked => f.write_str("the PIN is blocked"),
            Self::BadPinFormat => f.write_str("the PIN is 6 to 8 digits"),
            Self::Card(e) => write!(f, "card error: {e}"),
        }
    }
}

impl From<pqpiv_host::CardError> for CardError {
    fn from(e: pqpiv_host::CardError) -> Self {
        match e {
            pqpiv_host::CardError::WrongPin(n) => Self::WrongPin(n),
            pqpiv_host::CardError::PinBlocked => Self::PinBlocked,
            pqpiv_host::CardError::BadPinFormat => Self::BadPinFormat,
            pqpiv_host::CardError::Status(0x6A82) => Self::NotEnrolled,
            other => Self::Card(other.to_string()),
        }
    }
}

/// The key a card signs in with, as the pages and logs show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInKey {
    /// The certificate's subject common name (`LAST.FIRST.MIDDLE.EDIPI`).
    pub holder: String,
    /// "ML-DSA-87", "ECDSA P-384", "RSA 2048".
    pub algorithm: String,
    /// The key reference: BA or 9A.
    pub key_reference: u8,
    pub post_quantum: bool,
    /// The issuing CA's common name, for a certificate chooser.
    pub issuer: String,
    /// The certificate's last day, `YYYY-MM-DD`.
    pub expires: String,
}

impl SignInKey {
    /// The key reference as a certificate chooser posts it: "BA", "9A".
    pub fn reference(&self) -> String {
        format!("{:02X}", self.key_reference)
    }

    /// "ML-DSA-87, post-quantum, slot BA".
    pub fn describe(&self) -> String {
        let stack = if self.post_quantum { "post-quantum" } else { "classical" };
        format!("{}, {stack}, slot {:02X}", self.algorithm, self.key_reference)
    }
}

type Client = PivClient<Box<dyn Transport + Send>>;

/// The common name in a distinguished name as x509-cert prints it, or the
/// whole name when it has none.
fn common_name(dn: &str) -> String {
    dn.split(',')
        .find_map(|part| part.trim().strip_prefix("CN="))
        .unwrap_or(dn)
        .to_owned()
}

/// A card key as the pages and logs show it.
fn describe(key: &CardKey) -> Result<SignInKey, CardError> {
    let cert = pqpki::store::cert_from_der(&key.certificate).map_err(|e| CardError::Card(e.to_string()))?;
    let tbs = cert.tbs_certificate();
    let holder = pqpki::extract_identity(&cert)
        .map(|id| id.cn)
        .unwrap_or_else(|_| common_name(&tbs.subject().to_string()));
    let algorithm = if key.is_post_quantum() {
        key.key_name.clone()
    } else {
        pqtls::ClassicalKeyType::of_certificate(&key.certificate)
            .map(pqtls::ClassicalKeyType::name)
            .unwrap_or_else(|| key.key_name.clone())
    };
    let expires =
        time::OffsetDateTime::from_unix_timestamp(tbs.validity().not_after.to_unix_duration().as_secs() as i64)
            .map(|t| format!("{:04}-{:02}-{:02}", t.year(), t.month() as u8, t.day()))
            .unwrap_or_default();
    Ok(SignInKey {
        holder,
        algorithm,
        key_reference: key.key_reference,
        post_quantum: key.is_post_quantum(),
        issuer: common_name(&tbs.issuer().to_string()),
        expires,
    })
}

/// What a card holds: see [`CardSession::inventory`].
#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub sign_in: Vec<SignInKey>,
    pub slots: Vec<pqpki::enrollment::LinkedSlot>,
    /// The PIV application's label, when the card gives one.
    pub label: Option<String>,
}

/// Any key on the card, with how its certificate was signed.
fn describe_slot(key: &CardKey) -> Option<pqpki::enrollment::LinkedSlot> {
    let cert = pqpki::store::cert_from_der(&key.certificate).ok()?;
    let described = describe(key).ok()?;
    Some(pqpki::enrollment::LinkedSlot {
        key_reference: key.key_reference,
        algorithm: described.algorithm,
        post_quantum: described.post_quantum,
        holder: described.holder,
        issuer: described.issuer,
        expires: described.expires,
        signed_with: pqpki::scorecard::signed_with(&cert),
    })
}

pub struct CardSession {
    /// `None` once closed.
    client: Option<Client>,
    reader: String,
    key: Option<CardKey>,
}

impl CardSession {
    /// A session with a card behind any transport, such as a virtual card
    /// held in this process. `name` stands in for the reader's in logs.
    pub fn over(transport: Box<dyn Transport + Send>, name: &str, apdu: ApduMode) -> Result<Self, CardError> {
        Ok(Self {
            client: Some(PivClient::select_with(transport, apdu)?),
            reader: name.to_owned(),
            key: None,
        })
    }

    pub fn open(reader: &CardReader, apdu: ApduMode) -> Result<Self, CardError> {
        let (transport, name): (Box<dyn Transport + Send>, String) = match reader {
            CardReader::Simulator(addr) => {
                let reader = VpcdReader::connect(addr).map_err(|e| CardError::NoReader(format!("{addr}: {e}")))?;
                (Box::new(reader), format!("simulator at {addr}"))
            }
            CardReader::Pcsc(choice) => {
                let reader = pcsc::open(choice)?;
                let name = reader.reader().to_owned();
                (Box::new(reader), name)
            }
        };
        Ok(Self {
            client: Some(PivClient::select_with(transport, apdu)?),
            reader: name,
            key: None,
        })
    }

    fn client(&mut self) -> Result<&mut Client, CardError> {
        self.client
            .as_mut()
            .ok_or_else(|| CardError::Card("the card session is closed".into()))
    }

    /// Read the card with no other program's commands in between, the PIV
    /// application selected again first. Windows reads a card as it goes in,
    /// and on some cards (OpenFIPS201 among them) a command of its own
    /// between a GET DATA and the GET RESPONSE for the rest ends the answer,
    /// so a certificate would seem to be missing. `read` is a closure, as a
    /// function such as `discover` is not general enough to be passed as is.
    fn held<R>(
        &mut self,
        read: impl FnOnce(&mut PivClient<&mut dyn Transport>) -> Result<R, pqpiv_host::CardError>,
    ) -> Result<R, CardError> {
        Ok(self.client()?.exclusive(|card| {
            card.reselect()?;
            read(card)
        })?)
    }

    /// The reader's name, for logs.
    pub fn reader(&self) -> &str {
        &self.reader
    }

    pub fn apdu_mode(&self) -> Option<ApduMode> {
        self.client.as_ref().map(PivClient::apdu_mode)
    }

    fn card_key(&mut self) -> Result<&CardKey, CardError> {
        if self.key.is_none() {
            let key = self.held(|card| pqpiv_host::sign_in_key(&mut *card))?;
            self.key = Some(key.ok_or(CardError::NotEnrolled)?);
        }
        Ok(self.key.as_ref().expect("read above"))
    }

    /// The key this card signs in with: post-quantum when it has one, unless
    /// [`CardSession::choose`] picked another.
    pub fn sign_in_key(&mut self) -> Result<SignInKey, CardError> {
        describe(self.card_key()?)
    }

    /// Everything the card holds, read in one pass, for its safety summary:
    /// the keys it signs in with and every key with a certificate a PIV
    /// reader can see. A certificate this bridge cannot read is left out.
    pub fn inventory(&mut self) -> Result<Inventory, CardError> {
        let found = self.held(|card| pqpiv_host::discover(&mut *card))?;
        Ok(Inventory {
            sign_in: found
                .sign_in_keys()
                .iter()
                .filter_map(|key| describe(key).ok())
                .collect(),
            slots: found.keys.iter().filter_map(describe_slot).collect(),
            label: found.application.label.clone(),
        })
    }

    /// Every key the card could sign in with, post-quantum first, for a
    /// certificate chooser.
    pub fn candidates(&mut self) -> Result<Vec<SignInKey>, CardError> {
        let keys = self.held(|card| pqpiv_host::sign_in_keys(&mut *card))?;
        if keys.is_empty() {
            return Err(CardError::NotEnrolled);
        }
        keys.iter().map(describe).collect()
    }

    /// Sign in with the key at `key_reference` (BA or 9A) and not the
    /// card's first.
    pub fn choose(&mut self, key_reference: u8) -> Result<(), CardError> {
        let key = self
            .held(|card| pqpiv_host::sign_in_keys(&mut *card))?
            .into_iter()
            .find(|key| key.key_reference == key_reference)
            .ok_or(CardError::NotEnrolled)?;
        self.key = Some(key);
        Ok(())
    }

    /// The sign-in key's certificate.
    pub fn certificate(&mut self) -> Result<Vec<u8>, CardError> {
        Ok(self.card_key()?.certificate.clone())
    }

    /// The certificate's subject common name, for the PIN prompt.
    pub fn holder(&mut self) -> Result<String, CardError> {
        Ok(self.sign_in_key()?.holder)
    }

    pub fn verify_pin(&mut self, pin: &str) -> Result<(), CardError> {
        Ok(self.client()?.verify_pin(pin)?)
    }

    /// Drop the PIN status. Disconnecting does too; this covers readers that
    /// keep the card powered.
    pub fn lock_card(&mut self) {
        if let Ok(client) = self.client() {
            let _ = client.reset_pin_status();
        }
    }

    /// Lock the card and disconnect now: a PC/SC reader resets the card,
    /// the simulator powers it off. The signer may hold this session a
    /// little longer than the sign-in, and a late disconnect would reset
    /// the card under the next one.
    pub fn close(&mut self) {
        self.lock_card();
        self.client = None;
    }

    /// The sign-in key's private-key operation: GENERAL AUTHENTICATE with
    /// `input` as the challenge. The message itself for ML-DSA-87, a digest
    /// for ECDSA, a padded block for RSA.
    pub fn private_operation(&mut self, input: &[u8]) -> Result<Vec<u8>, CardError> {
        let key = self.card_key()?;
        let (algorithm, reference) = (
            key.algorithm_id
                .ok_or_else(|| CardError::Card(format!("no algorithm for a {} key", key.key_name)))?,
            key.key_reference,
        );
        let mut inner = pqpiv_core::tlv::encode(0x82, &[]);
        pqpiv_core::tlv::write(&mut inner, 0x81, input);
        Ok(self.client()?.general_authenticate(algorithm, reference, &inner)?)
    }
}

/// The handshake signer for a post-quantum key: the card's ML-DSA-87 key.
pub struct CardSigner(pub Arc<Mutex<CardSession>>);

impl fmt::Debug for CardSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CardSigner(BA, ML-DSA-87)")
    }
}

fn card_operation(session: &Mutex<CardSession>, input: &[u8]) -> Result<Vec<u8>, pqtls::rustls::Error> {
    let mut session = session
        .lock()
        .map_err(|_| pqtls::rustls::Error::General("card session poisoned".into()))?;
    session
        .private_operation(input)
        .map_err(|e| pqtls::rustls::Error::General(format!("card: {e}")))
}

impl pqtls::MlDsa87Signer for CardSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, pqtls::rustls::Error> {
        card_operation(&self.0, message)
    }
}

/// The handshake signer for a classical key: the card's 9A key, signing a
/// digest (ECDSA) or exponentiating a PSS block (RSA) that pqtls prepares.
pub struct ClassicalCardSigner(pub Arc<Mutex<CardSession>>);

impl fmt::Debug for ClassicalCardSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClassicalCardSigner(9A)")
    }
}

impl pqtls::ClassicalCardKey for ClassicalCardSigner {
    fn private_operation(&self, input: &[u8]) -> Result<Vec<u8>, pqtls::rustls::Error> {
        card_operation(&self.0, input)
    }
}

/// Pick a reader from the list by name, unique part of a name, or index.
pub use pqpiv_host::choose_reader;

#[cfg(feature = "pcsc")]
mod pcsc {
    use pqpiv_host::pcsc::{first_reader_with_card, list_readers, PcscTransport};

    use super::{choose_reader, CardError};

    pub fn open(choice: &str) -> Result<PcscTransport, CardError> {
        let name = if choice.eq_ignore_ascii_case("auto") {
            first_reader_with_card().map_err(|e| CardError::NoReader(e.to_string()))?
        } else {
            let readers = list_readers().map_err(|e| CardError::NoReader(e.to_string()))?;
            choose_reader(choice, &readers).map_err(CardError::NoReader)?
        };
        PcscTransport::connect(&name).map_err(|e| CardError::NoReader(e.to_string()))
    }

    /// Every reader, with whether a card answers in it.
    pub fn readers() -> Result<Vec<(String, bool)>, String> {
        let readers = list_readers().map_err(|e| e.to_string())?;
        Ok(readers
            .into_iter()
            .map(|name| {
                // Connect and leave the card as it was: no reset.
                let present = PcscTransport::connect(&name).and_then(|t| t.disconnect(false)).is_ok();
                (name, present)
            })
            .collect())
    }
}

#[cfg(not(feature = "pcsc"))]
mod pcsc {
    use super::CardError;

    pub struct NoPcsc;

    impl NoPcsc {
        pub fn reader(&self) -> &str {
            ""
        }
    }

    impl pqpiv_host::Transport for NoPcsc {
        fn transmit(&mut self, _: &[u8]) -> std::io::Result<Vec<u8>> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    pub fn open(_: &str) -> Result<NoPcsc, CardError> {
        Err(CardError::NoReader(
            "this bridge was built without PC/SC support (cargo feature pcsc)".into(),
        ))
    }

    pub fn readers() -> Result<Vec<(String, bool)>, String> {
        Err("this bridge was built without PC/SC support (cargo feature pcsc)".into())
    }
}

/// Every PC/SC reader and whether a card answers in it, for `--list-readers`.
pub fn pcsc_readers() -> Result<Vec<(String, bool)>, String> {
    pcsc::readers()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_chosen_by_index_name_or_a_unique_part() {
        let readers = vec![
            "Yubico YubiKey OTP+FIDO+CCID 00 00".to_owned(),
            "Virtual PCD 00 00".to_owned(),
            "Virtual PCD 00 01".to_owned(),
        ];
        assert_eq!(choose_reader("1", &readers).unwrap(), readers[1]);
        assert_eq!(choose_reader("Virtual PCD 00 01", &readers).unwrap(), readers[2]);
        assert_eq!(choose_reader("yubikey", &readers).unwrap(), readers[0]);
        assert!(choose_reader("virtual", &readers)
            .unwrap_err()
            .contains("more than one"));
        assert!(choose_reader("7", &readers).unwrap_err().contains("0: Yubico"));
        assert!(choose_reader("omnikey", &[])
            .unwrap_err()
            .contains("no reader is connected"));
    }
}
