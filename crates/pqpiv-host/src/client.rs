//! A PIV client: the commands a middleware or a card management system
//! sends, framed for whatever card is in the reader.
//!
//! Every PIV card takes short APDUs with command chaining (CLA 10) and
//! answers long responses in pieces with 61 xx and GET RESPONSE. Many also
//! take extended-length APDUs, which move an ML-DSA-87 signature or
//! certificate in one exchange instead of twenty or thirty. [`ApduMode`]
//! chooses between the two; by default the client decides when it selects
//! the application.

use std::{fmt, io};

use pqpiv_core::consts::{
    self, ALG_3DES, ALG_AES_128, ALG_AES_192, ALG_AES_256, KEY_MANAGEMENT_9B, KEY_PIN, OBJ_DISCOVERY, PIV_AID,
};
use pqpiv_core::{tlv, Algorithm, PublicKey, Slot};

use crate::apdu::{self, Le, CLA_CHAIN, EXTENDED_BLOCK, SHORT_BLOCK};
use crate::{container, Transport};

#[derive(Debug, thiserror::Error)]
pub enum CardError {
    #[error("card transport: {0}")]
    Io(#[from] io::Error),
    #[error("wrong PIN, {0} tries left")]
    WrongPin(u8),
    #[error("PIN is blocked")]
    PinBlocked,
    #[error("PIN must be 6 to 8 digits")]
    BadPinFormat,
    #[error("card returned status {0:04X}")]
    Status(u16),
    #[error("card returned a malformed response")]
    Malformed,
    #[error("the card did not prove it holds the same management key")]
    CardNotAuthenticated,
}

/// Status word of a data object or key the card does not have.
pub const SW_NOT_FOUND: u16 = 0x6A82;

/// A card management key (9B) and its algorithm (SP 800-78-5, table 5).
#[derive(Clone, PartialEq, Eq)]
pub enum ManagementKey {
    /// Three-key Triple DES (03), what most PIV cards ship with.
    Tdes([u8; 24]),
    /// AES-128 (08).
    Aes128([u8; 16]),
    /// AES-192 (0A).
    Aes192([u8; 24]),
    /// AES-256 (0C), the SafeCAC card's.
    Aes256([u8; 32]),
}

/// The algorithm only: a management key never goes to a log.
impl fmt::Debug for ManagementKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ManagementKey({})", self.name())
    }
}

/// Three-key Triple DES under SP 800-78's earlier identifier, which some
/// older cards still use for their management key.
pub const ALG_3DES_LEGACY: u8 = 0x00;

/// Why management key authentication failed: before the card saw anything
/// made with the key (nothing counted), or after.
enum Refusal {
    BeforeKey(CardError),
    AfterKey(CardError),
}

impl Refusal {
    fn into_error(self) -> CardError {
        match self {
            Self::BeforeKey(e) | Self::AfterKey(e) => e,
        }
    }
}

impl ManagementKey {
    /// A key of `algorithm` (03, 08, 0A or 0C), if `key` is its length.
    pub fn new(algorithm: u8, key: &[u8]) -> Option<Self> {
        Some(match algorithm {
            ALG_3DES => Self::Tdes(key.try_into().ok()?),
            ALG_AES_128 => Self::Aes128(key.try_into().ok()?),
            ALG_AES_192 => Self::Aes192(key.try_into().ok()?),
            ALG_AES_256 => Self::Aes256(key.try_into().ok()?),
            _ => return None,
        })
    }

    /// The algorithm identifier, P1 of GENERAL AUTHENTICATE.
    pub fn algorithm(&self) -> u8 {
        match self {
            Self::Tdes(_) => ALG_3DES,
            Self::Aes128(_) => ALG_AES_128,
            Self::Aes192(_) => ALG_AES_192,
            Self::Aes256(_) => ALG_AES_256,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Tdes(_) => "3DES",
            Self::Aes128(_) => "AES-128",
            Self::Aes192(_) => "AES-192",
            Self::Aes256(_) => "AES-256",
        }
    }

    /// The cipher's block, which is also the size of challenges and witnesses.
    pub fn block_len(&self) -> usize {
        match self {
            Self::Tdes(_) => 8,
            _ => 16,
        }
    }

    /// Encrypt or decrypt one block in place; `block` is [`Self::block_len`] long.
    fn cipher(&self, block: &mut [u8], encrypt: bool) -> Result<(), CardError> {
        match self {
            Self::Tdes(key) => {
                let block: &mut [u8; 8] = block.try_into().map_err(|_| CardError::Malformed)?;
                pqpiv_soft::tdes_block(key, block, encrypt);
                Ok(())
            }
            Self::Aes128(key) => aes(key, block, encrypt),
            Self::Aes192(key) => aes(key, block, encrypt),
            Self::Aes256(key) => aes(key, block, encrypt),
        }
    }
}

fn aes(key: &[u8], block: &mut [u8], encrypt: bool) -> Result<(), CardError> {
    let block: &mut [u8; 16] = block.try_into().map_err(|_| CardError::Malformed)?;
    pqpiv_soft::aes_block(key, block, encrypt).map_err(|_| CardError::Malformed)
}

/// The element `tag` of a dynamic authentication template (7C), `len` long.
fn dynamic_element(response: &[u8], tag: u32, len: usize) -> Result<Vec<u8>, CardError> {
    let template = tlv::read(response)
        .filter(|t| t.tag == 0x7C)
        .ok_or(CardError::Malformed)?;
    tlv::find(template.value, tag)
        .filter(|v| v.len() == len)
        .map(<[u8]>::to_vec)
        .ok_or(CardError::Malformed)
}

/// How the client frames command APDUs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ApduMode {
    /// Decide at SELECT. Short when the transport knows the card or reader
    /// cannot take extended length (the card's ATR says so, or the protocol
    /// is T=0); otherwise one extended-length GET DATA asks the card, and
    /// any failure means short.
    #[default]
    Auto,
    /// Short APDUs only: command data over 255 bytes goes in chained blocks,
    /// responses over 256 bytes come back with 61 xx and GET RESPONSE.
    Short,
    /// Extended-length APDUs. Data over 2 KiB is still chained, and a card
    /// may still answer with 61 xx.
    Extended,
}

/// What the card said about its PIV application when it was selected
/// (SP 800-73-4 part 2, table 3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Application {
    /// The application label (50), such as "PQ-PIV" for SafeCAC cards.
    pub label: Option<String>,
    /// The cryptographic algorithm identifiers it lists (AC, 80 entries).
    pub algorithms: Vec<u8>,
}

impl Application {
    /// Parse the application property template (61). Cards that answer
    /// SELECT with nothing, or with something else, have an empty one.
    pub fn parse(answer: &[u8]) -> Self {
        let mut app = Self::default();
        let Some(template) = tlv::read(answer).filter(|t| t.tag == 0x61 || t.tag == 0x6F) else {
            return app;
        };
        let mut rest = template.value;
        while let Some(element) = tlv::read(rest) {
            match element.tag {
                0x50 => app.label = Some(String::from_utf8_lossy(element.value).into_owned()),
                0xAC => {
                    let mut algorithms = element.value;
                    while let Some(entry) = tlv::read(algorithms) {
                        if let (0x80, [id]) = (entry.tag, entry.value) {
                            app.algorithms.push(*id);
                        }
                        algorithms = entry.rest;
                    }
                }
                _ => {}
            }
            rest = element.rest;
        }
        app
    }
}

/// Largest response the client collects for one command.
const MAX_RESPONSE: usize = 128 * 1024;

pub struct PivClient<T: Transport> {
    transport: T,
    /// Short or Extended, once selected.
    mode: ApduMode,
    application: Application,
}

impl<T: Transport> PivClient<T> {
    /// Wrap a transport and select the PIV application, choosing short or
    /// extended APDUs for this card ([`ApduMode::Auto`]).
    pub fn select(transport: T) -> Result<Self, CardError> {
        Self::select_with(transport, ApduMode::Auto)
    }

    /// Wrap a transport and select the PIV application with a chosen
    /// [`ApduMode`]. The SELECT and the probe run in one transaction
    /// ([`Transport::exclusive`]).
    pub fn select_with(mut transport: T, mode: ApduMode) -> Result<Self, CardError> {
        let mut selected = None;
        transport.exclusive(&mut |held| {
            let mut client = PivClient {
                transport: held,
                mode: ApduMode::Short,
                application: Application::default(),
            };
            let chosen = client.select_application().and_then(|()| match mode {
                ApduMode::Auto => client.probe(),
                chosen => Ok(chosen),
            });
            selected = Some(chosen.map(|mode| (mode, client.application)));
            Ok(())
        })?;
        let (mode, application) =
            selected.unwrap_or_else(|| Err(CardError::Io(io::Error::other("the transport did not run the SELECT"))))?;
        Ok(Self {
            transport,
            mode,
            application,
        })
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The APDU form in use: [`ApduMode::Short`] or [`ApduMode::Extended`].
    pub fn apdu_mode(&self) -> ApduMode {
        self.mode
    }

    /// What the card said about its PIV application at SELECT.
    pub fn application(&self) -> &Application {
        &self.application
    }

    /// Run `body` with the card held for this client alone (see
    /// [`Transport::exclusive`]): a PC/SC transaction around every command
    /// `body` sends. Begin each operation with [`PivClient::reselect`], as
    /// another program may have selected another application since.
    pub fn exclusive<R>(
        &mut self,
        body: impl FnOnce(&mut PivClient<&mut dyn Transport>) -> Result<R, CardError>,
    ) -> Result<R, CardError> {
        let mode = self.mode;
        let application = &mut self.application;
        let mut body = Some(body);
        let mut out = None;
        self.transport.exclusive(&mut |transport| {
            if let Some(body) = body.take() {
                let mut held = PivClient {
                    transport,
                    mode,
                    application: application.clone(),
                };
                out = Some(body(&mut held));
                *application = held.application;
            }
            Ok(())
        })?;
        out.unwrap_or_else(|| {
            Err(CardError::Io(io::Error::other(
                "the transport did not run the operation",
            )))
        })
    }

    /// SELECT the PIV application again, keeping the APDU form chosen at
    /// the first SELECT. A card keeps the PIN status across this (SP 800-73-4
    /// part 2, 3.1.1), so it only undoes another program's selection.
    pub fn reselect(&mut self) -> Result<(), CardError> {
        self.select_application()
    }

    /// SELECT is short on every card, even one that takes extended APDUs: an
    /// AID and a small answer, and on a Java Card the runtime, not the
    /// applet, reads it, and refuses it extended (67 00).
    fn select_application(&mut self) -> Result<(), CardError> {
        let mode = std::mem::replace(&mut self.mode, ApduMode::Short);
        let answer = self.exchange(0xA4, 0x04, 0x00, &PIV_AID, true);
        self.mode = mode;
        self.application = Application::parse(&answer?);
        Ok(())
    }

    /// Does the card take an extended-length APDU? One GET DATA for the
    /// discovery object answers it: any answer that shows the card parsed
    /// the command (the object, or "not found") means yes. A card or reader
    /// that cannot take it may have dropped the selection, so on any other
    /// outcome the application is selected again.
    fn probe(&mut self) -> Result<ApduMode, CardError> {
        if self.transport.extended_length() == Some(false) {
            return Ok(ApduMode::Short);
        }
        let probe = apdu::command(
            0x00,
            0xCB,
            0x3F,
            0xFF,
            &tlv::encode(0x5C, &[OBJ_DISCOVERY as u8]),
            Some(Le::Max),
            true,
        );
        let understood = match self.transport.transmit(&probe) {
            Ok(response) => match apdu::split_response(&response) {
                Some((_, status)) => status == 0x9000 || status == SW_NOT_FOUND || status >> 8 == 0x61,
                None => false,
            },
            Err(_) => false,
        };
        if understood {
            return Ok(ApduMode::Extended);
        }
        self.select_application()?;
        Ok(ApduMode::Short)
    }

    /// Send one command and collect its whole response. Data longer than a
    /// block goes in chained blocks; `response` asks for response data (Le).
    fn exchange(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8], response: bool) -> Result<Vec<u8>, CardError> {
        let extended = self.mode == ApduMode::Extended;
        let block = if extended { EXTENDED_BLOCK } else { SHORT_BLOCK };
        let mut rest = data;
        while rest.len() > block {
            let (chunk, after) = rest.split_at(block);
            let command = apdu::command(CLA_CHAIN, ins, p1, p2, chunk, None, extended);
            let answer = self.transport.transmit(&command)?;
            match apdu::split_response(&answer) {
                Some((_, 0x9000)) => {}
                Some((_, status)) => return Err(CardError::Status(status)),
                None => return Err(CardError::Malformed),
            }
            rest = after;
        }
        let le = response.then_some(Le::Max);
        let mut command = apdu::command(0x00, ins, p1, p2, rest, le, extended);
        let mut answer = self.transport.transmit(&command)?;
        let mut body = Vec::new();
        let mut resent = false;
        loop {
            let (data, status) = apdu::split_response(&answer).ok_or(CardError::Malformed)?;
            if body.len() + data.len() > MAX_RESPONSE {
                return Err(CardError::Malformed);
            }
            body.extend_from_slice(data);
            match status {
                0x9000 => return Ok(body),
                s if s >> 8 == 0x61 => answer = self.transport.transmit(&apdu::get_response(s as u8))?,
                // Wrong Le, the exact length in SW2 (T=0 cards): send the
                // same command again asking for that many bytes.
                s if s >> 8 == 0x6C && response && !extended && !resent && body.is_empty() => {
                    resent = true;
                    command = apdu::command(0x00, ins, p1, p2, rest, Some(Le::Exactly(s & 0xFF)), false);
                    answer = self.transport.transmit(&command)?;
                }
                s => return Err(CardError::Status(s)),
            }
        }
    }

    /// Verify the PIN for this session.
    pub fn verify_pin(&mut self, pin: &str) -> Result<(), CardError> {
        let digits = pin.as_bytes();
        if !(consts::PIN_MIN_DIGITS..=consts::PIN_LEN).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit)
        {
            return Err(CardError::BadPinFormat);
        }
        let mut padded = [0xFFu8; consts::PIN_LEN];
        padded[..digits.len()].copy_from_slice(digits);
        match self.exchange(0x20, 0x00, KEY_PIN, &padded, false) {
            Ok(_) => Ok(()),
            Err(CardError::Status(0x6983)) => Err(CardError::PinBlocked),
            Err(CardError::Status(s)) if s & 0xFFF0 == 0x63C0 => Err(CardError::WrongPin(s as u8 & 0x0F)),
            Err(e) => Err(e),
        }
    }

    /// Drop the PIN's security status (VERIFY with P1 = FF), so the next
    /// private-key operation needs the PIN again.
    pub fn reset_pin_status(&mut self) -> Result<(), CardError> {
        let response = self.transport.transmit(&[0x00, 0x20, 0xFF, KEY_PIN])?;
        match response.as_slice() {
            [.., 0x90, 0x00] => Ok(()),
            [.., hi, lo] => Err(CardError::Status(u16::from_be_bytes([*hi, *lo]))),
            _ => Err(CardError::Malformed),
        }
    }

    /// Authenticate as the card administrator with the AES-256 management key.
    pub fn authenticate_admin(&mut self, key: &[u8; 32]) -> Result<(), CardError> {
        self.authenticate_management(&ManagementKey::Aes256(*key))
    }

    /// Authenticate as the card administrator with the card management key
    /// (9B), as SP 800-73-4 part 2 appendix A describes. The client asks for
    /// a challenge and answers it encrypted. A card that hands out no
    /// challenge for this key is asked for a witness instead, and must then
    /// answer the client's own challenge (mutual authentication).
    ///
    /// Either way the key is tried once. Cards count wrong management keys,
    /// and some lock for good, so the caller must not retry with guesses.
    pub fn authenticate_management(&mut self, key: &ManagementKey) -> Result<(), CardError> {
        match self.authenticate_as(key, key.algorithm()) {
            // Older cards know three-key Triple DES by SP 800-78's earlier
            // identifier, 00, and refuse 03 before using any key.
            Err(Refusal::BeforeKey(CardError::Status(0x6A80 | 0x6A86))) if matches!(key, ManagementKey::Tdes(_)) => {
                self.authenticate_as(key, ALG_3DES_LEGACY).map_err(Refusal::into_error)
            }
            other => other.map_err(Refusal::into_error),
        }
    }

    /// The management key algorithms the card will start an authentication
    /// under, by handing out a challenge or a witness. Only those requests
    /// are sent, never anything made with a key, so no try is spent.
    pub fn management_key_algorithms(&mut self) -> Result<Vec<u8>, CardError> {
        let mut offered = Vec::new();
        for algorithm in [ALG_3DES, ALG_3DES_LEGACY, ALG_AES_128, ALG_AES_192, ALG_AES_256] {
            for request in [[0x7C, 0x02, 0x81, 0x00], [0x7C, 0x02, 0x80, 0x00]] {
                match self.exchange(0x87, algorithm, KEY_MANAGEMENT_9B, &request, true) {
                    Ok(_) => {
                        offered.push(algorithm);
                        break;
                    }
                    Err(CardError::Status(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(offered)
    }

    /// External authentication if the card hands out challenges, else
    /// mutual authentication, with `algorithm` as P1.
    fn authenticate_as(&mut self, key: &ManagementKey, algorithm: u8) -> Result<(), Refusal> {
        let len = key.block_len();
        match self.exchange(0x87, algorithm, KEY_MANAGEMENT_9B, &[0x7C, 0x02, 0x81, 0x00], true) {
            Ok(response) => {
                let mut block = dynamic_element(&response, 0x81, len).map_err(Refusal::AfterKey)?;
                key.cipher(&mut block, true).map_err(Refusal::AfterKey)?;
                let body = tlv::encode(0x7C, &tlv::encode(0x82, &block));
                self.exchange(0x87, algorithm, KEY_MANAGEMENT_9B, &body, true)
                    .map_err(Refusal::AfterKey)?;
                Ok(())
            }
            // Asking for a challenge uses no key, so nothing was counted.
            Err(CardError::Status(_)) => self.authenticate_mutual(key, algorithm),
            Err(e) => Err(Refusal::BeforeKey(e)),
        }
    }

    fn authenticate_mutual(&mut self, key: &ManagementKey, algorithm: u8) -> Result<(), Refusal> {
        let response = self
            .exchange(0x87, algorithm, KEY_MANAGEMENT_9B, &[0x7C, 0x02, 0x80, 0x00], true)
            .map_err(Refusal::BeforeKey)?;
        self.answer_witness(key, algorithm, &response)
            .map_err(Refusal::AfterKey)
    }

    fn answer_witness(&mut self, key: &ManagementKey, algorithm: u8, response: &[u8]) -> Result<(), CardError> {
        let len = key.block_len();
        let mut witness = dynamic_element(response, 0x80, len)?;
        key.cipher(&mut witness, false)?;
        let mut challenge = vec![0u8; len];
        pqpiv_soft::fill_random(&mut challenge).map_err(|_| CardError::Io(io::Error::other("no randomness")))?;
        let mut inner = tlv::encode(0x80, &witness);
        tlv::write(&mut inner, 0x81, &challenge);
        let response = self.exchange(0x87, algorithm, KEY_MANAGEMENT_9B, &tlv::encode(0x7C, &inner), true)?;
        let answer = dynamic_element(&response, 0x82, len)?;
        key.cipher(&mut challenge, true)?;
        if answer != challenge {
            return Err(CardError::CardNotAuthenticated);
        }
        Ok(())
    }

    /// Generate a key pair on the card and return the public key.
    pub fn generate_key(&mut self, slot: Slot, alg: Algorithm) -> Result<PublicKey, CardError> {
        let resp = self.exchange(0x47, 0x00, slot.id(), &[0xAC, 0x03, 0x80, 0x01, alg.id()], true)?;
        let template = tlv::read(&resp)
            .filter(|t| t.tag == 0x7F49)
            .ok_or(CardError::Malformed)?;
        if alg.is_rsa() {
            let modulus = tlv::find(template.value, 0x81).ok_or(CardError::Malformed)?;
            let exponent = tlv::find(template.value, 0x82).ok_or(CardError::Malformed)?;
            return Ok(PublicKey::Rsa {
                modulus: modulus.to_vec(),
                exponent: exponent.to_vec(),
            });
        }
        let encoded = tlv::find(template.value, 0x86).ok_or(CardError::Malformed)?;
        Ok(PublicKey::Encoded(encoded.to_vec()))
    }

    pub fn get_data(&mut self, object: u32) -> Result<Vec<u8>, CardError> {
        let tag = object.to_be_bytes();
        let skip = tag.iter().take_while(|&&b| b == 0).count();
        let resp = self.exchange(0xCB, 0x3F, 0xFF, &tlv::encode(0x5C, &tag[skip..]), true)?;
        if resp.is_empty() {
            // Some cards answer 9000 with no data for an empty object.
            return Ok(Vec::new());
        }
        Ok(tlv::read(&resp).ok_or(CardError::Malformed)?.value.to_vec())
    }

    pub fn put_data(&mut self, object: u32, value: &[u8]) -> Result<(), CardError> {
        let tag = object.to_be_bytes();
        let skip = tag.iter().take_while(|&&b| b == 0).count();
        let mut body = tlv::encode(0x5C, &tag[skip..]);
        tlv::write(&mut body, 0x53, value);
        self.exchange(0xDB, 0x3F, 0xFF, &body, false)?;
        Ok(())
    }

    /// Store a slot's certificate in the SP 800-73 container: the DER
    /// certificate (70), CertInfo (71, uncompressed) and an empty LRC (FE).
    pub fn put_certificate(&mut self, slot: Slot, der: &[u8]) -> Result<(), CardError> {
        self.put_data(slot.certificate_object(), &container::container(der, false))
    }

    /// The certificate in `slot`, decompressed when the card stores it
    /// compressed. A slot without one is `Err(CardError::Status(6A82))`.
    pub fn get_certificate(&mut self, slot: Slot) -> Result<Vec<u8>, CardError> {
        self.certificate(slot)?.ok_or(CardError::Status(SW_NOT_FOUND))
    }

    /// The certificate in `slot`, or `None` when the slot has none.
    pub fn certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, CardError> {
        self.certificate_in(slot.certificate_object())
    }

    /// The certificate in any certificate data object, such as another
    /// maker's post-quantum containers, or `None` when it is missing (6A82)
    /// or empty.
    pub fn certificate_in(&mut self, object: u32) -> Result<Option<Vec<u8>>, CardError> {
        match self.get_data(object) {
            Ok(value) => container::certificate(&value),
            Err(CardError::Status(SW_NOT_FOUND)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Pure ML-DSA-87 signature over `message` with the key in `slot`.
    pub fn sign(&mut self, slot: Slot, message: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x81, message);
        self.authenticate(Algorithm::MlDsa87, slot, &inner)
    }

    /// ECDSA over `digest` (already sized to the curve) with the key in
    /// `slot`. Returns the DER-encoded signature.
    pub fn sign_prehash(&mut self, slot: Slot, alg: Algorithm, digest: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x81, digest);
        self.authenticate(alg, slot, &inner)
    }

    /// The raw RSA private-key operation on a padded `block` with the key in `slot`.
    pub fn rsa_private(&mut self, slot: Slot, alg: Algorithm, block: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x81, block);
        self.authenticate(alg, slot, &inner)
    }

    /// ECDH with the key in `slot` and the peer's uncompressed point.
    pub fn ecdh(&mut self, slot: Slot, alg: Algorithm, peer: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x85, peer);
        self.authenticate(alg, slot, &inner)
    }

    /// ML-KEM-1024 decapsulation with the key in `slot`.
    pub fn decapsulate(&mut self, slot: Slot, ciphertext: &[u8]) -> Result<Vec<u8>, CardError> {
        let mut inner = tlv::encode(0x82, &[]);
        tlv::write(&mut inner, 0x85, ciphertext);
        self.authenticate(Algorithm::MlKem1024, slot, &inner)
    }

    /// GENERAL AUTHENTICATE with raw identifiers: the algorithm byte (P1),
    /// the key reference (P2) and the dynamic authentication template's
    /// contents (inside 7C). For keys this crate has no [`Slot`] or
    /// [`Algorithm`] for, such as another maker's post-quantum keys (see
    /// [`crate::discover::PqProfile`]). Returns the response (82).
    pub fn general_authenticate(&mut self, algorithm: u8, key: u8, inner: &[u8]) -> Result<Vec<u8>, CardError> {
        let resp = self.exchange(0x87, algorithm, key, &tlv::encode(0x7C, inner), true)?;
        let template = tlv::read(&resp).filter(|t| t.tag == 0x7C).ok_or(CardError::Malformed)?;
        Ok(tlv::find(template.value, 0x82).ok_or(CardError::Malformed)?.to_vec())
    }

    fn authenticate(&mut self, alg: Algorithm, slot: Slot, inner: &[u8]) -> Result<Vec<u8>, CardError> {
        self.general_authenticate(alg.id(), slot.id(), inner)
    }
}
