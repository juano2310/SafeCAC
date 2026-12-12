//! The PIV card application state machine.

use alloc::vec::Vec;

use crate::apdu::{self, Command};
use crate::consts::*;
use crate::tlv;
use crate::traits::{Crypto, PublicKey, Storage};

/// Storage key layout.
pub mod keys {
    pub const PIN: u32 = 0x0000_0001;
    pub const PIN_RETRIES: u32 = 0x0000_0002;
    pub const MANAGEMENT_KEY: u32 = 0x0000_0003;
    pub fn private(slot: u8) -> u32 {
        0x0100_0000 | slot as u32
    }
    pub fn algorithm(slot: u8) -> u32 {
        0x0200_0000 | slot as u32
    }
    pub fn public(slot: u8) -> u32 {
        0x0300_0000 | slot as u32
    }
    pub fn object(tag: u32) -> u32 {
        0x1000_0000 | (tag & 0x00FF_FFFF)
    }
}

const INS_VERIFY: u8 = 0x20;
const INS_GENERATE: u8 = 0x47;
const INS_GENERAL_AUTHENTICATE: u8 = 0x87;
const INS_SELECT: u8 = 0xA4;
const INS_GET_RESPONSE: u8 = 0xC0;
const INS_GET_DATA: u8 = 0xCB;
const INS_PUT_DATA: u8 = 0xDB;

type Reply = Result<Vec<u8>, u16>;

pub struct PivApp<C: Crypto, S: Storage> {
    crypto: C,
    storage: S,
    selected: bool,
    pin_verified: bool,
    admin_authenticated: bool,
    admin_challenge: Option<[u8; 16]>,
    /// Command chaining: header of the chain in progress and its data so far.
    chain: Option<(u8, u8, u8)>,
    chain_data: Vec<u8>,
    /// Response chaining: bytes still to be fetched with GET RESPONSE.
    pending: Vec<u8>,
}

impl<C: Crypto, S: Storage> PivApp<C, S> {
    /// Wrap a backend and a store. An empty store is personalised with the
    /// default PIN and management key.
    pub fn new(crypto: C, mut storage: S) -> Self {
        if storage.get(keys::PIN).is_none() {
            let _ = storage.put(keys::PIN, DEFAULT_PIN);
            let _ = storage.put(keys::PIN_RETRIES, &[PIN_RETRIES]);
            let _ = storage.put(keys::MANAGEMENT_KEY, &DEFAULT_MANAGEMENT_KEY);
        }
        Self {
            crypto,
            storage,
            selected: false,
            pin_verified: false,
            admin_authenticated: false,
            admin_challenge: None,
            chain: None,
            chain_data: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Power cycle or reset: all volatile security status is lost.
    pub fn reset(&mut self) {
        self.selected = false;
        self.pin_verified = false;
        self.admin_authenticated = false;
        self.admin_challenge = None;
        self.chain = None;
        self.chain_data.clear();
        self.pending.clear();
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Handle one command APDU and return the response APDU.
    pub fn process(&mut self, raw: &[u8]) -> Vec<u8> {
        let cmd = match apdu::parse(raw) {
            Ok(cmd) => cmd,
            Err(status) => return finish(Vec::new(), status),
        };
        if cmd.cla & 0xEF != 0 {
            return finish(Vec::new(), sw::CLA_NOT_SUPPORTED);
        }
        if cmd.ins == INS_GET_RESPONSE {
            return self.next_chunk(cmd.le.unwrap_or(256));
        }
        self.pending.clear();

        // Command chaining: collect data until the last block arrives.
        let header = (cmd.ins, cmd.p1, cmd.p2);
        if self.chain.is_some_and(|h| h != header) {
            self.chain = None;
            self.chain_data.clear();
            return finish(Vec::new(), sw::CONDITIONS_NOT_SATISFIED);
        }
        if cmd.is_chained() || self.chain.is_some() {
            if self.chain_data.len() + cmd.data.len() > MAX_COMMAND_DATA {
                self.chain = None;
                self.chain_data.clear();
                return finish(Vec::new(), sw::WRONG_LENGTH);
            }
            self.chain_data.extend_from_slice(cmd.data);
            if cmd.is_chained() {
                self.chain = Some(header);
                return finish(Vec::new(), sw::OK);
            }
        }
        let assembled = core::mem::take(&mut self.chain_data);
        let was_chained = self.chain.take().is_some();
        let data: &[u8] = if was_chained { &assembled } else { cmd.data };
        if data.len() > MAX_COMMAND_DATA {
            return finish(Vec::new(), sw::WRONG_LENGTH);
        }

        match self.dispatch(&cmd, data) {
            Ok(body) => self.respond(body, &cmd),
            Err(status) => finish(Vec::new(), status),
        }
    }

    fn dispatch(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if cmd.ins == INS_SELECT {
            return self.select(cmd, data);
        }
        if !self.selected {
            return Err(sw::CONDITIONS_NOT_SATISFIED);
        }
        match cmd.ins {
            INS_VERIFY => self.verify(cmd, data),
            INS_GET_DATA => self.get_data(cmd, data),
            INS_PUT_DATA => self.put_data(cmd, data),
            INS_GENERATE => self.generate(cmd, data),
            INS_GENERAL_AUTHENTICATE => self.general_authenticate(cmd, data),
            _ => Err(sw::INS_NOT_SUPPORTED),
        }
    }

    /// Fit the response body to the transport: whole when the command used
    /// extended length, otherwise 256 bytes at a time with 61 xx.
    fn respond(&mut self, body: Vec<u8>, cmd: &Command<'_>) -> Vec<u8> {
        if cmd.extended && body.len() <= cmd.le.unwrap_or(65536) {
            return finish(body, sw::OK);
        }
        self.pending = body;
        self.next_chunk(256)
    }

    fn next_chunk(&mut self, le: usize) -> Vec<u8> {
        let take = le.clamp(1, 256).min(self.pending.len());
        let rest = self.pending.split_off(take);
        let chunk = core::mem::replace(&mut self.pending, rest);
        let status = if self.pending.is_empty() {
            sw::OK
        } else {
            sw::more(self.pending.len())
        };
        finish(chunk, status)
    }

    fn select(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if cmd.p1 != 0x04 {
            return Err(sw::INCORRECT_P1P2);
        }
        if data.len() < PIV_AID_TRUNCATED_LEN || !PIV_AID.starts_with(data) {
            // No other application lives on this card, so a failed SELECT
            // leaves the selection and its security status as they were
            // (ISO 7816-4), as a Java Card does when no applet matches.
            return Err(sw::FILE_NOT_FOUND);
        }
        if self.selected {
            // Selecting PIV again leaves every security status indicator
            // unchanged (SP 800-73-4 part 2, 3.1.1). Hosts such as macOS's
            // CryptoTokenKit re-select between the PIN prompt and the key
            // operation. An unfinished management-key challenge is dropped.
            self.admin_challenge = None;
        } else {
            self.reset();
            self.selected = true;
        }
        // Application property template (SP 800-73-4 part 2, table 3).
        let mut algs = Vec::new();
        tlv::write(&mut algs, 0x80, &[ALG_AES_256]);
        for alg in Algorithm::ALL {
            tlv::write(&mut algs, 0x80, &[alg.id()]);
        }
        tlv::write(&mut algs, 0x06, &[0x00]);
        let mut apt = Vec::new();
        tlv::write(&mut apt, 0x4F, &PIV_AID[5..]);
        tlv::write(&mut apt, 0x79, &tlv::encode(0x4F, &PIV_AID[..5]));
        tlv::write(&mut apt, 0x50, b"PQ-PIV");
        tlv::write(&mut apt, 0xAC, &algs);
        Ok(tlv::encode(0x61, &apt))
    }

    fn retries(&self) -> u8 {
        self.storage
            .get(keys::PIN_RETRIES)
            .and_then(|v| v.first().copied())
            .unwrap_or(0)
    }

    fn verify(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if cmd.p2 != KEY_PIN {
            return Err(sw::REFERENCE_NOT_FOUND);
        }
        match (cmd.p1, data.len()) {
            // Reset the security status of the PIN.
            (0xFF, 0) => {
                self.pin_verified = false;
                Ok(Vec::new())
            }
            // Status query.
            (0x00, 0) => {
                if self.pin_verified {
                    Ok(Vec::new())
                } else {
                    match self.retries() {
                        0 => Err(sw::AUTH_METHOD_BLOCKED),
                        n => Err(sw::retries(n)),
                    }
                }
            }
            (0x00, PIN_LEN) => self.check_pin(data),
            (0x00, _) => Err(sw::WRONG_DATA),
            _ => Err(sw::INCORRECT_P1P2),
        }
    }

    fn check_pin(&mut self, pin: &[u8]) -> Reply {
        let digits = pin.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits < PIN_MIN_DIGITS || pin[digits..].iter().any(|&b| b != 0xFF) {
            // Malformed PINs do not consume a retry (SP 800-73-4 part 2, 3.2.1).
            return Err(sw::WRONG_DATA);
        }
        let retries = self.retries();
        if retries == 0 {
            return Err(sw::AUTH_METHOD_BLOCKED);
        }
        // Spend the retry before comparing, so a card pulled mid-compare
        // cannot be used to get free guesses.
        self.storage
            .put(keys::PIN_RETRIES, &[retries - 1])
            .map_err(|_| sw::UNKNOWN)?;
        let stored = self.storage.get(keys::PIN).ok_or(sw::UNKNOWN)?;
        if !constant_time_eq(&stored, pin) {
            self.pin_verified = false;
            return Err(match retries - 1 {
                0 => sw::AUTH_METHOD_BLOCKED,
                n => sw::retries(n),
            });
        }
        self.storage
            .put(keys::PIN_RETRIES, &[PIN_RETRIES])
            .map_err(|_| sw::UNKNOWN)?;
        self.pin_verified = true;
        Ok(Vec::new())
    }

    fn get_data(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if (cmd.p1, cmd.p2) != (0x3F, 0xFF) {
            return Err(sw::INCORRECT_P1P2);
        }
        let tlv = tlv::read(data).filter(|t| t.tag == 0x5C && t.rest.is_empty());
        let tag = tlv.and_then(|t| tlv::tag_from_bytes(t.value)).ok_or(sw::WRONG_DATA)?;
        if tag == OBJ_DISCOVERY {
            // PIV AID, then the PIN usage policy: application PIN only.
            let mut body = Vec::new();
            tlv::write(&mut body, 0x4F, &PIV_AID);
            tlv::write(&mut body, 0x5F2F, &[0x40, 0x00]);
            return Ok(tlv::encode(0x7E, &body));
        }
        let value = self.storage.get(keys::object(tag)).ok_or(sw::FILE_NOT_FOUND)?;
        Ok(tlv::encode(0x53, &value))
    }

    fn put_data(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if (cmd.p1, cmd.p2) != (0x3F, 0xFF) {
            return Err(sw::INCORRECT_P1P2);
        }
        if !self.admin_authenticated {
            return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        let list = tlv::read(data).filter(|t| t.tag == 0x5C).ok_or(sw::WRONG_DATA)?;
        let tag = tlv::tag_from_bytes(list.value).ok_or(sw::WRONG_DATA)?;
        let body = tlv::read(list.rest)
            .filter(|t| t.tag == 0x53 && t.rest.is_empty())
            .ok_or(sw::WRONG_DATA)?;
        if tag >> 8 != 0x5FC1 {
            return Err(sw::FUNCTION_NOT_SUPPORTED);
        }
        if body.value.len() > MAX_OBJECT {
            return Err(sw::NOT_ENOUGH_MEMORY);
        }
        if body.value.is_empty() {
            self.storage.remove(keys::object(tag)).map_err(|_| sw::UNKNOWN)?;
        } else {
            self.storage
                .put(keys::object(tag), body.value)
                .map_err(|_| sw::NOT_ENOUGH_MEMORY)?;
        }
        Ok(Vec::new())
    }

    fn generate(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        if cmd.p1 != 0x00 {
            return Err(sw::INCORRECT_P1P2);
        }
        if !self.admin_authenticated {
            return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        let slot = Slot::from_id(cmd.p2).ok_or(sw::INCORRECT_P1P2)?;
        let template = tlv::read(data).filter(|t| t.tag == 0xAC).ok_or(sw::WRONG_DATA)?;
        let alg = tlv::find(template.value, 0x80)
            .filter(|v| v.len() == 1)
            .and_then(|v| Algorithm::from_id(v[0]))
            .ok_or(sw::WRONG_DATA)?;
        if !slot.allows(alg) {
            return Err(sw::WRONG_DATA);
        }
        let pair = self.crypto.generate(alg).map_err(|_| sw::UNKNOWN)?;
        let public = public_key_template(&pair.public);
        let id = slot.id();
        self.storage
            .put(keys::private(id), &pair.private)
            .map_err(|_| sw::NOT_ENOUGH_MEMORY)?;
        self.storage
            .put(keys::public(id), &public)
            .map_err(|_| sw::NOT_ENOUGH_MEMORY)?;
        self.storage
            .put(keys::algorithm(id), &[alg.id()])
            .map_err(|_| sw::NOT_ENOUGH_MEMORY)?;
        // A new key invalidates the certificate that named the old one.
        let _ = self.storage.remove(keys::object(slot.certificate_object()));
        Ok(tlv::encode(0x7F49, &public))
    }

    fn general_authenticate(&mut self, cmd: &Command<'_>, data: &[u8]) -> Reply {
        let template = tlv::read(data)
            .filter(|t| t.tag == 0x7C && t.rest.is_empty())
            .ok_or(sw::WRONG_DATA)?
            .value;
        if cmd.p2 == KEY_MANAGEMENT_9B {
            if cmd.p1 != ALG_AES_256 {
                return Err(sw::INCORRECT_P1P2);
            }
            return self.authenticate_admin(template);
        }
        let slot = Slot::from_id(cmd.p2).ok_or(sw::INCORRECT_P1P2)?;
        let alg = Algorithm::from_id(cmd.p1).ok_or(sw::INCORRECT_P1P2)?;
        let id = slot.id();
        let stored_alg = self.storage.get(keys::algorithm(id)).ok_or(sw::REFERENCE_NOT_FOUND)?;
        if stored_alg.first() != Some(&alg.id()) {
            return Err(sw::INCORRECT_P1P2);
        }
        if slot.role() != Role::CardAuthentication && !self.pin_verified {
            return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        // The response placeholder (82 with no value) asks for the result.
        if tlv::find(template, 0x82).is_none_or(|v| !v.is_empty()) {
            return Err(sw::WRONG_DATA);
        }
        let challenge = tlv::find(template, 0x81);
        let exponentiation = tlv::find(template, 0x85);
        let private = self.storage.get(keys::private(id)).ok_or(sw::REFERENCE_NOT_FOUND)?;
        let result = match (alg, challenge, exponentiation) {
            (Algorithm::MlDsa87, Some(message), None) => {
                if message.is_empty() || message.len() > MAX_SIGN_MESSAGE {
                    return Err(sw::WRONG_DATA);
                }
                self.crypto.sign(alg, &private, message)
            }
            // ECDSA: the challenge is the digest, sized to the curve.
            (Algorithm::EccP256 | Algorithm::EccP384, Some(digest), None) => {
                if digest.len() != alg.size() {
                    return Err(sw::WRONG_DATA);
                }
                self.crypto.sign(alg, &private, digest)
            }
            // ECDH, for key management keys only (SP 800-73 part 2, 3.2.4).
            (Algorithm::EccP256 | Algorithm::EccP384, None, Some(peer)) => {
                if slot.role() != Role::KeyManagement {
                    return Err(sw::CONDITIONS_NOT_SATISFIED);
                }
                self.crypto.ecdh(alg, &private, peer)
            }
            // RSA: the host pads; the card does the private-key operation.
            (Algorithm::Rsa2048 | Algorithm::Rsa3072, Some(block), None) => {
                if block.len() != alg.size() {
                    return Err(sw::WRONG_DATA);
                }
                self.crypto.rsa_private(alg, &private, block)
            }
            (Algorithm::MlKem1024, None, Some(ciphertext)) => self.crypto.decapsulate(alg, &private, ciphertext),
            _ => return Err(sw::WRONG_DATA),
        };
        // A signature key needs the PIN before every use.
        if slot.role() == Role::Signature {
            self.pin_verified = false;
        }
        let result = result.map_err(|e| match e {
            crate::CryptoError::BadInput => sw::WRONG_DATA,
            _ => sw::UNKNOWN,
        })?;
        Ok(tlv::encode(0x7C, &tlv::encode(0x82, &result)))
    }

    /// External authentication of the card administrator: the card issues a
    /// challenge (81), the host returns it encrypted under the management
    /// key (82).
    fn authenticate_admin(&mut self, template: &[u8]) -> Reply {
        if let Some(response) = tlv::find(template, 0x82).filter(|v| !v.is_empty()) {
            let challenge = self.admin_challenge.take().ok_or(sw::CONDITIONS_NOT_SATISFIED)?;
            let key = self.storage.get(keys::MANAGEMENT_KEY).ok_or(sw::UNKNOWN)?;
            let key: [u8; 32] = key.as_slice().try_into().map_err(|_| sw::UNKNOWN)?;
            let mut expected = challenge;
            self.crypto.aes256_encrypt_block(&key, &mut expected);
            if !constant_time_eq(&expected, response) {
                self.admin_authenticated = false;
                return Err(sw::SECURITY_STATUS_NOT_SATISFIED);
            }
            self.admin_authenticated = true;
            return Ok(Vec::new());
        }
        if tlv::find(template, 0x81).is_some_and(|v| v.is_empty()) {
            let mut challenge = [0u8; 16];
            self.crypto.random(&mut challenge).map_err(|_| sw::UNKNOWN)?;
            self.admin_challenge = Some(challenge);
            return Ok(tlv::encode(0x7C, &tlv::encode(0x81, &challenge)));
        }
        Err(sw::WRONG_DATA)
    }
}

/// The body of the public key data object (7F49): 81 and 82 for RSA, 86 for
/// an EC point or a post-quantum key.
fn public_key_template(public: &PublicKey) -> Vec<u8> {
    match public {
        PublicKey::Rsa { modulus, exponent } => {
            let mut body = tlv::encode(0x81, modulus);
            tlv::write(&mut body, 0x82, exponent);
            body
        }
        PublicKey::Encoded(bytes) => tlv::encode(0x86, bytes),
    }
}

fn finish(mut body: Vec<u8>, status: u16) -> Vec<u8> {
    body.extend_from_slice(&status.to_be_bytes());
    body
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
