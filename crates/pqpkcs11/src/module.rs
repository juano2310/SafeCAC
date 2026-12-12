//! The module's state and every PKCS #11 operation, in safe Rust. The FFI
//! layer turns C arguments into these calls and their results back.
//!
//! One lock guards everything: calls from many threads are serialized,
//! which is what a smart card needs anyway (CKF_OS_LOCKING_OK).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use cryptoki_sys::*;
use pqpiv_core::consts::MAX_SIGN_MESSAGE;
use pqpiv_core::{Role, Slot};
use pqpiv_host::{CardError, PivClient};
use zeroize::Zeroizing;

use crate::attr::Template;
use crate::card::{Card, PinStatus, Shared};
use crate::cert;
use crate::crypto::{self, Hash, Hasher};
use crate::error::{card_error, fail, Error, Result};
use crate::keys::{peer_point, KeyMaterial, ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_SHARED_LEN};
use crate::mechanism::{self, Kdf, Mechanism};
use crate::object::{self, CardKey, Kind, Object, Origin, Value};
use crate::readers::Readers;

static MODULE: Mutex<Option<Module>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<Module>> {
    // A panic inside a call is caught at the FFI boundary; the state it
    // left behind is still usable.
    MODULE.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn initialize(readers: Box<dyn Readers>) -> Result<()> {
    let mut guard = lock();
    if guard.is_some() {
        return fail(CKR_CRYPTOKI_ALREADY_INITIALIZED);
    }
    let mut module = Module {
        readers,
        slots: Vec::new(),
        sessions: BTreeMap::new(),
        next_session: 0,
        next_object: 0,
    };
    module.refresh_readers();
    *guard = Some(module);
    Ok(())
}

pub fn finalize() -> Result<()> {
    let mut guard = lock();
    let mut module = guard.take().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    module.sessions.clear();
    for slot in &mut module.slots {
        if let Some(token) = &mut slot.token {
            token.logout();
        }
        slot.token = None;
    }
    Ok(())
}

/// Run `f` on the initialized module.
pub fn with<T>(f: impl FnOnce(&mut Module) -> Result<T>) -> Result<T> {
    let mut guard = lock();
    let module = guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    f(module)
}

/// Output of a call that fills a caller's buffer: the length the caller
/// asked about, or the bytes.
pub enum Out {
    Len(usize),
    Data(Zeroizing<Vec<u8>>),
}

/// `Some(Out::Len)` when the caller only asked for the length; an error
/// when the buffer is too small; `None` to go ahead.
fn room(capacity: Option<usize>, needed: usize) -> Result<Option<Out>> {
    match capacity {
        None => Ok(Some(Out::Len(needed))),
        Some(c) if c < needed => Err(Error::BufferTooSmall(needed)),
        Some(_) => Ok(None),
    }
}

pub struct SlotInfo {
    pub description: String,
    pub token_present: bool,
}

pub struct TokenInfo {
    pub label: String,
    pub model: String,
    pub serial: String,
    pub flags: CK_FLAGS,
    pub sessions: usize,
    pub rw_sessions: usize,
}

pub struct SessionInfo {
    pub slot: CK_SLOT_ID,
    pub state: CK_STATE,
    pub flags: CK_FLAGS,
}

/// One attribute asked for with C_GetAttributeValue.
pub enum Lookup {
    Value(Vec<u8>),
    Sensitive,
    Invalid,
}

struct SlotState {
    reader: String,
    attached: bool,
    token: Option<Token>,
}

/// The card in a slot, read once when it was found.
struct Token {
    card: Card,
    objects: Vec<Object>,
    label: String,
    model: String,
    serial: String,
    pin: PinStatus,
    /// The PIN of the logged-in user. Kept so the module can verify it
    /// again when the card drops it: after a digital signature key was used
    /// (the card clears the PIN status then) or after a card reset. Never
    /// used for keys that need the PIN before each use. Zeroed on logout.
    user_pin: Option<Zeroizing<String>>,
}

impl Token {
    fn open(card: Card, next_object: &mut CK_OBJECT_HANDLE) -> std::io::Result<Token> {
        let mut card = card;
        let mut objects = Vec::new();
        let mut names = Vec::new();
        let mut first_certificate = None;
        for slot in Slot::ALL {
            let Some(der) = card.certificate(slot)? else { continue };
            let Some(info) = cert::parse(&der) else { continue };
            let next = || {
                *next_object += 1;
                *next_object
            };
            let Some(slot_objects) = object::card_objects(slot, &info, next) else {
                continue;
            };
            objects.extend(slot_objects);
            first_certificate.get_or_insert(der);
            if let Some(cn) = info.common_name.filter(|_| slot.role() != Role::CardAuthentication) {
                names.push((slot, cn));
            }
        }
        // The holder's name from the authentication certificate, as most
        // middleware shows a CAC.
        let order = [
            Slot::Authentication,
            Slot::PqAuthentication,
            Slot::Signature,
            Slot::PqSignature,
            Slot::KeyManagement,
            Slot::PqKeyManagement,
        ];
        let label = order
            .iter()
            .find_map(|s| names.iter().find(|(slot, _)| slot == s).map(|(_, cn)| cn.clone()))
            .unwrap_or_else(|| "PIV Card".to_owned());
        let serial = match card.guid()? {
            Some(guid) => hex(&guid[..8]),
            None => hex(&Hash::Sha256.digest(&[first_certificate.as_deref().unwrap_or_default()])[..8]),
        };
        let model = card.application_label.clone().unwrap_or_else(|| "PIV".to_owned());
        let pin = card.pin_status()?;
        Ok(Token {
            card,
            objects,
            label,
            model,
            serial,
            pin,
            user_pin: None,
        })
    }

    /// Forget the user and drop the card's PIN status.
    fn logout(&mut self) {
        self.user_pin = None;
        let _ = self.card.client().reset_pin_status();
    }

    /// Run a private-key command. When the card answers that the PIN is not
    /// verified (it was dropped since the user logged in), verify the PIN
    /// that applies to the key and try once more: the context-specific PIN
    /// for keys that need it before each use, the user's PIN for the others.
    fn private_op<R>(
        &mut self,
        key: CardKey,
        context_pin: Option<&str>,
        mut command: impl FnMut(&mut PivClient<Shared>) -> std::result::Result<R, CardError>,
    ) -> Result<R> {
        match command(self.card.client()) {
            Err(CardError::Status(0x6982)) => {
                let pin = match key.slot.role() {
                    Role::Signature => context_pin,
                    Role::CardAuthentication => None,
                    _ => self.user_pin.as_deref().map(String::as_str),
                };
                let pin = pin.ok_or(CKR_USER_NOT_LOGGED_IN)?;
                let pin = Zeroizing::new(pin.to_owned());
                self.card.client().verify_pin(&pin).map_err(|e| card_error(&e))?;
                command(self.card.client()).map_err(|e| card_error(&e))
            }
            other => other.map_err(|e| card_error(&e)),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// The most a session buffers for pure ML-DSA and the raw mechanisms. The
/// card signs at most MAX_SIGN_MESSAGE bytes; verification in software
/// takes more.
const MAX_BUFFERED: usize = 1 << 20;

/// What a session is fed for a signature or verification.
enum Input {
    Buffer(Vec<u8>),
    Hashing(Hasher),
}

impl Input {
    fn for_mechanism(mechanism: &Mechanism) -> Self {
        match mechanism {
            Mechanism::HashRsaPkcs(hash) | Mechanism::HashRsaPkcsPss(hash, _) | Mechanism::HashEcdsa(hash) => {
                Input::Hashing(hash.hasher())
            }
            _ => Input::Buffer(Vec::new()),
        }
    }

    fn update(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Input::Buffer(buffer) => {
                if buffer.len() + data.len() > MAX_BUFFERED {
                    return fail(CKR_DATA_LEN_RANGE);
                }
                buffer.extend_from_slice(data);
            }
            Input::Hashing(hasher) => hasher.update(data),
        }
        Ok(())
    }

    /// The message (pure ML-DSA, raw mechanisms) or its hash.
    fn finish(self) -> Vec<u8> {
        match self {
            Input::Buffer(buffer) => buffer,
            Input::Hashing(hasher) => hasher.finish(),
        }
    }
}

struct SignOp {
    card: CardKey,
    public: KeyMaterial,
    mechanism: Mechanism,
    input: Input,
    updated: bool,
    always_authenticate: bool,
    context_pin: Option<Zeroizing<String>>,
}

struct VerifyOp {
    public: KeyMaterial,
    mechanism: Mechanism,
    input: Input,
    updated: bool,
    /// For C_VerifySignatureInit, which takes the signature first.
    signature: Option<Vec<u8>>,
}

struct DecryptOp {
    card: CardKey,
    public: KeyMaterial,
    mechanism: Mechanism,
    always_authenticate: bool,
    context_pin: Option<Zeroizing<String>>,
    /// The plaintext, kept when the caller's buffer was too small.
    result: Option<Zeroizing<Vec<u8>>>,
}

struct EncryptOp {
    public: KeyMaterial,
    mechanism: Mechanism,
}

struct Session {
    slot: usize,
    rw: bool,
    objects: Vec<Object>,
    find: Option<VecDeque<CK_OBJECT_HANDLE>>,
    sign: Option<SignOp>,
    verify: Option<VerifyOp>,
    verify_signature: Option<VerifyOp>,
    decrypt: Option<DecryptOp>,
    encrypt: Option<EncryptOp>,
}

pub struct Module {
    readers: Box<dyn Readers>,
    slots: Vec<SlotState>,
    sessions: BTreeMap<CK_SESSION_HANDLE, Session>,
    next_session: CK_SESSION_HANDLE,
    next_object: CK_OBJECT_HANDLE,
}

fn signature_len(mechanism: &Mechanism, public: &KeyMaterial) -> usize {
    match (mechanism, public) {
        (Mechanism::MlDsa(_), _) => ML_DSA_87_SIGNATURE_LEN,
        (_, KeyMaterial::Ec { curve, .. }) => 2 * curve.size(),
        (_, key) => key.modulus_len(),
    }
}

/// Check that a mechanism suits a key for one purpose (`CKF_SIGN`, ...):
/// the key type, the key's own flag and CKA_ALLOWED_MECHANISMS.
fn check_key(
    object: &Object,
    key: &KeyMaterial,
    mechanism: &Mechanism,
    purpose: CK_FLAGS,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<()> {
    let info = mechanism::info(mechanism.kind()).ok_or(CKR_MECHANISM_INVALID)?;
    if info.flags & purpose == 0 {
        return fail(CKR_MECHANISM_INVALID);
    }
    if info.key_type != key.key_type() {
        return fail(CKR_KEY_TYPE_INCONSISTENT);
    }
    if !object.flag(attribute) {
        return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
    }
    if !object.allows(mechanism.kind()) {
        return fail(CKR_MECHANISM_INVALID);
    }
    Ok(())
}

/// Checks on mechanism parameters that depend on the key.
fn check_parameters(mechanism: &Mechanism, key: &KeyMaterial, on_card: bool) -> Result<()> {
    match mechanism {
        Mechanism::RsaPkcsPss(p) | Mechanism::HashRsaPkcsPss(_, p) => {
            let em_len = (key.modulus_bits() - 1).div_ceil(8);
            if em_len < p.hash.len() + p.salt_len + 2 {
                return fail(CKR_MECHANISM_PARAM_INVALID);
            }
        }
        Mechanism::RsaPkcsOaep(p) => {
            if key.modulus_len() < 2 * p.hash.len() + 2 {
                return fail(CKR_MECHANISM_PARAM_INVALID);
            }
        }
        // The card signs pure ML-DSA with an empty context, hedged. A
        // context string needs a card that takes one; verification in
        // software takes any.
        Mechanism::MlDsa(ctx) if on_card && (!ctx.context.is_empty() || ctx.hedge == CKH_DETERMINISTIC_REQUIRED) => {
            return fail(CKR_MECHANISM_PARAM_INVALID);
        }
        _ => {}
    }
    Ok(())
}

impl Module {
    // ----- readers and slots ------------------------------------------------

    fn refresh_readers(&mut self) {
        let Ok(names) = self.readers.list() else { return };
        for name in &names {
            if !self.slots.iter().any(|s| &s.reader == name) {
                self.slots.push(SlotState {
                    reader: name.clone(),
                    attached: true,
                    token: None,
                });
            }
        }
        for i in 0..self.slots.len() {
            let attached = names.contains(&self.slots[i].reader);
            self.slots[i].attached = attached;
            if !attached {
                self.token_lost(i);
            }
        }
    }

    /// The card went away: its sessions go with it.
    fn token_lost(&mut self, slot: usize) {
        self.slots[slot].token = None;
        self.sessions.retain(|_, s| s.slot != slot);
    }

    fn slot_index(&self, id: CK_SLOT_ID) -> Result<usize> {
        usize::try_from(id)
            .ok()
            .filter(|&i| i < self.slots.len())
            .ok_or(Error::Rv(CKR_SLOT_ID_INVALID))
    }

    /// Whether the slot has a token now: check that a known card still
    /// answers, or look for a new one.
    fn probe(&mut self, slot: usize) -> bool {
        if !self.slots[slot].attached {
            return false;
        }
        if let Some(token) = &mut self.slots[slot].token {
            match token.card.pin_status() {
                Ok(pin) => {
                    token.pin = pin;
                    return true;
                }
                Err(_) => self.token_lost(slot),
            }
        }
        let Ok(connection) = self.readers.connect(&self.slots[slot].reader) else {
            return false;
        };
        let Ok(card) = Card::open(connection) else { return false };
        match Token::open(card, &mut self.next_object) {
            Ok(token) => {
                self.slots[slot].token = Some(token);
                true
            }
            Err(_) => false,
        }
    }

    fn token(&mut self, slot: usize) -> Result<&mut Token> {
        self.slots[slot].token.as_mut().ok_or(Error::Rv(CKR_TOKEN_NOT_PRESENT))
    }

    /// Run a card call, dropping the token when the card turned out to be gone.
    fn card_call<R>(&mut self, slot: usize, call: impl FnOnce(&mut Token) -> Result<R>) -> Result<R> {
        let token = self.token(slot)?;
        let result = call(token);
        if result.as_ref().err() == Some(&Error::Rv(CKR_DEVICE_REMOVED)) {
            self.token_lost(slot);
        }
        result
    }

    pub fn slot_list(&mut self, token_present: bool, refresh: bool) -> Vec<CK_SLOT_ID> {
        if refresh {
            self.refresh_readers();
        }
        (0..self.slots.len())
            .filter(|&i| self.slots[i].attached && (!token_present || self.probe(i)))
            .map(|i| i as CK_SLOT_ID)
            .collect()
    }

    pub fn slot_info(&mut self, id: CK_SLOT_ID) -> Result<SlotInfo> {
        let slot = self.slot_index(id)?;
        let token_present = self.probe(slot);
        Ok(SlotInfo {
            description: self.slots[slot].reader.clone(),
            token_present,
        })
    }

    pub fn token_info(&mut self, id: CK_SLOT_ID) -> Result<TokenInfo> {
        let slot = self.slot_index(id)?;
        if !self.probe(slot) {
            return fail(CKR_TOKEN_NOT_PRESENT);
        }
        let (sessions, rw_sessions) = self
            .sessions
            .values()
            .filter(|s| s.slot == slot)
            .fold((0, 0), |(all, rw), s| (all + 1, rw + usize::from(s.rw)));
        let token = self.token(slot)?;
        let mut flags = CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED;
        match token.pin {
            PinStatus::Blocked => flags |= CKF_USER_PIN_LOCKED,
            PinStatus::Tries(1) => flags |= CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY,
            PinStatus::Tries(n) if n < pqpiv_core::consts::PIN_RETRIES => flags |= CKF_USER_PIN_COUNT_LOW,
            _ => {}
        }
        Ok(TokenInfo {
            label: token.label.clone(),
            model: token.model.clone(),
            serial: token.serial.clone(),
            flags,
            sessions,
            rw_sessions,
        })
    }

    pub fn mechanisms(&mut self, id: CK_SLOT_ID) -> Result<Vec<CK_MECHANISM_TYPE>> {
        let slot = self.slot_index(id)?;
        if !self.probe(slot) {
            return fail(CKR_TOKEN_NOT_PRESENT);
        }
        Ok(mechanism::MECHANISMS.iter().map(|m| m.kind).collect())
    }

    pub fn mechanism_info(&mut self, id: CK_SLOT_ID, kind: CK_MECHANISM_TYPE) -> Result<&'static mechanism::Info> {
        let slot = self.slot_index(id)?;
        if !self.probe(slot) {
            return fail(CKR_TOKEN_NOT_PRESENT);
        }
        mechanism::info(kind).ok_or(Error::Rv(CKR_MECHANISM_INVALID))
    }

    // ----- sessions and login -----------------------------------------------

    pub fn open_session(&mut self, id: CK_SLOT_ID, flags: CK_FLAGS) -> Result<CK_SESSION_HANDLE> {
        let slot = self.slot_index(id)?;
        if flags & CKF_SERIAL_SESSION == 0 {
            return fail(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        if !self.probe(slot) {
            return fail(CKR_TOKEN_NOT_PRESENT);
        }
        self.next_session += 1;
        let handle = self.next_session;
        self.sessions.insert(
            handle,
            Session {
                slot,
                rw: flags & CKF_RW_SESSION != 0,
                objects: Vec::new(),
                find: None,
                sign: None,
                verify: None,
                verify_signature: None,
                decrypt: None,
                encrypt: None,
            },
        );
        Ok(handle)
    }

    fn session(&mut self, handle: CK_SESSION_HANDLE) -> Result<&mut Session> {
        self.sessions
            .get_mut(&handle)
            .ok_or(Error::Rv(CKR_SESSION_HANDLE_INVALID))
    }

    fn session_slot(&self, handle: CK_SESSION_HANDLE) -> Result<usize> {
        self.sessions
            .get(&handle)
            .map(|s| s.slot)
            .ok_or(Error::Rv(CKR_SESSION_HANDLE_INVALID))
    }

    fn logged_in(&self, slot: usize) -> bool {
        self.slots[slot].token.as_ref().is_some_and(|t| t.user_pin.is_some())
    }

    pub fn close_session(&mut self, handle: CK_SESSION_HANDLE) -> Result<()> {
        let slot = self.session_slot(handle)?;
        self.sessions.remove(&handle);
        // Closing the application's last session logs the user out.
        if !self.sessions.values().any(|s| s.slot == slot) {
            if let Some(token) = &mut self.slots[slot].token {
                if token.user_pin.is_some() {
                    token.logout();
                }
            }
        }
        Ok(())
    }

    pub fn close_all_sessions(&mut self, id: CK_SLOT_ID) -> Result<()> {
        let slot = self.slot_index(id)?;
        self.sessions.retain(|_, s| s.slot != slot);
        if let Some(token) = &mut self.slots[slot].token {
            if token.user_pin.is_some() {
                token.logout();
            }
        }
        Ok(())
    }

    pub fn session_info(&mut self, handle: CK_SESSION_HANDLE) -> Result<SessionInfo> {
        let slot = self.session_slot(handle)?;
        let user = self.logged_in(slot);
        let rw = self.session(handle)?.rw;
        let state = match (rw, user) {
            (false, false) => CKS_RO_PUBLIC_SESSION,
            (false, true) => CKS_RO_USER_FUNCTIONS,
            (true, false) => CKS_RW_PUBLIC_SESSION,
            (true, true) => CKS_RW_USER_FUNCTIONS,
        };
        let flags = CKF_SERIAL_SESSION | if rw { CKF_RW_SESSION } else { 0 };
        Ok(SessionInfo {
            slot: slot as CK_SLOT_ID,
            state,
            flags,
        })
    }

    pub fn login(&mut self, handle: CK_SESSION_HANDLE, user: CK_USER_TYPE, pin: &[u8]) -> Result<()> {
        let slot = self.session_slot(handle)?;
        // PIV PINs are ASCII digits; anything else cannot be right.
        let pin = Zeroizing::new(std::str::from_utf8(pin).map_err(|_| CKR_PIN_INCORRECT)?.to_owned());
        match user {
            CKU_USER => {
                if self.logged_in(slot) {
                    return fail(CKR_USER_ALREADY_LOGGED_IN);
                }
                self.verify_pin(slot, &pin)?;
                self.token(slot)?.user_pin = Some(pin);
                Ok(())
            }
            CKU_CONTEXT_SPECIFIC => {
                let session = self.session(handle)?;
                let waiting = session.sign.as_ref().is_some_and(|op| op.always_authenticate)
                    || session.decrypt.as_ref().is_some_and(|op| op.always_authenticate);
                if !waiting {
                    return fail(CKR_OPERATION_NOT_INITIALIZED);
                }
                if let Err(e) = self.verify_pin(slot, &pin) {
                    // A blocked PIN also logs the user out (PKCS #11 3.2, private key objects).
                    if e == Error::Rv(CKR_PIN_LOCKED) {
                        if let Ok(token) = self.token(slot) {
                            token.user_pin = None;
                        }
                    }
                    return Err(e);
                }
                let session = self.session(handle)?;
                if let Some(op) = session.sign.as_mut().filter(|op| op.always_authenticate) {
                    op.context_pin = Some(pin);
                } else if let Some(op) = session.decrypt.as_mut().filter(|op| op.always_authenticate) {
                    op.context_pin = Some(pin);
                }
                Ok(())
            }
            // PIV has no security officer PIN for this module to take.
            _ => fail(CKR_USER_TYPE_INVALID),
        }
    }

    fn verify_pin(&mut self, slot: usize, pin: &str) -> Result<()> {
        self.card_call(slot, |token| match token.card.client().verify_pin(pin) {
            Ok(()) => {
                token.pin = PinStatus::Verified;
                Ok(())
            }
            Err(CardError::WrongPin(left)) => {
                token.pin = PinStatus::Tries(left);
                fail(CKR_PIN_INCORRECT)
            }
            Err(CardError::PinBlocked) => {
                token.pin = PinStatus::Blocked;
                fail(CKR_PIN_LOCKED)
            }
            Err(e) => Err(card_error(&e)),
        })
    }

    pub fn logout(&mut self, handle: CK_SESSION_HANDLE) -> Result<()> {
        let slot = self.session_slot(handle)?;
        let token = self.token(slot)?;
        if token.user_pin.is_none() {
            return fail(CKR_USER_NOT_LOGGED_IN);
        }
        token.logout();
        Ok(())
    }

    // ----- objects ----------------------------------------------------------

    /// An object the session can reach, private ones included.
    fn object(&self, slot: usize, handle: CK_OBJECT_HANDLE) -> Option<&Object> {
        let token = self.slots[slot].token.as_ref()?;
        token.objects.iter().find(|o| o.handle == handle).or_else(|| {
            self.sessions
                .values()
                .filter(|s| s.slot == slot)
                .flat_map(|s| s.objects.iter())
                .find(|o| o.handle == handle)
        })
    }

    /// An object the session may see: private objects only after login.
    fn visible(&self, slot: usize, handle: CK_OBJECT_HANDLE) -> Result<&Object> {
        let logged_in = self.logged_in(slot);
        self.object(slot, handle)
            .filter(|o| logged_in || !o.is_private())
            .ok_or(Error::Rv(CKR_OBJECT_HANDLE_INVALID))
    }

    /// A key for an operation. A private key needs the user logged in.
    fn key(&self, slot: usize, handle: CK_OBJECT_HANDLE) -> Result<&Object> {
        let object = self.object(slot, handle).ok_or(CKR_KEY_HANDLE_INVALID)?;
        if object.is_private() && !self.logged_in(slot) {
            return fail(CKR_USER_NOT_LOGGED_IN);
        }
        Ok(object)
    }

    pub fn find_init(&mut self, handle: CK_SESSION_HANDLE, template: Template) -> Result<()> {
        let slot = self.session_slot(handle)?;
        if self.sessions[&handle].find.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let logged_in = self.logged_in(slot);
        let token = self.slots[slot].token.as_ref().ok_or(CKR_TOKEN_NOT_PRESENT)?;
        let found: VecDeque<CK_OBJECT_HANDLE> = token
            .objects
            .iter()
            .chain(
                self.sessions
                    .values()
                    .filter(|s| s.slot == slot)
                    .flat_map(|s| s.objects.iter()),
            )
            .filter(|o| (logged_in || !o.is_private()) && o.matches(&template))
            .map(|o| o.handle)
            .collect();
        self.session(handle)?.find = Some(found);
        Ok(())
    }

    pub fn find(&mut self, handle: CK_SESSION_HANDLE, max: usize) -> Result<Vec<CK_OBJECT_HANDLE>> {
        let found = self
            .session(handle)?
            .find
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let take = max.min(found.len());
        Ok(found.drain(..take).collect())
    }

    pub fn find_final(&mut self, handle: CK_SESSION_HANDLE) -> Result<()> {
        let session = self.session(handle)?;
        session.find.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        Ok(())
    }

    pub fn attributes(
        &mut self,
        handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kinds: &[CK_ATTRIBUTE_TYPE],
    ) -> Result<Vec<Lookup>> {
        let slot = self.session_slot(handle)?;
        let object = self.visible(slot, object)?;
        Ok(kinds
            .iter()
            .map(|kind| match object.get(*kind) {
                Some(Value::Bytes(value)) => Lookup::Value(value.clone()),
                Some(Value::Sensitive) => Lookup::Sensitive,
                None => Lookup::Invalid,
            })
            .collect())
    }

    /// Only the label and the ID of an application's own session objects
    /// can change.
    pub fn set_attributes(
        &mut self,
        handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        template: Template,
    ) -> Result<()> {
        let slot = self.session_slot(handle)?;
        let target = self.visible(slot, object)?;
        if !target.flag(CKA_MODIFIABLE) {
            return fail(CKR_ACTION_PROHIBITED);
        }
        if let Some((kind, _)) = template.iter().find(|(k, _)| ![CKA_LABEL, CKA_ID].contains(k)) {
            return fail(if target.get(*kind).is_some() {
                CKR_ATTRIBUTE_READ_ONLY
            } else {
                CKR_ATTRIBUTE_TYPE_INVALID
            });
        }
        let target = self
            .sessions
            .values_mut()
            .filter(|s| s.slot == slot)
            .flat_map(|s| s.objects.iter_mut())
            .find(|o| o.handle == object)
            .ok_or(CKR_ACTION_PROHIBITED)?;
        for (kind, value) in template.iter() {
            target.set(*kind, value.clone());
        }
        Ok(())
    }

    fn new_object_handle(&mut self) -> CK_OBJECT_HANDLE {
        self.next_object += 1;
        self.next_object
    }

    pub fn create_object(&mut self, handle: CK_SESSION_HANDLE, template: Template) -> Result<CK_OBJECT_HANDLE> {
        let slot = self.session_slot(handle)?;
        if self.slots[slot].token.is_none() {
            return fail(CKR_TOKEN_NOT_PRESENT);
        }
        let class = template.ulong(CKA_CLASS)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?;
        if class != CKO_PUBLIC_KEY {
            return fail(CKR_ATTRIBUTE_VALUE_INVALID);
        }
        let new = self.new_object_handle();
        let object = object::public_key(new, &template)?;
        if object.is_private() && !self.logged_in(slot) {
            return fail(CKR_USER_NOT_LOGGED_IN);
        }
        self.session(handle)?.objects.push(object);
        Ok(new)
    }

    pub fn destroy_object(&mut self, handle: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE) -> Result<()> {
        let slot = self.session_slot(handle)?;
        let target = self.visible(slot, object)?;
        if !target.flag(CKA_DESTROYABLE) {
            return fail(CKR_ACTION_PROHIBITED);
        }
        for session in self.sessions.values_mut().filter(|s| s.slot == slot) {
            session.objects.retain(|o| o.handle != object);
        }
        Ok(())
    }

    // ----- signatures -------------------------------------------------------

    pub fn sign_init(&mut self, handle: CK_SESSION_HANDLE, mechanism: Mechanism, key: CK_OBJECT_HANDLE) -> Result<()> {
        let slot = self.session_slot(handle)?;
        if self.sessions[&handle].sign.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let object = self.key(slot, key)?;
        let Kind::Private { card, public } = &object.kind else {
            return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
        };
        check_key(object, public, &mechanism, CKF_SIGN, CKA_SIGN)?;
        check_parameters(&mechanism, public, true)?;
        let op = SignOp {
            card: *card,
            public: public.clone(),
            input: Input::for_mechanism(&mechanism),
            mechanism,
            updated: false,
            always_authenticate: object.flag(CKA_ALWAYS_AUTHENTICATE),
            context_pin: None,
        };
        self.session(handle)?.sign = Some(op);
        Ok(())
    }

    pub fn sign(&mut self, handle: CK_SESSION_HANDLE, data: &[u8], capacity: Option<usize>) -> Result<Out> {
        let op = self
            .session(handle)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if op.updated {
            self.session(handle)?.sign = None;
            return fail(CKR_OPERATION_ACTIVE);
        }
        if let Some(out) = room(capacity, signature_len(&op.mechanism, &op.public))? {
            return Ok(out);
        }
        let mut op = self.session(handle)?.sign.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        op.input.update(data)?;
        self.finish_signature(handle, op)
    }

    pub fn sign_update(&mut self, handle: CK_SESSION_HANDLE, part: &[u8]) -> Result<()> {
        let session = self.session(handle)?;
        let op = session.sign.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if !op.mechanism.multi_part() {
            session.sign = None;
            return fail(CKR_FUNCTION_NOT_SUPPORTED);
        }
        op.updated = true;
        if let Err(e) = op.input.update(part) {
            session.sign = None;
            return Err(e);
        }
        Ok(())
    }

    pub fn sign_final(&mut self, handle: CK_SESSION_HANDLE, capacity: Option<usize>) -> Result<Out> {
        let op = self
            .session(handle)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if let Some(out) = room(capacity, signature_len(&op.mechanism, &op.public))? {
            return Ok(out);
        }
        let op = self.session(handle)?.sign.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if !op.mechanism.multi_part() {
            return fail(CKR_FUNCTION_NOT_SUPPORTED);
        }
        self.finish_signature(handle, op)
    }

    /// Pad or fit the input, have the card sign, and bring the signature to
    /// the form PKCS #11 returns.
    fn finish_signature(&mut self, handle: CK_SESSION_HANDLE, op: SignOp) -> Result<Out> {
        let slot = self.session_slot(handle)?;
        if op.always_authenticate && op.context_pin.is_none() {
            return fail(CKR_USER_NOT_LOGGED_IN);
        }
        let SignOp {
            card,
            public,
            mechanism,
            input,
            context_pin,
            ..
        } = op;
        let input = input.finish();
        let pin = context_pin.as_deref().map(String::as_str);
        let signature = match (&mechanism, &public) {
            (Mechanism::MlDsa(_), _) => {
                if input.is_empty() || input.len() > MAX_SIGN_MESSAGE {
                    return fail(CKR_DATA_LEN_RANGE);
                }
                let signature = self.card_call(slot, |t| t.private_op(card, pin, |c| c.sign(card.slot, &input)))?;
                if signature.len() != ML_DSA_87_SIGNATURE_LEN {
                    return fail(CKR_DEVICE_ERROR);
                }
                signature
            }
            (Mechanism::Ecdsa | Mechanism::HashEcdsa(_), KeyMaterial::Ec { curve, .. }) => {
                if input.is_empty() {
                    return fail(CKR_DATA_LEN_RANGE);
                }
                let digest = crypto::ecdsa_input(&input, *curve);
                let der = self.card_call(slot, |t| {
                    t.private_op(card, pin, |c| c.sign_prehash(card.slot, card.alg, &digest))
                })?;
                crypto::ecdsa_der_to_raw(&der, *curve).ok_or(CKR_DEVICE_ERROR)?
            }
            (_, KeyMaterial::Rsa { modulus, .. }) => {
                let k = modulus.len();
                let block = match &mechanism {
                    Mechanism::RsaPkcs => crypto::pkcs1_sign_block(&input, k)?,
                    Mechanism::RsaX509 => {
                        if input.len() > k {
                            return fail(CKR_DATA_LEN_RANGE);
                        }
                        crypto::below_modulus(&input, modulus).ok_or(CKR_DATA_INVALID)?
                    }
                    Mechanism::HashRsaPkcs(hash) => crypto::pkcs1_sign_block(&hash.digest_info(&input), k)?,
                    Mechanism::RsaPkcsPss(p) | Mechanism::HashRsaPkcsPss(_, p) => {
                        crypto::pss_encode(&input, p, public.modulus_bits())?
                    }
                    _ => return fail(CKR_MECHANISM_INVALID),
                };
                let signature = self.card_call(slot, |t| {
                    t.private_op(card, pin, |c| c.rsa_private(card.slot, card.alg, &block))
                })?;
                if signature.len() != k {
                    return fail(CKR_DEVICE_ERROR);
                }
                signature
            }
            _ => return fail(CKR_MECHANISM_INVALID),
        };
        Ok(Out::Data(Zeroizing::new(signature)))
    }

    // ----- verification, in software ----------------------------------------

    fn public_key_for(
        &self,
        slot: usize,
        key: CK_OBJECT_HANDLE,
        mechanism: &Mechanism,
        purpose: CK_FLAGS,
        attribute: CK_ATTRIBUTE_TYPE,
    ) -> Result<KeyMaterial> {
        let object = self.key(slot, key)?;
        let Kind::Public(public) = &object.kind else {
            return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
        };
        check_key(object, public, mechanism, purpose, attribute)?;
        check_parameters(mechanism, public, false)?;
        Ok(public.clone())
    }

    fn new_verify(&self, handle: CK_SESSION_HANDLE, mechanism: Mechanism, key: CK_OBJECT_HANDLE) -> Result<VerifyOp> {
        let slot = self.session_slot(handle)?;
        let public = self.public_key_for(slot, key, &mechanism, CKF_VERIFY, CKA_VERIFY)?;
        Ok(VerifyOp {
            public,
            input: Input::for_mechanism(&mechanism),
            mechanism,
            updated: false,
            signature: None,
        })
    }

    pub fn verify_init(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
    ) -> Result<()> {
        if self.session(handle)?.verify.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let op = self.new_verify(handle, mechanism, key)?;
        self.session(handle)?.verify = Some(op);
        Ok(())
    }

    pub fn verify(&mut self, handle: CK_SESSION_HANDLE, data: &[u8], signature: &[u8]) -> Result<()> {
        let session = self.session(handle)?;
        let mut op = session.verify.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if op.updated {
            return fail(CKR_OPERATION_ACTIVE);
        }
        op.input.update(data)?;
        check_signature(op, signature)
    }

    pub fn verify_update(&mut self, handle: CK_SESSION_HANDLE, part: &[u8]) -> Result<()> {
        let session = self.session(handle)?;
        let op = session.verify.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        update_verify(op, part).inspect_err(|_| session.verify = None)
    }

    pub fn verify_final(&mut self, handle: CK_SESSION_HANDLE, signature: &[u8]) -> Result<()> {
        let op = self
            .session(handle)?
            .verify
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if !op.mechanism.multi_part() {
            return fail(CKR_FUNCTION_NOT_SUPPORTED);
        }
        check_signature(op, signature)
    }

    pub fn verify_signature_init(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
        signature: Vec<u8>,
    ) -> Result<()> {
        if self.session(handle)?.verify_signature.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let mut op = self.new_verify(handle, mechanism, key)?;
        op.signature = Some(signature);
        self.session(handle)?.verify_signature = Some(op);
        Ok(())
    }

    pub fn verify_signature(&mut self, handle: CK_SESSION_HANDLE, data: &[u8]) -> Result<()> {
        let mut op = self
            .session(handle)?
            .verify_signature
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if op.updated {
            return fail(CKR_OPERATION_ACTIVE);
        }
        op.input.update(data)?;
        let signature = op.signature.take().unwrap_or_default();
        check_signature(op, &signature)
    }

    pub fn verify_signature_update(&mut self, handle: CK_SESSION_HANDLE, part: &[u8]) -> Result<()> {
        let session = self.session(handle)?;
        let op = session.verify_signature.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        update_verify(op, part).inspect_err(|_| session.verify_signature = None)
    }

    pub fn verify_signature_final(&mut self, handle: CK_SESSION_HANDLE) -> Result<()> {
        let mut op = self
            .session(handle)?
            .verify_signature
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if !op.mechanism.multi_part() {
            return fail(CKR_FUNCTION_NOT_SUPPORTED);
        }
        let signature = op.signature.take().unwrap_or_default();
        check_signature(op, &signature)
    }

    // ----- encryption (software) and decryption (card) ----------------------

    pub fn encrypt_init(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
    ) -> Result<()> {
        let slot = self.session_slot(handle)?;
        if self.sessions[&handle].encrypt.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let public = self.public_key_for(slot, key, &mechanism, CKF_ENCRYPT, CKA_ENCRYPT)?;
        self.session(handle)?.encrypt = Some(EncryptOp { public, mechanism });
        Ok(())
    }

    pub fn encrypt(&mut self, handle: CK_SESSION_HANDLE, data: &[u8], capacity: Option<usize>) -> Result<Out> {
        let op = self
            .session(handle)?
            .encrypt
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let k = op.public.modulus_len();
        if let Some(out) = room(capacity, k)? {
            return Ok(out);
        }
        let op = self
            .session(handle)?
            .encrypt
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let block = match &op.mechanism {
            Mechanism::RsaPkcs => crypto::pkcs1_encrypt_block(data, k)?,
            Mechanism::RsaPkcsOaep(p) => crypto::oaep_encode(data, p, k)?,
            Mechanism::RsaX509 => {
                if data.len() > k {
                    return fail(CKR_DATA_LEN_RANGE);
                }
                data.to_vec()
            }
            _ => return fail(CKR_MECHANISM_INVALID),
        };
        Ok(Out::Data(Zeroizing::new(crypto::rsa_public(&op.public, &block)?)))
    }

    pub fn decrypt_init(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
    ) -> Result<()> {
        let slot = self.session_slot(handle)?;
        if self.sessions[&handle].decrypt.is_some() {
            return fail(CKR_OPERATION_ACTIVE);
        }
        let object = self.key(slot, key)?;
        let Kind::Private { card, public } = &object.kind else {
            return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
        };
        check_key(object, public, &mechanism, CKF_DECRYPT, CKA_DECRYPT)?;
        check_parameters(&mechanism, public, true)?;
        let op = DecryptOp {
            card: *card,
            public: public.clone(),
            mechanism,
            always_authenticate: object.flag(CKA_ALWAYS_AUTHENTICATE),
            context_pin: None,
            result: None,
        };
        self.session(handle)?.decrypt = Some(op);
        Ok(())
    }

    pub fn decrypt(&mut self, handle: CK_SESSION_HANDLE, data: &[u8], capacity: Option<usize>) -> Result<Out> {
        let slot = self.session_slot(handle)?;
        let op = self
            .session(handle)?
            .decrypt
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if op.result.is_none() {
            let k = op.public.modulus_len();
            // Without a buffer, the most the plaintext can be.
            if capacity.is_none() {
                return Ok(Out::Len(k));
            }
            let mut op = self
                .session(handle)?
                .decrypt
                .take()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            if op.always_authenticate && op.context_pin.is_none() {
                return fail(CKR_USER_NOT_LOGGED_IN);
            }
            if data.len() != k {
                return fail(CKR_ENCRYPTED_DATA_LEN_RANGE);
            }
            let KeyMaterial::Rsa { modulus, .. } = &op.public else {
                return fail(CKR_KEY_TYPE_INCONSISTENT);
            };
            if data >= modulus.as_slice() {
                return fail(CKR_ENCRYPTED_DATA_INVALID);
            }
            let card = op.card;
            let pin = op.context_pin.clone();
            let block = Zeroizing::new(self.card_call(slot, |t| {
                t.private_op(card, pin.as_deref().map(String::as_str), |c| {
                    c.rsa_private(card.slot, card.alg, data)
                })
            })?);
            if block.len() != k {
                return fail(CKR_DEVICE_ERROR);
            }
            let plaintext = match &op.mechanism {
                Mechanism::RsaX509 => block.to_vec(),
                Mechanism::RsaPkcs => crypto::pkcs1_decrypt_unpad(&block)?,
                Mechanism::RsaPkcsOaep(p) => crypto::oaep_decode(&block, p)?,
                _ => return fail(CKR_MECHANISM_INVALID),
            };
            op.result = Some(Zeroizing::new(plaintext));
            self.session(handle)?.decrypt = Some(op);
        }
        let session = self.session(handle)?;
        let needed = session
            .decrypt
            .as_ref()
            .and_then(|op| op.result.as_ref())
            .map_or(0, |r| r.len());
        if let Some(out) = room(capacity, needed)? {
            return Ok(out);
        }
        let result = session.decrypt.take().and_then(|op| op.result).unwrap_or_default();
        Ok(Out::Data(result))
    }

    // ----- key agreement and KEMs -------------------------------------------

    pub fn derive_key(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        base: CK_OBJECT_HANDLE,
        template: Template,
    ) -> Result<CK_OBJECT_HANDLE> {
        let slot = self.session_slot(handle)?;
        let object = self.key(slot, base)?;
        let Kind::Private { card, public } = &object.kind else {
            return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
        };
        check_key(object, public, &mechanism, CKF_DERIVE, CKA_DERIVE)?;
        let (Mechanism::EcdhDerive(params), KeyMaterial::Ec { curve, .. }) = (&mechanism, public) else {
            return fail(CKR_MECHANISM_INVALID);
        };
        let (card, curve) = (*card, *curve);
        let peer = peer_point(curve, &params.public).ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        let max = (params.kdf == Kdf::Null).then_some(curve.size());
        let (key_type, len) = object::secret_shape(&template, curve.size(), max)?;
        let z = Zeroizing::new(self.card_call(slot, |t| {
            t.private_op(card, None, |c| c.ecdh(card.slot, card.alg, &peer))
        })?);
        if z.len() != curve.size() {
            return fail(CKR_DEVICE_ERROR);
        }
        let value = match params.kdf {
            // Truncation drops the leading bytes (PKCS #11 3.2, ECDH key derivation).
            Kdf::Null => Zeroizing::new(z[z.len() - len..].to_vec()),
            kdf => crypto::kdf(kdf, &z, &params.shared, len),
        };
        let new = self.new_object_handle();
        let key = object::secret_key(new, &template, key_type, value, Origin::Derived)?;
        self.session(handle)?.objects.push(key);
        Ok(new)
    }

    pub fn encapsulate(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
        template: Template,
        capacity: Option<usize>,
    ) -> Result<(Out, Option<CK_OBJECT_HANDLE>)> {
        let slot = self.session_slot(handle)?;
        let public = self.public_key_for(slot, key, &mechanism, CKF_ENCAPSULATE, CKA_ENCAPSULATE)?;
        let KeyMaterial::MlKem1024(encapsulation_key) = &public else {
            return fail(CKR_KEY_TYPE_INCONSISTENT);
        };
        if let Some(out) = room(capacity, ML_KEM_1024_CIPHERTEXT_LEN)? {
            return Ok((out, None));
        }
        let (key_type, len) = object::secret_shape(&template, ML_KEM_SHARED_LEN, Some(ML_KEM_SHARED_LEN))?;
        if len != ML_KEM_SHARED_LEN {
            return fail(CKR_TEMPLATE_INCONSISTENT);
        }
        let (ciphertext, shared) =
            // `None` when the key fails the FIPS 203 input check.
            pqpiv_soft::mlkem1024_encapsulate(encapsulation_key).ok_or(CKR_FUNCTION_FAILED)?;
        let shared = Zeroizing::new(shared);
        let new = self.new_object_handle();
        let secret = object::secret_key(new, &template, key_type, Zeroizing::new(shared.to_vec()), Origin::Kem)?;
        self.session(handle)?.objects.push(secret);
        Ok((Out::Data(Zeroizing::new(ciphertext)), Some(new)))
    }

    pub fn decapsulate(
        &mut self,
        handle: CK_SESSION_HANDLE,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
        template: Template,
        ciphertext: &[u8],
    ) -> Result<CK_OBJECT_HANDLE> {
        let slot = self.session_slot(handle)?;
        let object = self.key(slot, key)?;
        let Kind::Private { card, public } = &object.kind else {
            return fail(CKR_KEY_FUNCTION_NOT_PERMITTED);
        };
        check_key(object, public, &mechanism, CKF_DECAPSULATE, CKA_DECAPSULATE)?;
        let card = *card;
        let (key_type, len) = object::secret_shape(&template, ML_KEM_SHARED_LEN, Some(ML_KEM_SHARED_LEN))?;
        if len != ML_KEM_SHARED_LEN {
            return fail(CKR_TEMPLATE_INCONSISTENT);
        }
        if ciphertext.len() != ML_KEM_1024_CIPHERTEXT_LEN {
            return fail(CKR_WRAPPED_KEY_LEN_RANGE);
        }
        let shared = Zeroizing::new(self.card_call(slot, |t| {
            t.private_op(card, None, |c| c.decapsulate(card.slot, ciphertext))
        })?);
        if shared.len() != ML_KEM_SHARED_LEN {
            return fail(CKR_DEVICE_ERROR);
        }
        let new = self.new_object_handle();
        let secret = object::secret_key(new, &template, key_type, shared, Origin::Kem)?;
        self.session(handle)?.objects.push(secret);
        Ok(new)
    }

    pub fn session_cancel(&mut self, handle: CK_SESSION_HANDLE, flags: CK_FLAGS) -> Result<()> {
        let session = self.session(handle)?;
        if flags & CKF_SIGN != 0 {
            session.sign = None;
        }
        if flags & CKF_VERIFY != 0 {
            session.verify = None;
            session.verify_signature = None;
        }
        if flags & CKF_DECRYPT != 0 {
            session.decrypt = None;
        }
        if flags & CKF_ENCRYPT != 0 {
            session.encrypt = None;
        }
        if flags & CKF_FIND_OBJECTS != 0 {
            session.find = None;
        }
        Ok(())
    }

    pub fn check_session(&mut self, handle: CK_SESSION_HANDLE) -> Result<()> {
        self.session(handle).map(|_| ())
    }
}

fn update_verify(op: &mut VerifyOp, part: &[u8]) -> Result<()> {
    if !op.mechanism.multi_part() {
        return fail(CKR_FUNCTION_NOT_SUPPORTED);
    }
    op.updated = true;
    op.input.update(part)
}

/// Verify a signature in software against the operation's public key.
fn check_signature(op: VerifyOp, signature: &[u8]) -> Result<()> {
    let VerifyOp {
        public,
        mechanism,
        input,
        ..
    } = op;
    let input = input.finish();
    let good = match (&mechanism, &public) {
        (Mechanism::MlDsa(ctx), KeyMaterial::MlDsa87(key)) => {
            if signature.len() != ML_DSA_87_SIGNATURE_LEN {
                return fail(CKR_SIGNATURE_LEN_RANGE);
            }
            crypto::mldsa87_verify(key, &input, &ctx.context, signature)
        }
        (Mechanism::Ecdsa | Mechanism::HashEcdsa(_), KeyMaterial::Ec { curve, point }) => {
            if signature.len() > 2 * curve.size() {
                return fail(CKR_SIGNATURE_LEN_RANGE);
            }
            crypto::ecdsa_verify(*curve, point, &crypto::ecdsa_input(&input, *curve), signature)
        }
        (_, KeyMaterial::Rsa { .. }) => {
            let k = public.modulus_len();
            if signature.len() != k {
                return fail(CKR_SIGNATURE_LEN_RANGE);
            }
            let block = match crypto::rsa_public(&public, signature) {
                Ok(block) => block,
                Err(_) => return fail(CKR_SIGNATURE_INVALID),
            };
            match &mechanism {
                Mechanism::RsaPkcs => crypto::pkcs1_sign_block(&input, k).is_ok_and(|b| b == block),
                Mechanism::HashRsaPkcs(hash) => {
                    crypto::pkcs1_sign_block(&hash.digest_info(&input), k).is_ok_and(|b| b == block)
                }
                Mechanism::RsaX509 => crypto::left_pad(&input, k).is_some_and(|b| b == block),
                Mechanism::RsaPkcsPss(p) | Mechanism::HashRsaPkcsPss(_, p) => {
                    crypto::pss_verify(&input, &block, p, public.modulus_bits())
                }
                _ => return fail(CKR_MECHANISM_INVALID),
            }
        }
        _ => return fail(CKR_MECHANISM_INVALID),
    };
    if good {
        Ok(())
    } else {
        fail(CKR_SIGNATURE_INVALID)
    }
}
