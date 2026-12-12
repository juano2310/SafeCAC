//! The provider's logic: what each NCrypt key storage function does, in
//! plain Rust. The Windows layer only converts arguments and handles.
//!
//! One `Ksp` serves a process. It keeps the PIN cache and, for PC/SC, one
//! open connection per reader. Provider, key and secret handles carry the
//! per-handle state CNG defines (parent window, use context, a PIN the
//! caller set, the silent flag).

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use pqpiv_core::consts::MAX_SIGN_MESSAGE;
use pqpiv_core::tlv;
use pqpiv_host::CardError;
use zeroize::Zeroizing;

use crate::blob::{self, utf16z};
use crate::card::{self, CardId, Client, Held, Readers};
use crate::ec::{der_to_raw, fit_digest};
use crate::hash::HashAlg;
use crate::kdf::{self, string_param};
use crate::key::{
    modulus_bits, KeyInfo, KeyName, PublicKey, ALLOW_DECRYPT, ALLOW_KEY_AGREEMENT, ALLOW_SIGNING,
    ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_SHARED_SECRET_LEN,
};
use crate::log;
use crate::pin::{Pin, PinAnswer, PinPolicy, PinPrompt, PinRequest};
use crate::rsa_pad;
use crate::status::Status;
use crate::verify;

pub const PROVIDER_NAME: &str = "SafeCAC PIV Key Storage Provider";
/// NCRYPT_VERSION_PROPERTY: major version in the high word.
pub const PROVIDER_VERSION: u32 = 0x0001_0000;

/// dwFlags bits (ncrypt.h).
pub mod flags {
    pub const NCRYPT_NO_PADDING_FLAG: u32 = 0x1;
    pub const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;
    pub const NCRYPT_PAD_OAEP_FLAG: u32 = 0x4;
    pub const NCRYPT_PAD_PSS_FLAG: u32 = 0x8;
    /// Same bit as NCRYPT_MACHINE_KEY_FLAG; the function decides which.
    pub const NCRYPT_PAD_PQDSA_FLAG: u32 = 0x20;
    pub const NCRYPT_MACHINE_KEY_FLAG: u32 = 0x20;
    pub const NCRYPT_SILENT_FLAG: u32 = 0x40;
    pub const NCRYPT_PERSIST_ONLY_FLAG: u32 = 0x4000_0000;
    pub const NCRYPT_PERSIST_FLAG: u32 = 0x8000_0000;
}

/// Property names (ncrypt.h, bcrypt.h).
pub mod property {
    pub const NAME: &str = "Name";
    pub const UNIQUE_NAME: &str = "Unique Name";
    pub const ALGORITHM_GROUP: &str = "Algorithm Group";
    pub const ALGORITHM: &str = "Algorithm Name";
    pub const LENGTH: &str = "Length";
    pub const LENGTHS: &str = "Lengths";
    pub const PUBLIC_KEY_LENGTH: &str = "PublicKeyLength";
    pub const BLOCK_LENGTH: &str = "Block Length";
    pub const SIGNATURE_LENGTH: &str = "SignatureLength";
    pub const KEY_USAGE: &str = "Key Usage";
    pub const KEY_TYPE: &str = "Key Type";
    pub const EXPORT_POLICY: &str = "Export Policy";
    pub const IMPL_TYPE: &str = "Impl Type";
    pub const CERTIFICATE: &str = "SmartCardKeyCertificate";
    pub const READER: &str = "SmartCardReader";
    pub const SMARTCARD_GUID: &str = "SmartCardGuid";
    pub const PIN: &str = "SmartCardPin";
    pub const WINDOW_HANDLE: &str = "HWND Handle";
    pub const USE_CONTEXT: &str = "Use Context";
    pub const UI_POLICY: &str = "UI Policy";
    pub const ECC_CURVE_NAME: &str = "ECCCurveName";
    pub const PARAMETER_SET_NAME: &str = "ParameterSetName";
    pub const KEM_SHARED_SECRET_LENGTH: &str = "KEM Shared Secret Length";
    pub const KEM_CIPHERTEXT_LENGTH: &str = "KEM Ciphertext Length";
    pub const BCRYPT_KEM_SHARED_SECRET_LENGTH: &str = "KEMSharedSecretLength";
    pub const BCRYPT_KEM_CIPHERTEXT_LENGTH: &str = "KEMCiphertextLength";
    pub const VERSION: &str = "Version";
    pub const MAX_NAME_LENGTH: &str = "Max Name Length";
}

/// NCRYPT_IMPL_HARDWARE_FLAG | NCRYPT_IMPL_REMOVABLE_FLAG.
const IMPL_HARDWARE_REMOVABLE: u32 = 0x1 | 0x8;

/// Algorithm classes and operations for NCryptEnumAlgorithms.
pub const ASYMMETRIC_ENCRYPTION_INTERFACE: u32 = 3;
pub const SECRET_AGREEMENT_INTERFACE: u32 = 4;
pub const SIGNATURE_INTERFACE: u32 = 5;
pub const ASYMMETRIC_ENCRYPTION_OPERATION: u32 = 0x4;
pub const SECRET_AGREEMENT_OPERATION: u32 = 0x8;
pub const SIGNATURE_OPERATION: u32 = 0x10;

pub struct AlgorithmEntry {
    pub name: &'static str,
    pub class: u32,
    pub operations: u32,
}

pub static ALGORITHMS: [AlgorithmEntry; 6] = [
    AlgorithmEntry {
        name: "RSA",
        class: ASYMMETRIC_ENCRYPTION_INTERFACE,
        operations: ASYMMETRIC_ENCRYPTION_OPERATION | SIGNATURE_OPERATION,
    },
    AlgorithmEntry {
        name: "ECDSA_P256",
        class: SIGNATURE_INTERFACE,
        operations: SIGNATURE_OPERATION,
    },
    AlgorithmEntry {
        name: "ECDSA_P384",
        class: SIGNATURE_INTERFACE,
        operations: SIGNATURE_OPERATION,
    },
    AlgorithmEntry {
        name: "ECDH_P256",
        class: SECRET_AGREEMENT_INTERFACE,
        operations: SECRET_AGREEMENT_OPERATION,
    },
    AlgorithmEntry {
        name: "ECDH_P384",
        class: SECRET_AGREEMENT_INTERFACE,
        operations: SECRET_AGREEMENT_OPERATION,
    },
    AlgorithmEntry {
        name: "ML-DSA",
        class: SIGNATURE_INTERFACE,
        operations: SIGNATURE_OPERATION,
    },
];

/// The algorithms whose operations match `operations` (0 means all).
pub fn algorithms(operations: u32) -> Vec<&'static AlgorithmEntry> {
    ALGORITHMS
        .iter()
        .filter(|a| operations == 0 || a.operations & operations != 0)
        .collect()
}

pub fn is_algorithm_supported(name: &str) -> bool {
    ALGORITHMS.iter().any(|a| a.name.eq_ignore_ascii_case(name))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn dword(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

/// Settings CNG lets a caller put on a provider or key handle.
#[derive(Default)]
pub struct HandleProps {
    /// NCRYPT_WINDOW_HANDLE_PROPERTY.
    pub window: usize,
    /// NCRYPT_USE_CONTEXT_PROPERTY.
    pub use_context: Option<String>,
    /// NCRYPT_PIN_PROPERTY.
    pub pin: Option<Pin>,
}

fn set_common(props: &Mutex<HandleProps>, name: &str, value: &[u8]) -> Result<bool, Status> {
    match name {
        property::WINDOW_HANDLE => {
            let bytes: [u8; size_of::<usize>()] = value.try_into().map_err(|_| Status::NTE_INVALID_PARAMETER)?;
            lock(props).window = usize::from_ne_bytes(bytes);
            Ok(true)
        }
        property::USE_CONTEXT => {
            let text = string_param(value)?;
            lock(props).use_context = Some(text).filter(|t| !t.is_empty());
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn get_common(props: &Mutex<HandleProps>, name: &str) -> Option<Result<Vec<u8>, Status>> {
    match name {
        property::WINDOW_HANDLE => Some(Ok(lock(props).window.to_ne_bytes().to_vec())),
        property::USE_CONTEXT => Some(
            lock(props)
                .use_context
                .as_deref()
                .map(utf16z)
                .ok_or(Status::NTE_NOT_FOUND),
        ),
        _ => None,
    }
}

/// What NCryptOpenStorageProvider returns.
#[derive(Default)]
pub struct ProviderHandle {
    pub props: Mutex<HandleProps>,
    /// NCRYPT_READER_PROPERTY: look in this reader only.
    pub reader: Mutex<Option<String>>,
}

/// A key on a card, as NCryptOpenKey returns it.
pub struct CardKeyHandle {
    pub info: KeyInfo,
    pub card: CardId,
    /// The card's UUID from its CHUID, for NCRYPT_SMARTCARD_GUID_PROPERTY.
    pub guid: Option<Vec<u8>>,
    reader: Mutex<String>,
    /// Opened with NCRYPT_SILENT_FLAG: never show the PIN prompt.
    pub silent: bool,
    pub props: Mutex<HandleProps>,
}

impl CardKeyHandle {
    pub fn reader(&self) -> String {
        lock(&self.reader).clone()
    }
}

/// A key handle: a key on a card, or a peer's public key imported for ECDH.
pub enum KeyHandle {
    Card(Box<CardKeyHandle>),
    Peer(PublicKey),
}

impl KeyHandle {
    pub fn public(&self) -> &PublicKey {
        match self {
            KeyHandle::Card(key) => &key.info.public,
            KeyHandle::Peer(public) => public,
        }
    }

    pub fn card(&self) -> Result<&CardKeyHandle, Status> {
        match self {
            KeyHandle::Card(key) => Ok(key),
            KeyHandle::Peer(_) => Err(Status::NTE_NOT_SUPPORTED),
        }
    }
}

/// The result of NCryptSecretAgreement: the shared secret Z.
pub struct SecretHandle {
    secret: Zeroizing<Vec<u8>>,
}

/// Signature padding, from dwFlags and pPaddingInfo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignPadding {
    None,
    /// BCRYPT_PKCS1_PADDING_INFO. No algorithm: the hash goes in bare.
    Pkcs1 {
        hash: Option<String>,
    },
    /// BCRYPT_PSS_PADDING_INFO.
    Pss {
        hash: Option<String>,
        salt: usize,
    },
    /// BCRYPT_PQDSA_PADDING_INFO.
    Pqdsa {
        context: Vec<u8>,
        prehash: Option<String>,
    },
}

/// Decryption padding, from dwFlags and pPaddingInfo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptPadding {
    None,
    Pkcs1,
    /// BCRYPT_OAEP_PADDING_INFO.
    Oaep {
        hash: Option<String>,
        label: Vec<u8>,
    },
}

/// What a signing operation sends the card.
enum CardInput {
    Rsa(Vec<u8>),
    Ecdsa(Vec<u8>),
    MlDsa(Vec<u8>),
}

/// Why a card operation failed, keeping the card's answer.
enum Failure {
    Card(CardError),
    Status(Status),
}

impl From<CardError> for Failure {
    fn from(e: CardError) -> Self {
        Failure::Card(e)
    }
}

impl From<Status> for Failure {
    fn from(s: Status) -> Self {
        Failure::Status(s)
    }
}

impl Failure {
    fn status(self) -> Status {
        match self {
            Failure::Card(e) => e.into(),
            Failure::Status(s) => s,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinSource {
    Handle,
    Provider,
    Cache,
    Prompt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    First,
    Wrong(u8),
    BadFormat,
}

struct Connection {
    client: Client,
    /// Certificates confirmed on this card since the connection opened.
    checked: HashSet<[u8; 32]>,
}

/// The provider for one process.
pub struct Ksp {
    readers: Box<dyn Readers>,
    prompt: Box<dyn PinPrompt>,
    pins: Mutex<HashMap<CardId, Pin>>,
    pool: Mutex<HashMap<String, Connection>>,
}

impl Ksp {
    pub fn new(readers: Box<dyn Readers>, prompt: Box<dyn PinPrompt>) -> Self {
        Self {
            readers,
            prompt,
            pins: Mutex::new(HashMap::new()),
            pool: Mutex::new(HashMap::new()),
        }
    }

    /// Close the connections kept open (the last provider handle is gone).
    pub fn release(&self) {
        lock(&self.pool).clear();
    }

    fn reader_names(&self, only: Option<&str>) -> Result<Vec<String>, Status> {
        let names = self.readers.list().map_err(|e| {
            log::write(format_args!("listing readers failed: {e}"));
            Status::SCARD_E_NO_READERS_AVAILABLE
        })?;
        Ok(names.into_iter().filter(|r| only.is_none_or(|o| o == r)).collect())
    }

    /// Every usable key on every card (NCryptEnumKeys).
    pub fn enum_keys(&self, reader: Option<&str>) -> Result<Vec<(String, KeyInfo)>, Status> {
        let mut found = Vec::new();
        for name in self.reader_names(reader)? {
            let Ok(mut client) = card::open(&*self.readers, &name) else {
                continue;
            };
            // A closure, not the function: `exclusive` needs one that takes
            // a client of any lifetime.
            #[allow(clippy::redundant_closure)]
            let keys = client.exclusive(|held| card::scan(held));
            match keys {
                Ok(keys) => found.extend(keys.into_iter().map(|info| (name.clone(), info))),
                Err(e) => log::write(format_args!("reading the card in {name} failed: {e}")),
            }
        }
        Ok(found)
    }

    /// Find a key by name on the cards present (NCryptOpenKey).
    pub fn open_key(&self, provider: Option<&ProviderHandle>, name: &str, flags: u32) -> Result<KeyHandle, Status> {
        let wanted = KeyName::parse(name).ok_or(Status::NTE_BAD_KEYSET)?;
        let only = wanted
            .reader
            .clone()
            .or_else(|| provider.and_then(|p| lock(&p.reader).clone()));
        let mut saw_card = false;
        for reader in self.reader_names(only.as_deref())? {
            let Ok(mut client) = card::open(&*self.readers, &reader) else {
                continue;
            };
            saw_card = true;
            let found = client.exclusive(|held| {
                let info = card::read_key(held, wanted.slot)?;
                let chuid = match &info {
                    Some(_) => card::read_chuid(held).ok().flatten(),
                    None => None,
                };
                Ok((info, chuid))
            });
            let (info, chuid) = match found {
                Ok((Some(info), chuid)) if wanted.matches(&reader, &info) => (info, chuid),
                _ => continue,
            };
            let card = match &chuid {
                Some(chuid) => CardId::from_chuid(chuid),
                None => CardId::from_certificate(&info.cert_hash),
            };
            let guid = chuid.as_deref().and_then(|c| tlv::find(c, 0x34)).map(<[u8]>::to_vec);
            log::write(format_args!("opened {} in {reader}", info.name()));
            let cert_hash = info.cert_hash;
            if self.readers.keep_open() {
                let checked = HashSet::from([cert_hash]);
                lock(&self.pool).insert(reader.clone(), Connection { client, checked });
            }
            return Ok(KeyHandle::Card(Box::new(CardKeyHandle {
                info,
                card,
                guid,
                reader: Mutex::new(reader),
                silent: flags & flags::NCRYPT_SILENT_FLAG != 0,
                props: Mutex::default(),
            })));
        }
        log::write(format_args!("no card has key {name}"));
        Err(if saw_card {
            Status::NTE_BAD_KEYSET
        } else {
            Status::SCARD_E_NO_SMARTCARD
        })
    }

    /// A connection to `reader`: the pooled one, else a new one with the
    /// PIV application selected. [`Ksp::on_card`] selects it again inside
    /// its transaction, so a pooled connection that has gone stale fails
    /// there and is replaced.
    fn session(&self, pool: &mut HashMap<String, Connection>, reader: &str) -> Result<Connection, CardError> {
        if let Some(conn) = pool.remove(reader) {
            return Ok(conn);
        }
        let client = card::open(&*self.readers, reader)?;
        Ok(Connection {
            client,
            checked: HashSet::new(),
        })
    }

    fn keep(&self, pool: &mut HashMap<String, Connection>, reader: String, conn: Connection) {
        if self.readers.keep_open() {
            pool.insert(reader, conn);
        }
    }

    /// Look for the key's card in the other readers, after it went missing
    /// from its own (a token plugged into another port gets a new name).
    fn relocate(&self, key: &CardKeyHandle) -> bool {
        let current = key.reader();
        for reader in self.readers.list().unwrap_or_default() {
            if reader == current {
                continue;
            }
            let Ok(mut client) = card::open(&*self.readers, &reader) else {
                continue;
            };
            if let Ok(Some(info)) = client.exclusive(|held| card::read_key(held, key.info.slot)) {
                if info.cert_hash == key.info.cert_hash {
                    log::write(format_args!("{} moved from {current} to {reader}", key.info.name()));
                    *lock(&key.reader) = reader;
                    return true;
                }
            }
        }
        false
    }

    /// Run `op` against the key's card, after checking that the card in
    /// the reader is the one holding this key. The check and `op` run in
    /// one PC/SC transaction, beginning with a SELECT, so no other program
    /// sharing the card can send it commands in between. A connection that
    /// fails is replaced once.
    fn on_card<T>(
        &self,
        key: &CardKeyHandle,
        op: &mut dyn FnMut(&mut Held<'_>) -> Result<T, CardError>,
    ) -> Result<T, Failure> {
        let mut pool = lock(&self.pool);
        let mut first = true;
        loop {
            let again = std::mem::replace(&mut first, false);
            let reader = key.reader();
            let mut conn = match self.session(&mut pool, &reader) {
                Ok(conn) => conn,
                Err(e) => {
                    log::write(format_args!("no card in {reader}: {e}"));
                    if again && self.relocate(key) {
                        continue;
                    }
                    return Err(Status::SCARD_E_NO_SMARTCARD.into());
                }
            };
            let checked = &mut conn.checked;
            let outcome = conn.client.exclusive(|held| {
                held.reselect()?;
                if !checked.contains(&key.info.cert_hash) {
                    match card::read_key(held, key.info.slot)? {
                        Some(info) if info.cert_hash == key.info.cert_hash => {
                            checked.insert(info.cert_hash);
                        }
                        // Another card: never send it this key's PIN.
                        _ => return Ok(None),
                    }
                }
                op(held).map(Some)
            });
            match outcome {
                Ok(Some(value)) => {
                    self.keep(&mut pool, reader, conn);
                    return Ok(value);
                }
                Ok(None) => {
                    log::write(format_args!("the card in {reader} does not hold {}", key.info.name()));
                    self.keep(&mut pool, reader, conn);
                    if again && self.relocate(key) {
                        continue;
                    }
                    return Err(Status::SCARD_E_NO_SMARTCARD.into());
                }
                Err(CardError::Io(e)) if again => {
                    log::write(format_args!("card I/O failed in {reader} ({e}), reconnecting"));
                }
                // A connection that failed is not kept.
                Err(e @ CardError::Io(_)) => return Err(e.into()),
                Err(e) => {
                    self.keep(&mut pool, reader, conn);
                    return Err(e.into());
                }
            }
        }
    }

    fn prompt_window(&self, provider: Option<&ProviderHandle>, key: &CardKeyHandle) -> (usize, Option<String>) {
        let own = lock(&key.props);
        let (mut window, mut context) = (own.window, own.use_context.clone());
        if let Some(provider) = provider {
            let theirs = lock(&provider.props);
            if window == 0 {
                window = theirs.window;
            }
            if context.is_none() {
                context = theirs.use_context.clone();
            }
        }
        (window, context)
    }

    /// The PIN to try: one the caller set, one already verified for this
    /// card (unless the key wants it every time), or the user's answer.
    /// `None` when nothing is known and no prompt may be shown.
    fn choose_pin(
        &self,
        provider: Option<&ProviderHandle>,
        key: &CardKeyHandle,
        policy: PinPolicy,
        silent: bool,
        attempt: Attempt,
    ) -> Result<Option<(Pin, PinSource)>, Status> {
        if attempt == Attempt::First {
            if let Some(pin) = lock(&key.props).pin.clone() {
                return Ok(Some((pin, PinSource::Handle)));
            }
            if let Some(pin) = provider.and_then(|p| lock(&p.props).pin.clone()) {
                return Ok(Some((pin, PinSource::Provider)));
            }
            if policy == PinPolicy::Session {
                if let Some(pin) = lock(&self.pins).get(&key.card).cloned() {
                    return Ok(Some((pin, PinSource::Cache)));
                }
            }
        }
        if silent {
            return Ok(None);
        }
        let (window, use_context) = self.prompt_window(provider, key);
        let request = PinRequest {
            reader: key.reader(),
            key: key.info.description(),
            holder: key.info.holder.clone(),
            always: policy == PinPolicy::Always,
            retry: attempt != Attempt::First,
            tries_left: match attempt {
                Attempt::Wrong(left) => Some(left),
                _ => None,
            },
            window,
            use_context,
        };
        match self.prompt.ask(&request)? {
            PinAnswer::Pin(pin) => Ok(Some((pin, PinSource::Prompt))),
            PinAnswer::Cancelled => Err(Status::SCARD_W_CANCELLED_BY_USER),
        }
    }

    fn forget(&self, provider: Option<&ProviderHandle>, key: &CardKeyHandle, source: PinSource) {
        match source {
            PinSource::Handle => lock(&key.props).pin = None,
            PinSource::Provider => {
                if let Some(provider) = provider {
                    lock(&provider.props).pin = None;
                }
            }
            PinSource::Cache | PinSource::Prompt => {}
        }
        lock(&self.pins).remove(&key.card);
    }

    /// Run a private-key operation: verify the PIN when the slot needs it,
    /// run `op`, then drop the card's PIN status again so nothing else on
    /// a shared connection can use the key without the PIN.
    fn private_op<T>(
        &self,
        provider: Option<&ProviderHandle>,
        key: &CardKeyHandle,
        flags: u32,
        op: &mut dyn FnMut(&mut Held<'_>) -> Result<T, CardError>,
    ) -> Result<T, Status> {
        let policy = PinPolicy::for_slot(key.info.slot);
        if policy == PinPolicy::Never {
            return self.on_card(key, op).map_err(Failure::status);
        }
        let silent = key.silent || flags & flags::NCRYPT_SILENT_FLAG != 0;
        let mut attempt = Attempt::First;
        loop {
            let Some((pin, source)) = self.choose_pin(provider, key, policy, silent, attempt)? else {
                // Silent and no PIN known. Some cards can be set never to
                // ask, so try; if the card wants the PIN, report that UI
                // would have been needed.
                return match self.on_card(key, op) {
                    Err(Failure::Card(CardError::Status(0x6982))) => Err(Status::NTE_SILENT_CONTEXT),
                    other => other.map_err(Failure::status),
                };
            };
            let mut verified = false;
            let result = self.on_card(key, &mut |client| {
                client.verify_pin(pin.as_str())?;
                verified = true;
                let out = op(client);
                let _ = client.reset_pin_status();
                out
            });
            if verified {
                // The card took this PIN, whatever happened next.
                lock(&self.pins).insert(key.card, pin.clone());
            }
            let error = match result {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            let caller_pin = matches!(source, PinSource::Handle | PinSource::Provider);
            match error {
                Failure::Card(CardError::WrongPin(left)) if left > 0 => {
                    self.forget(provider, key, source);
                    log::write(format_args!("wrong PIN for {}, {left} tries left", key.info.name()));
                    if silent || caller_pin {
                        return Err(Status::SCARD_W_WRONG_CHV);
                    }
                    attempt = Attempt::Wrong(left);
                }
                Failure::Card(CardError::WrongPin(_) | CardError::PinBlocked) => {
                    self.forget(provider, key, source);
                    return Err(Status::SCARD_W_CHV_BLOCKED);
                }
                Failure::Card(CardError::BadPinFormat) => {
                    self.forget(provider, key, source);
                    if silent || caller_pin {
                        return Err(Status::SCARD_E_INVALID_CHV);
                    }
                    attempt = Attempt::BadFormat;
                }
                other => return Err(other.status()),
            }
        }
    }

    /// NCRYPT_PIN_PROPERTY on a key: verified at once, so a wrong PIN is
    /// reported where it was given.
    pub fn set_key_pin(&self, key: &CardKeyHandle, pin: Pin) -> Result<(), Status> {
        let result = self.on_card(key, &mut |client| {
            client.verify_pin(pin.as_str())?;
            let _ = client.reset_pin_status();
            Ok(())
        });
        match result {
            Ok(()) => {
                lock(&self.pins).insert(key.card, pin.clone());
                lock(&key.props).pin = Some(pin);
                Ok(())
            }
            Err(error) => {
                lock(&self.pins).remove(&key.card);
                Err(match error {
                    Failure::Card(CardError::WrongPin(0)) => Status::SCARD_W_CHV_BLOCKED,
                    other => other.status(),
                })
            }
        }
    }

    /// The signature size, for a caller that passes no output buffer.
    pub fn signature_len(&self, key: &KeyHandle) -> Result<usize, Status> {
        key.card()?.info.signature_len().ok_or(Status::NTE_BAD_ALGID)
    }

    /// NCryptSignHash.
    pub fn sign(
        &self,
        provider: Option<&ProviderHandle>,
        key: &CardKeyHandle,
        padding: &SignPadding,
        input: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, Status> {
        let info = &key.info;
        if info.usage() & ALLOW_SIGNING == 0 {
            return Err(Status::NTE_BAD_ALGID);
        }
        let request = signing_input(info, padding, input)?;
        let (slot, alg) = (info.slot, info.algorithm);
        let raw = self.private_op(provider, key, flags, &mut |client| match &request {
            CardInput::Rsa(block) => client.rsa_private(slot, alg, block),
            CardInput::Ecdsa(digest) => client.sign_prehash(slot, alg, digest),
            CardInput::MlDsa(message) => client.sign(slot, message),
        })?;
        let signature = match &info.public {
            PublicKey::Ec { curve, .. } => der_to_raw(&raw, *curve)?,
            _ => raw,
        };
        if Some(signature.len()) != info.signature_len() {
            log::write(format_args!(
                "{}: the card returned {} bytes",
                info.name(),
                signature.len()
            ));
            return Err(Status::NTE_FAIL);
        }
        Ok(signature)
    }

    /// NCryptVerifySignature, in software with the certificate's key.
    pub fn verify(&self, key: &KeyHandle, padding: &SignPadding, input: &[u8], signature: &[u8]) -> Result<(), Status> {
        verify::verify(key.public(), padding, input, signature)
    }

    /// The largest plaintext a decryption can give, for sizing.
    pub fn decrypt_len(&self, key: &KeyHandle, padding: &DecryptPadding) -> Result<usize, Status> {
        let info = &key.card()?.info;
        let k = info.rsa_len().ok_or(Status::NTE_BAD_ALGID)?;
        Ok(match padding {
            DecryptPadding::None => k,
            DecryptPadding::Pkcs1 => k.saturating_sub(11),
            DecryptPadding::Oaep { hash, .. } => {
                let hash = required_hash(hash.as_deref())?;
                k.saturating_sub(2 * hash.size() + 2)
            }
        })
    }

    /// NCryptDecrypt: the card's raw RSA operation, then the padding.
    pub fn decrypt(
        &self,
        provider: Option<&ProviderHandle>,
        key: &CardKeyHandle,
        padding: &DecryptPadding,
        input: &[u8],
        flags: u32,
    ) -> Result<Zeroizing<Vec<u8>>, Status> {
        let info = &key.info;
        let PublicKey::Rsa { modulus, .. } = &info.public else {
            return Err(Status::NTE_BAD_ALGID);
        };
        if info.usage() & ALLOW_DECRYPT == 0 {
            return Err(Status::NTE_BAD_ALGID);
        }
        let oaep = match padding {
            DecryptPadding::Oaep { hash, label } => Some((required_hash(hash.as_deref())?, label)),
            _ => None,
        };
        let k = modulus.len();
        if input.is_empty() || input.len() > k {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        let mut block = vec![0u8; k - input.len()];
        block.extend_from_slice(input);
        if block.as_slice() >= modulus.as_slice() {
            return Err(Status::NTE_BAD_DATA);
        }
        let (slot, alg) = (info.slot, info.algorithm);
        let raw = Zeroizing::new(self.private_op(provider, key, flags, &mut |client| {
            client.rsa_private(slot, alg, &block)
        })?);
        if raw.len() != k {
            return Err(Status::NTE_FAIL);
        }
        match (padding, oaep) {
            (DecryptPadding::None, _) => Ok(raw),
            (DecryptPadding::Pkcs1, _) => rsa_pad::pkcs1v15_decrypt_unpad(&raw),
            (DecryptPadding::Oaep { .. }, Some((hash, label))) => rsa_pad::oaep_decrypt_unpad(hash, label, &raw),
            (DecryptPadding::Oaep { .. }, None) => Err(Status::NTE_INTERNAL_ERROR),
        }
    }

    /// NCryptSecretAgreement: ECDH on the card with a peer's public key.
    pub fn secret_agreement(
        &self,
        provider: Option<&ProviderHandle>,
        key: &CardKeyHandle,
        peer: &KeyHandle,
        flags: u32,
    ) -> Result<SecretHandle, Status> {
        let info = &key.info;
        let curve = info.public.curve().ok_or(Status::NTE_BAD_ALGID)?;
        if info.usage() & ALLOW_KEY_AGREEMENT == 0 {
            return Err(Status::NTE_BAD_ALGID);
        }
        let PublicKey::Ec {
            curve: peer_curve,
            point,
        } = peer.public()
        else {
            return Err(Status::NTE_INVALID_PARAMETER);
        };
        if *peer_curve != curve {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        let (slot, alg) = (info.slot, info.algorithm);
        let z = Zeroizing::new(self.private_op(provider, key, flags, &mut |client| client.ecdh(slot, alg, point))?);
        if z.len() != curve.field_len() {
            return Err(Status::NTE_FAIL);
        }
        Ok(SecretHandle { secret: z })
    }

    /// NCryptDeriveKey over a secret from `secret_agreement`.
    pub fn derive_key(
        &self,
        secret: &SecretHandle,
        kdf_name: &str,
        buffers: &[(u32, &[u8])],
        want: Option<usize>,
        flags: u32,
    ) -> Result<Zeroizing<Vec<u8>>, Status> {
        kdf::derive(kdf_name, buffers, &secret.secret, want, flags)
    }

    /// NCryptImportKey: a peer's EC public key, for ECDH.
    pub fn import_key(&self, blob_type: &str, data: &[u8]) -> Result<KeyHandle, Status> {
        Ok(KeyHandle::Peer(blob::import_ec_public(blob_type, data)?))
    }

    /// NCryptExportKey: public keys only.
    pub fn export_key(&self, key: &KeyHandle, blob_type: &str) -> Result<Vec<u8>, Status> {
        let agreement = match key {
            KeyHandle::Card(key) => key.info.usage() & ALLOW_KEY_AGREEMENT != 0,
            KeyHandle::Peer(_) => true,
        };
        blob::export(key.public(), agreement, blob_type)
    }

    /// NCryptGetProperty on a key.
    pub fn key_property(&self, key: &KeyHandle, name: &str) -> Result<Vec<u8>, Status> {
        let key = match key {
            KeyHandle::Card(key) => key,
            KeyHandle::Peer(public) => return peer_property(public, name),
        };
        if let Some(value) = get_common(&key.props, name) {
            return value;
        }
        let info = &key.info;
        let not_for_this_key = Err(Status::NTE_NOT_SUPPORTED);
        Ok(match name {
            property::NAME | property::UNIQUE_NAME => utf16z(&info.name()),
            property::ALGORITHM_GROUP => utf16z(info.cng_group()),
            property::ALGORITHM => utf16z(info.cng_algorithm()),
            property::LENGTH | property::PUBLIC_KEY_LENGTH => dword(info.bits()),
            property::LENGTHS => [info.bits(), info.bits(), 0, info.bits()]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            property::BLOCK_LENGTH => match info.rsa_len() {
                Some(k) => dword(k as u32),
                None => return not_for_this_key,
            },
            property::SIGNATURE_LENGTH => match info.signature_len() {
                Some(len) => dword(len as u32),
                None => return not_for_this_key,
            },
            property::KEY_USAGE => dword(info.usage()),
            property::KEY_TYPE | property::EXPORT_POLICY => dword(0),
            property::IMPL_TYPE => dword(IMPL_HARDWARE_REMOVABLE),
            property::CERTIFICATE => info.certificate.clone(),
            property::READER => utf16z(&key.reader()),
            property::SMARTCARD_GUID => match &key.guid {
                Some(guid) => guid.clone(),
                None => return Err(Status::NTE_NOT_FOUND),
            },
            property::ECC_CURVE_NAME => match info.public.curve() {
                Some(curve) => utf16z(curve.cng_name()),
                None => return not_for_this_key,
            },
            property::PARAMETER_SET_NAME => match &info.public {
                PublicKey::MlDsa87(_) => utf16z(blob::MLDSA_PARAMETER_SET_87),
                PublicKey::MlKem1024(_) => utf16z(blob::MLKEM_PARAMETER_SET_1024),
                _ => return not_for_this_key,
            },
            property::KEM_SHARED_SECRET_LENGTH | property::BCRYPT_KEM_SHARED_SECRET_LENGTH => match &info.public {
                PublicKey::MlKem1024(_) => dword(ML_KEM_SHARED_SECRET_LEN as u32),
                _ => return not_for_this_key,
            },
            property::KEM_CIPHERTEXT_LENGTH | property::BCRYPT_KEM_CIPHERTEXT_LENGTH => match &info.public {
                PublicKey::MlKem1024(_) => dword(ML_KEM_1024_CIPHERTEXT_LEN as u32),
                _ => return not_for_this_key,
            },
            property::UI_POLICY => return Err(Status::NTE_NOT_FOUND),
            _ => return Err(Status::NTE_NOT_SUPPORTED),
        })
    }

    /// NCryptSetProperty on a key.
    pub fn set_key_property(&self, key: &KeyHandle, name: &str, value: &[u8], flags: u32) -> Result<(), Status> {
        if flags & flags::NCRYPT_PERSIST_FLAG != 0 {
            // Nothing can be stored on the card through this provider.
            return Err(Status::NTE_NOT_SUPPORTED);
        }
        let key = key.card()?;
        if name == property::PIN {
            return self.set_key_pin(key, Pin::from_property(value)?);
        }
        if set_common(&key.props, name, value)? {
            return Ok(());
        }
        Err(Status::NTE_NOT_SUPPORTED)
    }

    /// NCryptGetProperty on the provider.
    pub fn provider_property(&self, provider: &ProviderHandle, name: &str) -> Result<Vec<u8>, Status> {
        if let Some(value) = get_common(&provider.props, name) {
            return value;
        }
        Ok(match name {
            property::NAME => utf16z(PROVIDER_NAME),
            property::VERSION => dword(PROVIDER_VERSION),
            property::IMPL_TYPE => dword(IMPL_HARDWARE_REMOVABLE),
            property::MAX_NAME_LENGTH => dword(64),
            property::READER => match lock(&provider.reader).as_deref() {
                Some(reader) => utf16z(reader),
                None => return Err(Status::NTE_NOT_FOUND),
            },
            _ => return Err(Status::NTE_NOT_SUPPORTED),
        })
    }

    /// NCryptSetProperty on the provider.
    pub fn set_provider_property(
        &self,
        provider: &ProviderHandle,
        name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), Status> {
        if flags & flags::NCRYPT_PERSIST_FLAG != 0 {
            return Err(Status::NTE_NOT_SUPPORTED);
        }
        match name {
            property::PIN => lock(&provider.props).pin = Some(Pin::from_property(value)?),
            property::READER => *lock(&provider.reader) = Some(string_param(value)?).filter(|r| !r.is_empty()),
            _ if set_common(&provider.props, name, value)? => {}
            _ => return Err(Status::NTE_NOT_SUPPORTED),
        }
        Ok(())
    }
}

fn peer_property(public: &PublicKey, name: &str) -> Result<Vec<u8>, Status> {
    let PublicKey::Ec { curve, .. } = public else {
        return Err(Status::NTE_NOT_SUPPORTED);
    };
    Ok(match name {
        property::ALGORITHM_GROUP => utf16z("ECDH"),
        property::ALGORITHM => utf16z(match curve {
            crate::ec::Curve::P256 => "ECDH_P256",
            crate::ec::Curve::P384 => "ECDH_P384",
        }),
        property::LENGTH | property::PUBLIC_KEY_LENGTH => dword(curve.bits()),
        property::ECC_CURVE_NAME => utf16z(curve.cng_name()),
        property::KEY_USAGE => dword(ALLOW_KEY_AGREEMENT),
        property::EXPORT_POLICY | property::KEY_TYPE => dword(0),
        _ => return Err(Status::NTE_NOT_SUPPORTED),
    })
}

/// A hash the caller must name, and that can be computed (not MD5).
fn required_hash(name: Option<&str>) -> Result<HashAlg, Status> {
    let hash = HashAlg::from_cng(name.ok_or(Status::NTE_INVALID_PARAMETER)?).ok_or(Status::NTE_NOT_SUPPORTED)?;
    if hash == HashAlg::Md5 {
        return Err(Status::NTE_NOT_SUPPORTED);
    }
    Ok(hash)
}

/// Check the padding against the key and build what the card signs.
fn signing_input(info: &KeyInfo, padding: &SignPadding, input: &[u8]) -> Result<CardInput, Status> {
    match (&info.public, padding) {
        (PublicKey::Rsa { modulus, .. }, SignPadding::Pkcs1 { hash }) => {
            let hash = match hash {
                Some(name) => Some(HashAlg::from_cng(name).ok_or(Status::NTE_NOT_SUPPORTED)?),
                None => None,
            };
            Ok(CardInput::Rsa(rsa_pad::pkcs1v15_sign_block(
                hash,
                input,
                modulus.len(),
            )?))
        }
        (PublicKey::Rsa { modulus, .. }, SignPadding::Pss { hash, salt }) => {
            let hash = required_hash(hash.as_deref())?;
            let mut salt_bytes = vec![0u8; *salt];
            getrandom::fill(&mut salt_bytes).map_err(|_| Status::NTE_FAIL)?;
            Ok(CardInput::Rsa(rsa_pad::pss_sign_block(
                hash,
                input,
                &salt_bytes,
                modulus_bits(modulus),
            )?))
        }
        (PublicKey::Rsa { .. }, SignPadding::None) => Err(Status::NTE_INVALID_PARAMETER),
        (PublicKey::Ec { curve, .. }, SignPadding::None) => {
            if input.is_empty() {
                return Err(Status::NTE_INVALID_PARAMETER);
            }
            Ok(CardInput::Ecdsa(fit_digest(input, *curve)))
        }
        (PublicKey::MlDsa87(_), SignPadding::None) => mldsa_input(input, &[], None),
        (PublicKey::MlDsa87(_), SignPadding::Pqdsa { context, prehash }) => {
            mldsa_input(input, context, prehash.as_deref())
        }
        (PublicKey::MlKem1024(_), _) => Err(Status::NTE_BAD_ALGID),
        _ => Err(Status::NTE_BAD_FLAGS),
    }
}

/// Pure ML-DSA with an empty context is what the card computes (FIPS 204
/// ML-DSA.Sign with ctx = ""), over at most 4 KiB. A context string or a
/// pre-hash (HashML-DSA) changes the signed message in a way only the
/// card's own signing routine could, so both are refused.
fn mldsa_input(message: &[u8], context: &[u8], prehash: Option<&str>) -> Result<CardInput, Status> {
    if context.len() > 255 {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    if prehash.is_some() || !context.is_empty() {
        return Err(Status::NTE_NOT_SUPPORTED);
    }
    if message.is_empty() {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    if message.len() > MAX_SIGN_MESSAGE {
        return Err(Status::NTE_NOT_SUPPORTED);
    }
    Ok(CardInput::MlDsa(message.to_vec()))
}
