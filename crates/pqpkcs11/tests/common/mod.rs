//! Shared test harness: cards in this process, enrolled with the test PKI
//! and served over the vpcd protocol on loopback, and the built module
//! loaded through its C API.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use cryptoki_sys::*;
use pqpiv_core::consts::DEFAULT_MANAGEMENT_KEY;
use pqpiv_core::{Algorithm, PivApp, PublicKey, Slot, Storage, StorageError};
use pqpiv_host::vpcd::{self, read_frame, write_frame};
use pqpiv_host::PivClient;
use pqpiv_soft::SoftCrypto;
use pqpki::issue::{self, CardHolder, Issuer};

pub const PIN: &str = "123456";

#[derive(Default)]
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

pub type Card = PivApp<SoftCrypto, Mem>;

/// The test PKI: an ML-DSA-87 ID CA and an ECDSA P-384 ID CA, each under
/// its own root.
pub struct Pki {
    pq: (issue::MlDsaKey, pqpki::Certificate),
    classical: (issue::EccCaKey, pqpki::Certificate),
}

impl Pki {
    pub fn new() -> Self {
        let (root_key, root) = issue::new_root("Test PQ Root", 30).unwrap();
        let pq = issue::new_intermediate((&root_key, &root), "Test PQ ID CA", 30).unwrap();
        let (root_key, root) = issue::new_classical_root("Test Classical Root", 30).unwrap();
        let classical = issue::new_classical_intermediate((&root_key, &root), "Test Classical ID CA", 30).unwrap();
        Self { pq, classical }
    }
}

/// A card with keys generated on it and certificates from the test PKI.
pub struct Enrolled {
    pub card: Card,
    pub keys: BTreeMap<u8, PublicKey>,
    pub certificates: BTreeMap<u8, Vec<u8>>,
}

pub fn enroll(pki: &Pki, holder: &CardHolder, plan: &[(Slot, Algorithm)]) -> Enrolled {
    let mut client = PivClient::select(PivApp::new(SoftCrypto, Mem::default())).unwrap();
    client.authenticate_admin(&DEFAULT_MANAGEMENT_KEY).unwrap();
    let mut keys = BTreeMap::new();
    let mut certificates = BTreeMap::new();
    for &(slot, alg) in plan {
        let public = client.generate_key(slot, alg).unwrap();
        let issuer = if slot.is_post_quantum() {
            Issuer::PostQuantum(&pki.pq.0, &pki.pq.1)
        } else {
            Issuer::Classical(&pki.classical.0, &pki.classical.1)
        };
        let cert = issue::issue_card_cert(issuer, holder, slot, alg, &public, 30).unwrap();
        let der = pqpki::store::cert_to_der(&cert).unwrap();
        client.put_certificate(slot, &der).unwrap();
        keys.insert(slot.id(), public);
        certificates.insert(slot.id(), der);
    }
    Enrolled {
        card: client.into_transport(),
        keys,
        certificates,
    }
}

/// SafeCAC's dual-stack plan: ECC in the classical slots, ML-DSA-87 and
/// ML-KEM-1024 beside them.
pub const DUAL_STACK: [(Slot, Algorithm); 8] = [
    (Slot::Authentication, Algorithm::EccP384),
    (Slot::Signature, Algorithm::EccP384),
    (Slot::KeyManagement, Algorithm::EccP384),
    (Slot::CardAuthentication, Algorithm::EccP256),
    (Slot::PqAuthentication, Algorithm::MlDsa87),
    (Slot::PqSignature, Algorithm::MlDsa87),
    (Slot::PqKeyManagement, Algorithm::MlKem1024),
    (Slot::PqCardAuthentication, Algorithm::MlKem1024),
];

/// Another maker's card as most CACs are today: RSA, and no post-quantum
/// slots.
pub const CLASSICAL_ONLY: [(Slot, Algorithm); 4] = [
    (Slot::Authentication, Algorithm::Rsa2048),
    (Slot::Signature, Algorithm::Rsa3072),
    (Slot::KeyManagement, Algorithm::Rsa2048),
    (Slot::CardAuthentication, Algorithm::EccP256),
];

pub fn jane() -> CardHolder {
    CardHolder {
        surname: "DOE".into(),
        given_name: "JANE".into(),
        middle_name: Some("Q".into()),
        edipi: "1234567890".into(),
        email: Some("jane.doe@example.mil".into()),
    }
}

pub fn richard() -> CardHolder {
    CardHolder {
        surname: "ROE".into(),
        given_name: "RICHARD".into(),
        middle_name: None,
        edipi: "2345678901".into(),
        email: None,
    }
}

/// A card served over vpcd on a loopback port, one reader connection at a
/// time, like `pqpiv-sim --listen`. The log keeps every command header
/// (never data: VERIFY carries the PIN). Clearing `present` pulls the card.
pub struct Served {
    pub addr: SocketAddr,
    pub log: Arc<Mutex<Vec<[u8; 4]>>>,
    pub present: Arc<AtomicBool>,
}

pub fn serve(mut card: Card) -> Served {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let present = Arc::new(AtomicBool::new(true));
    let (thread_log, thread_present) = (log.clone(), present.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            card.reset();
            while let Ok(Some(frame)) = read_frame(&mut stream) {
                if !thread_present.load(Ordering::SeqCst) {
                    break;
                }
                let response = match frame.as_slice() {
                    [vpcd::CTRL_ATR] => vec![0x3B, 0x00],
                    [_] | [] => {
                        card.reset();
                        continue;
                    }
                    command => {
                        thread_log.lock().unwrap().push(command[..4].try_into().unwrap());
                        card.process(command)
                    }
                };
                if write_frame(&mut stream, &response).is_err() {
                    break;
                }
            }
            card.reset();
        }
    });
    Served { addr, log, present }
}

/// A loopback address where nothing listens: a reader with no card.
pub fn empty_reader() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

pub fn library_path() -> PathBuf {
    // The cdylib this crate builds. With Cargo's classic layout it is in
    // target/<profile>, above the test in target/<profile>/deps; with the
    // newer build directory layout the test runs from
    // target/<profile>/build/<package>/<hash> and the cdylib is elsewhere
    // under target/. Look above first, then for the newest copy under target/.
    let exe = std::env::current_exe().unwrap();
    let name = libloading::library_filename("pqpkcs11");
    if let Some(path) = exe
        .ancestors()
        .skip(1)
        .map(|dir| dir.join(&name))
        .find(|path| path.is_file())
    {
        return path;
    }
    let target = exe
        .ancestors()
        .find(|dir| dir.join("CACHEDIR.TAG").is_file())
        .unwrap_or_else(|| exe.parent().unwrap());
    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    let mut folders = vec![target.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                folders.push(path);
            } else if path.file_name() == Some(name.as_os_str()) {
                let modified = entry.metadata().and_then(|m| m.modified()).ok();
                if let Some(modified) = modified {
                    if newest.as_ref().is_none_or(|(time, _)| modified > *time) {
                        newest = Some((modified, path));
                    }
                }
            }
        }
    }
    newest
        .map(|(_, path)| path)
        .unwrap_or_else(|| exe.parent().unwrap().join(&name))
}

/// The module, loaded once for the process and never unloaded.
pub struct Module {
    _library: libloading::Library,
    pub f: &'static CK_FUNCTION_LIST_3_2,
    pub f30: &'static CK_FUNCTION_LIST_3_0,
    pub f240: &'static CK_FUNCTION_LIST,
}

type GetInterface = unsafe extern "C" fn(*mut CK_UTF8CHAR, *mut CK_VERSION, *mut *mut CK_INTERFACE, CK_FLAGS) -> CK_RV;
type GetFunctionList = unsafe extern "C" fn(*mut *mut CK_FUNCTION_LIST) -> CK_RV;

impl Module {
    pub fn load() -> Module {
        // SAFETY: loading the module this crate builds; its initializers
        // are Rust statics with no side effects.
        let library = unsafe { libloading::Library::new(library_path()) }.expect("build the cdylib first");
        // SAFETY: the symbols have the PKCS #11 types.
        let (get_interface, get_function_list) = unsafe {
            (
                *library.get::<GetInterface>(b"C_GetInterface\0").unwrap(),
                *library.get::<GetFunctionList>(b"C_GetFunctionList\0").unwrap(),
            )
        };
        let mut interface = ptr::null_mut();
        let mut v30 = CK_VERSION { major: 3, minor: 0 };
        let mut interface30 = ptr::null_mut();
        let mut list240 = ptr::null_mut();
        // SAFETY: valid out-pointers; the module returns pointers to its
        // statics, which live as long as the library stays loaded (forever).
        unsafe {
            assert_eq!(
                get_interface(ptr::null_mut(), ptr::null_mut(), &mut interface, 0),
                CKR_OK
            );
            assert_eq!(get_interface(ptr::null_mut(), &mut v30, &mut interface30, 0), CKR_OK);
            assert_eq!(get_function_list(&mut list240), CKR_OK);
            Module {
                f: &*((*interface).pFunctionList as *const CK_FUNCTION_LIST_3_2),
                f30: &*((*interface30).pFunctionList as *const CK_FUNCTION_LIST_3_0),
                f240: &*list240,
                _library: library,
            }
        }
    }
}

/// What a test knows about a card once it is in its reader.
pub struct Expected {
    pub keys: BTreeMap<u8, PublicKey>,
    pub certificates: BTreeMap<u8, Vec<u8>>,
}

impl Expected {
    pub fn key(&self, slot: Slot) -> &PublicKey {
        &self.keys[&slot.id()]
    }
}

/// Serve an enrolled card; keep what the tests check against.
pub fn put_in_reader(enrolled: Enrolled) -> (Expected, Served) {
    let Enrolled {
        card,
        keys,
        certificates,
    } = enrolled;
    (Expected { keys, certificates }, serve(card))
}

/// Everything a test file needs: the cards it serves and the module.
pub struct Fixture {
    pub module: Module,
    pub dual: Expected,
    pub dual_served: Served,
    pub classical: Expected,
    pub classical_served: Served,
    pub readers: String,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();
static SERIAL: Mutex<()> = Mutex::new(());

/// The module is one per process, so tests take turns.
pub fn fixture() -> (&'static Fixture, MutexGuard<'static, ()>) {
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = FIXTURE.get_or_init(|| {
        let pki = Pki::new();
        let (dual, dual_served) = put_in_reader(enroll(&pki, &jane(), &DUAL_STACK));
        let (classical, classical_served) = put_in_reader(enroll(&pki, &richard(), &CLASSICAL_ONLY));
        let readers = format!(
            "SafeCAC reader={};Legacy reader={};Empty reader={}",
            dual_served.addr,
            classical_served.addr,
            empty_reader()
        );
        // Set before the module reads it in C_Initialize, while every
        // other test waits on SERIAL.
        std::env::set_var("PQPKCS11_TEST_READERS", &readers);
        Fixture {
            module: Module::load(),
            dual,
            dual_served,
            classical,
            classical_served,
            readers,
        }
    });
    (fixture, guard)
}

// ----- a thin, checked wrapper over the C API ------------------------------------

pub fn rv(code: CK_RV) -> Result<(), CK_RV> {
    if code == CKR_OK {
        Ok(())
    } else {
        Err(code)
    }
}

pub fn ulong_bytes(value: CK_ULONG) -> Vec<u8> {
    value.to_ne_bytes().to_vec()
}

pub fn read_ulong(bytes: &[u8]) -> CK_ULONG {
    CK_ULONG::from_ne_bytes(bytes.try_into().unwrap())
}

/// Template entries owned by the test, turned into CK_ATTRIBUTEs on use.
pub type Attrs = Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>;

fn raw_template(attrs: &mut Attrs) -> Vec<CK_ATTRIBUTE> {
    attrs
        .iter_mut()
        .map(|(kind, value)| CK_ATTRIBUTE {
            type_: *kind,
            pValue: value.as_mut_ptr() as *mut c_void,
            ulValueLen: value.len() as CK_ULONG,
        })
        .collect()
}

/// A mechanism with an owned parameter.
pub struct Mech {
    pub kind: CK_MECHANISM_TYPE,
    pub param: Vec<u8>,
}

impl Mech {
    pub fn new(kind: CK_MECHANISM_TYPE) -> Self {
        Self {
            kind,
            param: Vec::new(),
        }
    }

    /// A mechanism whose parameter is the bytes of a C structure.
    pub fn with<T: Copy>(kind: CK_MECHANISM_TYPE, param: T) -> Self {
        let size = std::mem::size_of::<T>();
        let mut bytes = vec![0u8; size];
        // SAFETY: copying a plain C structure into a buffer of its size.
        unsafe { ptr::copy_nonoverlapping(&param as *const T as *const u8, bytes.as_mut_ptr(), size) };
        Self { kind, param: bytes }
    }

    fn raw(&mut self) -> CK_MECHANISM {
        CK_MECHANISM {
            mechanism: self.kind,
            pParameter: if self.param.is_empty() {
                ptr::null_mut()
            } else {
                self.param.as_mut_ptr() as *mut c_void
            },
            ulParameterLen: self.param.len() as CK_ULONG,
        }
    }
}

pub fn pss(hash: CK_MECHANISM_TYPE, mgf: CK_ULONG, salt: CK_ULONG) -> CK_RSA_PKCS_PSS_PARAMS {
    CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: hash,
        mgf,
        sLen: salt,
    }
}

impl Module {
    pub fn initialize(&self) -> Result<(), CK_RV> {
        // SAFETY: a null argument is allowed.
        rv(unsafe { (self.f.C_Initialize.unwrap())(ptr::null_mut()) })
    }

    pub fn finalize(&self) -> Result<(), CK_RV> {
        // SAFETY: a null argument is required.
        rv(unsafe { (self.f.C_Finalize.unwrap())(ptr::null_mut()) })
    }

    pub fn slots(&self, present: bool) -> Vec<CK_SLOT_ID> {
        let mut count = 0;
        // SAFETY: valid pointers, sized by the first call.
        unsafe {
            rv((self.f.C_GetSlotList.unwrap())(
                present as CK_BBOOL,
                ptr::null_mut(),
                &mut count,
            ))
            .unwrap();
            let mut slots = vec![0; count as usize];
            rv((self.f.C_GetSlotList.unwrap())(
                present as CK_BBOOL,
                slots.as_mut_ptr(),
                &mut count,
            ))
            .unwrap();
            slots.truncate(count as usize);
            slots
        }
    }

    pub fn slot_info(&self, slot: CK_SLOT_ID) -> CK_SLOT_INFO {
        // SAFETY: a valid out-pointer.
        unsafe {
            let mut info = std::mem::zeroed();
            rv((self.f.C_GetSlotInfo.unwrap())(slot, &mut info)).unwrap();
            info
        }
    }

    pub fn token_info(&self, slot: CK_SLOT_ID) -> Result<CK_TOKEN_INFO, CK_RV> {
        // SAFETY: a valid out-pointer.
        unsafe {
            let mut info = std::mem::zeroed();
            rv((self.f.C_GetTokenInfo.unwrap())(slot, &mut info))?;
            Ok(info)
        }
    }

    /// The slot whose token label starts with `label`.
    pub fn slot_with(&self, label: &str) -> CK_SLOT_ID {
        self.slots(true)
            .into_iter()
            .find(|&s| self.token_info(s).unwrap().label.starts_with(label.as_bytes()))
            .unwrap_or_else(|| panic!("no token {label}"))
    }

    pub fn open(&self, slot: CK_SLOT_ID) -> CK_SESSION_HANDLE {
        let mut session = 0;
        // SAFETY: a valid out-pointer.
        unsafe {
            rv((self.f.C_OpenSession.unwrap())(
                slot,
                CKF_SERIAL_SESSION | CKF_RW_SESSION,
                ptr::null_mut(),
                None,
                &mut session,
            ))
            .unwrap();
        }
        session
    }

    pub fn close(&self, session: CK_SESSION_HANDLE) -> Result<(), CK_RV> {
        // SAFETY: plain values.
        rv(unsafe { (self.f.C_CloseSession.unwrap())(session) })
    }

    pub fn login(&self, session: CK_SESSION_HANDLE, user: CK_USER_TYPE, pin: &str) -> Result<(), CK_RV> {
        let mut pin = pin.as_bytes().to_vec();
        // SAFETY: the PIN buffer is valid for its length.
        rv(unsafe { (self.f.C_Login.unwrap())(session, user, pin.as_mut_ptr(), pin.len() as CK_ULONG) })
    }

    pub fn logout(&self, session: CK_SESSION_HANDLE) -> Result<(), CK_RV> {
        // SAFETY: plain values.
        rv(unsafe { (self.f.C_Logout.unwrap())(session) })
    }

    pub fn find(&self, session: CK_SESSION_HANDLE, mut template: Attrs) -> Vec<CK_OBJECT_HANDLE> {
        let mut raw = raw_template(&mut template);
        let mut found = Vec::new();
        // SAFETY: the template and output buffers are valid for their lengths.
        unsafe {
            rv((self.f.C_FindObjectsInit.unwrap())(
                session,
                raw.as_mut_ptr(),
                raw.len() as CK_ULONG,
            ))
            .unwrap();
            loop {
                let mut batch = [0 as CK_OBJECT_HANDLE; 3];
                let mut count = 0;
                rv((self.f.C_FindObjects.unwrap())(
                    session,
                    batch.as_mut_ptr(),
                    3,
                    &mut count,
                ))
                .unwrap();
                if count == 0 {
                    break;
                }
                found.extend_from_slice(&batch[..count as usize]);
            }
            rv((self.f.C_FindObjectsFinal.unwrap())(session)).unwrap();
        }
        found
    }

    /// The one object of a class in a key reference.
    pub fn object(&self, session: CK_SESSION_HANDLE, class: CK_OBJECT_CLASS, slot: Slot) -> CK_OBJECT_HANDLE {
        let found = self.find(
            session,
            vec![(CKA_CLASS, ulong_bytes(class)), (CKA_ID, vec![slot.id()])],
        );
        assert_eq!(found.len(), 1, "class {class} in {:02X}", slot.id());
        found[0]
    }

    pub fn attr(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        kind: CK_ATTRIBUTE_TYPE,
    ) -> Result<Vec<u8>, CK_RV> {
        let mut attr = CK_ATTRIBUTE {
            type_: kind,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        };
        // SAFETY: the attribute and its buffer are valid.
        unsafe {
            rv((self.f.C_GetAttributeValue.unwrap())(session, object, &mut attr, 1))?;
            let mut value = vec![0u8; attr.ulValueLen as usize];
            attr.pValue = value.as_mut_ptr() as *mut c_void;
            rv((self.f.C_GetAttributeValue.unwrap())(session, object, &mut attr, 1))?;
            value.truncate(attr.ulValueLen as usize);
            Ok(value)
        }
    }

    pub fn flag(&self, session: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE, kind: CK_ATTRIBUTE_TYPE) -> bool {
        self.attr(session, object, kind).unwrap() == [CK_TRUE]
    }

    pub fn sign_init(&self, session: CK_SESSION_HANDLE, mech: &mut Mech, key: CK_OBJECT_HANDLE) -> Result<(), CK_RV> {
        let mut raw = mech.raw();
        // SAFETY: the mechanism and its parameter are valid.
        rv(unsafe { (self.f.C_SignInit.unwrap())(session, &mut raw, key) })
    }

    /// C_Sign the way most applications call it: ask for the length, then sign.
    pub fn sign_data(&self, session: CK_SESSION_HANDLE, data: &[u8]) -> Result<Vec<u8>, CK_RV> {
        let mut data = data.to_vec();
        let mut len = 0;
        // SAFETY: buffers are valid for their lengths.
        unsafe {
            rv((self.f.C_Sign.unwrap())(
                session,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                ptr::null_mut(),
                &mut len,
            ))?;
            let mut signature = vec![0u8; len as usize];
            rv((self.f.C_Sign.unwrap())(
                session,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_mut_ptr(),
                &mut len,
            ))?;
            signature.truncate(len as usize);
            Ok(signature)
        }
    }

    pub fn sign(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
    ) -> Result<Vec<u8>, CK_RV> {
        self.sign_init(session, &mut mech, key)?;
        self.sign_data(session, data)
    }

    pub fn sign_update(&self, session: CK_SESSION_HANDLE, part: &[u8]) -> Result<(), CK_RV> {
        let mut part = part.to_vec();
        // SAFETY: the buffer is valid for its length.
        rv(unsafe { (self.f.C_SignUpdate.unwrap())(session, part.as_mut_ptr(), part.len() as CK_ULONG) })
    }

    pub fn sign_final(&self, session: CK_SESSION_HANDLE) -> Result<Vec<u8>, CK_RV> {
        let mut signature = vec![0u8; 8192];
        let mut len = signature.len() as CK_ULONG;
        // SAFETY: the buffer is valid for its length.
        rv(unsafe { (self.f.C_SignFinal.unwrap())(session, signature.as_mut_ptr(), &mut len) })?;
        signature.truncate(len as usize);
        Ok(signature)
    }

    pub fn verify(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CK_RV> {
        let mut raw = mech.raw();
        let (mut data, mut signature) = (data.to_vec(), signature.to_vec());
        // SAFETY: the mechanism and buffers are valid.
        unsafe {
            rv((self.f.C_VerifyInit.unwrap())(session, &mut raw, key))?;
            rv((self.f.C_Verify.unwrap())(
                session,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_mut_ptr(),
                signature.len() as CK_ULONG,
            ))
        }
    }

    /// The PKCS #11 3.2 way: the signature first, then the data.
    pub fn verify_signature(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CK_RV> {
        let mut raw = mech.raw();
        let (mut data, mut signature) = (data.to_vec(), signature.to_vec());
        // SAFETY: the mechanism and buffers are valid.
        unsafe {
            rv((self.f.C_VerifySignatureInit.unwrap())(
                session,
                &mut raw,
                key,
                signature.as_mut_ptr(),
                signature.len() as CK_ULONG,
            ))?;
            rv((self.f.C_VerifySignature.unwrap())(
                session,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
            ))
        }
    }

    pub fn decrypt_init(
        &self,
        session: CK_SESSION_HANDLE,
        mech: &mut Mech,
        key: CK_OBJECT_HANDLE,
    ) -> Result<(), CK_RV> {
        let mut raw = mech.raw();
        // SAFETY: the mechanism and its parameter are valid.
        rv(unsafe { (self.f.C_DecryptInit.unwrap())(session, &mut raw, key) })
    }

    /// C_Decrypt into a buffer of `room` bytes. Returns the result and the
    /// length the module wrote back.
    pub fn decrypt_into(
        &self,
        session: CK_SESSION_HANDLE,
        ciphertext: &[u8],
        room: Option<usize>,
    ) -> (Result<Vec<u8>, CK_RV>, CK_ULONG) {
        let mut ciphertext = ciphertext.to_vec();
        let mut out = vec![0u8; room.unwrap_or(0)];
        let mut len = out.len() as CK_ULONG;
        let target = if room.is_some() {
            out.as_mut_ptr()
        } else {
            ptr::null_mut()
        };
        // SAFETY: buffers are valid for the lengths given.
        let code = unsafe {
            (self.f.C_Decrypt.unwrap())(
                session,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as CK_ULONG,
                target,
                &mut len,
            )
        };
        let result = rv(code).map(|_| {
            out.truncate(len as usize);
            out
        });
        (result, len)
    }

    pub fn decrypt(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        key: CK_OBJECT_HANDLE,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CK_RV> {
        self.decrypt_init(session, &mut mech, key)?;
        self.decrypt_into(session, ciphertext, Some(1024)).0
    }

    pub fn encrypt(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
    ) -> Result<Vec<u8>, CK_RV> {
        let mut raw = mech.raw();
        let mut data = data.to_vec();
        let mut out = vec![0u8; 1024];
        let mut len = out.len() as CK_ULONG;
        // SAFETY: the mechanism and buffers are valid.
        unsafe {
            rv((self.f.C_EncryptInit.unwrap())(session, &mut raw, key))?;
            rv((self.f.C_Encrypt.unwrap())(
                session,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                out.as_mut_ptr(),
                &mut len,
            ))?;
        }
        out.truncate(len as usize);
        Ok(out)
    }

    pub fn derive(
        &self,
        session: CK_SESSION_HANDLE,
        mut mech: Mech,
        base: CK_OBJECT_HANDLE,
        mut template: Attrs,
    ) -> Result<CK_OBJECT_HANDLE, CK_RV> {
        let mut raw = mech.raw();
        let mut attrs = raw_template(&mut template);
        let mut key = 0;
        // SAFETY: the mechanism, template and out-pointer are valid.
        rv(unsafe {
            (self.f.C_DeriveKey.unwrap())(
                session,
                &mut raw,
                base,
                attrs.as_mut_ptr(),
                attrs.len() as CK_ULONG,
                &mut key,
            )
        })?;
        Ok(key)
    }

    /// C_EncapsulateKey into a buffer of `room` bytes (None: length query).
    pub fn encapsulate(
        &self,
        session: CK_SESSION_HANDLE,
        public: CK_OBJECT_HANDLE,
        mut template: Attrs,
        room: Option<usize>,
    ) -> Result<(Vec<u8>, CK_ULONG, CK_OBJECT_HANDLE), CK_RV> {
        let mut raw = Mech::new(CKM_ML_KEM).raw();
        let mut attrs = raw_template(&mut template);
        let mut ciphertext = vec![0u8; room.unwrap_or(0)];
        let mut len = ciphertext.len() as CK_ULONG;
        let target = if room.is_some() {
            ciphertext.as_mut_ptr()
        } else {
            ptr::null_mut()
        };
        let mut key = 0;
        // SAFETY: the mechanism, template, buffers and out-pointer are valid.
        rv(unsafe {
            (self.f.C_EncapsulateKey.unwrap())(
                session,
                &mut raw,
                public,
                attrs.as_mut_ptr(),
                attrs.len() as CK_ULONG,
                target,
                &mut len,
                &mut key,
            )
        })?;
        ciphertext.truncate(len as usize);
        Ok((ciphertext, len, key))
    }

    pub fn decapsulate(
        &self,
        session: CK_SESSION_HANDLE,
        private: CK_OBJECT_HANDLE,
        mut template: Attrs,
        ciphertext: &[u8],
    ) -> Result<CK_OBJECT_HANDLE, CK_RV> {
        let mut raw = Mech::new(CKM_ML_KEM).raw();
        let mut attrs = raw_template(&mut template);
        let mut ciphertext = ciphertext.to_vec();
        let mut key = 0;
        // SAFETY: the mechanism, template, ciphertext and out-pointer are valid.
        rv(unsafe {
            (self.f.C_DecapsulateKey.unwrap())(
                session,
                &mut raw,
                private,
                attrs.as_mut_ptr(),
                attrs.len() as CK_ULONG,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as CK_ULONG,
                &mut key,
            )
        })?;
        Ok(key)
    }

    pub fn create(&self, session: CK_SESSION_HANDLE, mut template: Attrs) -> Result<CK_OBJECT_HANDLE, CK_RV> {
        let mut attrs = raw_template(&mut template);
        let mut object = 0;
        // SAFETY: the template and out-pointer are valid.
        rv(unsafe {
            (self.f.C_CreateObject.unwrap())(session, attrs.as_mut_ptr(), attrs.len() as CK_ULONG, &mut object)
        })?;
        Ok(object)
    }
}

/// The module initialized for one test, finalized when the test ends, even
/// when it fails.
pub struct Session<'a> {
    pub m: &'a Module,
}

impl<'a> Session<'a> {
    pub fn start(m: &'a Module) -> Self {
        m.initialize().unwrap();
        Self { m }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.m.finalize();
    }
}
