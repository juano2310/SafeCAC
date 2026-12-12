//! GetKeyStorageInterface and the NCRYPT_KEY_STORAGE_FUNCTION_TABLE behind it.
//!
//! CNG's key storage router loads pqksp.dll into the application's process
//! (third-party providers never run in LSA), asks for the table once, and
//! calls through it. Each function here checks its pointers, turns them
//! into Rust values, calls the process-wide `Ksp`, and copies the result
//! back. Handles are numbers looked up in a table, so a stale or foreign
//! handle gives NTE_INVALID_HANDLE instead of undefined behaviour.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use windows_sys::core::{HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};
use windows_sys::Win32::Security::Cryptography::{
    BCryptBufferDesc, NCryptAlgorithmName, NCryptKeyName, BCRYPT_INTERFACE_VERSION, BCRYPT_OAEP_PADDING_INFO,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, NCRYPT_KEY_HANDLE, NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE,
};

use super::ffi::{bytes, output, put_u32, read_struct, wide, wide_str, BcryptPqdsaPaddingInfo, NCRYPT_PAD_PQDSA_FLAG};
use super::prompt::CredUiPrompt;
use crate::card;
use crate::key::KeyInfo;
use crate::log;
use crate::provider::{self, flags, DecryptPadding, KeyHandle, Ksp, ProviderHandle, SecretHandle, SignPadding};
use crate::status::Status;

/// The provider for this process, made on first use. Its PIN cache lives
/// as long as the process, as Microsoft's smart card provider's does.
fn ksp() -> &'static Ksp {
    static KSP: OnceLock<Ksp> = OnceLock::new();
    KSP.get_or_init(|| Ksp::new(card::system_readers(), Box::new(CredUiPrompt)))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Object {
    Provider(Arc<ProviderHandle>),
    Key(Arc<KeyHandle>),
    Secret(Arc<SecretHandle>),
}

#[derive(Default)]
struct Objects {
    map: HashMap<usize, Object>,
    providers: usize,
}

fn objects() -> &'static Mutex<Objects> {
    static OBJECTS: OnceLock<Mutex<Objects>> = OnceLock::new();
    OBJECTS.get_or_init(Mutex::default)
}

fn insert(object: Object) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    // Odd-looking numbers, so a handle from another provider is unlikely
    // to collide with one of ours.
    let handle = 0x5AFE_0000 + NEXT.fetch_add(1, Ordering::Relaxed) * 4;
    let mut objects = lock(objects());
    if matches!(object, Object::Provider(_)) {
        objects.providers += 1;
    }
    objects.map.insert(handle, object);
    handle
}

fn provider(handle: NCRYPT_PROV_HANDLE) -> Result<Arc<ProviderHandle>, Status> {
    match lock(objects()).map.get(&handle) {
        Some(Object::Provider(p)) => Ok(p.clone()),
        _ => Err(Status::NTE_INVALID_HANDLE),
    }
}

fn key(handle: NCRYPT_KEY_HANDLE) -> Result<Arc<KeyHandle>, Status> {
    match lock(objects()).map.get(&handle) {
        Some(Object::Key(k)) => Ok(k.clone()),
        _ => Err(Status::NTE_INVALID_HANDLE),
    }
}

fn secret(handle: NCRYPT_SECRET_HANDLE) -> Result<Arc<SecretHandle>, Status> {
    match lock(objects()).map.get(&handle) {
        Some(Object::Secret(s)) => Ok(s.clone()),
        _ => Err(Status::NTE_INVALID_HANDLE),
    }
}

/// Memory handed to the caller, released by FreeBuffer. Keyed by the
/// address the caller holds.
fn buffers() -> &'static Mutex<HashMap<usize, Box<dyn Any + Send>>> {
    static BUFFERS: OnceLock<Mutex<HashMap<usize, Box<dyn Any + Send>>>> = OnceLock::new();
    BUFFERS.get_or_init(Mutex::default)
}

/// An NCryptKeyName and the strings it points to, in one allocation.
struct KeyNameBuffer {
    header: NCryptKeyName,
    name: Vec<u16>,
    algorithm: Vec<u16>,
}

// SAFETY: the raw pointers in `header` point into the two vectors owned by
// the same value. Nothing writes through them, and the value is only ever
// dropped, so moving it to another thread is sound.
unsafe impl Send for KeyNameBuffer {}

struct AlgorithmList {
    entries: Vec<NCryptAlgorithmName>,
    _names: Vec<Vec<u16>>,
}

// SAFETY: as for KeyNameBuffer: the pointers point into `_names`.
unsafe impl Send for AlgorithmList {}

/// NCryptEnumKeys state: the keys found on the first call, and the next one.
struct EnumState {
    keys: Vec<(String, KeyInfo)>,
    next: usize,
}

/// Run one table function: catch panics (unwinding into the caller would
/// abort it), log the call, and turn the result into a SECURITY_STATUS.
fn guard(call: &str, body: impl FnOnce() -> Result<(), Status>) -> HRESULT {
    let status = match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => Status::SUCCESS,
        Ok(Err(status)) => status,
        Err(_) => Status::NTE_INTERNAL_ERROR,
    };
    if log::enabled() {
        log::write(format_args!("{call} -> {status}"));
    }
    status.0
}

/// The legacy key spec NCryptKeyName reports: AT_KEYEXCHANGE for RSA keys
/// that decrypt, AT_SIGNATURE for other RSA keys, 0 for the rest.
fn legacy_key_spec(info: &KeyInfo) -> u32 {
    const AT_KEYEXCHANGE: u32 = 1;
    const AT_SIGNATURE: u32 = 2;
    match (info.algorithm.is_rsa(), info.usage() & crate::key::ALLOW_DECRYPT != 0) {
        (true, true) => AT_KEYEXCHANGE,
        (true, false) => AT_SIGNATURE,
        _ => 0,
    }
}

/// Signature padding from dwFlags and pPaddingInfo.
///
/// # Safety
/// `info` is NULL or points to the structure the padding flag names.
unsafe fn sign_padding(info: *const c_void, dw_flags: u32) -> Result<SignPadding, Status> {
    let padding = dw_flags & (flags::NCRYPT_PAD_PKCS1_FLAG | flags::NCRYPT_PAD_PSS_FLAG | NCRYPT_PAD_PQDSA_FLAG);
    if dw_flags & !(padding | flags::NCRYPT_SILENT_FLAG) != 0 {
        return Err(Status::NTE_BAD_FLAGS);
    }
    match padding {
        0 => Ok(SignPadding::None),
        flags::NCRYPT_PAD_PKCS1_FLAG => {
            // SAFETY: with this flag, pPaddingInfo is NULL or a BCRYPT_PKCS1_PADDING_INFO.
            let pkcs1 = unsafe { read_struct::<BCRYPT_PKCS1_PADDING_INFO>(info) };
            // SAFETY: pszAlgId is NULL or a NUL-terminated string.
            let hash = pkcs1.and_then(|p| unsafe { wide_str(p.pszAlgId) });
            Ok(SignPadding::Pkcs1 { hash })
        }
        flags::NCRYPT_PAD_PSS_FLAG => {
            // SAFETY: with this flag, pPaddingInfo is a BCRYPT_PSS_PADDING_INFO.
            let pss = unsafe { read_struct::<BCRYPT_PSS_PADDING_INFO>(info) }.ok_or(Status::NTE_INVALID_PARAMETER)?;
            Ok(SignPadding::Pss {
                // SAFETY: pszAlgId is NULL or a NUL-terminated string.
                hash: unsafe { wide_str(pss.pszAlgId) },
                salt: pss.cbSalt as usize,
            })
        }
        NCRYPT_PAD_PQDSA_FLAG => {
            // SAFETY: with this flag, pPaddingInfo is NULL or a BCRYPT_PQDSA_PADDING_INFO.
            let Some(pq) = (unsafe { read_struct::<BcryptPqdsaPaddingInfo>(info) }) else {
                return Ok(SignPadding::Pqdsa {
                    context: Vec::new(),
                    prehash: None,
                });
            };
            if pq.cb_ctx > 255 || (pq.pb_ctx.is_null() && pq.cb_ctx != 0) {
                return Err(Status::NTE_INVALID_PARAMETER);
            }
            Ok(SignPadding::Pqdsa {
                // SAFETY: pbCtx holds cbCtx bytes (at most 255, checked above).
                context: unsafe { bytes(pq.pb_ctx, pq.cb_ctx) }.to_vec(),
                // SAFETY: NULL or a NUL-terminated string.
                prehash: unsafe { wide_str(pq.psz_prehash_alg_id) },
            })
        }
        _ => Err(Status::NTE_BAD_FLAGS),
    }
}

/// Decryption padding from dwFlags and pPaddingInfo.
///
/// # Safety
/// `info` is NULL or points to the structure the padding flag names.
unsafe fn decrypt_padding(info: *const c_void, dw_flags: u32) -> Result<DecryptPadding, Status> {
    let padding =
        dw_flags & (flags::NCRYPT_NO_PADDING_FLAG | flags::NCRYPT_PAD_PKCS1_FLAG | flags::NCRYPT_PAD_OAEP_FLAG);
    if dw_flags & !(padding | flags::NCRYPT_SILENT_FLAG) != 0 {
        return Err(Status::NTE_BAD_FLAGS);
    }
    match padding {
        flags::NCRYPT_NO_PADDING_FLAG => Ok(DecryptPadding::None),
        flags::NCRYPT_PAD_PKCS1_FLAG => Ok(DecryptPadding::Pkcs1),
        flags::NCRYPT_PAD_OAEP_FLAG => {
            // SAFETY: with this flag, pPaddingInfo is a BCRYPT_OAEP_PADDING_INFO.
            let oaep = unsafe { read_struct::<BCRYPT_OAEP_PADDING_INFO>(info) }.ok_or(Status::NTE_INVALID_PARAMETER)?;
            if oaep.pbLabel.is_null() && oaep.cbLabel != 0 {
                return Err(Status::NTE_INVALID_PARAMETER);
            }
            Ok(DecryptPadding::Oaep {
                // SAFETY: NULL or a NUL-terminated string.
                hash: unsafe { wide_str(oaep.pszAlgId) },
                // SAFETY: pbLabel holds cbLabel bytes.
                label: unsafe { bytes(oaep.pbLabel, oaep.cbLabel) }.to_vec(),
            })
        }
        _ => Err(Status::NTE_BAD_FLAGS),
    }
}

/// The buffers of a BCryptBufferDesc.
///
/// # Safety
/// `list` is NULL or a valid BCryptBufferDesc whose buffers outlive the result.
unsafe fn buffer_list<'a>(list: *const BCryptBufferDesc) -> Result<Vec<(u32, &'a [u8])>, Status> {
    // SAFETY: as the caller promises.
    let Some(desc) = (unsafe { read_struct::<BCryptBufferDesc>(list as *const c_void) }) else {
        return Ok(Vec::new());
    };
    if desc.cBuffers == 0 {
        return Ok(Vec::new());
    }
    if desc.pBuffers.is_null() || desc.cBuffers > 64 {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    // SAFETY: pBuffers points to cBuffers BCryptBuffer structures.
    let items = unsafe { std::slice::from_raw_parts(desc.pBuffers, desc.cBuffers as usize) };
    Ok(items
        .iter()
        // SAFETY: each pvBuffer holds cbBuffer bytes.
        .map(|b| (b.BufferType, unsafe { bytes(b.pvBuffer as *const u8, b.cbBuffer) }))
        .collect())
}

/// A required string argument.
///
/// # Safety
/// `ptr` is NULL or a NUL-terminated UTF-16 string.
unsafe fn required(ptr: PCWSTR) -> Result<String, Status> {
    // SAFETY: as the caller promises.
    unsafe { wide_str(ptr) }.ok_or(Status::NTE_INVALID_PARAMETER)
}

unsafe extern "system" fn open_provider(ph_provider: *mut NCRYPT_PROV_HANDLE, _name: PCWSTR, _flags: u32) -> HRESULT {
    guard("OpenProvider", || {
        if ph_provider.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        let handle = insert(Object::Provider(Arc::new(ProviderHandle::default())));
        // SAFETY: checked non-NULL; the router passes a place for the handle.
        unsafe { ph_provider.write_unaligned(handle) };
        Ok(())
    })
}

unsafe extern "system" fn open_key(
    h_provider: NCRYPT_PROV_HANDLE,
    ph_key: *mut NCRYPT_KEY_HANDLE,
    psz_key_name: PCWSTR,
    _legacy_key_spec: u32,
    dw_flags: u32,
) -> HRESULT {
    guard("OpenKey", || {
        let provider = provider(h_provider)?;
        // SAFETY: the key name is a NUL-terminated string.
        let name = unsafe { required(psz_key_name)? };
        if ph_key.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        log::write(format_args!("OpenKey {name} flags {dw_flags:#x}"));
        let key = ksp().open_key(Some(&provider), &name, dw_flags)?;
        let handle = insert(Object::Key(Arc::new(key)));
        // SAFETY: checked non-NULL.
        unsafe { ph_key.write_unaligned(handle) };
        Ok(())
    })
}

unsafe extern "system" fn create_persisted_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    _ph_key: *mut NCRYPT_KEY_HANDLE,
    _psz_alg_id: PCWSTR,
    _psz_key_name: PCWSTR,
    _legacy_key_spec: u32,
    _flags: u32,
) -> HRESULT {
    // Keys are generated on the card with the management key (pqpki enroll).
    guard("CreatePersistedKey", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn get_provider_property(
    h_provider: NCRYPT_PROV_HANDLE,
    psz_property: PCWSTR,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    guard("GetProviderProperty", || {
        let provider = provider(h_provider)?;
        // SAFETY: the property name is a NUL-terminated string.
        let name = unsafe { required(psz_property)? };
        let value = ksp().provider_property(&provider, &name)?;
        // SAFETY: pbOutput holds cbOutput bytes or is NULL; pcbResult is writable.
        unsafe { output(&value, pb_output, cb_output, pcb_result) }
    })
}

unsafe extern "system" fn get_key_property(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    psz_property: PCWSTR,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    guard("GetKeyProperty", || {
        let key = key(h_key)?;
        // SAFETY: the property name is a NUL-terminated string.
        let name = unsafe { required(psz_property)? };
        let value = ksp().key_property(&key, &name)?;
        // SAFETY: pbOutput holds cbOutput bytes or is NULL; pcbResult is writable.
        unsafe { output(&value, pb_output, cb_output, pcb_result) }
    })
}

unsafe extern "system" fn set_provider_property(
    h_provider: NCRYPT_PROV_HANDLE,
    psz_property: PCWSTR,
    pb_input: *const u8,
    cb_input: u32,
    dw_flags: u32,
) -> HRESULT {
    guard("SetProviderProperty", || {
        let provider = provider(h_provider)?;
        // SAFETY: the property name is a NUL-terminated string.
        let name = unsafe { required(psz_property)? };
        // SAFETY: pbInput holds cbInput bytes.
        let value = unsafe { bytes(pb_input, cb_input) };
        ksp().set_provider_property(&provider, &name, value, dw_flags)
    })
}

unsafe extern "system" fn set_key_property(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    psz_property: PCWSTR,
    pb_input: *const u8,
    cb_input: u32,
    dw_flags: u32,
) -> HRESULT {
    guard("SetKeyProperty", || {
        let key = key(h_key)?;
        // SAFETY: the property name is a NUL-terminated string.
        let name = unsafe { required(psz_property)? };
        // SAFETY: pbInput holds cbInput bytes.
        let value = unsafe { bytes(pb_input, cb_input) };
        ksp().set_key_property(&key, &name, value, dw_flags)
    })
}

unsafe extern "system" fn finalize_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_key: NCRYPT_KEY_HANDLE,
    _flags: u32,
) -> HRESULT {
    guard("FinalizeKey", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn delete_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_key: NCRYPT_KEY_HANDLE,
    _flags: u32,
) -> HRESULT {
    // Deleting would need the card's management key.
    guard("DeleteKey", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn free_provider(h_provider: NCRYPT_PROV_HANDLE) -> HRESULT {
    guard("FreeProvider", || {
        let mut objects = lock(objects());
        match objects.map.remove(&h_provider) {
            Some(Object::Provider(_)) => {
                objects.providers -= 1;
                if objects.providers == 0 {
                    drop(objects);
                    ksp().release();
                }
                Ok(())
            }
            Some(other) => {
                objects.map.insert(h_provider, other);
                Err(Status::NTE_INVALID_HANDLE)
            }
            None => Err(Status::NTE_INVALID_HANDLE),
        }
    })
}

unsafe extern "system" fn free_key(_h_provider: NCRYPT_PROV_HANDLE, h_key: NCRYPT_KEY_HANDLE) -> HRESULT {
    guard("FreeKey", || {
        let mut objects = lock(objects());
        match objects.map.remove(&h_key) {
            Some(Object::Key(_)) => Ok(()),
            Some(other) => {
                objects.map.insert(h_key, other);
                Err(Status::NTE_INVALID_HANDLE)
            }
            None => Err(Status::NTE_INVALID_HANDLE),
        }
    })
}

unsafe extern "system" fn free_secret(_h_provider: NCRYPT_PROV_HANDLE, h_secret: NCRYPT_SECRET_HANDLE) -> HRESULT {
    guard("FreeSecret", || {
        let mut objects = lock(objects());
        match objects.map.remove(&h_secret) {
            Some(Object::Secret(_)) => Ok(()),
            Some(other) => {
                objects.map.insert(h_secret, other);
                Err(Status::NTE_INVALID_HANDLE)
            }
            None => Err(Status::NTE_INVALID_HANDLE),
        }
    })
}

unsafe extern "system" fn free_buffer(pv_input: *mut c_void) -> HRESULT {
    guard("FreeBuffer", || match lock(buffers()).remove(&(pv_input as usize)) {
        Some(_) => Ok(()),
        None => Err(Status::NTE_INVALID_PARAMETER),
    })
}

unsafe extern "system" fn encrypt(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_key: NCRYPT_KEY_HANDLE,
    _pb_input: *const u8,
    _cb_input: u32,
    _padding: *const c_void,
    _pb_output: *mut u8,
    _cb_output: u32,
    _pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    // Encryption uses only the public key; callers do it with the
    // certificate through BCrypt.
    guard("Encrypt", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn decrypt(
    h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    pb_input: *const u8,
    cb_input: u32,
    p_padding_info: *const c_void,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> HRESULT {
    guard("Decrypt", || {
        let provider = provider(h_provider).ok();
        let key = key(h_key)?;
        // SAFETY: pPaddingInfo matches the padding flag, as NCryptDecrypt requires.
        let padding = unsafe { decrypt_padding(p_padding_info, dw_flags)? };
        if pb_output.is_null() {
            // SAFETY: pcbResult is writable.
            return unsafe { put_u32(pcb_result, ksp().decrypt_len(&key, &padding)?) };
        }
        // SAFETY: pbInput holds cbInput bytes.
        let input = unsafe { bytes(pb_input, cb_input) };
        let plain = ksp().decrypt(provider.as_deref(), key.card()?, &padding, input, dw_flags)?;
        // SAFETY: pbOutput holds cbOutput bytes; pcbResult is writable.
        unsafe { output(&plain, pb_output, cb_output, pcb_result) }
    })
}

unsafe extern "system" fn is_alg_supported(
    _h_provider: NCRYPT_PROV_HANDLE,
    psz_alg_id: PCWSTR,
    _flags: u32,
) -> HRESULT {
    guard("IsAlgSupported", || {
        // SAFETY: the algorithm name is a NUL-terminated string.
        let name = unsafe { required(psz_alg_id)? };
        if provider::is_algorithm_supported(&name) {
            Ok(())
        } else {
            Err(Status::NTE_NOT_SUPPORTED)
        }
    })
}

unsafe extern "system" fn enum_algorithms(
    _h_provider: NCRYPT_PROV_HANDLE,
    dw_operations: u32,
    pdw_count: *mut u32,
    pp_list: *mut *mut NCryptAlgorithmName,
    _flags: u32,
) -> HRESULT {
    guard("EnumAlgorithms", || {
        if pdw_count.is_null() || pp_list.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        let found = provider::algorithms(dw_operations);
        let mut names: Vec<Vec<u16>> = found.iter().map(|a| wide(a.name)).collect();
        let entries: Vec<NCryptAlgorithmName> = found
            .iter()
            .zip(names.iter_mut())
            .map(|(a, name)| NCryptAlgorithmName {
                pszName: name.as_mut_ptr(),
                dwClass: a.class,
                dwAlgOperations: a.operations,
                dwFlags: 0,
            })
            .collect();
        let mut list = Box::new(AlgorithmList { entries, _names: names });
        let first = if list.entries.is_empty() {
            std::ptr::null_mut()
        } else {
            list.entries.as_mut_ptr()
        };
        if !first.is_null() {
            lock(buffers()).insert(first as usize, list as Box<dyn Any + Send>);
        }
        // SAFETY: both pointers checked non-NULL.
        unsafe {
            pp_list.write_unaligned(first);
            put_u32(pdw_count, found.len())?;
        }
        Ok(())
    })
}

unsafe extern "system" fn enum_keys(
    h_provider: NCRYPT_PROV_HANDLE,
    psz_scope: PCWSTR,
    pp_key_name: *mut *mut NCryptKeyName,
    pp_enum_state: *mut *mut c_void,
    _flags: u32,
) -> HRESULT {
    guard("EnumKeys", || {
        let provider = provider(h_provider)?;
        if pp_key_name.is_null() || pp_enum_state.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        // SAFETY: checked non-NULL; on the first call it holds NULL.
        let mut state = unsafe { pp_enum_state.read_unaligned() } as usize;
        if state == 0 {
            // The smart card form of a scope, `\\.\<reader>\`, names a reader.
            // SAFETY: NULL or a NUL-terminated string.
            let scope = unsafe { wide_str(psz_scope) };
            let reader = scope
                .as_deref()
                .and_then(|s| s.strip_prefix(r"\\.\"))
                .map(|s| s.trim_end_matches('\\').to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| lock(&provider.reader).clone());
            let keys = ksp().enum_keys(reader.as_deref())?;
            let boxed = Box::new(Mutex::new(EnumState { keys, next: 0 }));
            state = &*boxed as *const Mutex<EnumState> as usize;
            lock(buffers()).insert(state, boxed as Box<dyn Any + Send>);
            // SAFETY: checked non-NULL.
            unsafe { pp_enum_state.write_unaligned(state as *mut c_void) };
        }
        let next = {
            let held = lock(buffers());
            let enum_state = held
                .get(&state)
                .and_then(|b| b.downcast_ref::<Mutex<EnumState>>())
                .ok_or(Status::NTE_INVALID_PARAMETER)?;
            let mut enum_state = lock(enum_state);
            let Some((_, info)) = enum_state.keys.get(enum_state.next) else {
                return Err(Status::NTE_NO_MORE_ITEMS);
            };
            let entry = (info.name(), info.cng_algorithm(), legacy_key_spec(info));
            enum_state.next += 1;
            entry
        };
        let (name, algorithm, spec) = next;
        let mut buffer = Box::new(KeyNameBuffer {
            header: NCryptKeyName {
                pszName: std::ptr::null_mut(),
                pszAlgid: std::ptr::null_mut(),
                dwLegacyKeySpec: spec,
                dwFlags: 0,
            },
            name: wide(&name),
            algorithm: wide(algorithm),
        });
        buffer.header.pszName = buffer.name.as_mut_ptr();
        buffer.header.pszAlgid = buffer.algorithm.as_mut_ptr();
        let header = &mut buffer.header as *mut NCryptKeyName;
        lock(buffers()).insert(header as usize, buffer as Box<dyn Any + Send>);
        // SAFETY: checked non-NULL.
        unsafe { pp_key_name.write_unaligned(header) };
        Ok(())
    })
}

unsafe extern "system" fn import_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_import_key: NCRYPT_KEY_HANDLE,
    psz_blob_type: PCWSTR,
    _parameters: *const BCryptBufferDesc,
    ph_key: *mut NCRYPT_KEY_HANDLE,
    pb_data: *const u8,
    cb_data: u32,
    _flags: u32,
) -> HRESULT {
    guard("ImportKey", || {
        if h_import_key != 0 {
            return Err(Status::NTE_NOT_SUPPORTED);
        }
        if ph_key.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        // SAFETY: the blob type is a NUL-terminated string.
        let blob_type = unsafe { required(psz_blob_type)? };
        // SAFETY: pbData holds cbData bytes.
        let data = unsafe { bytes(pb_data, cb_data) };
        let key = ksp().import_key(&blob_type, data)?;
        let handle = insert(Object::Key(Arc::new(key)));
        // SAFETY: checked non-NULL.
        unsafe { ph_key.write_unaligned(handle) };
        Ok(())
    })
}

unsafe extern "system" fn export_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    h_export_key: NCRYPT_KEY_HANDLE,
    psz_blob_type: PCWSTR,
    _parameters: *const BCryptBufferDesc,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    guard("ExportKey", || {
        if h_export_key != 0 {
            return Err(Status::NTE_NOT_SUPPORTED);
        }
        let key = key(h_key)?;
        // SAFETY: the blob type is a NUL-terminated string.
        let blob_type = unsafe { required(psz_blob_type)? };
        let blob = ksp().export_key(&key, &blob_type)?;
        // SAFETY: pbOutput holds cbOutput bytes or is NULL; pcbResult is writable.
        unsafe { output(&blob, pb_output, cb_output, pcb_result) }
    })
}

unsafe extern "system" fn sign_hash(
    h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    p_padding_info: *const c_void,
    pb_hash_value: *const u8,
    cb_hash_value: u32,
    pb_signature: *mut u8,
    cb_signature: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> HRESULT {
    guard("SignHash", || {
        let provider = provider(h_provider).ok();
        let key = key(h_key)?;
        // SAFETY: pPaddingInfo matches the padding flag, as NCryptSignHash requires.
        let padding = unsafe { sign_padding(p_padding_info, dw_flags)? };
        let len = ksp().signature_len(&key)?;
        if pb_signature.is_null() {
            // SAFETY: pcbResult is writable.
            return unsafe { put_u32(pcb_result, len) };
        }
        if (cb_signature as usize) < len {
            // SAFETY: pcbResult is writable.
            unsafe { put_u32(pcb_result, len)? };
            return Err(Status::NTE_BUFFER_TOO_SMALL);
        }
        // SAFETY: pbHashValue holds cbHashValue bytes.
        let input = unsafe { bytes(pb_hash_value, cb_hash_value) };
        let signature = ksp().sign(provider.as_deref(), key.card()?, &padding, input, dw_flags)?;
        // SAFETY: pbSignature holds cbSignature bytes; pcbResult is writable.
        unsafe { output(&signature, pb_signature, cb_signature, pcb_result) }
    })
}

unsafe extern "system" fn verify_signature(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_key: NCRYPT_KEY_HANDLE,
    p_padding_info: *const c_void,
    pb_hash_value: *const u8,
    cb_hash_value: u32,
    pb_signature: *const u8,
    cb_signature: u32,
    dw_flags: u32,
) -> HRESULT {
    guard("VerifySignature", || {
        let key = key(h_key)?;
        // SAFETY: pPaddingInfo matches the padding flag.
        let padding = unsafe { sign_padding(p_padding_info, dw_flags)? };
        // SAFETY: both buffers hold the stated number of bytes.
        let (input, signature) = unsafe { (bytes(pb_hash_value, cb_hash_value), bytes(pb_signature, cb_signature)) };
        ksp().verify(&key, &padding, input, signature)
    })
}

unsafe extern "system" fn prompt_user(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_key: NCRYPT_KEY_HANDLE,
    _psz_operation: PCWSTR,
    _flags: u32,
) -> HRESULT {
    guard("PromptUser", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn notify_change_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    _ph_event: *mut HANDLE,
    _flags: u32,
) -> HRESULT {
    guard("NotifyChangeKey", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn secret_agreement(
    h_provider: NCRYPT_PROV_HANDLE,
    h_priv_key: NCRYPT_KEY_HANDLE,
    h_pub_key: NCRYPT_KEY_HANDLE,
    ph_agreed_secret: *mut NCRYPT_SECRET_HANDLE,
    dw_flags: u32,
) -> HRESULT {
    guard("SecretAgreement", || {
        let provider = provider(h_provider).ok();
        let private = key(h_priv_key)?;
        let public = key(h_pub_key)?;
        if ph_agreed_secret.is_null() {
            return Err(Status::NTE_INVALID_PARAMETER);
        }
        if dw_flags & !flags::NCRYPT_SILENT_FLAG != 0 {
            return Err(Status::NTE_BAD_FLAGS);
        }
        let secret = ksp().secret_agreement(provider.as_deref(), private.card()?, &public, dw_flags)?;
        let handle = insert(Object::Secret(Arc::new(secret)));
        // SAFETY: checked non-NULL.
        unsafe { ph_agreed_secret.write_unaligned(handle) };
        Ok(())
    })
}

unsafe extern "system" fn derive_key(
    _h_provider: NCRYPT_PROV_HANDLE,
    h_shared_secret: NCRYPT_SECRET_HANDLE,
    pwsz_kdf: PCWSTR,
    p_parameter_list: *const BCryptBufferDesc,
    pb_derived_key: *mut u8,
    cb_derived_key: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> HRESULT {
    guard("DeriveKey", || {
        let secret = secret(h_shared_secret)?;
        // SAFETY: the KDF name is a NUL-terminated string.
        let kdf = unsafe { required(pwsz_kdf)? };
        // SAFETY: NULL or a valid BCryptBufferDesc for the duration of the call.
        let list = unsafe { buffer_list(p_parameter_list)? };
        let want = (!pb_derived_key.is_null()).then_some(cb_derived_key as usize);
        // NCRYPT_SILENT_FLAG may come along; deriving never needs the card.
        let kdf_flags = dw_flags & !flags::NCRYPT_SILENT_FLAG;
        let derived = ksp().derive_key(&secret, &kdf, &list, want, kdf_flags)?;
        if pb_derived_key.is_null() {
            // SAFETY: pcbResult is writable.
            return unsafe { put_u32(pcb_result, derived.len()) };
        }
        // BCryptDeriveKey copies only what fits for these KDFs.
        let n = derived.len().min(cb_derived_key as usize);
        // SAFETY: pbDerivedKey holds cbDerivedKey >= n bytes.
        unsafe { std::ptr::copy_nonoverlapping(derived.as_ptr(), pb_derived_key, n) };
        // SAFETY: pcbResult is writable.
        unsafe { put_u32(pcb_result, n) }
    })
}

unsafe extern "system" fn key_derivation(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_key: NCRYPT_KEY_HANDLE,
    _parameters: *const BCryptBufferDesc,
    _pb_derived_key: *mut u8,
    _cb_derived_key: u32,
    _pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    guard("KeyDerivation", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn create_claim(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_subject_key: NCRYPT_KEY_HANDLE,
    _h_authority_key: NCRYPT_KEY_HANDLE,
    _claim_type: u32,
    _parameters: *const BCryptBufferDesc,
    _pb_claim: *mut u8,
    _cb_claim: u32,
    _pcb_result: *mut u32,
    _flags: u32,
) -> HRESULT {
    guard("CreateClaim", || Err(Status::NTE_NOT_SUPPORTED))
}

unsafe extern "system" fn verify_claim(
    _h_provider: NCRYPT_PROV_HANDLE,
    _h_subject_key: NCRYPT_KEY_HANDLE,
    _h_authority_key: NCRYPT_KEY_HANDLE,
    _claim_type: u32,
    _parameters: *const BCryptBufferDesc,
    _pb_claim: *const u8,
    _cb_claim: u32,
    _output: *mut BCryptBufferDesc,
    _flags: u32,
) -> HRESULT {
    guard("VerifyClaim", || Err(Status::NTE_NOT_SUPPORTED))
}

/// The function table, built once and never freed. Interface version 1.0:
/// the provider implements the version 1 functions, and the later entries
/// (key derivation, claims) only refuse.
fn table() -> *mut NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
    static TABLE: OnceLock<usize> = OnceLock::new();
    *TABLE.get_or_init(|| {
        let table = NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
            Version: BCRYPT_INTERFACE_VERSION {
                MajorVersion: 1,
                MinorVersion: 0,
            },
            OpenProvider: Some(open_provider),
            OpenKey: Some(open_key),
            CreatePersistedKey: Some(create_persisted_key),
            GetProviderProperty: Some(get_provider_property),
            GetKeyProperty: Some(get_key_property),
            SetProviderProperty: Some(set_provider_property),
            SetKeyProperty: Some(set_key_property),
            FinalizeKey: Some(finalize_key),
            DeleteKey: Some(delete_key),
            FreeProvider: Some(free_provider),
            FreeKey: Some(free_key),
            FreeBuffer: Some(free_buffer),
            Encrypt: Some(encrypt),
            Decrypt: Some(decrypt),
            IsAlgSupported: Some(is_alg_supported),
            EnumAlgorithms: Some(enum_algorithms),
            EnumKeys: Some(enum_keys),
            ImportKey: Some(import_key),
            ExportKey: Some(export_key),
            SignHash: Some(sign_hash),
            VerifySignature: Some(verify_signature),
            PromptUser: Some(prompt_user),
            NotifyChangeKey: Some(notify_change_key),
            SecretAgreement: Some(secret_agreement),
            DeriveKey: Some(derive_key),
            FreeSecret: Some(free_secret),
            KeyDerivation: Some(key_derivation),
            CreateClaim: Some(create_claim),
            VerifyClaim: Some(verify_claim),
        };
        Box::into_raw(Box::new(table)) as usize
    }) as *mut NCRYPT_KEY_STORAGE_FUNCTION_TABLE
}

/// The provider DLL's one export. CNG calls it after loading pqksp.dll.
///
/// # Safety
/// `pp_function_table` is NULL or valid for a write of a pointer.
#[no_mangle]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _psz_provider_name: PCWSTR,
    pp_function_table: *mut *mut NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    _flags: u32,
) -> NTSTATUS {
    if pp_function_table.is_null() {
        return Status::NTE_INVALID_PARAMETER.0;
    }
    log::write(format_args!(
        "GetKeyStorageInterface, pqksp {}",
        env!("CARGO_PKG_VERSION")
    ));
    // SAFETY: checked non-NULL; the router passes a place for the pointer.
    unsafe { pp_function_table.write_unaligned(table()) };
    0
}
