//! The PKCS #11 C API: every entry point, the 2.40, 3.0 and 3.2 function
//! lists and the interfaces.
//!
//! This is the only module with `unsafe` code. Each entry point copies its
//! C arguments into Rust values (checking for null pointers and lengths),
//! calls the safe core in `module`, and writes the results back. A panic
//! never crosses the boundary: it becomes CKR_GENERAL_ERROR.
//!
//! The safety contract of every `unsafe extern "C"` function here is the
//! PKCS #11 specification's: pointers the caller passes are valid for the
//! lengths it gives, and output pointers are writable.
#![allow(non_snake_case, clippy::missing_safety_doc, clippy::too_many_arguments)]

use std::ffi::{c_void, CStr};
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use cryptoki_sys::*;

use crate::attr::Template;
use crate::error::{fail, Error, Result};
use crate::mechanism::{param_shape, Mechanism, Param, ParamShape};
use crate::module::{self, Lookup, Out};
use crate::readers;

/// Run an entry point's body, catching panics.
fn entry(body: impl FnOnce() -> Result<()>) -> CK_RV {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => CKR_OK,
        Ok(Err(e)) => e.rv(),
        Err(_) => CKR_GENERAL_ERROR,
    }
}

fn to_usize(value: CK_ULONG) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::Rv(CKR_ARGUMENTS_BAD))
}

fn to_ulong(value: usize) -> CK_ULONG {
    CK_ULONG::try_from(value).unwrap_or(CK_UNAVAILABLE_INFORMATION)
}

/// Copy a value out of caller memory.
///
/// SAFETY (for callers): `ptr` is null or valid for one `T`. Structures may
/// be packed (Windows), so the read is unaligned.
unsafe fn read<T: Copy>(ptr: *const T) -> Result<T> {
    if ptr.is_null() {
        return fail(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null, and valid for a `T` by this function's contract.
    Ok(unsafe { ptr.read_unaligned() })
}

/// Write a value into caller memory.
///
/// SAFETY (for callers): `ptr` is null or valid for writing one `T`.
unsafe fn write<T>(ptr: *mut T, value: T) -> Result<()> {
    if ptr.is_null() {
        return fail(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null, and writable by this function's contract.
    unsafe { ptr.write_unaligned(value) };
    Ok(())
}

/// Borrow a caller's byte buffer.
///
/// SAFETY (for callers): `ptr` is valid for `len` bytes, or `len` is 0, for
/// the lifetime `'a`, and nothing writes to it meanwhile.
unsafe fn bytes<'a>(ptr: *const CK_BYTE, len: CK_ULONG) -> Result<&'a [u8]> {
    let len = to_usize(len)?;
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return fail(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null and valid for `len` bytes by this function's contract.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Copy a caller's attribute template.
///
/// SAFETY (for callers): `ptr` is valid for `count` attributes whose values
/// are valid for their lengths.
unsafe fn template(ptr: *const CK_ATTRIBUTE, count: CK_ULONG) -> Result<Template> {
    let count = to_usize(count)?;
    if count == 0 {
        return Ok(Template::default());
    }
    if ptr.is_null() {
        return fail(CKR_ARGUMENTS_BAD);
    }
    let mut attrs = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: `i < count`, and the array holds `count` attributes.
        let attr = unsafe { ptr.add(i).read_unaligned() };
        // SAFETY: the attribute's value is valid for its length (PKCS #11).
        let value = unsafe { bytes(attr.pValue as *const CK_BYTE, attr.ulValueLen)? };
        attrs.push((attr.type_, value.to_vec()));
    }
    Ok(Template(attrs))
}

/// Read a mechanism and its parameter.
///
/// SAFETY (for callers): `ptr` is null or a valid CK_MECHANISM whose
/// parameter, if any, is valid for its length.
unsafe fn mechanism(ptr: *const CK_MECHANISM) -> Result<Mechanism> {
    // SAFETY: forwarded from this function's contract.
    let m = unsafe { read(ptr)? };
    let len = to_usize(m.ulParameterLen)?;
    let param = if m.pParameter.is_null() || len == 0 {
        Param::None
    } else {
        // SAFETY: each arm reads a parameter structure only after checking
        // that the caller's buffer has exactly its size; pointers inside
        // are valid for their lengths (PKCS #11).
        unsafe {
            match param_shape(m.mechanism) {
                ParamShape::Pss if len == size_of::<CK_RSA_PKCS_PSS_PARAMS>() => {
                    let p = read(m.pParameter as *const CK_RSA_PKCS_PSS_PARAMS)?;
                    Param::Pss {
                        hash: p.hashAlg,
                        mgf: p.mgf,
                        salt_len: p.sLen,
                    }
                }
                ParamShape::Oaep if len == size_of::<CK_RSA_PKCS_OAEP_PARAMS>() => {
                    let p = read(m.pParameter as *const CK_RSA_PKCS_OAEP_PARAMS)?;
                    Param::Oaep {
                        hash: p.hashAlg,
                        mgf: p.mgf,
                        source: p.source,
                        label: bytes(p.pSourceData as *const CK_BYTE, p.ulSourceDataLen)?.to_vec(),
                    }
                }
                ParamShape::Ecdh1 if len == size_of::<CK_ECDH1_DERIVE_PARAMS>() => {
                    let p = read(m.pParameter as *const CK_ECDH1_DERIVE_PARAMS)?;
                    Param::Ecdh1 {
                        kdf: p.kdf,
                        shared: bytes(p.pSharedData, p.ulSharedDataLen)?.to_vec(),
                        public: bytes(p.pPublicData, p.ulPublicDataLen)?.to_vec(),
                    }
                }
                ParamShape::SignContext if len == size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() => {
                    let p = read(m.pParameter as *const CK_SIGN_ADDITIONAL_CONTEXT)?;
                    Param::SignContext {
                        hedge: p.hedgeVariant,
                        context: bytes(p.pContext, p.ulContextLen)?.to_vec(),
                    }
                }
                _ => Param::Unexpected,
            }
        }
    };
    Mechanism::new(m.mechanism, param)
}

/// The room in a caller's output buffer: `None` when it only asks for the
/// length.
///
/// SAFETY (for callers): `len` is null or valid for one CK_ULONG.
unsafe fn capacity(out: *mut CK_BYTE, len: *mut CK_ULONG) -> Result<Option<usize>> {
    // SAFETY: forwarded from this function's contract.
    let room = unsafe { read(len)? };
    if out.is_null() {
        Ok(None)
    } else {
        Ok(Some(to_usize(room)?))
    }
}

/// Deliver a result the way PKCS #11 section 5.2 describes: the length, or
/// the bytes and their length, or CKR_BUFFER_TOO_SMALL with the length.
///
/// SAFETY (for callers): `len` is valid for one CK_ULONG, and when the
/// result holds data, `out` is valid for at least that many bytes (the
/// core only returns data that fits the capacity the caller gave).
unsafe fn deliver(result: Result<Out>, out: *mut CK_BYTE, len: *mut CK_ULONG) -> Result<()> {
    match result {
        Ok(Out::Len(needed)) => {
            // SAFETY: forwarded from this function's contract.
            unsafe { write(len, to_ulong(needed)) }
        }
        Ok(Out::Data(data)) => {
            if !data.is_empty() {
                if out.is_null() {
                    return fail(CKR_ARGUMENTS_BAD);
                }
                // SAFETY: `out` has room for `data` (checked by the core
                // against the capacity the caller declared).
                unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
            }
            // SAFETY: forwarded from this function's contract.
            unsafe { write(len, to_ulong(data.len())) }
        }
        Err(Error::BufferTooSmall(needed)) => {
            // SAFETY: forwarded from this function's contract.
            unsafe { write(len, to_ulong(needed))? };
            Err(Error::BufferTooSmall(needed))
        }
        Err(e) => Err(e),
    }
}

/// Deliver a list of CK_ULONG-sized items (slots, mechanisms).
///
/// SAFETY (for callers): `count` is valid for one CK_ULONG and `list` is
/// null or valid for `*count` items.
unsafe fn deliver_list(items: &[CK_ULONG], list: *mut CK_ULONG, count: *mut CK_ULONG) -> Result<()> {
    // SAFETY: forwarded from this function's contract.
    let room = unsafe { read(count)? };
    // SAFETY: as above.
    unsafe { write(count, to_ulong(items.len()))? };
    if list.is_null() {
        return Ok(());
    }
    if to_usize(room)? < items.len() {
        return fail(CKR_BUFFER_TOO_SMALL);
    }
    // SAFETY: the caller's list holds `room >= items.len()` items.
    unsafe { ptr::copy_nonoverlapping(items.as_ptr(), list, items.len()) };
    Ok(())
}

/// A space-padded, not NUL-terminated field, cut at a character boundary.
fn padded<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [b' '; N];
    let mut end = text.len().min(N);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out[..end].copy_from_slice(&text.as_bytes()[..end]);
    out
}

fn not_supported() -> CK_RV {
    entry(|| module::with(|_| fail(CKR_FUNCTION_NOT_SUPPORTED)))
}

const VERSION_2_40: CK_VERSION = CK_VERSION { major: 2, minor: 40 };
const VERSION_3_0: CK_VERSION = CK_VERSION { major: 3, minor: 0 };
const VERSION_3_2: CK_VERSION = CK_VERSION { major: 3, minor: 2 };

fn library_version() -> CK_VERSION {
    let part = |s: &str| s.parse::<u8>().unwrap_or(0);
    CK_VERSION {
        major: part(env!("CARGO_PKG_VERSION_MAJOR")),
        minor: part(env!("CARGO_PKG_VERSION_MINOR")),
    }
}

// ----- general purpose -------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_Initialize(pInitArgs: CK_VOID_PTR) -> CK_RV {
    entry(|| {
        if !pInitArgs.is_null() {
            // SAFETY: a non-null argument points to CK_C_INITIALIZE_ARGS.
            let args = unsafe { read(pInitArgs as *const CK_C_INITIALIZE_ARGS)? };
            if !args.pReserved.is_null() {
                return fail(CKR_ARGUMENTS_BAD);
            }
            // Copies first: on Windows the structure is packed, and a method
            // call on a packed field would borrow it.
            let given = [
                { args.CreateMutex }.is_some(),
                { args.DestroyMutex }.is_some(),
                { args.LockMutex }.is_some(),
                { args.UnlockMutex }.is_some(),
            ];
            if given.contains(&true) && given.contains(&false) {
                return fail(CKR_ARGUMENTS_BAD);
            }
            // The module locks with the operating system's primitives; it
            // cannot use only the application's.
            if given[0] && args.flags & CKF_OS_LOCKING_OK == 0 {
                return fail(CKR_CANT_LOCK);
            }
        }
        module::initialize(readers::system())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Finalize(pReserved: CK_VOID_PTR) -> CK_RV {
    entry(|| {
        if !pReserved.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        module::finalize()
    })
}

fn get_info(info: *mut CK_INFO, version: CK_VERSION) -> CK_RV {
    entry(|| {
        module::with(|_| Ok(()))?;
        let value = CK_INFO {
            cryptokiVersion: version,
            manufacturerID: padded("SafeCAC"),
            flags: 0,
            libraryDescription: padded("SafeCAC PIV PKCS#11 module"),
            libraryVersion: library_version(),
        };
        // SAFETY: `info` is the caller's CK_INFO pointer.
        unsafe { write(info, value) }
    })
}

/// C_GetInfo reports the version of the interface the caller came through.
#[no_mangle]
pub unsafe extern "C" fn C_GetInfo(pInfo: CK_INFO_PTR) -> CK_RV {
    get_info(pInfo, VERSION_3_2)
}

unsafe extern "C" fn get_info_3_0(pInfo: CK_INFO_PTR) -> CK_RV {
    get_info(pInfo, VERSION_3_0)
}

unsafe extern "C" fn get_info_2_40(pInfo: CK_INFO_PTR) -> CK_RV {
    get_info(pInfo, VERSION_2_40)
}

#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    entry(|| {
        let list = &FUNCTION_LIST_2_40 as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST;
        // SAFETY: the caller's pointer receives a pointer to a static.
        unsafe { write(ppFunctionList, list) }
    })
}

const INTERFACE_NAME: &[u8; 8] = b"PKCS 11\0";

/// The interfaces C_GetInterfaceList and C_GetInterface hand out.
struct Interfaces([CK_INTERFACE; 2]);

// SAFETY: the interfaces hold pointers to immutable statics only (the name
// and the function lists); nothing ever writes through them.
unsafe impl Sync for Interfaces {}

static INTERFACES: Interfaces = Interfaces([
    CK_INTERFACE {
        pInterfaceName: INTERFACE_NAME.as_ptr() as *mut CK_UTF8CHAR,
        pFunctionList: &FUNCTION_LIST_3_2 as *const CK_FUNCTION_LIST_3_2 as *mut c_void,
        flags: 0,
    },
    CK_INTERFACE {
        pInterfaceName: INTERFACE_NAME.as_ptr() as *mut CK_UTF8CHAR,
        pFunctionList: &FUNCTION_LIST_3_0 as *const CK_FUNCTION_LIST_3_0 as *mut c_void,
        flags: 0,
    },
]);

const INTERFACE_VERSIONS: [CK_VERSION; 2] = [VERSION_3_2, VERSION_3_0];

#[no_mangle]
pub unsafe extern "C" fn C_GetInterfaceList(pInterfacesList: CK_INTERFACE_PTR, pulCount: CK_ULONG_PTR) -> CK_RV {
    entry(|| {
        let interfaces = &INTERFACES.0;
        // SAFETY: `pulCount` is the caller's count.
        let room = unsafe { read(pulCount)? };
        // SAFETY: as above.
        unsafe { write(pulCount, to_ulong(interfaces.len()))? };
        if pInterfacesList.is_null() {
            return Ok(());
        }
        if to_usize(room)? < interfaces.len() {
            return fail(CKR_BUFFER_TOO_SMALL);
        }
        for (i, interface) in interfaces.iter().enumerate() {
            // SAFETY: the caller's list holds `room >= len` interfaces.
            unsafe { pInterfacesList.add(i).write_unaligned(*interface) };
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetInterface(
    pInterfaceName: CK_UTF8CHAR_PTR,
    pVersion: CK_VERSION_PTR,
    ppInterface: CK_INTERFACE_PTR_PTR,
    flags: CK_FLAGS,
) -> CK_RV {
    entry(|| {
        if !pInterfaceName.is_null() {
            // SAFETY: a non-null name is a NUL-terminated string (PKCS #11).
            let name = unsafe { CStr::from_ptr(pInterfaceName as *const std::ffi::c_char) };
            if name.to_bytes_with_nul() != INTERFACE_NAME {
                return fail(CKR_ARGUMENTS_BAD);
            }
        }
        let wanted = if pVersion.is_null() {
            None
        } else {
            // SAFETY: a non-null version points to a CK_VERSION.
            Some(unsafe { read(pVersion)? })
        };
        let index = INTERFACE_VERSIONS
            .iter()
            .position(|v| wanted.is_none_or(|w| (w.major, w.minor) == (v.major, v.minor)))
            .filter(|&i| INTERFACES.0[i].flags & flags == flags)
            .ok_or(CKR_ARGUMENTS_BAD)?;
        let interface = &INTERFACES.0[index] as *const CK_INTERFACE as *mut CK_INTERFACE;
        // SAFETY: the caller's pointer receives a pointer to a static.
        unsafe { write(ppInterface, interface) }
    })
}

// ----- slots and tokens ------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotList(
    tokenPresent: CK_BBOOL,
    pSlotList: CK_SLOT_ID_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        if pulCount.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // The list of readers is refreshed on the call that sizes the list.
        let slots = module::with(|m| Ok(m.slot_list(tokenPresent != CK_FALSE, pSlotList.is_null())))?;
        // SAFETY: the caller's list and count.
        unsafe { deliver_list(&slots, pSlotList, pulCount) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: CK_SLOT_INFO_PTR) -> CK_RV {
    entry(|| {
        if pInfo.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let info = module::with(|m| m.slot_info(slotID))?;
        let value = CK_SLOT_INFO {
            slotDescription: padded(&info.description),
            manufacturerID: padded("SafeCAC"),
            flags: CKF_REMOVABLE_DEVICE | CKF_HW_SLOT | if info.token_present { CKF_TOKEN_PRESENT } else { 0 },
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
        };
        // SAFETY: the caller's CK_SLOT_INFO.
        unsafe { write(pInfo, value) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: CK_TOKEN_INFO_PTR) -> CK_RV {
    entry(|| {
        if pInfo.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let info = module::with(|m| m.token_info(slotID))?;
        let value = CK_TOKEN_INFO {
            label: padded(&info.label),
            manufacturerID: padded("Unknown"),
            model: padded(&info.model),
            serialNumber: padded(&info.serial),
            flags: info.flags,
            ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
            ulSessionCount: to_ulong(info.sessions),
            ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
            ulRwSessionCount: to_ulong(info.rw_sessions),
            ulMaxPinLen: pqpiv_core::consts::PIN_LEN as CK_ULONG,
            ulMinPinLen: pqpiv_core::consts::PIN_MIN_DIGITS as CK_ULONG,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
            utcTime: [b' '; 16],
        };
        // SAFETY: the caller's CK_TOKEN_INFO.
        unsafe { write(pInfo, value) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismList(
    slotID: CK_SLOT_ID,
    pMechanismList: CK_MECHANISM_TYPE_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        if pulCount.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let mechanisms = module::with(|m| m.mechanisms(slotID))?;
        // SAFETY: the caller's list and count.
        unsafe { deliver_list(&mechanisms, pMechanismList, pulCount) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slotID: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    pInfo: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    entry(|| {
        if pInfo.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let info = module::with(|m| m.mechanism_info(slotID, type_))?;
        let value = CK_MECHANISM_INFO {
            ulMinKeySize: info.min,
            ulMaxKeySize: info.max,
            flags: info.flags,
        };
        // SAFETY: the caller's CK_MECHANISM_INFO.
        unsafe { write(pInfo, value) }
    })
}

// ----- sessions ----------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    _pApplication: CK_VOID_PTR,
    _Notify: CK_NOTIFY,
    phSession: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    entry(|| {
        if phSession.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let handle = module::with(|m| m.open_session(slotID, flags))?;
        // SAFETY: the caller's handle pointer.
        unsafe { write(phSession, handle) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| module::with(|m| m.close_session(hSession)))
}

#[no_mangle]
pub unsafe extern "C" fn C_CloseAllSessions(slotID: CK_SLOT_ID) -> CK_RV {
    entry(|| module::with(|m| m.close_all_sessions(slotID)))
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSessionInfo(hSession: CK_SESSION_HANDLE, pInfo: CK_SESSION_INFO_PTR) -> CK_RV {
    entry(|| {
        if pInfo.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let info = module::with(|m| m.session_info(hSession))?;
        let value = CK_SESSION_INFO {
            slotID: info.slot,
            state: info.state,
            flags: info.flags,
            ulDeviceError: 0,
        };
        // SAFETY: the caller's CK_SESSION_INFO.
        unsafe { write(pInfo, value) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_SessionCancel(hSession: CK_SESSION_HANDLE, flags: CK_FLAGS) -> CK_RV {
    entry(|| module::with(|m| m.session_cancel(hSession, flags)))
}

#[no_mangle]
pub unsafe extern "C" fn C_GetSessionValidationFlags(
    hSession: CK_SESSION_HANDLE,
    type_: CK_SESSION_VALIDATION_FLAGS_TYPE,
    pFlags: CK_FLAGS_PTR,
) -> CK_RV {
    entry(|| {
        module::with(|m| m.check_session(hSession))?;
        if type_ != CKS_LAST_VALIDATION_OK {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // No operation of this module is a validated (FIPS 140) one.
        // SAFETY: the caller's flags pointer.
        unsafe { write(pFlags, 0) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: CK_UTF8CHAR_PTR,
    ulPinLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // No protected authentication path: the PIN comes from the caller.
        if pPin.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the PIN is valid for `ulPinLen` bytes.
        let pin = unsafe { bytes(pPin, ulPinLen)? };
        module::with(|m| m.login(hSession, userType, pin))
    })
}

/// PIV has one user and no user names, so the name is ignored.
#[no_mangle]
pub unsafe extern "C" fn C_LoginUser(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: CK_UTF8CHAR_PTR,
    ulPinLen: CK_ULONG,
    _pUsername: CK_UTF8CHAR_PTR,
    _ulUsernameLen: CK_ULONG,
) -> CK_RV {
    // SAFETY: same contract as C_Login.
    unsafe { C_Login(hSession, userType, pPin, ulPinLen) }
}

#[no_mangle]
pub unsafe extern "C" fn C_Logout(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| module::with(|m| m.logout(hSession)))
}

// ----- objects -------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_CreateObject(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
    phObject: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    entry(|| {
        if phObject.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller's template.
        let template = unsafe { template(pTemplate, ulCount)? };
        let handle = module::with(|m| m.create_object(hSession, template))?;
        // SAFETY: the caller's handle pointer.
        unsafe { write(phObject, handle) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DestroyObject(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE) -> CK_RV {
    entry(|| module::with(|m| m.destroy_object(hSession, hObject)))
}

#[no_mangle]
pub unsafe extern "C" fn C_GetObjectSize(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pulSize: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        module::with(|m| m.attributes(hSession, hObject, &[]))?;
        // SAFETY: the caller's size pointer.
        unsafe { write(pulSize, CK_UNAVAILABLE_INFORMATION) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    entry(|| {
        let count = to_usize(ulCount)?;
        if pTemplate.is_null() && count > 0 {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let mut wanted = Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: the caller's template holds `count` attributes.
            wanted.push(unsafe { pTemplate.add(i).read_unaligned() });
        }
        let kinds: Vec<CK_ATTRIBUTE_TYPE> = wanted.iter().map(|a| a.type_).collect();
        let found = module::with(|m| m.attributes(hSession, hObject, &kinds))?;
        // Every attribute is answered; the worst problem is returned.
        let mut rv = CKR_OK;
        let mut note = |code: CK_RV| {
            let rank = |c| match c {
                CKR_ATTRIBUTE_SENSITIVE => 3,
                CKR_ATTRIBUTE_TYPE_INVALID => 2,
                CKR_BUFFER_TOO_SMALL => 1,
                _ => 0,
            };
            if rank(code) > rank(rv) {
                rv = code;
            }
        };
        for (i, (attr, lookup)) in wanted.iter().zip(found).enumerate() {
            let len = match lookup {
                Lookup::Sensitive => {
                    note(CKR_ATTRIBUTE_SENSITIVE);
                    CK_UNAVAILABLE_INFORMATION
                }
                Lookup::Invalid => {
                    note(CKR_ATTRIBUTE_TYPE_INVALID);
                    CK_UNAVAILABLE_INFORMATION
                }
                Lookup::Value(value) if attr.pValue.is_null() => to_ulong(value.len()),
                Lookup::Value(value) if to_usize(attr.ulValueLen)? >= value.len() => {
                    // SAFETY: the caller's buffer holds `ulValueLen >= len` bytes.
                    unsafe { ptr::copy_nonoverlapping(value.as_ptr(), attr.pValue as *mut u8, value.len()) };
                    to_ulong(value.len())
                }
                Lookup::Value(_) => {
                    note(CKR_BUFFER_TOO_SMALL);
                    CK_UNAVAILABLE_INFORMATION
                }
            };
            // SAFETY: `i < count`; only the length field is written, unaligned
            // because the structure may be packed.
            unsafe { ptr::addr_of_mut!((*pTemplate.add(i)).ulValueLen).write_unaligned(len) };
        }
        if rv == CKR_OK {
            Ok(())
        } else {
            fail(rv)
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_SetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's template.
        let template = unsafe { template(pTemplate, ulCount)? };
        module::with(|m| m.set_attributes(hSession, hObject, template))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's template.
        let template = unsafe { template(pTemplate, ulCount)? };
        module::with(|m| m.find_init(hSession, template))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: CK_OBJECT_HANDLE_PTR,
    ulMaxObjectCount: CK_ULONG,
    pulObjectCount: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        let max = to_usize(ulMaxObjectCount)?;
        if pulObjectCount.is_null() || (phObject.is_null() && max > 0) {
            return fail(CKR_ARGUMENTS_BAD);
        }
        let found = module::with(|m| m.find(hSession, max))?;
        if !found.is_empty() {
            // SAFETY: the caller's array holds `max >= found.len()` handles.
            unsafe { ptr::copy_nonoverlapping(found.as_ptr(), phObject, found.len()) };
        }
        // SAFETY: the caller's count pointer.
        unsafe { write(pulObjectCount, to_ulong(found.len())) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| module::with(|m| m.find_final(hSession)))
}

// ----- signatures and verification -----------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's mechanism.
        let mechanism = unsafe { mechanism(pMechanism)? };
        module::with(|m| m.sign_init(hSession, mechanism, hKey))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data, buffer and length.
        unsafe {
            let data = bytes(pData, ulDataLen)?;
            let room = capacity(pSignature, pulSignatureLen)?;
            deliver(
                module::with(|m| m.sign(hSession, data, room)),
                pSignature,
                pulSignatureLen,
            )
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_SignUpdate(hSession: CK_SESSION_HANDLE, pPart: CK_BYTE_PTR, ulPartLen: CK_ULONG) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data.
        let part = unsafe { bytes(pPart, ulPartLen)? };
        module::with(|m| m.sign_update(hSession, part))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_SignFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's buffer and length.
        unsafe {
            let room = capacity(pSignature, pulSignatureLen)?;
            deliver(
                module::with(|m| m.sign_final(hSession, room)),
                pSignature,
                pulSignatureLen,
            )
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifyInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's mechanism.
        let mechanism = unsafe { mechanism(pMechanism)? };
        module::with(|m| m.verify_init(hSession, mechanism, hKey))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Verify(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data and signature.
        let (data, signature) = unsafe { (bytes(pData, ulDataLen)?, bytes(pSignature, ulSignatureLen)?) };
        module::with(|m| m.verify(hSession, data, signature))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifyUpdate(hSession: CK_SESSION_HANDLE, pPart: CK_BYTE_PTR, ulPartLen: CK_ULONG) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data.
        let part = unsafe { bytes(pPart, ulPartLen)? };
        module::with(|m| m.verify_update(hSession, part))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifyFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's signature.
        let signature = unsafe { bytes(pSignature, ulSignatureLen)? };
        module::with(|m| m.verify_final(hSession, signature))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifySignatureInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's mechanism and signature.
        let (mechanism, signature) = unsafe { (mechanism(pMechanism)?, bytes(pSignature, ulSignatureLen)?.to_vec()) };
        module::with(|m| m.verify_signature_init(hSession, mechanism, hKey, signature))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifySignature(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data.
        let data = unsafe { bytes(pData, ulDataLen)? };
        module::with(|m| m.verify_signature(hSession, data))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifySignatureUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data.
        let part = unsafe { bytes(pPart, ulPartLen)? };
        module::with(|m| m.verify_signature_update(hSession, part))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_VerifySignatureFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| module::with(|m| m.verify_signature_final(hSession)))
}

// ----- encryption and decryption ---------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_EncryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's mechanism.
        let mechanism = unsafe { mechanism(pMechanism)? };
        module::with(|m| m.encrypt_init(hSession, mechanism, hKey))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Encrypt(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pEncryptedData: CK_BYTE_PTR,
    pulEncryptedDataLen: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data, buffer and length.
        unsafe {
            let data = bytes(pData, ulDataLen)?;
            let room = capacity(pEncryptedData, pulEncryptedDataLen)?;
            deliver(
                module::with(|m| m.encrypt(hSession, data, room)),
                pEncryptedData,
                pulEncryptedDataLen,
            )
        }
    })
}

/// The RSA mechanisms are single-part: an update ends the operation.
fn single_part_only(session: CK_SESSION_HANDLE, operation: CK_FLAGS) -> CK_RV {
    entry(|| {
        module::with(|m| {
            m.session_cancel(session, operation)?;
            fail(CKR_FUNCTION_NOT_SUPPORTED)
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_EncryptUpdate(
    hSession: CK_SESSION_HANDLE,
    _pPart: CK_BYTE_PTR,
    _ulPartLen: CK_ULONG,
    _pEncryptedPart: CK_BYTE_PTR,
    _pulEncryptedPartLen: CK_ULONG_PTR,
) -> CK_RV {
    single_part_only(hSession, CKF_ENCRYPT)
}

#[no_mangle]
pub unsafe extern "C" fn C_EncryptFinal(
    hSession: CK_SESSION_HANDLE,
    _pLastEncryptedPart: CK_BYTE_PTR,
    _pulLastEncryptedPartLen: CK_ULONG_PTR,
) -> CK_RV {
    single_part_only(hSession, CKF_ENCRYPT)
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's mechanism.
        let mechanism = unsafe { mechanism(pMechanism)? };
        module::with(|m| m.decrypt_init(hSession, mechanism, hKey))
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_Decrypt(
    hSession: CK_SESSION_HANDLE,
    pEncryptedData: CK_BYTE_PTR,
    ulEncryptedDataLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    pulDataLen: CK_ULONG_PTR,
) -> CK_RV {
    entry(|| {
        // SAFETY: the caller's data, buffer and length.
        unsafe {
            let data = bytes(pEncryptedData, ulEncryptedDataLen)?;
            let room = capacity(pData, pulDataLen)?;
            deliver(module::with(|m| m.decrypt(hSession, data, room)), pData, pulDataLen)
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptUpdate(
    hSession: CK_SESSION_HANDLE,
    _pEncryptedPart: CK_BYTE_PTR,
    _ulEncryptedPartLen: CK_ULONG,
    _pPart: CK_BYTE_PTR,
    _pulPartLen: CK_ULONG_PTR,
) -> CK_RV {
    single_part_only(hSession, CKF_DECRYPT)
}

#[no_mangle]
pub unsafe extern "C" fn C_DecryptFinal(
    hSession: CK_SESSION_HANDLE,
    _pLastPart: CK_BYTE_PTR,
    _pulLastPartLen: CK_ULONG_PTR,
) -> CK_RV {
    single_part_only(hSession, CKF_DECRYPT)
}

// ----- key agreement and KEMs ----------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_DeriveKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hBaseKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    entry(|| {
        if phKey.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller's mechanism and template.
        let (mechanism, template) = unsafe { (mechanism(pMechanism)?, template(pTemplate, ulAttributeCount)?) };
        let key = module::with(|m| m.derive_key(hSession, mechanism, hBaseKey, template))?;
        // SAFETY: the caller's handle pointer.
        unsafe { write(phKey, key) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_EncapsulateKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hPublicKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    pCiphertext: CK_BYTE_PTR,
    pulCiphertextLen: CK_ULONG_PTR,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    entry(|| {
        if !pCiphertext.is_null() && phKey.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller's mechanism, template, buffer and length.
        unsafe {
            let mechanism = mechanism(pMechanism)?;
            let template = template(pTemplate, ulAttributeCount)?;
            let room = capacity(pCiphertext, pulCiphertextLen)?;
            let result = module::with(|m| m.encapsulate(hSession, mechanism, hPublicKey, template, room));
            let (out, key) = match result {
                Ok((out, key)) => (Ok(out), key),
                Err(e) => (Err(e), None),
            };
            deliver(out, pCiphertext, pulCiphertextLen)?;
            if let Some(key) = key {
                write(phKey, key)?;
            }
            Ok(())
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_DecapsulateKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hPrivateKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    pCiphertext: CK_BYTE_PTR,
    ulCiphertextLen: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    entry(|| {
        if phKey.is_null() {
            return fail(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: the caller's mechanism, template and ciphertext.
        let (mechanism, template, ciphertext) = unsafe {
            (
                mechanism(pMechanism)?,
                template(pTemplate, ulAttributeCount)?,
                bytes(pCiphertext, ulCiphertextLen)?,
            )
        };
        let key = module::with(|m| m.decapsulate(hSession, mechanism, hPrivateKey, template, ciphertext))?;
        // SAFETY: the caller's handle pointer.
        unsafe { write(phKey, key) }
    })
}

// ----- random numbers, parallel functions, events -----------------------------------

#[no_mangle]
pub unsafe extern "C" fn C_SeedRandom(hSession: CK_SESSION_HANDLE, _pSeed: CK_BYTE_PTR, _ulSeedLen: CK_ULONG) -> CK_RV {
    entry(|| {
        module::with(|m| m.check_session(hSession))?;
        fail(CKR_RANDOM_SEED_NOT_SUPPORTED)
    })
}

/// A PIV card offers no random numbers to the host.
#[no_mangle]
pub unsafe extern "C" fn C_GenerateRandom(
    hSession: CK_SESSION_HANDLE,
    _RandomData: CK_BYTE_PTR,
    _ulRandomLen: CK_ULONG,
) -> CK_RV {
    entry(|| {
        module::with(|m| m.check_session(hSession))?;
        fail(CKR_RANDOM_NO_RNG)
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionStatus(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| {
        module::with(|m| m.check_session(hSession))?;
        fail(CKR_FUNCTION_NOT_PARALLEL)
    })
}

#[no_mangle]
pub unsafe extern "C" fn C_CancelFunction(hSession: CK_SESSION_HANDLE) -> CK_RV {
    entry(|| {
        module::with(|m| m.check_session(hSession))?;
        fail(CKR_FUNCTION_NOT_PARALLEL)
    })
}

/// Entry points the module does not offer: token initialization and PIN
/// changes, digests, recovery signatures, dual-function calls, key
/// generation, wrapping, the 3.0 message functions and the 3.2
/// asynchronous ones.
macro_rules! not_supported {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            #[no_mangle]
            pub unsafe extern "C" fn $name($($arg: $ty),*) -> CK_RV {
                not_supported()
            }
        )*
    };
}

not_supported! {
    C_InitToken(_slot: CK_SLOT_ID, _pin: CK_UTF8CHAR_PTR, _pin_len: CK_ULONG, _label: CK_UTF8CHAR_PTR);
    C_InitPIN(_session: CK_SESSION_HANDLE, _pin: CK_UTF8CHAR_PTR, _pin_len: CK_ULONG);
    C_SetPIN(_session: CK_SESSION_HANDLE, _old: CK_UTF8CHAR_PTR, _old_len: CK_ULONG, _new: CK_UTF8CHAR_PTR, _new_len: CK_ULONG);
    C_GetOperationState(_session: CK_SESSION_HANDLE, _state: CK_BYTE_PTR, _state_len: CK_ULONG_PTR);
    C_SetOperationState(_session: CK_SESSION_HANDLE, _state: CK_BYTE_PTR, _state_len: CK_ULONG, _encryption_key: CK_OBJECT_HANDLE, _authentication_key: CK_OBJECT_HANDLE);
    C_CopyObject(_session: CK_SESSION_HANDLE, _object: CK_OBJECT_HANDLE, _template: CK_ATTRIBUTE_PTR, _count: CK_ULONG, _new: CK_OBJECT_HANDLE_PTR);
    C_DigestInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR);
    C_Digest(_session: CK_SESSION_HANDLE, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _digest: CK_BYTE_PTR, _digest_len: CK_ULONG_PTR);
    C_DigestUpdate(_session: CK_SESSION_HANDLE, _part: CK_BYTE_PTR, _part_len: CK_ULONG);
    C_DigestKey(_session: CK_SESSION_HANDLE, _key: CK_OBJECT_HANDLE);
    C_DigestFinal(_session: CK_SESSION_HANDLE, _digest: CK_BYTE_PTR, _digest_len: CK_ULONG_PTR);
    C_SignRecoverInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_SignRecover(_session: CK_SESSION_HANDLE, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG_PTR);
    C_VerifyRecoverInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_VerifyRecover(_session: CK_SESSION_HANDLE, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG_PTR);
    C_DigestEncryptUpdate(_session: CK_SESSION_HANDLE, _part: CK_BYTE_PTR, _part_len: CK_ULONG, _out: CK_BYTE_PTR, _out_len: CK_ULONG_PTR);
    C_DecryptDigestUpdate(_session: CK_SESSION_HANDLE, _part: CK_BYTE_PTR, _part_len: CK_ULONG, _out: CK_BYTE_PTR, _out_len: CK_ULONG_PTR);
    C_SignEncryptUpdate(_session: CK_SESSION_HANDLE, _part: CK_BYTE_PTR, _part_len: CK_ULONG, _out: CK_BYTE_PTR, _out_len: CK_ULONG_PTR);
    C_DecryptVerifyUpdate(_session: CK_SESSION_HANDLE, _part: CK_BYTE_PTR, _part_len: CK_ULONG, _out: CK_BYTE_PTR, _out_len: CK_ULONG_PTR);
    C_GenerateKey(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _template: CK_ATTRIBUTE_PTR, _count: CK_ULONG, _key: CK_OBJECT_HANDLE_PTR);
    C_GenerateKeyPair(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _public_template: CK_ATTRIBUTE_PTR, _public_count: CK_ULONG, _private_template: CK_ATTRIBUTE_PTR, _private_count: CK_ULONG, _public: CK_OBJECT_HANDLE_PTR, _private: CK_OBJECT_HANDLE_PTR);
    C_WrapKey(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _wrapping_key: CK_OBJECT_HANDLE, _key: CK_OBJECT_HANDLE, _wrapped: CK_BYTE_PTR, _wrapped_len: CK_ULONG_PTR);
    C_UnwrapKey(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _unwrapping_key: CK_OBJECT_HANDLE, _wrapped: CK_BYTE_PTR, _wrapped_len: CK_ULONG, _template: CK_ATTRIBUTE_PTR, _count: CK_ULONG, _key: CK_OBJECT_HANDLE_PTR);
    C_WaitForSlotEvent(_flags: CK_FLAGS, _slot: CK_SLOT_ID_PTR, _reserved: CK_VOID_PTR);
    C_MessageEncryptInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_EncryptMessage(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG, _plaintext: CK_BYTE_PTR, _plaintext_len: CK_ULONG, _ciphertext: CK_BYTE_PTR, _ciphertext_len: CK_ULONG_PTR);
    C_EncryptMessageBegin(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG);
    C_EncryptMessageNext(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _plaintext: CK_BYTE_PTR, _plaintext_len: CK_ULONG, _ciphertext: CK_BYTE_PTR, _ciphertext_len: CK_ULONG_PTR, _flags: CK_FLAGS);
    C_MessageEncryptFinal(_session: CK_SESSION_HANDLE);
    C_MessageDecryptInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_DecryptMessage(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG, _ciphertext: CK_BYTE_PTR, _ciphertext_len: CK_ULONG, _plaintext: CK_BYTE_PTR, _plaintext_len: CK_ULONG_PTR);
    C_DecryptMessageBegin(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG);
    C_DecryptMessageNext(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _ciphertext: CK_BYTE_PTR, _ciphertext_len: CK_ULONG, _plaintext: CK_BYTE_PTR, _plaintext_len: CK_ULONG_PTR, _flags: CK_FLAGS);
    C_MessageDecryptFinal(_session: CK_SESSION_HANDLE);
    C_MessageSignInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_SignMessage(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG_PTR);
    C_SignMessageBegin(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG);
    C_SignMessageNext(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG_PTR);
    C_MessageSignFinal(_session: CK_SESSION_HANDLE);
    C_MessageVerifyInit(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _key: CK_OBJECT_HANDLE);
    C_VerifyMessage(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG);
    C_VerifyMessageBegin(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG);
    C_VerifyMessageNext(_session: CK_SESSION_HANDLE, _parameter: CK_VOID_PTR, _parameter_len: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG, _signature: CK_BYTE_PTR, _signature_len: CK_ULONG);
    C_MessageVerifyFinal(_session: CK_SESSION_HANDLE);
    C_AsyncComplete(_session: CK_SESSION_HANDLE, _function: CK_UTF8CHAR_PTR, _result: *mut CK_ASYNC_DATA);
    C_AsyncGetID(_session: CK_SESSION_HANDLE, _function: CK_UTF8CHAR_PTR, _id: CK_ULONG_PTR);
    C_AsyncJoin(_session: CK_SESSION_HANDLE, _function: CK_UTF8CHAR_PTR, _id: CK_ULONG, _data: CK_BYTE_PTR, _data_len: CK_ULONG);
    C_WrapKeyAuthenticated(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _wrapping_key: CK_OBJECT_HANDLE, _key: CK_OBJECT_HANDLE, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG, _wrapped: CK_BYTE_PTR, _wrapped_len: CK_ULONG_PTR);
    C_UnwrapKeyAuthenticated(_session: CK_SESSION_HANDLE, _mechanism: CK_MECHANISM_PTR, _unwrapping_key: CK_OBJECT_HANDLE, _wrapped: CK_BYTE_PTR, _wrapped_len: CK_ULONG, _template: CK_ATTRIBUTE_PTR, _count: CK_ULONG, _associated: CK_BYTE_PTR, _associated_len: CK_ULONG, _key: CK_OBJECT_HANDLE_PTR);
}

// ----- function lists ---------------------------------------------------------------

/// Fill a function list: the 2.40 functions, then any later ones, in the
/// order of the OASIS headers.
macro_rules! function_list {
    ($list:ident, $version:expr, $get_info:expr $(, $later:ident)*) => {
        $list {
            version: $version,
            C_Initialize: Some(C_Initialize),
            C_Finalize: Some(C_Finalize),
            C_GetInfo: Some($get_info),
            C_GetFunctionList: Some(C_GetFunctionList),
            C_GetSlotList: Some(C_GetSlotList),
            C_GetSlotInfo: Some(C_GetSlotInfo),
            C_GetTokenInfo: Some(C_GetTokenInfo),
            C_GetMechanismList: Some(C_GetMechanismList),
            C_GetMechanismInfo: Some(C_GetMechanismInfo),
            C_InitToken: Some(C_InitToken),
            C_InitPIN: Some(C_InitPIN),
            C_SetPIN: Some(C_SetPIN),
            C_OpenSession: Some(C_OpenSession),
            C_CloseSession: Some(C_CloseSession),
            C_CloseAllSessions: Some(C_CloseAllSessions),
            C_GetSessionInfo: Some(C_GetSessionInfo),
            C_GetOperationState: Some(C_GetOperationState),
            C_SetOperationState: Some(C_SetOperationState),
            C_Login: Some(C_Login),
            C_Logout: Some(C_Logout),
            C_CreateObject: Some(C_CreateObject),
            C_CopyObject: Some(C_CopyObject),
            C_DestroyObject: Some(C_DestroyObject),
            C_GetObjectSize: Some(C_GetObjectSize),
            C_GetAttributeValue: Some(C_GetAttributeValue),
            C_SetAttributeValue: Some(C_SetAttributeValue),
            C_FindObjectsInit: Some(C_FindObjectsInit),
            C_FindObjects: Some(C_FindObjects),
            C_FindObjectsFinal: Some(C_FindObjectsFinal),
            C_EncryptInit: Some(C_EncryptInit),
            C_Encrypt: Some(C_Encrypt),
            C_EncryptUpdate: Some(C_EncryptUpdate),
            C_EncryptFinal: Some(C_EncryptFinal),
            C_DecryptInit: Some(C_DecryptInit),
            C_Decrypt: Some(C_Decrypt),
            C_DecryptUpdate: Some(C_DecryptUpdate),
            C_DecryptFinal: Some(C_DecryptFinal),
            C_DigestInit: Some(C_DigestInit),
            C_Digest: Some(C_Digest),
            C_DigestUpdate: Some(C_DigestUpdate),
            C_DigestKey: Some(C_DigestKey),
            C_DigestFinal: Some(C_DigestFinal),
            C_SignInit: Some(C_SignInit),
            C_Sign: Some(C_Sign),
            C_SignUpdate: Some(C_SignUpdate),
            C_SignFinal: Some(C_SignFinal),
            C_SignRecoverInit: Some(C_SignRecoverInit),
            C_SignRecover: Some(C_SignRecover),
            C_VerifyInit: Some(C_VerifyInit),
            C_Verify: Some(C_Verify),
            C_VerifyUpdate: Some(C_VerifyUpdate),
            C_VerifyFinal: Some(C_VerifyFinal),
            C_VerifyRecoverInit: Some(C_VerifyRecoverInit),
            C_VerifyRecover: Some(C_VerifyRecover),
            C_DigestEncryptUpdate: Some(C_DigestEncryptUpdate),
            C_DecryptDigestUpdate: Some(C_DecryptDigestUpdate),
            C_SignEncryptUpdate: Some(C_SignEncryptUpdate),
            C_DecryptVerifyUpdate: Some(C_DecryptVerifyUpdate),
            C_GenerateKey: Some(C_GenerateKey),
            C_GenerateKeyPair: Some(C_GenerateKeyPair),
            C_WrapKey: Some(C_WrapKey),
            C_UnwrapKey: Some(C_UnwrapKey),
            C_DeriveKey: Some(C_DeriveKey),
            C_SeedRandom: Some(C_SeedRandom),
            C_GenerateRandom: Some(C_GenerateRandom),
            C_GetFunctionStatus: Some(C_GetFunctionStatus),
            C_CancelFunction: Some(C_CancelFunction),
            C_WaitForSlotEvent: Some(C_WaitForSlotEvent),
            $($later: Some($later),)*
        }
    };
}

/// For callers of C_GetFunctionList: the version 2.40 list.
pub static FUNCTION_LIST_2_40: CK_FUNCTION_LIST = function_list!(CK_FUNCTION_LIST, VERSION_2_40, get_info_2_40);

pub static FUNCTION_LIST_3_0: CK_FUNCTION_LIST_3_0 = function_list!(
    CK_FUNCTION_LIST_3_0,
    VERSION_3_0,
    get_info_3_0,
    C_GetInterfaceList,
    C_GetInterface,
    C_LoginUser,
    C_SessionCancel,
    C_MessageEncryptInit,
    C_EncryptMessage,
    C_EncryptMessageBegin,
    C_EncryptMessageNext,
    C_MessageEncryptFinal,
    C_MessageDecryptInit,
    C_DecryptMessage,
    C_DecryptMessageBegin,
    C_DecryptMessageNext,
    C_MessageDecryptFinal,
    C_MessageSignInit,
    C_SignMessage,
    C_SignMessageBegin,
    C_SignMessageNext,
    C_MessageSignFinal,
    C_MessageVerifyInit,
    C_VerifyMessage,
    C_VerifyMessageBegin,
    C_VerifyMessageNext,
    C_MessageVerifyFinal
);

pub static FUNCTION_LIST_3_2: CK_FUNCTION_LIST_3_2 = function_list!(
    CK_FUNCTION_LIST_3_2,
    VERSION_3_2,
    C_GetInfo,
    C_GetInterfaceList,
    C_GetInterface,
    C_LoginUser,
    C_SessionCancel,
    C_MessageEncryptInit,
    C_EncryptMessage,
    C_EncryptMessageBegin,
    C_EncryptMessageNext,
    C_MessageEncryptFinal,
    C_MessageDecryptInit,
    C_DecryptMessage,
    C_DecryptMessageBegin,
    C_DecryptMessageNext,
    C_MessageDecryptFinal,
    C_MessageSignInit,
    C_SignMessage,
    C_SignMessageBegin,
    C_SignMessageNext,
    C_MessageSignFinal,
    C_MessageVerifyInit,
    C_VerifyMessage,
    C_VerifyMessageBegin,
    C_VerifyMessageNext,
    C_MessageVerifyFinal,
    C_EncapsulateKey,
    C_DecapsulateKey,
    C_VerifySignatureInit,
    C_VerifySignature,
    C_VerifySignatureUpdate,
    C_VerifySignatureFinal,
    C_GetSessionValidationFlags,
    C_AsyncComplete,
    C_AsyncGetID,
    C_AsyncJoin,
    C_WrapKeyAuthenticated,
    C_UnwrapKeyAuthenticated
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_space_padded_and_cut_on_characters() {
        assert_eq!(&padded::<8>("PIV"), b"PIV     ");
        assert_eq!(&padded::<4>("PIVCARD"), b"PIVC");
        // "é" is two bytes; it does not fit after three ASCII letters.
        assert_eq!(&padded::<4>("abcé"), b"abc ");
    }

    #[test]
    fn interfaces_carry_their_versions() {
        let versions: Vec<_> = INTERFACES
            .0
            .iter()
            .map(|i| {
                // SAFETY: each interface points at a static function list,
                // which starts with its CK_VERSION.
                let v = unsafe { (i.pFunctionList as *const CK_VERSION).read_unaligned() };
                (v.major, v.minor)
            })
            .collect();
        assert_eq!(versions, [(3, 2), (3, 0)]);
        assert_eq!(FUNCTION_LIST_2_40.version.minor, 40);
    }
}
