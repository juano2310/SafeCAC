//! Raw-pointer helpers and the declarations windows-sys does not have yet.

use std::ffi::c_void;

use windows_sys::core::PCWSTR;

use crate::status::Status;

/// BCRYPT_PQDSA_PADDING_INFO (bcrypt.h), declared by hand because
/// windows-sys 0.61 predates it. Field order and types as documented on
/// Microsoft Learn: `PUCHAR pbCtx; ULONG cbCtx; LPCWSTR pszPrehashAlgId;`.
/// .NET declares the same layout (pbCtx, cbCtx, pszPreHashAlgId).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptPqdsaPaddingInfo {
    pub pb_ctx: *const u8,
    pub cb_ctx: u32,
    pub psz_prehash_alg_id: PCWSTR,
}

/// NCRYPT_PAD_PQDSA_FLAG and BCRYPT_PAD_PQDSA. Microsoft Learn does not
/// print the value; 0x20 is the one .NET uses (Interop.AsymmetricPaddingMode).
pub const NCRYPT_PAD_PQDSA_FLAG: u32 = 0x20;

/// The longest string read from a caller, in UTF-16 units. Property names,
/// algorithm names and key names are far shorter.
const MAX_WIDE: usize = 32 * 1024;

/// A NUL-terminated UTF-16 string from a caller, or `None` for NULL.
///
/// # Safety
/// `ptr` is NULL or points to a NUL-terminated UTF-16 string.
pub unsafe fn wide_str(ptr: PCWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: the caller promises a NUL-terminated string, so every unit up
    // to and including the NUL is readable. The scan stops at MAX_WIDE.
    while len < MAX_WIDE && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units just read are initialised and readable.
    let units = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(units))
}

/// A caller's input buffer. NULL or zero length gives an empty slice.
///
/// # Safety
/// `ptr` is NULL or points to `len` readable bytes that outlive the slice.
pub unsafe fn bytes<'a>(ptr: *const u8, len: u32) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: as the caller promises.
    unsafe { std::slice::from_raw_parts(ptr, len as usize) }
}

/// Write a `u32` result.
///
/// # Safety
/// `ptr` is NULL or valid for a write of a `u32`.
pub unsafe fn put_u32(ptr: *mut u32, value: usize) -> Result<(), Status> {
    if ptr.is_null() {
        return Err(Status::NTE_INVALID_PARAMETER);
    }
    let value = u32::try_from(value).map_err(|_| Status::NTE_INTERNAL_ERROR)?;
    // SAFETY: non-NULL and valid for writes, as the caller promises.
    unsafe { ptr.write_unaligned(value) };
    Ok(())
}

/// Hand `data` back the CNG way: with no buffer, report the size; with a
/// buffer too small, report the size and NTE_BUFFER_TOO_SMALL; otherwise
/// copy and report the bytes written.
///
/// # Safety
/// `out` is NULL or valid for `out_len` bytes of writes; `result` is valid
/// for a write of a `u32`.
pub unsafe fn output(data: &[u8], out: *mut u8, out_len: u32, result: *mut u32) -> Result<(), Status> {
    // SAFETY: as the caller promises.
    unsafe { put_u32(result, data.len())? };
    if out.is_null() {
        return Ok(());
    }
    if (out_len as usize) < data.len() {
        return Err(Status::NTE_BUFFER_TOO_SMALL);
    }
    // SAFETY: `out` holds at least `data.len()` bytes, checked above, and
    // cannot overlap our own buffer.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    Ok(())
}

/// A NUL-terminated UTF-16 copy of `text`, for passing to Windows.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Read a padding structure of type `T` from a caller's pointer.
///
/// # Safety
/// `ptr` is NULL or points to a valid `T`.
pub unsafe fn read_struct<T: Copy>(ptr: *const c_void) -> Option<T> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: as the caller promises; unaligned in case the caller packed it.
    Some(unsafe { (ptr as *const T).read_unaligned() })
}
