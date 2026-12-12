//! The PIN dialog.
//!
//! The provider runs inside the calling application, so the dialog belongs
//! to that application: its parent is the window the caller set with
//! NCRYPT_WINDOW_HANDLE_PROPERTY, or none. It is the Windows security
//! dialog (CredUIPromptForWindowsCredentialsW), as for Windows Hello and
//! network sign-in: the user name field shows the card holder, the password
//! field takes the PIN. If that dialog cannot be shown, the older one
//! (CredUIPromptForCredentialsW) is tried.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HWND, NO_ERROR};
use windows_sys::Win32::Security::Credentials::{
    CredPackAuthenticationBufferW, CredUIPromptForCredentialsW, CredUIPromptForWindowsCredentialsW,
    CredUnPackAuthenticationBufferW, CREDUIWIN_GENERIC, CREDUI_FLAGS_ALWAYS_SHOW_UI, CREDUI_FLAGS_DO_NOT_PERSIST,
    CREDUI_FLAGS_EXCLUDE_CERTIFICATES, CREDUI_FLAGS_GENERIC_CREDENTIALS, CREDUI_FLAGS_INCORRECT_PASSWORD,
    CREDUI_FLAGS_KEEP_USERNAME, CREDUI_INFOW, CREDUI_MAX_USERNAME_LENGTH, CRED_PACK_GENERIC_CREDENTIALS,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use zeroize::Zeroizing;

use super::ffi::wide;
use crate::log;
use crate::pin::{Pin, PinAnswer, PinPrompt, PinRequest};
use crate::status::Status;

/// CREDUI_MAX_PASSWORD_LENGTH (wincred.h), not in windows-sys.
const CREDUI_MAX_PASSWORD_LENGTH: usize = 256;
/// CREDUI_MAX_MESSAGE_LENGTH (wincred.h).
const CREDUI_MAX_MESSAGE_LENGTH: usize = 1024;

pub struct CredUiPrompt;

impl PinPrompt for CredUiPrompt {
    fn ask(&self, request: &PinRequest) -> Result<PinAnswer, Status> {
        match windows_dialog(request) {
            Ok(answer) => Ok(answer),
            Err(error) => {
                log::write(format_args!(
                    "CredUIPromptForWindowsCredentialsW failed ({error}), trying the older dialog"
                ));
                legacy_dialog(request)
            }
        }
    }
}

fn message(request: &PinRequest) -> String {
    let text = request.message();
    if text.encode_utf16().count() >= CREDUI_MAX_MESSAGE_LENGTH {
        format!("Enter the PIN for {}", request.key)
    } else {
        text
    }
}

/// The card holder's name, cut to what the dialog takes.
fn holder(request: &PinRequest) -> Vec<u16> {
    request
        .holder
        .encode_utf16()
        .take(CREDUI_MAX_USERNAME_LENGTH as usize)
        .collect()
}

/// The Windows security dialog. `Err` carries the Win32 error when the
/// dialog could not be shown at all.
fn windows_dialog(request: &PinRequest) -> Result<PinAnswer, u32> {
    let caption = wide("Smart card PIN");
    let message = wide(&message(request));
    let info = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        hwndParent: request.window as HWND,
        pszMessageText: message.as_ptr(),
        pszCaptionText: caption.as_ptr(),
        hbmBanner: null_mut(),
    };
    // The holder's name goes in as a credential with an empty password, so
    // the dialog shows it in the user name field.
    let mut name = holder(request);
    name.push(0);
    let empty = [0u16];
    let mut packed = Vec::new();
    if name.len() > 1 {
        let mut size = 0u32;
        // SAFETY: the strings are NUL-terminated; the first call only
        // reports the size, the second writes `size` bytes into `packed`.
        unsafe {
            CredPackAuthenticationBufferW(
                CRED_PACK_GENERIC_CREDENTIALS,
                name.as_ptr(),
                empty.as_ptr(),
                null_mut(),
                &mut size,
            );
            packed.resize(size as usize, 0u8);
            if size == 0
                || CredPackAuthenticationBufferW(
                    CRED_PACK_GENERIC_CREDENTIALS,
                    name.as_ptr(),
                    empty.as_ptr(),
                    packed.as_mut_ptr(),
                    &mut size,
                ) == 0
            {
                packed.clear();
            }
        }
    }
    let mut package = 0u32;
    let mut out: *mut c_void = null_mut();
    let mut out_len = 0u32;
    // SAFETY: `info` and the strings it points to live through the call;
    // `packed` is `packed.len()` bytes or empty; the dialog allocates the
    // output buffer, which is wiped and freed below.
    let result = unsafe {
        CredUIPromptForWindowsCredentialsW(
            &info,
            0,
            &mut package,
            if packed.is_empty() {
                null()
            } else {
                packed.as_ptr().cast()
            },
            packed.len() as u32,
            &mut out,
            &mut out_len,
            null_mut(),
            CREDUIWIN_GENERIC,
        )
    };
    match result {
        NO_ERROR => {}
        ERROR_CANCELLED => return Ok(PinAnswer::Cancelled),
        other => return Err(other),
    }
    let mut user = vec![0u16; CREDUI_MAX_USERNAME_LENGTH as usize + 1];
    let mut user_len = user.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut pin = Zeroizing::new([0u16; CREDUI_MAX_PASSWORD_LENGTH + 1]);
    let mut pin_len = pin.len() as u32;
    // SAFETY: `out` is the `out_len` bytes the dialog returned; each output
    // buffer's length in characters goes with it. The buffer is wiped and
    // freed whatever the unpacking does.
    let unpacked = unsafe {
        let ok = CredUnPackAuthenticationBufferW(
            0,
            out,
            out_len,
            user.as_mut_ptr(),
            &mut user_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            pin.as_mut_ptr(),
            &mut pin_len,
        );
        std::ptr::write_bytes(out.cast::<u8>(), 0, out_len as usize);
        CoTaskMemFree(out);
        ok != 0
    };
    if !unpacked {
        log::write(format_args!("the PIN dialog's answer could not be read"));
        return Err(0);
    }
    pin_answer(&pin[..])
}

/// The PIN from a NUL-terminated UTF-16 buffer.
fn pin_answer(pin: &[u16]) -> Result<PinAnswer, u32> {
    let len = pin.iter().position(|&unit| unit == 0).unwrap_or(pin.len());
    match String::from_utf16(&pin[..len]) {
        Ok(text) => {
            let text = Zeroizing::new(text);
            Ok(PinAnswer::Pin(Pin::new(&text)))
        }
        // Not UTF-16: hand the card something that fails its format check.
        Err(_) => Ok(PinAnswer::Pin(Pin::new(""))),
    }
}

/// CredUIPromptForCredentialsW with a fixed user name.
fn legacy_dialog(request: &PinRequest) -> Result<PinAnswer, Status> {
    let caption = wide("Smart card PIN");
    let message = wide(&message(request));
    let target = wide("SafeCAC PIV");
    let info = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        hwndParent: request.window as HWND,
        pszMessageText: message.as_ptr(),
        pszCaptionText: caption.as_ptr(),
        hbmBanner: null_mut(),
    };
    let mut user = vec![0u16; CREDUI_MAX_USERNAME_LENGTH as usize + 1];
    let label = holder(request);
    user[..label.len()].copy_from_slice(&label);
    let mut pin = Zeroizing::new([0u16; CREDUI_MAX_PASSWORD_LENGTH + 1]);
    let mut save = 0;
    let mut flags = CREDUI_FLAGS_GENERIC_CREDENTIALS
        | CREDUI_FLAGS_ALWAYS_SHOW_UI
        | CREDUI_FLAGS_DO_NOT_PERSIST
        | CREDUI_FLAGS_EXCLUDE_CERTIFICATES;
    if !label.is_empty() {
        flags |= CREDUI_FLAGS_KEEP_USERNAME;
    }
    if request.retry {
        flags |= CREDUI_FLAGS_INCORRECT_PASSWORD;
    }
    // SAFETY: every pointer refers to a live buffer of the size passed
    // with it; the strings are NUL-terminated; the dialog writes only
    // into `user`, `pin` and `save`, which outlive the call.
    let result = unsafe {
        CredUIPromptForCredentialsW(
            &info,
            target.as_ptr(),
            null(),
            0,
            user.as_mut_ptr(),
            user.len() as u32,
            pin.as_mut_ptr(),
            pin.len() as u32,
            &mut save,
            flags,
        )
    };
    match result {
        NO_ERROR => pin_answer(&pin[..]).map_err(|_| Status::SCARD_E_INVALID_CHV),
        ERROR_CANCELLED => Ok(PinAnswer::Cancelled),
        other => {
            // Typically no interactive desktop (a service).
            log::write(format_args!("CredUIPromptForCredentialsW failed: {other}"));
            Err(Status::NTE_SILENT_CONTEXT)
        }
    }
}
