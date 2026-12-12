//! What pqksp-setup does on Windows: register the provider with CNG, link
//! the card's certificates in the user's store, and test the provider
//! through the real NCrypt router.

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{anyhow, bail, Context, Result};
use pqpiv_core::Algorithm;
use sha2::Digest;
use windows_sys::core::{w, PCWSTR};
use windows_sys::Win32::Security::Cryptography::{
    BCryptAddContextFunction, BCryptAddContextFunctionProvider, BCryptBuffer, BCryptBufferDesc,
    BCryptCloseAlgorithmProvider, BCryptDeriveKey, BCryptDestroyKey, BCryptDestroySecret, BCryptEncrypt,
    BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptImportKeyPair, BCryptOpenAlgorithmProvider,
    BCryptRegisterProvider, BCryptRemoveContextFunctionProvider, BCryptSecretAgreement, BCryptUnregisterProvider,
    BCryptVerifySignature, CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore,
    CertDuplicateCertificateContext, CertEnumCertificatesInStore, CertFreeCertificateContext,
    CertGetCertificateContextProperty, CertOpenStore, CertSetCertificateContextProperty, NCryptDecrypt,
    NCryptDeriveKey, NCryptEnumKeys, NCryptExportKey, NCryptFreeBuffer, NCryptFreeObject, NCryptGetProperty,
    NCryptImportKey, NCryptKeyName, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSecretAgreement, NCryptSetProperty,
    NCryptSignHash, BCRYPTBUFFER_VERSION, BCRYPT_ALG_HANDLE, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_KDF_HASH, BCRYPT_KEY_HANDLE,
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_SECRET_HANDLE, CERT_CONTEXT, CERT_FRIENDLY_NAME_PROP_ID,
    CERT_KEY_PROV_INFO_PROP_ID, CERT_STORE_ADD_USE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
    CRYPT_IMAGE_REG, CRYPT_INTEGER_BLOB, CRYPT_INTERFACE_REG, CRYPT_KEY_PROV_INFO, CRYPT_LOCAL, CRYPT_OVERWRITE,
    CRYPT_PRIORITY_BOTTOM, CRYPT_PROVIDER_REG, HCERTSTORE, KDF_HASH_ALGORITHM, NCRYPT_KEY_HANDLE,
    NCRYPT_KEY_STORAGE_INTERFACE, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWow64DirectoryW};

use super::ffi::{wide, wide_str, BcryptPqdsaPaddingInfo, NCRYPT_PAD_PQDSA_FLAG};
use super::DLL_NAME;
use crate::key::KeyInfo;
use crate::pe::{self, Machine};
use crate::provider::PROVIDER_NAME;
use crate::status::Status;

/// NCRYPT_KEY_STORAGE_ALGORITHM: the "function" every KSP registers.
const KEY_STORAGE: PCWSTR = w!("KEY_STORAGE");
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;

fn nt(status: i32, what: &str) -> Result<()> {
    if status >= 0 {
        return Ok(());
    }
    if status == STATUS_ACCESS_DENIED {
        bail!("{what}: access denied. Run pqksp-setup from an administrator prompt.");
    }
    bail!("{what} failed: {:#010X}", status as u32)
}

fn hr(status: i32, what: &str) -> Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(anyhow!("{what} failed: {}", Status(status)))
    }
}

/// %SystemRoot%\System32. CNG registers a provider by file name only and
/// loads it from there.
pub fn system_directory() -> Result<PathBuf> {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the buffer holds `buffer.len()` units.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        bail!("GetSystemDirectoryW failed");
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buffer[..len])))
}

/// %SystemRoot%\SysWOW64, where 32-bit programs on 64-bit Windows load
/// providers from. `None` on 32-bit Windows.
pub fn wow64_directory() -> Option<PathBuf> {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the buffer holds `buffer.len()` units.
    let len = unsafe { GetSystemWow64DirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (len > 0 && len < buffer.len()).then(|| PathBuf::from(String::from_utf16_lossy(&buffer[..len])))
}

/// The machine of the programs that load from System32: this tool's own,
/// since `register` refuses to run as a 32-bit program on 64-bit Windows.
fn native_machine() -> Machine {
    if cfg!(target_arch = "aarch64") {
        Machine::Arm64
    } else if cfg!(target_arch = "x86") {
        Machine::X86
    } else {
        Machine::X64
    }
}

/// Refuse a file that CNG could not load for programs of `machine`.
fn check(dll: &Path, machine: Machine) -> Result<()> {
    let data = fs::read(dll).with_context(|| format!("reading {}", dll.display()))?;
    let image = pe::parse(&data).ok_or_else(|| anyhow!("{} is not a Windows DLL", dll.display()))?;
    image
        .check_provider(machine)
        .map_err(|why| anyhow!("{} cannot be the provider for {machine} programs: {why}", dll.display()))
}

/// Copy `dll` to `target` unless it is that file already.
fn install(dll: &Path, target: &Path) -> Result<()> {
    let same_file = match (fs::canonicalize(dll), fs::canonicalize(target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    // With --dll pointing at the installed copy, register it again as is.
    if !same_file {
        fs::copy(dll, target).with_context(|| {
            format!(
                "copying {} to {} (run as administrator, and close programs that use the provider)",
                dll.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

/// Copy the DLL into System32, and a 32-bit build into SysWOW64 when one is
/// given, and register the provider with CNG. CNG keeps one registration,
/// by file name, in a part of the registry that 32-bit and 64-bit programs
/// share; each loads the file from its own system folder. Each file is
/// checked first: the machine it is built for and its export.
pub fn register(dll: &Path, wow64_dll: Option<&Path>) -> Result<Vec<PathBuf>> {
    if cfg!(target_arch = "x86") && wow64_directory().is_some() {
        // Windows would redirect System32 to SysWOW64 for this program.
        bail!("this is the 32-bit pqksp-setup; register with the 64-bit one, which installs both DLLs");
    }
    check(dll, native_machine())?;
    let wow64 = match wow64_dll {
        Some(x86) => {
            let folder = wow64_directory().ok_or_else(|| anyhow!("this Windows has no SysWOW64 folder"))?;
            check(x86, Machine::X86)?;
            Some((x86, folder.join(DLL_NAME)))
        }
        None => None,
    };
    let target = system_directory()?.join(DLL_NAME);
    install(dll, &target)?;
    let mut installed = vec![target];
    if let Some((x86, target)) = wow64 {
        install(x86, &target)?;
        installed.push(target);
    }

    let name = wide(PROVIDER_NAME);
    let mut image = wide(DLL_NAME);
    let mut function = wide("KEY_STORAGE");
    let mut functions = [function.as_mut_ptr()];
    let mut interface = CRYPT_INTERFACE_REG {
        dwInterface: NCRYPT_KEY_STORAGE_INTERFACE,
        dwFlags: CRYPT_LOCAL,
        cFunctions: 1,
        rgpszFunctions: functions.as_mut_ptr(),
    };
    let mut interfaces = [&mut interface as *mut CRYPT_INTERFACE_REG];
    let mut user_mode = CRYPT_IMAGE_REG {
        pszImage: image.as_mut_ptr(),
        cInterfaces: 1,
        rgpInterfaces: interfaces.as_mut_ptr(),
    };
    let registration = CRYPT_PROVIDER_REG {
        cAliases: 0,
        rgpszAliases: null_mut(),
        pUM: &mut user_mode,
        pKM: null_mut(),
    };
    // SAFETY: every structure and string above lives until the call returns.
    nt(
        unsafe { BCryptRegisterProvider(name.as_ptr(), CRYPT_OVERWRITE, &registration) },
        "BCryptRegisterProvider",
    )?;
    // The KEY_STORAGE function already exists in the default context on a
    // normal system; adding it again is harmless, so its result is ignored.
    // SAFETY: the strings are NUL-terminated constants.
    let _ = unsafe {
        BCryptAddContextFunction(
            CRYPT_LOCAL,
            null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            KEY_STORAGE,
            CRYPT_PRIORITY_BOTTOM,
        )
    };
    // SAFETY: as above.
    nt(
        unsafe {
            BCryptAddContextFunctionProvider(
                CRYPT_LOCAL,
                null(),
                NCRYPT_KEY_STORAGE_INTERFACE,
                KEY_STORAGE,
                name.as_ptr(),
                CRYPT_PRIORITY_BOTTOM,
            )
        },
        "BCryptAddContextFunctionProvider",
    )?;
    // Load it through the router, as an application would. Only the
    // 64-bit copy can be loaded here; `pqksp-setup selftest` from the x86
    // folder tries the 32-bit one.
    let provider = open_provider().context("registered, but CNG cannot load the provider")?;
    // SAFETY: a handle from NCryptOpenStorageProvider.
    unsafe { NCryptFreeObject(provider) };
    Ok(installed)
}

/// Undo `register`. The DLL stays if a running program still has it loaded.
pub fn unregister() -> Result<Option<PathBuf>> {
    let name = wide(PROVIDER_NAME);
    // SAFETY: the strings are NUL-terminated.
    let removed = unsafe {
        BCryptRemoveContextFunctionProvider(
            CRYPT_LOCAL,
            null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            KEY_STORAGE,
            name.as_ptr(),
        )
    };
    if removed == STATUS_ACCESS_DENIED {
        nt(removed, "BCryptRemoveContextFunctionProvider")?;
    }
    // SAFETY: as above.
    let unregistered = unsafe { BCryptUnregisterProvider(name.as_ptr()) };
    if unregistered == STATUS_ACCESS_DENIED {
        nt(unregistered, "BCryptUnregisterProvider")?;
    }
    let mut targets = vec![system_directory()?.join(DLL_NAME)];
    targets.extend(wow64_directory().map(|folder| folder.join(DLL_NAME)));
    let mut left = None;
    for target in targets.into_iter().filter(|t| t.exists()) {
        if let Err(e) = fs::remove_file(&target) {
            eprintln!(
                "could not delete {} ({e}); a program still has it loaded. Delete it after a restart.",
                target.display()
            );
            left = Some(target);
        }
    }
    Ok(left)
}

fn open_provider() -> Result<NCRYPT_PROV_HANDLE> {
    let name = wide(PROVIDER_NAME);
    let mut provider: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: `provider` receives the handle; the name is NUL-terminated.
    hr(
        unsafe { NCryptOpenStorageProvider(&mut provider, name.as_ptr(), 0) },
        "NCryptOpenStorageProvider",
    )?;
    Ok(provider)
}

struct Store(HCERTSTORE);

impl Store {
    /// CurrentUser\MY, the store browsers, VPN clients and signing tools search.
    fn open_my() -> Result<Store> {
        let my = wide("MY");
        // SAFETY: CERT_STORE_PROV_SYSTEM_W takes the store name as pvPara.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER,
                my.as_ptr() as *const c_void,
            )
        };
        if store.is_null() {
            bail!("CertOpenStore(CurrentUser\\MY) failed");
        }
        Ok(Store(store))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: a store handle from CertOpenStore, closed once.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// The key storage provider a certificate is linked to, if any.
///
/// # Safety
/// `cert` is a valid certificate context.
unsafe fn linked_provider(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut size = 0u32;
    // SAFETY: a size query with no buffer.
    if unsafe { CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, null_mut(), &mut size) } == 0 {
        return None;
    }
    // u64 elements keep the structure's pointers aligned.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `size` bytes.
    let ok = unsafe {
        CertGetCertificateContextProperty(
            cert,
            CERT_KEY_PROV_INFO_PROP_ID,
            buffer.as_mut_ptr() as *mut c_void,
            &mut size,
        )
    };
    if ok == 0 || (size as usize) < size_of::<CRYPT_KEY_PROV_INFO>() {
        return None;
    }
    // SAFETY: crypt32 wrote a CRYPT_KEY_PROV_INFO at the start of the buffer,
    // with its strings after it in the same buffer.
    let info = unsafe { &*(buffer.as_ptr() as *const CRYPT_KEY_PROV_INFO) };
    // SAFETY: pwszProvName is NULL or a NUL-terminated string in the buffer.
    unsafe { wide_str(info.pwszProvName) }
}

/// AT_KEYEXCHANGE for RSA keys that decrypt, as Windows' own smart card
/// certificate propagation records them; 0 (no legacy spec) otherwise.
fn key_spec(info: &KeyInfo) -> u32 {
    if info.algorithm.is_rsa() && info.usage() & crate::key::ALLOW_DECRYPT != 0 {
        1
    } else {
        0
    }
}

/// Put each certificate in CurrentUser\MY with CERT_KEY_PROV_INFO_PROP_ID
/// pointing at this provider and the key's name. A certificate already
/// linked to another provider (Windows' own smart card provider links the
/// classical ones) is left alone unless `force`. ML-KEM certificates are
/// skipped unless `include_kem`: no Windows application can use them yet.
pub fn link_certificates(keys: &[(String, KeyInfo)], force: bool, include_kem: bool) -> Result<Vec<String>> {
    let store = Store::open_my()?;
    let mut report = Vec::new();
    for (reader, info) in keys {
        let label = format!("{} in {reader}", info.description());
        if info.algorithm == Algorithm::MlKem1024 && !include_kem {
            report.push(format!(
                "skipped {label}: no Windows application uses ML-KEM certificates yet"
            ));
            continue;
        }
        let mut context: *mut CERT_CONTEXT = null_mut();
        // SAFETY: the certificate bytes live for the call; `context` receives
        // a context we free below.
        let added = unsafe {
            CertAddEncodedCertificateToStore(
                store.0,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                info.certificate.as_ptr(),
                info.certificate.len() as u32,
                CERT_STORE_ADD_USE_EXISTING,
                &mut context,
            )
        };
        if added == 0 || context.is_null() {
            report.push(format!("could not add the certificate of {label}"));
            continue;
        }
        // SAFETY: a valid context from the call above.
        let current = unsafe { linked_provider(context) };
        if let Some(other) = current.as_deref().filter(|p| *p != PROVIDER_NAME && !force) {
            report.push(format!("left {label} with \"{other}\" (use --force to link it here)"));
            // SAFETY: freed once.
            unsafe { CertFreeCertificateContext(context) };
            continue;
        }
        let mut container = wide(&info.name());
        let mut provider = wide(PROVIDER_NAME);
        let prov_info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: container.as_mut_ptr(),
            pwszProvName: provider.as_mut_ptr(),
            dwProvType: 0,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: null_mut(),
            dwKeySpec: key_spec(info),
        };
        // SAFETY: crypt32 copies the structure and its strings.
        let linked = unsafe {
            CertSetCertificateContextProperty(
                context,
                CERT_KEY_PROV_INFO_PROP_ID,
                0,
                &prov_info as *const CRYPT_KEY_PROV_INFO as *const c_void,
            )
        };
        let friendly = wide(&format!("{} ({})", info.holder, info.description()));
        let blob = CRYPT_INTEGER_BLOB {
            cbData: (friendly.len() * 2) as u32,
            pbData: friendly.as_ptr() as *mut u8,
        };
        // SAFETY: crypt32 copies the name.
        unsafe {
            CertSetCertificateContextProperty(
                context,
                CERT_FRIENDLY_NAME_PROP_ID,
                0,
                &blob as *const CRYPT_INTEGER_BLOB as *const c_void,
            )
        };
        // SAFETY: freed once.
        unsafe { CertFreeCertificateContext(context) };
        report.push(if linked != 0 {
            format!("linked {label} as {}", info.name())
        } else {
            format!("could not link {label}")
        });
    }
    Ok(report)
}

/// Delete the certificates in CurrentUser\MY that are linked to this provider.
pub fn unlink_certificates() -> Result<usize> {
    let store = Store::open_my()?;
    let mut removed = 0;
    let mut context: *const CERT_CONTEXT = null();
    loop {
        // SAFETY: `context` is NULL or the previous context of this enumeration,
        // which the call frees.
        context = unsafe { CertEnumCertificatesInStore(store.0, context) };
        if context.is_null() {
            break;
        }
        // SAFETY: a valid context from the enumeration.
        if unsafe { linked_provider(context) }.as_deref() == Some(PROVIDER_NAME) {
            // Delete a duplicate: deleting frees the context it is given,
            // and the enumeration still needs the original.
            // SAFETY: duplicating a valid context; the delete consumes the duplicate.
            unsafe { CertDeleteCertificateFromStore(CertDuplicateCertificateContext(context)) };
            removed += 1;
        }
    }
    Ok(removed)
}

/// An NCrypt handle (provider, key or secret), freed on drop.
struct NObject(usize);

impl Drop for NObject {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: a handle from NCrypt, freed once.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

struct BAlg(BCRYPT_ALG_HANDLE);

impl Drop for BAlg {
    fn drop(&mut self) {
        // SAFETY: a handle from BCryptOpenAlgorithmProvider, closed once.
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

struct BKey(BCRYPT_KEY_HANDLE);

impl Drop for BKey {
    fn drop(&mut self) {
        // SAFETY: a key handle from BCrypt, destroyed once.
        unsafe { BCryptDestroyKey(self.0) };
    }
}

struct BSecret(BCRYPT_SECRET_HANDLE);

impl Drop for BSecret {
    fn drop(&mut self) {
        // SAFETY: a secret handle from BCryptSecretAgreement, destroyed once.
        unsafe { BCryptDestroySecret(self.0) };
    }
}

fn bcrypt_algorithm(name: PCWSTR) -> Result<BAlg> {
    let mut alg: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: `alg` receives the handle; the name is a NUL-terminated constant.
    nt(
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, name, null(), 0) },
        "BCryptOpenAlgorithmProvider",
    )?;
    Ok(BAlg(alg))
}

fn bcrypt_import(alg: &BAlg, blob_type: PCWSTR, blob: &[u8]) -> Result<BKey> {
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: the blob lives for the call; `key` receives the handle.
    nt(
        unsafe {
            BCryptImportKeyPair(
                alg.0,
                null_mut(),
                blob_type,
                &mut key,
                blob.as_ptr(),
                blob.len() as u32,
                0,
            )
        },
        "BCryptImportKeyPair",
    )?;
    Ok(BKey(key))
}

fn bcrypt_export(key: &BKey, blob_type: PCWSTR) -> Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: a size query with no buffer.
    nt(
        unsafe { BCryptExportKey(key.0, null_mut(), blob_type, null_mut(), 0, &mut len, 0) },
        "BCryptExportKey",
    )?;
    let mut blob = vec![0u8; len as usize];
    // SAFETY: the buffer holds `len` bytes.
    nt(
        unsafe { BCryptExportKey(key.0, null_mut(), blob_type, blob.as_mut_ptr(), len, &mut len, 0) },
        "BCryptExportKey",
    )?;
    blob.truncate(len as usize);
    Ok(blob)
}

fn string_property(key: &NObject, name: PCWSTR) -> Result<String> {
    let mut buffer = vec![0u8; 256];
    let mut len = 0u32;
    // SAFETY: the buffer holds 256 bytes.
    hr(
        unsafe { NCryptGetProperty(key.0, name, buffer.as_mut_ptr(), buffer.len() as u32, &mut len, 0) },
        "NCryptGetProperty",
    )?;
    Ok(crate::kdf::string_param(&buffer[..len as usize]).unwrap_or_default())
}

fn dword_property(key: &NObject, name: PCWSTR) -> Result<u32> {
    let mut value = [0u8; 4];
    let mut len = 0u32;
    // SAFETY: the buffer holds 4 bytes.
    hr(
        unsafe { NCryptGetProperty(key.0, name, value.as_mut_ptr(), 4, &mut len, 0) },
        "NCryptGetProperty",
    )?;
    Ok(u32::from_le_bytes(value))
}

fn export(key: &NObject, blob_type: PCWSTR) -> Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: a size query with no buffer.
    hr(
        unsafe { NCryptExportKey(key.0, 0, blob_type, null(), null_mut(), 0, &mut len, 0) },
        "NCryptExportKey",
    )?;
    let mut blob = vec![0u8; len as usize];
    // SAFETY: the buffer holds `len` bytes.
    hr(
        unsafe { NCryptExportKey(key.0, 0, blob_type, null(), blob.as_mut_ptr(), len, &mut len, 0) },
        "NCryptExportKey",
    )?;
    blob.truncate(len as usize);
    Ok(blob)
}

fn sign(key: &NObject, padding: *const c_void, input: &[u8], flags: u32) -> Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: a size query; `padding` matches `flags`.
    hr(
        unsafe {
            NCryptSignHash(
                key.0,
                padding,
                input.as_ptr(),
                input.len() as u32,
                null_mut(),
                0,
                &mut len,
                flags,
            )
        },
        "NCryptSignHash (size)",
    )?;
    let mut signature = vec![0u8; len as usize];
    // SAFETY: the buffer holds `len` bytes; `padding` matches `flags`.
    hr(
        unsafe {
            NCryptSignHash(
                key.0,
                padding,
                input.as_ptr(),
                input.len() as u32,
                signature.as_mut_ptr(),
                len,
                &mut len,
                flags,
            )
        },
        "NCryptSignHash",
    )?;
    signature.truncate(len as usize);
    Ok(signature)
}

/// Verify with Microsoft's primitive provider, using the public key blob
/// this provider exported.
fn verify(
    algorithm: PCWSTR,
    blob_type: PCWSTR,
    blob: &[u8],
    padding: *const c_void,
    input: &[u8],
    signature: &[u8],
    flags: u32,
) -> Result<()> {
    let alg = bcrypt_algorithm(algorithm)?;
    let key = bcrypt_import(&alg, blob_type, blob)?;
    // SAFETY: valid key handle; `padding` matches `flags`; buffers live for the call.
    nt(
        unsafe {
            BCryptVerifySignature(
                key.0,
                padding,
                input.as_ptr(),
                input.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                flags,
            )
        },
        "BCryptVerifySignature",
    )
}

/// The names of the provider's keys, through NCryptEnumKeys.
fn key_names(provider: &NObject) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut state: *mut c_void = null_mut();
    let result = loop {
        let mut name: *mut NCryptKeyName = null_mut();
        // SAFETY: out-pointers for the router; both buffers are freed below.
        let status = unsafe { NCryptEnumKeys(provider.0, null(), &mut name, &mut state, 0) };
        if status == Status::NTE_NO_MORE_ITEMS.0 {
            break Ok(());
        }
        if let Err(e) = hr(status, "NCryptEnumKeys") {
            break Err(e);
        }
        // SAFETY: the router returned a valid NCryptKeyName.
        names.push(unsafe { wide_str((*name).pszName) }.unwrap_or_default());
        // SAFETY: freed once.
        unsafe { NCryptFreeBuffer(name as *mut c_void) };
    };
    if !state.is_null() {
        // SAFETY: freed once.
        unsafe { NCryptFreeBuffer(state) };
    }
    result.map(|()| names)
}

/// Use each key through NCrypt and check the result with Microsoft's BCrypt:
/// signatures are verified, RSA decryption and ECDH are compared with what
/// BCrypt computes from the exported public key. One line per key.
pub fn self_test(only: Option<&str>, pin: Option<&str>) -> Result<Vec<String>> {
    let provider = NObject(open_provider()?);
    let mut report = Vec::new();
    for name in key_names(&provider)? {
        if only.is_some_and(|o| !name.to_ascii_uppercase().starts_with(&o.to_ascii_uppercase())) {
            continue;
        }
        report.push(match test_key(&provider, &name, pin) {
            Ok(line) => format!("{name}: {line}"),
            Err(e) => format!("{name}: FAILED: {e:#}"),
        });
    }
    Ok(report)
}

const TEST_MESSAGE: &[u8] = b"SafeCAC provider self-test";

fn test_key(provider: &NObject, name: &str, pin: Option<&str>) -> Result<String> {
    let wide_name = wide(name);
    let mut handle: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `handle` receives a key handle owned by the NObject below.
    hr(
        unsafe { NCryptOpenKey(provider.0, &mut handle, wide_name.as_ptr(), 0, 0) },
        "NCryptOpenKey",
    )?;
    let key = NObject(handle);
    if let Some(pin) = pin {
        let value = wide(pin);
        // SAFETY: the PIN buffer, with its NUL, lives for the call.
        hr(
            unsafe {
                NCryptSetProperty(
                    key.0,
                    w!("SmartCardPin"),
                    value.as_ptr() as *const u8,
                    (value.len() * 2) as u32,
                    0,
                )
            },
            "setting the PIN",
        )?;
    }
    let group = string_property(&key, w!("Algorithm Group"))?;
    let algorithm = string_property(&key, w!("Algorithm Name"))?;
    let usage = dword_property(&key, w!("Key Usage"))?;
    match group.as_str() {
        "RSA" if usage & crate::key::ALLOW_DECRYPT != 0 => test_rsa_decrypt(&key),
        "RSA" => {
            let digest = sha2::Sha256::digest(TEST_MESSAGE);
            let padding = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: w!("SHA256") };
            let padding = &padding as *const BCRYPT_PKCS1_PADDING_INFO as *const c_void;
            let signature = sign(&key, padding, &digest, NCRYPT_PAD_PKCS1_FLAG)?;
            let blob = export(&key, w!("RSAPUBLICBLOB"))?;
            verify(
                w!("RSA"),
                w!("RSAPUBLICBLOB"),
                &blob,
                padding,
                &digest,
                &signature,
                BCRYPT_PAD_PKCS1,
            )?;
            Ok("RSA PKCS #1 v1.5 SHA-256 signature verified".into())
        }
        "ECDSA" => {
            let (digest, bcrypt_alg) = match algorithm.as_str() {
                "ECDSA_P256" => (sha2::Sha256::digest(TEST_MESSAGE).to_vec(), w!("ECDSA_P256")),
                _ => (sha2::Sha384::digest(TEST_MESSAGE).to_vec(), w!("ECDSA_P384")),
            };
            let signature = sign(&key, null(), &digest, 0)?;
            let blob = export(&key, w!("ECCPUBLICBLOB"))?;
            verify(bcrypt_alg, w!("ECCPUBLICBLOB"), &blob, null(), &digest, &signature, 0)?;
            Ok(format!("{algorithm} signature verified"))
        }
        "ECDH" => test_ecdh(provider, &key, &algorithm),
        "MLDSA" => {
            let padding = BcryptPqdsaPaddingInfo {
                pb_ctx: null(),
                cb_ctx: 0,
                psz_prehash_alg_id: null(),
            };
            let padding = &padding as *const BcryptPqdsaPaddingInfo as *const c_void;
            let signature = sign(&key, padding, TEST_MESSAGE, NCRYPT_PAD_PQDSA_FLAG)?;
            let blob = export(&key, w!("PQDSAPUBLICBLOB"))?;
            verify(
                w!("ML-DSA"),
                w!("PQDSAPUBLICBLOB"),
                &blob,
                padding,
                TEST_MESSAGE,
                &signature,
                NCRYPT_PAD_PQDSA_FLAG,
            )?;
            Ok(format!(
                "ML-DSA-87 signature ({} bytes) verified by Windows",
                signature.len()
            ))
        }
        other => Ok(format!(
            "{other} key: CNG has no provider interface for it yet, skipped"
        )),
    }
}

/// Encrypt to the key's public half with BCrypt, decrypt on the card.
fn test_rsa_decrypt(key: &NObject) -> Result<String> {
    let blob = export(key, w!("RSAPUBLICBLOB"))?;
    let alg = bcrypt_algorithm(w!("RSA"))?;
    let public = bcrypt_import(&alg, w!("RSAPUBLICBLOB"), &blob)?;
    let mut ciphertext = vec![0u8; 512];
    let mut len = 0u32;
    // SAFETY: input and output buffers live for the call; PKCS #1 needs no padding info.
    nt(
        unsafe {
            BCryptEncrypt(
                public.0,
                TEST_MESSAGE.as_ptr(),
                TEST_MESSAGE.len() as u32,
                null(),
                null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as u32,
                &mut len,
                BCRYPT_PAD_PKCS1,
            )
        },
        "BCryptEncrypt",
    )?;
    ciphertext.truncate(len as usize);
    let mut plain = vec![0u8; ciphertext.len()];
    let mut plain_len = 0u32;
    // SAFETY: buffers live for the call; PKCS #1 needs no padding info.
    hr(
        unsafe {
            NCryptDecrypt(
                key.0,
                ciphertext.as_ptr(),
                ciphertext.len() as u32,
                null(),
                plain.as_mut_ptr(),
                plain.len() as u32,
                &mut plain_len,
                NCRYPT_PAD_PKCS1_FLAG,
            )
        },
        "NCryptDecrypt",
    )?;
    if &plain[..plain_len as usize] != TEST_MESSAGE {
        bail!("decrypted text differs");
    }
    Ok("RSA PKCS #1 v1.5 decryption matches what BCrypt encrypted".into())
}

/// ECDH between the card's key and a BCrypt key, derived both ways with
/// the HASH KDF (SHA-256): the two results must match.
fn test_ecdh(provider: &NObject, key: &NObject, algorithm: &str) -> Result<String> {
    let (bcrypt_alg, bits) = match algorithm {
        "ECDH_P256" => (w!("ECDH_P256"), 256),
        _ => (w!("ECDH_P384"), 384),
    };
    let alg = bcrypt_algorithm(bcrypt_alg)?;
    let mut ephemeral: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: `ephemeral` receives a key handle owned by BKey below.
    nt(
        unsafe { BCryptGenerateKeyPair(alg.0, &mut ephemeral, bits, 0) },
        "BCryptGenerateKeyPair",
    )?;
    let ephemeral = BKey(ephemeral);
    // SAFETY: a key from BCryptGenerateKeyPair.
    nt(
        unsafe { BCryptFinalizeKeyPair(ephemeral.0, 0) },
        "BCryptFinalizeKeyPair",
    )?;
    let ephemeral_public = bcrypt_export(&ephemeral, BCRYPT_ECCPUBLIC_BLOB)?;
    let card_public = bcrypt_import(&alg, BCRYPT_ECCPUBLIC_BLOB, &export(key, BCRYPT_ECCPUBLIC_BLOB)?)?;

    let hash = wide("SHA256");
    let mut buffer = BCryptBuffer {
        cbBuffer: (hash.len() * 2) as u32,
        BufferType: KDF_HASH_ALGORITHM,
        pvBuffer: hash.as_ptr() as *mut c_void,
    };
    let params = BCryptBufferDesc {
        ulVersion: BCRYPTBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: &mut buffer,
    };

    let mut secret: BCRYPT_SECRET_HANDLE = null_mut();
    // SAFETY: both key handles are valid; `secret` receives a handle owned by BSecret.
    nt(
        unsafe { BCryptSecretAgreement(ephemeral.0, card_public.0, &mut secret, 0) },
        "BCryptSecretAgreement",
    )?;
    let secret = BSecret(secret);
    let mut expected = [0u8; 32];
    let mut len = 0u32;
    // SAFETY: the parameter list and output buffer live for the call.
    nt(
        unsafe {
            BCryptDeriveKey(
                secret.0,
                BCRYPT_KDF_HASH,
                &params,
                expected.as_mut_ptr(),
                32,
                &mut len,
                0,
            )
        },
        "BCryptDeriveKey",
    )?;

    let mut peer: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: the blob lives for the call; `peer` receives a handle owned by NObject.
    hr(
        unsafe {
            NCryptImportKey(
                provider.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                null(),
                &mut peer,
                ephemeral_public.as_ptr(),
                ephemeral_public.len() as u32,
                0,
            )
        },
        "NCryptImportKey",
    )?;
    let peer = NObject(peer);
    let mut agreed: NCRYPT_SECRET_HANDLE = 0;
    // SAFETY: both key handles come from this provider; `agreed` receives a handle owned by NObject.
    hr(
        unsafe { NCryptSecretAgreement(key.0, peer.0, &mut agreed, 0) },
        "NCryptSecretAgreement",
    )?;
    let agreed = NObject(agreed);
    let mut got = [0u8; 32];
    // SAFETY: the parameter list and output buffer live for the call.
    hr(
        unsafe { NCryptDeriveKey(agreed.0, BCRYPT_KDF_HASH, &params, got.as_mut_ptr(), 32, &mut len, 0) },
        "NCryptDeriveKey",
    )?;
    if got != expected {
        bail!("the card's shared secret differs from BCrypt's");
    }
    Ok(format!("{algorithm} agreement matches BCrypt"))
}
