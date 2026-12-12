# Windows: the SafeCAC key storage provider

`crates/pqksp` builds two things:

- `pqksp.dll`, a CNG key storage provider (KSP) named "SafeCAC PIV Key Storage Provider". Windows applications that use CNG reach the card's keys through it.
- `pqksp-setup.exe`, which registers the provider, links the card's certificates in the user's certificate store, and tests the provider through CNG.

It works with any maker's PIV card: RSA 2048 and 3072 and ECC P-256 and P-384 keys in the standard slots 9A, 9C, 9D and 9E. On a SafeCAC card it also offers the ML-DSA-87 keys in the post-quantum slots BA and BC (and BE when it holds ML-DSA-87). ML-KEM-1024 keys (BD, and BE as `pqpki enroll` makes it) are listed but cannot be used through CNG yet (see "What is left").

## Why a key storage provider and not a minidriver

Windows has two ways in for a smart card.

A smart card minidriver plugs into Microsoft's Smart Card Key Storage Provider. Windows then does the PIN dialog, certificate propagation and smart card logon. But the minidriver interface only knows RSA and ECC: its signing call (`CardSignData` with `CARD_SIGNING_INFO`) has PKCS #1 and PSS padding and nothing for ML-DSA, and the minidriver specification has no ML-DSA key type. Microsoft said in May 2026 that smart card support for ML-DSA is underway, with no list of supported cards yet. So a minidriver cannot carry the post-quantum keys today.

A key storage provider is a DLL that the CNG router loads and calls through a table of functions (`GetKeyStorageInterface`). CNG has had ML-DSA and ML-KEM since the November 2025 update (KB5068861, build 26100.7171) for Windows 11 24H2 and 25H2 and Windows Server 2025. `NCryptSignHash` takes ML-DSA input with `NCRYPT_PAD_PQDSA_FLAG` and a `BCRYPT_PQDSA_PADDING_INFO`, and the router hands the call, its flags and its padding structure to the provider that holds the key, as it does for RSA padding. So a KSP can offer ML-DSA keys on a card to applications now.

What this costs:

- Windows loads third-party providers into the calling application's process, never into LSA. Smart card logon cannot use this provider.
- The provider does its own PIN dialog and its own certificate linking.

The classical half of the card does not need this provider. Windows' built-in PIV support already reads 9A to 9E, links their certificates to Microsoft's provider and logs on with them. `pqksp-setup certs` leaves those links alone unless told otherwise, so both stacks work side by side.

## What the provider does

The logic is a portable Rust core (`Ksp` in `src/provider.rs`). The Windows layer (`src/windows`) only converts between the NCrypt calling convention and the core.

| CNG call | What happens |
|---|---|
| `NCryptEnumKeys` | One key for each slot that holds a certificate. The algorithm comes from the certificate, since PIV has no command that reports it. |
| `NCryptOpenKey` | Finds the card holding the key in any reader. Key names are the slot and the first 16 bytes of the certificate's SHA-256, such as `BA-6F0C...`. `9A` alone means slot 9A of the first card, and `\\.\<reader>\9A` means the card in that reader. |
| `NCryptGetProperty` | Algorithm group (`RSA`, `ECDSA`, `ECDH`, `MLDSA`, `MLKEM`), algorithm (`RSA`, `ECDSA_P384`, `ECDH_P384`, `ML-DSA`, ...), length, key usage, the certificate (`SmartCardKeyCertificate`), reader, card GUID from the CHUID, curve name, ML-DSA parameter set (`ParameterSetName` = `87`), signature length. |
| `NCryptSignHash` | RSA: PKCS #1 v1.5 (DigestInfo for MD5, SHA-1, SHA-256, SHA-384, SHA-512, or the bare hash) or PSS (SHA-1 to SHA-512, any salt length), padded on the host for the card's raw RSA. ECDSA: the hash is fitted to the curve, and the card's DER signature becomes the raw r and s CNG returns. ML-DSA-87: pure ML-DSA with an empty context, over at most 4 KiB, with no padding information or with `BCRYPT_PQDSA_PADDING_INFO` and no context. |
| `NCryptDecrypt` | RSA in 9D: PKCS #1 v1.5, OAEP or no padding. |
| `NCryptSecretAgreement`, `NCryptDeriveKey` | ECDH with the P-256 or P-384 key in 9D and a peer key imported as `ECCPUBLICBLOB`. KDFs: `HASH`, `HMAC`, `TRUNCATE` (raw secret) and `SP800_56A_CONCAT`. |
| `NCryptExportKey` | Public keys only: `RSAPUBLICBLOB`, `ECCPUBLICBLOB`, `PQDSAPUBLICBLOB`, `MLKEMPUBLICBLOB`, `PUBLICBLOB`. Private blobs get `NTE_PERM`. |
| `NCryptVerifySignature` | In software, with the certificate's public key. |
| Everything else | Creating, finalizing and deleting keys, encryption and key derivation from a key return `NTE_NOT_SUPPORTED`. Keys are made with `pqpki enroll` on the simulator, or `pqpki certify` in 9A of another maker's card; both need the card's management key. |

The card computes ML-DSA.Sign with an empty context string over the message it is given. A context string or a pre-hash (HashML-DSA) changes the signed message inside FIPS 204's signing routine, so the host cannot prepare it for the card. Those requests get `NTE_NOT_SUPPORTED` instead of a signature nobody can verify. X.509, CMS and TLS 1.3 all use pure ML-DSA with an empty context.

## PIN

When a key wants the PIN follows the slot, as SP 800-73 sets it:

- 9E and BE (card authentication): never.
- 9C and BC (digital signature): before every signature. The provider asks each time unless the caller set the PIN on that key handle.
- 9A, 9D, BA and BD: once. The provider keeps the PIN in memory for the rest of the process, per card, as Microsoft's smart card provider does.

Where the PIN comes from, in order: `NCRYPT_PIN_PROPERTY` set on the key handle (verified at once, so a wrong PIN is reported where it was given), then on the provider handle, then the process's cache, then the dialog.

The dialog is the Windows security dialog, `CredUIPromptForWindowsCredentialsW`, the one Windows uses for network sign-in. The user name field shows the card holder and the password field takes the PIN. If that dialog cannot be shown, the provider tries the older `CredUIPromptForCredentialsW`. Its parent is the window from `NCRYPT_WINDOW_HANDLE_PROPERTY`, it shows `NCRYPT_USE_CONTEXT_PROPERTY` if the caller set it, and after a wrong PIN it says how many tries are left. A caller that passes `NCRYPT_SILENT_FLAG` to `NCryptOpenKey` or to the operation never gets a dialog: when a PIN is needed and not known, the call fails with `NTE_SILENT_CONTEXT`.

Three safeguards:

- Before a PIN goes to a card, the provider checks that the card in the reader holds the key's certificate. A swapped card never receives the PIN. If the card moved to another reader, the key follows it.
- Each operation holds the card in one PC/SC transaction, from a fresh SELECT through the check, VERIFY and the private-key command to the PIN reset. Other programs sharing the reader wait until it ends, so none can select another application or use the verified PIN in between. Reading keys and certificates is held the same way, so a long certificate read in pieces is never interleaved.
- After every operation the provider drops the card's PIN status (VERIFY with P1 = FF), so another program sharing the reader cannot use the key without the PIN.

PINs are 6 to 8 digits, as FIPS 201 requires.

## Build on Windows

You need Windows 11 24H2 or 25H2, or Windows Server 2025, with the November 2025 update or later for ML-DSA; Rust for `x86_64-pc-windows-msvc`; and the Visual Studio Build Tools for the linker. From the repository root:

```
cargo build --release -p pqksp
```

This leaves `pqksp.dll` and `pqksp-setup.exe` in `target\release`.

For a package with both the 64-bit and the 32-bit provider:

```
powershell -ExecutionPolicy Bypass -File scripts\windows\build.ps1
```

It builds for `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc`, checks both DLLs with `pqksp-setup check-dll`, and leaves `dist\windows\safecac-ksp` (with the 32-bit files in `x86`) and a zip of it. With `-CertThumbprint <SHA-1 thumbprint>` it also signs the four files with Authenticode through `signtool`. Windows loads an unsigned provider; the signature is for SmartScreen, antivirus and administrators who check.

`pqksp-setup check-dll <file>` reads a DLL and says which machine it is built for and whether it exports `GetKeyStorageInterface` by that plain name, which is how CNG looks it up. On 32-bit Windows that export is a stdcall function, and a toolchain can export it decorated (`GetKeyStorageInterface@12`); such a DLL registers but never loads, so `check-dll` and `register` refuse it.

The `pcsc` feature, on by default, uses the PC/SC transport in `pqpiv-host` (`pqpiv_host::pcsc`, over `winscard.dll`). To try the provider without a reader, build with `--features simulator` and use the simulator as described under "Test with the simulator".

32-bit programs on 64-bit Windows load providers from `SysWOW64`, so they need the 32-bit build. CNG keeps one registration, by file name, and each kind of program loads the file from its own system folder.

## Register and unregister

From a command prompt run as administrator:

```
target\release\pqksp-setup register
```

This checks the DLL, copies `pqksp.dll` into `%SystemRoot%\System32` (and a 32-bit `x86\pqksp.dll` beside `pqksp-setup.exe`, or the one given with `--wow64-dll`, into `%SystemRoot%\SysWOW64`), registers it with `BCryptRegisterProvider` (CNG records only the file name of a provider), adds it to the key storage interface with `BCryptAddContextFunctionProvider`, and then opens it through `NCryptOpenStorageProvider` to prove that CNG can load it. `certutil -csplist` should now list "SafeCAC PIV Key Storage Provider".

To remove it, again as administrator:

```
target\release\pqksp-setup remove-certs
target\release\pqksp-setup unregister
```

To install a new build, close the programs that loaded the provider (or restart) and run `register` again. Windows does not let a loaded DLL be replaced.

Only the 64-bit `pqksp-setup` registers: Windows redirects a 32-bit program's `System32` to `SysWOW64`, so the 32-bit one refuses.

From a package made by `build.ps1`, `install.ps1` does all of this in PowerShell started as administrator. It copies the tools to `%ProgramFiles%\SafeCAC\Key Storage Provider`, runs `register`, `certs` and `status`, and prints the self-test commands. `install.ps1 -Uninstall` removes the certificates, the registration, the DLLs and the tools. It links certificates for the account running it, so if you elevate with another account, run `pqksp-setup certs` afterwards as the card's user.

## Link the certificates

As the user who will use the card (no administrator needed):

```
target\release\pqksp-setup status
target\release\pqksp-setup certs
```

`status` lists readers, keys, key names and card holders. `certs` puts each certificate in `CurrentUser\MY` with `CERT_KEY_PROV_INFO_PROP_ID` naming this provider and the key, and a friendly name such as "DOE.JOHN.Q.1234567890 (post-quantum PIV authentication key BA (ML-DSA-87))". Browsers, VPN clients and signing tools find certificates there. Certificates that Windows' own smart card support already linked to Microsoft's provider stay as they are; `--force` links them here instead. ML-KEM certificates are skipped unless `--include-kem`, because no Windows application can use them yet.

`certutil -user -store My` shows each certificate with "Provider = SafeCAC PIV Key Storage Provider".

## Test

`pqksp-setup selftest` opens the provider through the CNG router like any application, signs with every signing key, exports the public key and verifies the signature with Microsoft's own BCrypt implementation. For ML-DSA keys this is the Windows ML-DSA verifier checking the card's signature. The provider's PIN dialog appears unless you pass `--pin`. `--key BA` tests one key.

`x86\pqksp-setup selftest` does the same from a 32-bit program, so it tests the 32-bit provider in `SysWOW64`.

For a trace of every call the provider gets, set a log file before starting the program under test:

```
set SAFECAC_KSP_LOG=%TEMP%\pqksp.log
```

The log never contains a PIN.

### Test with the simulator

Without PC/SC, a build with `--features simulator` talks to `pqpiv-sim` over TCP when `SAFECAC_KSP_SIMULATOR` is set. This is for development only. In one prompt:

```
cargo run -p pqpki -- init
cargo run -p pqpiv-sim -- --state demo\card.bin
```

In another:

```
cargo run -p pqpki -- enroll --state demo\card.bin
cargo build --release -p pqksp --features simulator
setx SAFECAC_KSP_SIMULATOR 127.0.0.1:35963
```

`setx` makes the variable visible to programs started afterwards, so open a new administrator prompt for `register` and a new normal prompt for `status`, `certs` and `selftest`. The simulator serves one connection at a time, so the provider opens a connection for each operation in this mode.

To put the simulator into PC/SC instead, install vsmartcard's virtual reader for Windows (vpcd) and start the simulator against it, then use the `pcsc` build:

```
cargo run -p pqpiv-sim -- --vpcd 127.0.0.1:35963 --state demo\card.bin
```

Windows' built-in PIV support will then also see the classical half of the simulated card, as it would a real one.

### Test with a reader

Insert a YubiKey or any PIV card with certificates in 9A to 9E, then run `status`, `certs` and `selftest`. Windows' own support will already have linked the classical certificates; `certs --force` moves them to this provider for testing. A SafeCAC card on the FPGA in a reader behaves the same way, and `selftest` also signs with BA and BC.

### Use ML-DSA keys from .NET

.NET 10 reaches the ML-DSA keys through the certificate store:

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
store.Open(OpenFlags.ReadOnly);
foreach (var cert in store.Certificates)
{
    using MLDsa? key = cert.GetMLDsaPrivateKey();
    if (key is null) continue;
    byte[] data = "signed by the card"u8.ToArray();
    byte[] signature = key.SignData(data);
    using MLDsa pub = cert.GetMLDsaPublicKey()!;
    Console.WriteLine($"{cert.Subject}: {signature.Length} bytes, valid: {pub.VerifyData(data, signature)}");
}
```

`MLDsaCng` calls `NCryptSignHash` with `NCRYPT_PAD_PQDSA_FLAG` and an empty context, which is what the card signs.

## Which applications can use ML-DSA keys today

- .NET 10 applications, through `X509Certificate2.GetMLDsaPrivateKey()` or `MLDsaCng`.
- Any program that calls NCrypt directly with `BCRYPT_PQDSA_PADDING_INFO`, such as `pqksp-setup selftest`.
- AD CS has issued ML-DSA certificates since May 2026, so a request signed with the card's ML-DSA key (for example `certreq` with an existing key in this provider) should be possible. This has not been tried.

Not yet: TLS client authentication in browsers and Schannel, S/MIME in Outlook, VPN clients, Authenticode and smart card logon. Microsoft's September 2026 TLS FAQ describes hybrid ML-KEM key exchange in Schannel (off by default) and calls post-quantum certificates a separate part of the migration that the ecosystem is still working towards. These applications keep using the card's classical keys, through this provider or Microsoft's.

## Troubleshooting

- "access denied" from `register`: run it as administrator.
- `register` cannot copy the DLL: a program still has the old one loaded. Close it or restart.
- `NTE_PROV_DLL_NOT_FOUND` (0x8009001E): `pqksp.dll` is not in `System32`, or, for a 32-bit program, the 32-bit `pqksp.dll` is not in `SysWOW64`.
- `status` shows no readers: the build lacks `--features pcsc` (or `--features simulator` with `SAFECAC_KSP_SIMULATOR` set), or the Smart Card service is stopped.
- `SCARD_E_NO_SMARTCARD` (0x8010000C): the card holding that key is not in any reader, or the card was re-enrolled and the certificate in the store is stale. Run `certs` again.
- `NTE_SILENT_CONTEXT` (0x80090022): the application asked for no UI and the provider has no PIN for the card yet.
- `SCARD_W_WRONG_CHV` (0x8010006B) or `SCARD_W_CHV_BLOCKED` (0x8010006C): wrong PIN, or no tries left.
- `NTE_NOT_SUPPORTED` (0x80090029) from an ML-DSA signature: the caller asked for a context string, HashML-DSA, or a message over 4 KiB.
- Set `SAFECAC_KSP_LOG` and read the log.

## How it is tested

On Linux, against cards in the test process (`cargo test -p pqksp`): a SafeCAC card with all eight slots and a CHUID, and a classical card with RSA 2048 and 3072 and ECC P-256 and no CHUID, standing in for another maker's card. The tests check enumeration and names, every property, public key blobs against the card's keys, RSA PKCS #1 v1.5 and PSS signatures with the `rsa` crate, ECDSA signatures with the `p256` and `p384` crates, ML-DSA-87 signatures with FIPS 204 verification, RSA decryption with PKCS #1 v1.5 and OAEP ciphertexts from the `rsa` crate, ECDH and each KDF against the peer's own computation, the PIN rules (prompt counts, wrong PIN, tries left, silent calls, blocking), a swapped card that must never get the PIN, a card that moves to another reader, connection reuse, that each operation runs in one transaction from SELECT to PIN reset, and the simulator over TCP. `pe.rs` is tested with PE files built in the test; it was also checked against 32-bit and 64-bit DLLs built with MinGW, one with a decorated export.

On Windows 11 with a YubiKey 5 (firmware 5.7.4) in its own reader, holding an ECC P-384 key in 9A and an RSA 2048 key in 9C with self-signed certificates: `build.ps1` built and checked both DLLs (the 32-bit one exports `GetKeyStorageInterface` undecorated), `install.ps1` registered the provider in `System32` and `SysWOW64`, `status` listed both keys, and `selftest` signed with both and verified the signatures with BCrypt, from the 64-bit and the 32-bit `pqksp-setup`. The Windows security dialog asked for the PIN twice per program, once for 9A and once for 9C, and the log showed no fallback to the older dialog.

`cargo clippy -p pqksp --features windows-check` compiles and lints the Windows layer on Linux against the `windows-sys` declarations. It does not link there, so it proves the types and nothing about behaviour.

Still untested on Windows: ML-DSA-87 through CNG, which needs a SafeCAC card or the simulator in a virtual reader; RSA decryption, ECDH and RSA-PSS; the certificate store linking; that `NCRYPT_PAD_PQDSA_FLAG` reaches the provider as 0x20 with the documented structure; and the behaviour of real applications.

## What is left

- ML-KEM: CNG has `NCryptEncapsulate` and `NCryptDecapsulate`, but Microsoft has not documented how a key storage provider implements them. The function table this provider fills in (from `windows-sys` 0.61) has no entries for them, so the ML-KEM keys are listed but cannot decapsulate through CNG.
- Smart card logon with ML-DSA needs Microsoft's smart card stack to support ML-DSA, and Kerberos needs post-quantum PKINIT. Neither exists yet.
- Retired key management slots (82 to 95) are not offered: `pqpiv-core`'s slot type does not name them.
- An ARM64 build. A provider must match the process that loads it, and on ARM64 Windows the x64 programs that run under emulation need an ARM64EC or x64 build too; this has not been tried.
- An MSI package, for deployment through Intune or Group Policy. `install.ps1` is enough for one machine.
- A test with a second program using the card during an operation, to see the transaction make it wait.
