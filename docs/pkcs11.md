# PKCS #11 module

`pqpkcs11` is a PKCS #11 3.2 module for PIV cards. Applications that load PKCS #11 modules (Firefox, OpenSSH, OpenSSL through pkcs11-provider, OpenSC's tools) can use the card's keys through it. The classical slots work with any maker's PIV card. The post-quantum slots are SafeCAC's dual-stack profile (see [dual-stack.md](dual-stack.md)). They hold ML-DSA-87 keys for signatures and ML-KEM-1024 keys for key establishment, two of the families PKCS #11 3.2 added.

The card does every private-key operation: signatures, RSA decryption, ECDH and ML-KEM decapsulation. The module does the rest on the host: hashing, RSA padding, signature encodings, verification, encryption and ML-KEM encapsulation with public keys.

## Status

The module is complete against simulated cards, and its tests drive it through the C API. It reaches real readers through PC/SC, using `pqpiv_host::pcsc` behind the `pcsc` feature, which is on by default. A build with `--no-default-features` sees no readers, except the simulated ones described under [Testing](#testing).

## What it supports

### Interfaces

| Entry point | Returns |
|---|---|
| `C_GetFunctionList` | The version 2.40 function list, for older callers |
| `C_GetInterfaceList` | Two interfaces named `PKCS 11`: version 3.2, then version 3.0 |
| `C_GetInterface` | The 3.2 interface by default, or the one whose name and version match |

`C_GetInfo` reports the version of the list it was called through. The module exports every `C_` function by name too.

The PKCS #11 types and constants come from the `cryptoki-sys` crate (0.5), which carries the 3.2 definitions. They were checked against the OASIS published 3.2 headers (`published/3-02` in the OASIS TC's repository). All constants match, and so do the layout of every structure the module uses and the order and arguments of all 104 functions in `CK_FUNCTION_LIST_3_2`. On Windows the bindings use the packed layout the headers ask for.

### Slots and tokens

Each reader is a slot. A slot has a token when the card in it answers a PIV SELECT.

| Token field | Value |
|---|---|
| Label | The common name of the PIV authentication certificate (9A, else BA), as `DOE.JANE.Q.1234567890` |
| Model | The application label from the SELECT response (`PQ-PIV` on SafeCAC), else `PIV` |
| Serial number | The first 8 bytes of the CHUID's GUID in hex, else of a SHA-256 of the first certificate |
| Flags | Login required; PIN count low, final try and locked from the card's retry counter |
| PIN length | 6 to 8 digits |

The module reads the certificates once, when it finds the card. A pulled card closes its sessions and the next call that needs it returns `CKR_DEVICE_REMOVED`. A card put back is a new token with new object handles.

### Login

`C_Login` with `CKU_USER` verifies the PIV PIN. Login applies to all of the application's sessions with the token, as PKCS #11 asks. `C_Logout` drops the PIN status on the card (VERIFY with P1 = FF), and so does closing the last session or `C_Finalize`. `C_LoginUser` works the same way; PIV has no user names, so the name is ignored. There is no security officer: `CKU_SO` gets `CKR_USER_TYPE_INVALID`.

The digital signature keys (9C, BC) need the PIN before each use. Their private keys have `CKA_ALWAYS_AUTHENTICATE`, so the application calls `C_Login` with `CKU_CONTEXT_SPECIFIC` after `C_SignInit`. Without it, `C_Sign` returns `CKR_USER_NOT_LOGGED_IN` and the card is not asked.

After a 9C or BC signature, a SafeCAC card clears the PIN status for every key. So the module keeps the user's PIN in memory between `C_Login` and `C_Logout`, and verifies it again when the card answers that the PIN is not verified (`69 82`) for 9A, 9D, BA or BD. The same covers a card reset or another program selecting the PIV application. It never does this for 9C or BC, which always need the PIN from the application. The PIN is zeroed on logout. OpenSC's PIN cache does the same job.

### Objects

Each key reference with a certificate gives three token objects: the certificate, the public key and the private key. A slot without a certificate gives none, because a PIV card has no command to read a public key back.

| Key reference | Label stem | Algorithms | Private key needs |
|---|---|---|---|
| 9A | PIV Authentication | ECC P-256, P-384, RSA 2048, RSA 3072 | Login |
| 9C | Digital Signature | same | Login and the PIN before each use |
| 9D | Key Management | same | Login |
| 9E | Card Authentication | same | Nothing |
| BA | PQ PIV Authentication | ML-DSA-87 | Login |
| BC | PQ Digital Signature | ML-DSA-87 | Login and the PIN before each use |
| BD | PQ Key Management | ML-KEM-1024 | Login |
| BE | PQ Card Authentication | ML-KEM-1024 or ML-DSA-87 | Nothing |

- `CKA_ID` is the one-byte key reference (`9a`, `ba`, ...), the same for the three objects of a slot. OpenSC's PIV driver numbers them 01 to 04 instead, so PKCS #11 URIs written for OpenSC need the new IDs.
- Labels are "Certificate for ...", "Public key for ..." and "Private key for ...".
- `CKA_SUBJECT`, `CKA_ISSUER`, `CKA_SERIAL_NUMBER`, `CKA_START_DATE` and `CKA_END_DATE` come from the certificate.
- So does the key. RSA keys have `CKA_MODULUS` and `CKA_PUBLIC_EXPONENT`. EC keys have `CKA_EC_PARAMS` and `CKA_EC_POINT` (a DER OCTET STRING). ML-DSA and ML-KEM keys have `CKA_PARAMETER_SET` (`CKP_ML_DSA_87`, `CKP_ML_KEM_1024`) and, on the public key, `CKA_VALUE` with the FIPS 204 or FIPS 203 encoding. Every key has `CKA_PUBLIC_KEY_INFO`.
- What a key may do is what the card allows in that slot, narrowed by the certificate's KeyUsage. `CKA_SIGN` comes from digitalSignature or nonRepudiation and `CKA_DECRYPT` from keyEncipherment on RSA. `CKA_DERIVE` comes from keyAgreement, on 9D only, because PIV allows ECDH on key management keys alone. ML-KEM keys have `CKA_DECAPSULATE`. `CKA_ALLOWED_MECHANISMS` lists the matching mechanisms.
- Private keys are sensitive and never extractable. Their private values answer `CKR_ATTRIBUTE_SENSITIVE`. They are private objects, visible after login, except 9E and BE, which work without the PIN.

Applications can add session objects: public keys with `C_CreateObject` (RSA, EC, ML-DSA-87 and ML-KEM-1024, for verification, encryption and encapsulation), and the secret keys that `C_DeriveKey`, `C_EncapsulateKey` and `C_DecapsulateKey` make. The module has no symmetric mechanisms, so a secret is there for the application to read: `CKA_SENSITIVE` defaults to false and `CKA_EXTRACTABLE` to true. Token objects cannot be created, changed or destroyed.

### Mechanisms

| Mechanism | Keys | Card | Host |
|---|---|---|---|
| `CKM_ECDSA` | P-256, P-384 | Sign | Verify. Any hash length: longer hashes are cut to the curve, shorter ones padded |
| `CKM_ECDSA_SHA256`, `_SHA384`, `_SHA512` | P-256, P-384 | Sign | Hash; verify |
| `CKM_RSA_PKCS` | RSA 2048, 3072 | Sign, decrypt | PKCS #1 v1.5 padding; verify, encrypt |
| `CKM_SHA256_RSA_PKCS`, `_SHA384_`, `_SHA512_` | RSA | Sign | Hash, DigestInfo, padding; verify |
| `CKM_RSA_PKCS_PSS`, `CKM_SHA256_RSA_PKCS_PSS`, ... | RSA | Sign | PSS encoding with any SHA-1 or SHA-2 hash, MGF1 and salt length; verify |
| `CKM_RSA_PKCS_OAEP` | RSA | Decrypt | OAEP decoding with any SHA-1 or SHA-2 hash, MGF1 and label; encrypt |
| `CKM_RSA_X_509` | RSA | Sign, decrypt | Verify, encrypt |
| `CKM_ECDH1_DERIVE` | P-256, P-384 in 9D | ECDH | `CKD_NULL`, the X9.63 KDFs and the SP 800-56A KDFs with SHA-1 and SHA-2 |
| `CKM_ML_DSA` | ML-DSA-87 | Sign | Verify, with any context string |
| `CKM_ML_KEM` | ML-KEM-1024 | `C_DecapsulateKey` | `C_EncapsulateKey` |

The card does the raw RSA operation; the module pads around it. ECDSA signatures come back from the card in DER and leave the module as `r || s`, as PKCS #11 asks. The ECDH peer key may be a raw point, compressed or not, or a DER OCTET STRING.

`CKM_ML_DSA` is pure ML-DSA (FIPS 204, algorithm 2). Its parameter, `CK_SIGN_ADDITIONAL_CONTEXT`, is optional. The card signs with an empty context, and always hedged. So for signing the module accepts no parameter, or `CKH_HEDGE_PREFERRED` or `CKH_HEDGE_REQUIRED` with an empty context. A context string or `CKH_DETERMINISTIC_REQUIRED` gets `CKR_MECHANISM_PARAM_INVALID`. Verification in software takes any context. The card signs messages of 1 to 4096 bytes; a longer message gets `CKR_DATA_LEN_RANGE`. `C_SignUpdate` buffers the parts. `C_VerifySignatureInit` and the other PKCS #11 3.2 verification functions work too.

`CKM_ML_KEM` makes a 32-byte secret. The new key's template may ask for `CKK_GENERIC_SECRET` (the default), `CKK_AES` or an HMAC key type, with `CKA_VALUE_LEN` absent or 32. The ciphertext is 1568 bytes.

### Threads and errors

The module is safe to call from many threads (`CKF_OS_LOCKING_OK`). One lock serializes the calls, which a card needs anyway. A panic never crosses the C boundary: it becomes `CKR_GENERAL_ERROR`. All unsafe code is in `crates/pqpkcs11/src/ffi.rs`.

Functions the module does not offer return `CKR_FUNCTION_NOT_SUPPORTED`: token initialization, `C_InitPIN` and `C_SetPIN`, digests, key generation, wrapping and unwrapping, `C_CopyObject`, operation state, the 3.0 message functions and the 3.2 asynchronous ones. `C_GenerateRandom` returns `CKR_RANDOM_NO_RNG`, because a PIV card offers no random numbers to the host.

## Build

```bash
cargo build --release -p pqpkcs11
```

| System | Module |
|---|---|
| Linux | `target/release/libpqpkcs11.so` |
| macOS | `target/release/libpqpkcs11.dylib` |
| Windows | `target\release\pqpkcs11.dll` (MSVC toolchain) |

Build on the system you load it on. The bindings cover x86_64 Linux, macOS and Windows, and arm64 Linux and macOS. Only the Linux build has been run so far.

## Load it

The examples use the Linux path; on macOS and Windows use the module file from the table above.

### OpenSC's pkcs11-tool

```bash
pkcs11-tool --module target/release/libpqpkcs11.so -L
pkcs11-tool --module target/release/libpqpkcs11.so --login -O
pkcs11-tool --module target/release/libpqpkcs11.so --login --sign --id 9a -m ECDSA-SHA384 \
    --input-file message.txt --output-file message.sig
```

For 9C, pkcs11-tool sees `CKA_ALWAYS_AUTHENTICATE` and logs in again for the key with the same PIN. OpenSC 0.25 shows the ML-DSA and ML-KEM keys as "unknown key algorithm 74" and "73", because it predates PKCS #11 3.2. It cannot make ML-DSA-87 signatures either: it signs into a 512-byte buffer, and an ML-DSA-87 signature is 4627 bytes. On `CKR_BUFFER_TOO_SMALL` it starts a second `C_SignInit` without finishing the first operation, which the module refuses with `CKR_OPERATION_ACTIVE`, as PKCS #11 asks.

### Firefox

Settings, Privacy & Security, Certificates, Security Devices, Load, then pick the module file. Or, with Firefox closed:

```bash
modutil -dbdir sql:$HOME/.mozilla/firefox/PROFILE -add SafeCAC -libfile /usr/local/lib/libpqpkcs11.so
```

Firefox lists the card under its holder's name and offers the classical certificates for TLS client authentication. The post-quantum certificates are for clients that sign TLS handshakes with ML-DSA, such as the bridge.

### OpenSSH

```bash
ssh-keygen -D /usr/local/lib/libpqpkcs11.so          # print the public keys
ssh -I /usr/local/lib/libpqpkcs11.so user@host        # or PKCS11Provider in ssh_config
ssh-add -s /usr/local/lib/libpqpkcs11.so              # load into ssh-agent
```

OpenSSH uses the RSA and ECDSA keys and asks for the PIN. It skips the post-quantum objects, with a "skipping unsupported key type" line for each. ssh-agent only loads modules from `/usr/lib*/*` and `/usr/local/lib*/*` unless started with `-P`, so install the module there. ssh-agent cannot ask for the PIN before each 9C signature, so it signs with 9A or 9E.

### OpenSSL with pkcs11-provider

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/local/lib/libpqpkcs11.so
activate = 1
```

```bash
OPENSSL_CONF=pkcs11.cnf openssl dgst -sha384 -out message.sig \
    -sign "pkcs11:token=DOE.JANE.Q.1234567890;id=%9A;type=private" message.txt
```

The classical keys work with any recent pkcs11-provider. The post-quantum keys need an OpenSSL with ML-DSA and ML-KEM (3.5 or later) and a pkcs11-provider that maps them to the PKCS #11 3.2 mechanisms; check the provider's release notes.

## Testing

```bash
cargo test -p pqpkcs11
```

The integration tests load the built module with libloading and call it only through its C API. They enroll two cards in the test process with the test PKI. One is a SafeCAC dual-stack card: ECC in the classical slots, ML-DSA-87 and ML-KEM-1024 beside them. The other is a classical-only card with RSA 2048, RSA 3072 and P-256, standing in for another maker's. The tests verify every signature with RustCrypto and check decapsulation against encapsulation in both directions. They also run sessions from several threads and pull a card mid-session. `tests/pkcs11_tool.rs` runs OpenSC's pkcs11-tool against the same kind of cards when it is installed. It lists slots and objects, reads a certificate and signs with ECDSA (9A and 9C) and RSA.

The cards reach the module through test readers. In debug builds, `PQPKCS11_TEST_READERS` replaces PC/SC with simulated cards on loopback addresses, each `NAME=HOST:PORT`, separated by `;`. Release builds ignore it unless built with the `test-readers` feature, so an installed module cannot be pointed at a fake card. To try the module with tools against the simulator:

```bash
cargo build -p pqpkcs11 -p pqpiv-sim -p pqpki
target/debug/pqpki init --dir /tmp/pki
target/debug/pqpki enroll --dir /tmp/pki --card 127.0.0.1:9 --state /tmp/card.bin
target/debug/pqpiv-sim --listen 127.0.0.1:35970 --state /tmp/card.bin &
PQPKCS11_TEST_READERS="pqpiv-sim=127.0.0.1:35970" \
    pkcs11-tool --module target/debug/libpqpkcs11.so --login --pin 123456 -O
```

## What is left

- Wrap each command sequence in a PC/SC transaction, so another program cannot select the card between VERIFY and the operation. `C_WaitForSlotEvent` could then report card insertion and removal.
- Contexts and deterministic signing for ML-DSA need a card that takes them: a context tag in GENERAL AUTHENTICATE. Messages over 4 KiB need the card to sign an external mu (`CKM_ML_DSA_EXTERNAL_MU`, from the PKCS #11 3.3 drafts). HashML-DSA is not offered.
- PIN change and unblock (`C_SetPIN`, CHANGE REFERENCE DATA and RESET RETRY COUNTER) and key generation and certificate writing with the management key. Card management stays with `pqpki` for now.
- The 20 retired key management slots (82 to 95) that CACs use to decrypt old mail, and other makers' algorithms beyond the PIV set PivClient knows (RSA 1024 and 4096, Ed25519, X25519).
- `C_UnwrapKey` with RSA key transport, which some mail clients use instead of `C_Decrypt`.
- Fork safety (`CKF_INTERFACE_FORK_SAFE` is not claimed), a p11-kit module file, and signed packages for macOS and Windows, which also need building and testing there.
