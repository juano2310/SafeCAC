# SafeCAC on macOS

**Status: built, tested and signed by the Release workflow; not yet run with a card on a Mac.** Each release builds the app on macOS, runs PIVKit's tests, and signs and notarizes the app (`safecac-VERSION-macos-token-driver.zip`). It was written without a Mac: the DEFLATE decoder was checked against zlib through a line-by-line Python copy (1,500 round trips, 3,000 corrupted streams, every truncation), and the test vectors and expected APDUs were worked out the same way.

## What this driver is

`platform/macos` holds a CryptoTokenKit smart card token extension for macOS, inside a minimal host app. It is a PIV driver for any maker's card. It talks PIV itself through `TKSmartCard`: SELECT, GET DATA, VERIFY and GENERAL AUTHENTICATE, with command chaining, `61xx` GET RESPONSE and extended length where the card and reader allow it. It publishes the card's keys and certificates to the keychain, so Safari, Mail, smart card login and any app that uses `SecKey` can use them.

It handles the classical slots 9A, 9C, 9D and 9E on any PIV card, and reads the post-quantum slots BA, BC, BD and BE of SafeCAC's profile.

## What macOS does already, and what this adds

macOS ships a PIV token driver, `com.apple.CryptoTokenKit.pivtoken`. It is on by default and handles the classical half of a SafeCAC card with no extra software (see [dual-stack.md](dual-stack.md)). Apple does not document its exact limits. Apple's archived PIVToken sample, which shows how such a driver is built, maps only RSA 1024, RSA 2048, P-256 and P-384, signs with RSA only in PKCS #1 v1.5 ("Once SecKey gets support for PSS padding, we should add it here"), and refuses a card without a CHUID.

This driver adds:

- **SafeCAC's post-quantum certificates.** The BA to BE certificates (about 7.7 KB each) are read and published as token certificates. macOS can hold any certificate, but not the keys (see the next section).
- **RSA-PSS signatures** with RSA keys. TLS 1.3 needs PSS for RSA client certificates.
- **RSA 3072 and RSA 4096** keys besides RSA 1024, RSA 2048, P-256 and P-384. RSA 3072 is SP 800-78's `05`, which SafeCAC's classical slots accept; RSA 4096 is YubiKey's `16`.
- **Cards without a CHUID.** A YubiKey as shipped has none. The token is then named after a hash of its certificates.
- **ECDSA over digests of any length**, fitted to the curve, and raw `r || s` replies turned into DER.
- **A readable APDU log**: header, lengths and status word of every command, never data or PINs.
- **Extended length** for SafeCAC cards and for cards whose ATR announces it, when the reader can carry it. Everything else uses short APDUs with chaining.

### When to use which

Use Apple's driver for other makers' cards when it works for you: it is signed by Apple, maintained with macOS and covers smart card login. Use this one for SafeCAC cards, to see the post-quantum certificates and the APDU log during card bring-up, and for classical cards that need RSA-PSS, RSA 3072 or 4096, or have no CHUID. Both drivers match the PIV AID, so turn Apple's off while you use this one (see below).

## Post-quantum keys on macOS today

A token extension cannot offer an ML-DSA or ML-KEM key to macOS apps, on macOS 26 or earlier:

- Token keys are described by `TKTokenKeychainKey.keyType`, and Apple's documentation says: "Currently, only `kSecAttrKeyTypeRSA` and `kSecAttrKeyTypeECSECPrimeRandom` are supported values."
- `SecKey` has no post-quantum key type or algorithm. The key type values are RSA, DSA, AES, DES, 3DES, RC4, RC2, CAST, ECDSA, EC and ECSECPrimeRandom. `SecKeyAlgorithm` lists only RSA, ECDSA, ECDH and ECIES algorithms.
- A token session can only sign, decrypt or perform key exchange (`TKTokenSessionDelegate`), each named by a `SecKeyAlgorithm` (`TKTokenKeyAlgorithm`). There is no decapsulation operation.
- CryptoKit gained `MLKEM768`, `MLKEM1024`, `MLDSA65` and `MLDSA87` in macOS 26, with Secure Enclave versions. Those keys live in memory or in the Secure Enclave. CryptoKit cannot use a key held on a smart card. An app can still use CryptoKit to verify an ML-DSA-87 signature the card made, or to encapsulate to the card's ML-KEM-1024 public key.
- The other new CryptoTokenKit class in the 26 releases, `TKSmartCardTokenRegistrationManager`, is for NFC smart cards on iOS, iPadOS and visionOS. It is not on macOS.

So the driver publishes the BA to BE certificates and no keys. Apps reach the post-quantum keys in two ways today:

1. **The PKCS #11 3.2 module** being built alongside this driver (step 3 of the next steps in [architecture.md](architecture.md)). PKCS #11 3.2 defines ML-DSA and ML-KEM mechanisms. Firefox loads a module under Settings, Privacy & Security, Security Devices, Load. OpenSSH loads one with `PKCS11Provider` or `ssh-add -s`. Whether an app can then use an ML-DSA key depends on the app: SSH has no ML-DSA key format yet beyond Internet-Drafts (draft-sfluhrer-ssh-mldsa).
2. **Talking to the card directly.** An app with the `com.apple.security.smartcard` entitlement can send PIV commands through `TKSmartCard`, the way the SafeCAC bridge drives the card for its post-quantum TLS sign-in. PIVKit's `PIVCard.signMLDSA` and `PIVCard.decapsulate` build those commands. The token extension does not use them, because macOS gives it no way to be asked.

Apple's own `/usr/lib/ssh-keychain.dylib` already gives OpenSSH the identities of CryptoTokenKit tokens, including this one. Its man page lists RSA keys for its PKCS #11 side, so it covers the classical half only.

If a future macOS adds post-quantum key types to `SecKey` and CryptoTokenKit, the token can publish BA to BE as keys with little new code.

## The code

```
platform/macos/
  project.yml                 XcodeGen spec: host app, extension, PIVKit package
  SafeCACTokenApp/            the host app (SwiftUI, one window of hints)
  SafeCACToken/               the token extension
    Info.plist                com.apple.ctk-tokens extension point, PIV AID
    SafeCACToken.entitlements app sandbox and com.apple.security.smartcard
    TokenDriver.swift         entry point: a token per card
    Token.swift               reads the card, publishes certificates and keys
    TokenSession.swift        PIN, sign, decrypt, ECDH, error mapping
    SmartCardLink.swift       APDUs over TKSmartCard
    Log.swift                 unified logging
  PIVKit/                     Swift package with no imports at all
    Sources/PIVKit/           APDUs, chaining, TLV, containers, gzip, slots, PIV commands
    Tests/PIVKitTests/        XCTest
```

PIVKit imports nothing beyond the Swift standard library, not even Foundation, so `swift test` runs it on any Mac and on Linux. Bundle identifiers: `com.safecac.TokenApp` for the app and `com.safecac.TokenApp.PIVToken` for the extension, which is also its class ID. The project uses Swift 5 language mode and targets macOS 13 or later.

## Build

You need a Mac with Xcode 26 and XcodeGen.

```sh
brew install xcodegen
cd platform/macos
xcodegen generate
open SafeCAC.xcodeproj
```

In Xcode, choose your team under Signing & Capabilities for both targets, SafeCACTokenApp and SafeCACToken. A free personal team should be enough to run it on your own Mac. Then build the SafeCACTokenApp scheme. The extension is embedded as `SafeCAC.app/Contents/PlugIns/SafeCACToken.appex`.

From the command line:

```sh
xcodebuild -project SafeCAC.xcodeproj -scheme SafeCACTokenApp -configuration Release \
  -derivedDataPath build DEVELOPMENT_TEAM=<your team ID> -allowProvisioningUpdates build
```

The app is then `build/Build/Products/Release/SafeCAC.app`. Regenerating the project drops changes made in Xcode's settings, so keep settings in `project.yml`.

## Install and enable

1. Get `SafeCAC.app`: unzip `safecac-VERSION-macos-token-driver.zip` from the [latest release](https://github.com/juano2310/SafeCAC/releases/latest), which is signed and notarized, or build it as above. Copy it to `/Applications` and open it once. That registers the extension for your user. You can quit the app; the driver works without it.
2. Check that macOS has it:

   ```sh
   pluginkit -m -v -p com.apple.ctk-tokens
   ```

   The list should show `com.safecac.TokenApp.PIVToken` beside `com.apple.CryptoTokenKit.pivtoken`. A `-` in front means it is turned off; then run `pluginkit -e use -i com.safecac.TokenApp.PIVToken`. If it is missing, register it by hand: `pluginkit -a /Applications/SafeCAC.app/Contents/PlugIns/SafeCACToken.appex`.
3. Turn off Apple's PIV driver, so this one gets PIV cards:

   ```sh
   sudo defaults write /Library/Preferences/com.apple.security.smartcard DisabledTokens -array com.apple.CryptoTokenKit.pivtoken
   ```

   To turn it back on: `sudo defaults delete /Library/Preferences/com.apple.security.smartcard DisabledTokens`. Remove and insert the card after either change.
4. For the login window and the lock screen, register the extension for the security agent as well: `sudo -u _securityagent pluginkit -a /Applications/SafeCAC.app/Contents/PlugIns/SafeCACToken.appex`.

To remove the driver: `pluginkit -r -i com.safecac.TokenApp.PIVToken`, delete the app, and turn Apple's driver back on.

## Check that it works

- `sc_auth identities` lists the card's identities, a certificate and key each for 9A, 9C, 9D and 9E.
- `sudo security list-smartcards` lists tokens. This one shows up as `com.safecac.TokenApp.PIVToken:` followed by `guid-`, `fascn-` or `cert-` and the card's identifier.
- `sudo security export-smartcard` lists the items of each token. On a fully provisioned SafeCAC card it should show eight certificates and four keys.
- `system_profiler SPSmartCardsDataType` shows readers, tokens and drivers.
- For an end-to-end signature, use the card for TLS client authentication in Safari against a server that asks for a client certificate. `openssl s_server -accept 8443 -www -cert <server cert> -key <server key> -Verify 1 -CAfile <the CA certificates that issued the card's certificate>` will do; then open `https://localhost:8443`. With an RSA card and TLS 1.3 this exercises RSA-PSS.
- `sc_auth` can pair the card with your account for login; see `man sc_auth`. Pairing exercises the 9A signature and the 9D decryption or key agreement.

The driver logs every step and every APDU (header, lengths and status word only):

```sh
log stream --level debug --predicate 'subsystem == "com.safecac.TokenApp.PIVToken"'
```

CryptoTokenKit can log the APDUs it sends itself. That log holds the data, PINs included, so turn it off afterwards:

```sh
sudo defaults write /Library/Preferences/com.apple.security.smartcard Logging -bool yes
log stream --predicate '(subsystem == "com.apple.CryptoTokenKit") && (category == "APDULog")'
sudo defaults delete /Library/Preferences/com.apple.security.smartcard Logging
```

## Unit tests

```sh
cd platform/macos/PIVKit
swift test
```

Or open `PIVKit/Package.swift` in Xcode and press Command-U. The tests cover APDU encoding (all short and extended cases), command chaining, `61xx` and `6Cxx` handling, BER-TLV, gzip and zlib (dynamic, fixed and stored blocks, every optional gzip header field, bad checksums, truncation, the size cap), certificate containers (plain, compressed, CertInfo set wrongly, no `53` wrapper, padding), the slot table against `crates/pqpiv-core/src/consts.rs`, ATR and SELECT parsing, and the PIV commands against a fake card that behaves like `crates/pqpiv-core/src/app.rs`.

## How the driver talks to a card

**Matching.** `Info.plist` lists the PIV AID, right-truncated to `A00000030800001000`, under `com.apple.ctk.aid`. CryptoTokenKit selects it and calls the driver for each card that answers.

**Framing.** The driver selects the PIV application again with a short APDU to read its property template. It then picks the framing. Short APDUs are the default: data over 255 bytes goes out with command chaining (CLA `10` on every block but the last), and replies come back through GET RESPONSE while the card answers `61xx`. A `6Cxx` reply is resent with the length the card asks for. Extended length is used only when all of these hold: the card is a SafeCAC card (its ATR's historical bytes are "PQPIV" or its application label is "PQ-PIV") or its ATR announces extended Lc and Le; the link runs T=1; and the reader reports room for more than a short APDU each way. The first extended command reads the CHUID; if it fails, the token falls back to short APDUs. `Token.allowExtendedLength` turns extended length off altogether.

**Certificates.** GET DATA for each slot's container (`53 { 70, 71, FE }`). CertInfo bit 0 means gzip; a certificate starting with the gzip magic is decompressed whatever CertInfo says, and zlib framing is accepted too. PIVKit has its own small DEFLATE decoder, so it needs no Apple framework and decompressed size is capped at 64 KiB. The post-quantum containers are read only on cards that list ML-DSA or ML-KEM in their SELECT template, or are SafeCAC cards, so other makers' cards never see tags they do not define.

**PIN.** Keys carry a constraint: `PINAlways` for the digital signature key, `PIN` for the others. When a key needs the PIN, macOS shows its PIN dialog and the driver sends VERIFY (key reference `80`, the PIN padded with `FF` to 8 bytes). Each token session keeps its own PIN state, as Apple requires, so a PIN typed for one app never unlocks the card for another. After a successful VERIFY the card is marked sensitive, so CryptoTokenKit resets it when the card session ends. If the card answers `6982`, the driver asks macOS for the PIN again. The card authentication key 9E also asks for the PIN on macOS, although the card would sign without it, so no app can use the card silently; Apple's sample does the same. Wrong PINs report the tries left; malformed PINs never reach the card.

**Operations.**

| Slot | macOS item | Operation | Accepted input | Card command |
|---|---|---|---|---|
| 9A, 9C, 9E RSA | key and certificate | sign | raw RSA after macOS applied PKCS #1 v1.5 or PSS padding | GENERAL AUTHENTICATE, tag `81` |
| 9A, 9C, 9E EC | key and certificate | sign | ECDSA over a digest (X9.62), any hash | GENERAL AUTHENTICATE, tag `81`, digest fitted to the curve |
| 9D RSA | key and certificate | decrypt | raw RSA; macOS removes PKCS #1 or OAEP padding | GENERAL AUTHENTICATE, tag `81` |
| 9D EC | key and certificate | key exchange | ECDH, standard or cofactor; macOS applies any KDF | GENERAL AUTHENTICATE, tag `85` |
| BA, BC, BD, BE | certificate only | none | | |

Only the 9A key is marked suitable for login.

## What only a Mac can test

1. That the project generates, builds and signs with Xcode 26, and that `swift test` passes.
2. That macOS registers the extension and creates a token for a SafeCAC card and for another maker's card (a YubiKey or a CAC), with Apple's driver turned off.
3. CryptoTokenKit's session handling, which Apple does not document: one PIN prompt for several 9A signatures, a prompt for every 9C signature, and a clean prompt after the card is reset or another app uses it.
4. That `SecCertificateCreateWithData` and the keychain accept the ML-DSA-87 and ML-KEM-1024 certificates, and how `security export-smartcard` shows them.
5. RSA-PSS through Safari with TLS 1.3; ECDSA through TLS; RSA decryption and ECDH through `sc_auth` pairing and keychain unlock.
6. Extended length with real readers: the `maxInputLength` and `maxOutputLength` they report, and the fallback to short APDUs.
7. Login and lock screen use after registering for `_securityagent`.

## What is left

- Run it with a card on a Mac, and fix what that finds.
- The SafeCAC card resets the PIN status on every SELECT of the PIV application (`select` in `crates/pqpiv-core/src/app.rs` calls `reset`). SP 800-73 says that selecting the PIV application again "SHALL" leave the security status unchanged. If CryptoTokenKit reselects between the PIN dialog and the operation, macOS would ask for the PIN again. That is a card-side change, outside this branch.
- Retired key management keys (key references 82 to 95, the key history object) are not read.
- PIN-pad readers: the PIN comes from the system dialog. Readers that verify the PIN themselves are untested.
- PIN change and unblock are not offered.
- An installer package. Until then the release has the signed, notarized app as a zip.
- Post-quantum keys through macOS APIs wait on Apple. Until then they go through the PKCS #11 module or direct PIV.

## Sources

- Apple, [TKTokenKeychainKey.keyType](https://developer.apple.com/tutorials/data/documentation/cryptotokenkit/tktokenkeychainkey/keytype.md): only RSA and ECSECPrimeRandom are supported.
- Apple, [SecKeyAlgorithm](https://developer.apple.com/documentation/security/seckeyalgorithm.md) and [Item attribute keys and values](https://developer.apple.com/documentation/security/item-attribute-keys-and-values.md) (key type values).
- Apple, [TKTokenSessionDelegate](https://developer.apple.com/documentation/cryptotokenkit/tktokensessiondelegate.md), [TKTokenKeyAlgorithm](https://developer.apple.com/documentation/cryptotokenkit/tktokenkeyalgorithm.md), [TKTokenSession](https://developer.apple.com/documentation/cryptotokenkit/tktokensession.md), [TKSmartCard](https://developer.apple.com/documentation/cryptotokenkit/tksmartcard.md), [TKSmartCardTokenSession](https://developer.apple.com/documentation/cryptotokenkit/tksmartcardtokensession.md), [TKSmartCardTokenRegistrationManager](https://developer.apple.com/documentation/cryptotokenkit/tksmartcardtokenregistrationmanager.md).
- Apple, [Enhancing your app's privacy and security with quantum-secure workflows](https://developer.apple.com/tutorials/data/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows.md) (CryptoKit ML-KEM and ML-DSA, macOS 26).
- Apple, [PIVToken sample code](https://developer.apple.com/library/archive/samplecode/PIVToken/Listings/PIVToken_TokenSession_m.html) (2016).
- Apple, [Advanced smart card options on Mac](https://support.apple.com/guide/deployment/dep7b2ede1e3) (`DisabledTokens`, `pluginkit`).
- [ssh-keychain(8)](https://keith.github.io/xcode-man-pages/ssh-keychain.8.html).
- [OpenSCToken](https://github.com/frankmorgner/OpenSCToken) and [esteid-ctk-tokend](https://github.com/open-eid/esteid-ctk-tokend): working CryptoTokenKit extensions, for the Info.plist keys, entitlements and registration commands.
- NIST, [SP 800-73 part 2 working draft](https://pages.nist.gov/piv-standards/sp800-73pt2) (SELECT and security status).
- [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/).
