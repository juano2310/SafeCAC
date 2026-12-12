# Architecture

This repository holds the open parts of SafeCAC: the card application, the simulator, the PKI tools, the post-quantum TLS layer, the bridge and the platform drivers. The identity provider (`pqidp`) and the hosted test service are SafeCAC's commercial products and are not here; they are described below because the bridge and the card talk to them. try.safecac.com runs both for testing.

## Components

**Card application** (`pqpiv-core`). A `no_std` PIV card application: ISO 7816-4 APDUs (short and extended length, command chaining in, `61xx` response chaining out), SELECT, VERIFY, GET DATA, PUT DATA, GENERATE ASYMMETRIC KEY PAIR and GENERAL AUTHENTICATE. Cryptography and non-volatile storage sit behind two traits, so the same code runs in the simulator, on the Stage 0 development board and, later, on a secure element. This is the core the hardware bring-up plan ports.

**Software backend** (`pqpiv-soft`). ML-DSA-87 (FIPS 204, hedged signing, empty context), ML-KEM-1024 (FIPS 203) and AES-256 from RustCrypto. Private keys are stored as the FIPS seeds. It has no side-channel or fault protection and is for the simulator and open boards only.

**Simulator** (`pqpiv-sim`). The card application with the software backend and a state file, reachable over the vsmartcard `vpcd` protocol on TCP: a two-byte length, then either a one-byte control code (power off, power on, reset, ATR) or an APDU. By default it listens for a reader on `127.0.0.1:35963`. With `--vpcd host:port` it connects out to a vsmartcard `vpcd` instead, which presents it to PC/SC.

**Host side** (`pqpiv-host`). A PIV client (what middleware or a card management system sends) and three transports: the card object in process, the vpcd protocol over TCP, and PC/SC readers (`pqpiv_host::pcsc`, behind the `pcsc` cargo feature so that the hosted service builds without the PC/SC library). The client frames commands as short APDUs with command chaining or as extended-length APDUs, whichever the card takes, reads certificates compressed or not, and `pqpiv_host::discover` reports which slots hold certificates and the key type each one names.

**PKI** (`pqpki`). Issues ML-DSA-87 certificates shaped like DoD ones: subject CN `LAST.FIRST.MIDDLE.EDIPI`, SAN with a UPN otherName `EDIPI@mil` and an e-mail address, clientAuth and smart card logon EKUs. It also validates chains (signatures, validity, name chaining, CA flag and path length, key usage, critical extensions) and extracts the identity, with stable reason codes for every refusal. Demo hierarchy: root CA, an ID CA for cards, a SW CA for servers.

**TLS** (`pqtls`). rustls has the ML-DSA-87 code point (`0x0906`, draft-ietf-tls-mldsa) but no provider that signs or verifies with it. This crate adds a signing key over anything that can produce an ML-DSA-87 signature (the card, a software key), a server-side verifier and a client-side verifier. It also signs with a classical key that stays on a card: ECDSA over a digest computed on the host, or RSA-PSS with the padding built on the host over the card's raw RSA operation. Settings: TLS 1.3 only, `TLS_AES_256_GCM_SHA384`, ML-KEM-1024 key exchange first and X25519MLKEM768 second, from aws-lc-rs.

**Identity provider** (`pqidp`). Two listeners. The post-quantum listener (`127.0.0.1:8443`) requires a client certificate and serves `/saml/sso`: ML-DSA-87 from a SafeCAC card, or the classical PIV authentication certificate of a card without a post-quantum key, validated against separate classical trust anchors. The assertion's `credentialType` attribute says which (`post-quantum` or `classical`), and `allow_classical = false` refuses classical cards. The public listener (`:8080`) serves metadata, logout and health. Service providers are registered in its configuration.

**PKCS #11 module** (`pqpkcs11`). A PKCS #11 3.2 library, with the 3.0 and 2.40 interfaces too, over `pqpiv-host`. Each reader is a slot, and each certificate on the card gives a certificate, a public key and a private key object. It offers the classical keys on any maker's PIV card, and ML-DSA-87 signing and ML-KEM-1024 decapsulation (`C_DecapsulateKey`) on SafeCAC cards. See [pkcs11.md](pkcs11.md).

**Windows provider** (`pqksp`). A CNG key storage provider. The smart card minidriver interface only knows RSA and ECC, while CNG has had ML-DSA since November 2025, so a provider can offer the post-quantum keys now. It offers 9A to 9E on any maker's card and ML-DSA-87 in BA and BC. Windows loads third-party providers into applications, never into LSA, so it cannot do Windows logon. See [windows.md](windows.md).

**macOS driver** (`platform/macos`). A CryptoTokenKit smart card token extension in Swift, for the RSA and ECC keys on any maker's card. macOS token keys can only be RSA or ECC, so it publishes the post-quantum certificates without keys and leaves those keys to the PKCS #11 module. See [macos.md](macos.md).

**Bridge** (`pqbridge`). A reverse proxy on loopback. Browsers are sent to it for single sign-on; it asks for the PIN, signs the TLS handshake with the card and forwards the request to the post-quantum listener. It reaches the simulator over vpcd (`--card`, the default) or any card in a PC/SC reader (`--reader NAME|INDEX|auto`, and `--list-readers`). It asks which of the card's sign-in certificates to use: the ML-DSA-87 one (BA), chosen already when the card has it, or the classical one (9A). With `--hosted` it also keeps a link to the hosted service: it watches the readers four times a second and reports the card's sign-in certificates and, to a service that accepts them, every key on the card, which the service's card check scores with `pqpki::scorecard`. Only what the certificates say is sent.

## Sign-in sequence

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant K as Keycloak
    participant BR as pqbridge
    participant C as Card
    participant I as pqidp
    B->>K: Login with SafeCAC
    K-->>B: redirect to bridge /saml/sso with AuthnRequest
    B->>BR: GET /saml/sso
    BR->>C: SELECT, GET DATA (BA certificate, or 9A when there is none)
    BR-->>B: Certificate chooser, then PIN prompt naming the card holder
    B->>BR: POST PIN
    BR->>C: VERIFY PIN
    BR->>I: ClientHello, ML-KEM-1024 key share
    I-->>BR: ML-DSA-87 server certificate and CertificateVerify, CertificateRequest
    BR->>C: GENERAL AUTHENTICATE BA (or 9A): sign the handshake transcript
    BR->>I: card certificate, CertificateVerify, GET /saml/sso
    I->>I: validate chain, read EDIPI, sign Response (RSA-SHA256)
    I-->>BR: auto-submitting form
    BR->>C: reset PIN status, disconnect
    BR-->>B: auto-submitting form
    B->>K: POST SAMLResponse to the ACS
    K-->>B: signed in as 1234567890
```

## Where each decision is made

**Proof of possession, at the TLS layer.** The post-quantum listener requires a client certificate with an ML-DSA-87 key, or an ECC P-256, P-384 or RSA key from a card without one, and verifies the CertificateVerify signature against it (ML-DSA-87 in `pqtls`, ECDSA and RSA-PSS through aws-lc-rs). That proves the client holds the key. The TLS layer deliberately does not decide whether the certificate is trusted, nor whether classical keys may sign in.

**Trust, in the identity provider.** After the handshake, `pqidp::card::authenticate` validates the presented chain to the configured trust anchors (the configured and presented intermediates are both usable), requires the clientAuth EKU, and extracts the EDIPI from the CN and UPN, which must agree. Each stack is judged on its own: an ML-DSA-87 leaf against the post-quantum anchors with `validate_chain`, a classical leaf against the classical anchors with `validate_classical_chain`, and only while `allow_classical` is on. A refusal reaches the person as a page with a stable reason code (`untrusted_chain`, `certificate_expired`, `missing_eku`, `no_edipi`, `edipi_mismatch`, `classical_refused`, ...), not as a TLS alert.

**Post-quantum or classical, for the service provider.** Every assertion carries `credentialType`: `post-quantum` when an ML-DSA-87 key signed in, `classical` when an ECDSA or RSA key did. A relying party that wants post-quantum sign-ins only checks that one attribute, or the identity provider refuses classical cards for everyone.

**The server, in the bridge.** The bridge validates the identity provider's ML-DSA-87 chain to the root, requires serverAuth and checks the host name before the card signs anything.

**The service provider, in the identity provider.** An AuthnRequest is decoded with size limits, parsed with DTDs refused, and must name a registered service provider. Destination, ACS URL, IssueInstant window, binding and IsPassive are checked. Until the service provider is known a failure is a page; after that it goes back to the registered ACS as a signed SAML error.

**The browser, in the bridge.** The bridge listens on loopback only and answers only to `localhost`, `127.0.0.1` or `[::1]` on its port, which defeats DNS rebinding. The chooser's and the PIN prompt's forms are accepted only same-origin. Each waiting sign-in has a random 128-bit id, expires after five minutes and is used once; the prompt's Cancel drops it. The PIN is asked for on every sign-in and the card's PIN status is reset afterwards.

## Cryptography by link

| Link | Algorithms | Post-quantum |
|---|---|---|
| Card keys, post-quantum | BA and BC ML-DSA-87, BD and BE ML-KEM-1024, generated on the card | Yes |
| Card keys, classical | 9A, 9C and 9D ECC P-384 (or RSA), 9E ECC P-256, generated on the card | No: for systems that cannot use the post-quantum keys yet |
| Certificates (root, CAs, post-quantum card keys, identity provider TLS) | ML-DSA-87 (RFC 9881 OIDs) | Yes |
| Certificates for the classical card keys | ECDSA P-384 root and ID CA | No |
| Bridge to identity provider | TLS 1.3, ML-KEM-1024, ML-DSA-87 certificates both ways, AES-256-GCM, SHA-384 | Yes |
| Bridge to identity provider, card without a post-quantum key | The same, but the card signs with ECDSA (P-256, P-384) or RSA-PSS (2048, 3072) | Key exchange yes, client signature no |
| Bridge to card | vpcd over loopback TCP, or PC/SC; PIN in VERIFY | Local |
| SAML Response and LogoutResponse | RSA-3072, RSA-SHA256, exclusive C14N | No: Keycloak cannot verify ML-DSA |
| Browser to Keycloak, bridge and public listener | Plain HTTP in the demo | No |
| Card management key | AES-256 challenge-response | Symmetric |

The PIV algorithm identifiers for ML-DSA-87 (`0xD5`) and ML-KEM-1024 (`0xE5`), the post-quantum key references and their certificate containers are provisional, because NIST's working drafts leave them TBD. They are defined once, in `pqpiv-core/src/consts.rs`.

## Card application details

The card is dual-stack: classical keys in the standard slots, post-quantum keys beside them. See [dual-stack.md](dual-stack.md) for the design and for what works with stock software.

| Role | Classical | Post-quantum | PIN |
|---|---|---|---|
| PIV authentication | 9A ECC P-384 or RSA | BA ML-DSA-87 | Once per session |
| Digital signature | 9C ECC P-384 or RSA | BC ML-DSA-87 | Before every signature |
| Key management | 9D ECC P-384 (ECDH) or RSA | BD ML-KEM-1024 | Once per session |
| Card authentication | 9E ECC P-256 or RSA | BE ML-KEM-1024 or ML-DSA-87 | Never |

The PIN is 6 to 8 digits padded with `FF`, three tries, and a retry is spent before the comparison so a pulled card gets no free guess. Malformed PINs do not cost a try. Selecting PIV again leaves the PIN and management-key status as they were (SP 800-73-4 part 2, 3.1.1), and a SELECT for an application the card does not have leaves PIV selected; VERIFY with P1 = `FF` or a reset drops the PIN status. Key generation and PUT DATA need the management key (default: the PIV default key extended to 32 bytes). Generating a key deletes the slot's certificate. An ML-DSA-87 signature (4,627 bytes) comes back whole with extended-length APDUs or in 256-byte pieces with `61xx`. Certificates are stored in the SP 800-73 container (tags 70, 71, FE). Sizes from the demo: the BA certificate is 7,707 bytes, the BD certificate 6,650 bytes, and the classical 9A certificate 694 bytes.

## Any maker's card

Sign-in is the first product, and it works with any PIV card in any PC/SC reader, not only SafeCAC's. Windows and macOS include PC/SC; on Linux the bridge needs pcscd to run and libpcsclite-dev to build.

- **APDUs.** Every PIV card takes short APDUs with command chaining (CLA `10`) and `61xx` GET RESPONSE; many also take extended length. `PivClient::select` chooses: short when the transport knows the card or reader cannot take extended length (the ATR's card capabilities say so, or the protocol is T=0), otherwise one extended GET DATA for the discovery object as a probe. `PivClient::select_with` and the bridge's `--apdu short|extended` set it by hand. Extended commands still chain above 2 KiB, which keeps them inside small card buffers and the chip's 4 KiB serial frames. The PC/SC transport drops Le from case 4 commands under T=0, and the client answers `6Cxx` by asking again with the exact length.
- **Certificates.** Containers are read the way makers write them: `70` certificate, `71` CertInfo (bit 0 set means gzip, decompressed with `miniz_oxide`; a zlib wrapper is accepted too), `FE`. A missing object (`6A82`) or an empty one means no certificate.
- **Discovery.** `pqpiv_host::discover` reads the four classical slots on every card and names each key from its certificate's SubjectPublicKeyInfo: RSA 2048 or 3072, ECC P-256 or P-384, ML-DSA-87, ML-KEM-1024, or the name or OID of any other key. Post-quantum slots are not standard yet, so they are read per maker profile (`PqProfile`). SafeCAC's profile (BA, BC, BD, BE, algorithms `D5` and `E5`) applies to cards that list those algorithms at SELECT. Other makers' layouts go in `PQ_PROFILES` once they publish them; `PivClient::general_authenticate` takes raw key references and algorithm identifiers for them.
- **Signing in.** The bridge uses the card's ML-DSA-87 authentication key when it has one. Otherwise it uses the classical 9A key: the TLS 1.3 handshake still uses ML-KEM-1024 and the identity provider's ML-DSA-87 certificate, and only the card's signature is classical. The identity provider validates that certificate against its classical trust anchors (for CACs, the DoD PKI) and marks the assertion `credentialType = classical`.

The simulator stands in for another maker's card in the tests: with only its classical slots filled, a compressed 9A certificate, and a proxy that refuses extended APDUs (`crates/e2e/tests/sign_in.rs`). `crates/e2e/tests/pcsc.rs` signs in through pcscd and vsmartcard's vpcd, the path a card in a USB reader takes; it is ignored by default because it needs pcscd running as root.

## Why TCP and not USB/IP yet

USB/IP makes the simulator appear as a real USB CCID reader, which is the goal of the hardware plan's Stage 0. It needs the `vhci_hcd` kernel module, which could not be loaded or tested where this was built. The vpcd protocol works today, is what vsmartcard uses to put virtual cards into PC/SC, and the same `pqpiv-core` sits behind both. Through vpcd, the bridge already reaches the simulator over PC/SC exactly as it reaches a card in a USB reader. USB/IP (Trussed's `usbip` runner with `usbd-ccid`) is the next transport.

## Known gaps

This is a demo. The simulator stores key seeds in the clear in `demo/card.bin`; the PIN and management key are the defaults; revocation is not checked; the public listener and the bridge use plain HTTP; AuthnRequest signatures are not verified; IdP-initiated SSO, the Artifact binding and encrypted assertions are not implemented. Each is a deliberate scope cut, listed so none of them is mistaken for a design decision.

For other makers' cards: the bridge verifies the PIV application PIN only (not a global PIN, which a card's discovery object can make primary), does not use PIN pad readers, and connects in PC/SC shared mode without holding a transaction across the sign-in. Classical chains validate with ECDSA (SHA-256, SHA-384) and RSA PKCS #1 v1.5 with SHA-256, which covers the DoD PKI; a chain signed otherwise is refused. The identity is the EDIPI, as on a CAC, so a civilian PIV card without one is refused with `no_edipi`. A classical sign-in is only as strong as its ECDSA or RSA signature against a future quantum adversary; `credentialType` exists so that relying parties can tell. It was tested with the simulator in a virtual reader, not yet with a physical card from another maker.

## Next steps

1. Sign in with physical cards: the SafeCAC chip in its reader, a YubiKey, a CAC with the DoD roots as classical trust anchors. Then T=0 cards and readers that take short APDUs only.
2. USB/IP CCID transport for the simulator, then the first development board running `pqpiv-core` (see the hardware plan).
3. Build and test the Windows provider and the macOS driver on their systems. The Windows provider holds a PC/SC transaction across each PIN-and-operation sequence. The macOS driver relies on CryptoTokenKit holding the card during its callbacks, as Apple's sample does, which only a Mac can confirm. The bridge and the PKCS #11 module do not hold one yet.
4. OCSP revocation checking in `pqpki`, for both stacks.
5. Other makers' post-quantum profiles in `pqpiv_host::discover` once NIST fixes the identifiers or makers publish theirs, and the global PIN where a card's discovery object asks for it.
6. A signed installer for Windows and macOS with the bridge, the PKCS #11 module and the platform driver. `scripts/windows/build.ps1` and `install.ps1` package and install the Windows provider, 64-bit and 32-bit, signed when given a certificate.
7. The hybrid ML-KEM-1024 + ECDH P-384 key management key from the design.
8. ML-KEM through CNG once Microsoft documents it for key storage providers, and Windows logon once its smart card ML-DSA support ships.
