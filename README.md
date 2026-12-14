# <img src="assets/brand/safecac-mark-inline.svg" width="30" height="24" alt=""> SafeCAC

The open-source parts of SafeCAC, a post-quantum Common Access Card: a dual-stack PIV card application, a card simulator, PKI tools, post-quantum TLS, the browser bridge, a PKCS #11 module and the Windows and macOS drivers. They work with any maker's PIV card, and add ML-DSA-87 and ML-KEM-1024 on SafeCAC cards.

The card is dual-stack. Classical keys sit in the standard slots 9A, 9C, 9D and 9E, as on a CAC today, and ML-DSA-87 and ML-KEM-1024 keys sit beside them in BA, BC, BD and BE, each set certified by its own hierarchy. Systems that only know RSA and ECC keep working while the rest move to post-quantum ([docs/dual-stack.md](docs/dual-stack.md)).

Try it at [try.safecac.com](https://try.safecac.com/login) with the card in your reader or your own simulator: [check your card](https://try.safecac.com/check) for a score out of 100, then sign in to the demo app.

## Install

Installers for Windows, macOS and Debian/Ubuntu are on the [latest release](https://github.com/juano2310/SafeCAC/releases/latest). Each installs the bridge, the PKCS #11 module and, on Windows, the key storage provider. The bridge then runs in the background, as `safecac-bridge`, from each time you sign in to the computer; `pqbridge logs on` turns on its log ([docs/bridge.md](docs/bridge.md)). The release notes say whether a release's installers are code-signed ([docs/releasing.md](docs/releasing.md)).

## Build

You need Rust and a C compiler (aws-lc-rs builds AWS-LC). With rustup, cargo uses the version in `rust-toolchain.toml`, the one CI tests; any Rust from 1.89 builds the code. On Linux, install the PC/SC headers (`libpcsclite-dev`) and, to use a reader, `pcscd`.

```bash
cargo build --release
cargo test --workspace
```

## Try it

Sign in to the test service with a simulated card on your machine:

```bash
cargo run -p pqpiv-sim -- --listen 127.0.0.1:35964 --state my-card.bin
cargo run -p pqbridge -- --hosted https://try.safecac.com --card 127.0.0.1:35964 --surname DOE --given-name JANE
```

Open https://try.safecac.com/login, choose "connect your card reader", then "Sign in with CAC", and enter PIN `123456` in the bridge's prompt. With a card in a reader instead, run `cargo run -p pqbridge -- --hosted https://try.safecac.com --reader auto`. [docs/test-cards.md](docs/test-cards.md) covers real cards, and [docs/pkcs11.md](docs/pkcs11.md) the PKCS #11 module with OpenSC, Firefox and ssh.

## What is here

| Crate | Binary | What it is |
|---|---|---|
| `pqpiv-core` | | `no_std` dual-stack PIV card application: APDUs, PIN, classical slots 9A/9C/9D/9E (RSA, ECC) and post-quantum slots BA/BC/BD/BE (ML-DSA-87, ML-KEM-1024), behind crypto and storage traits |
| `pqpiv-soft` | | Software backend: ML-DSA-87, ML-KEM-1024, ECC P-256/P-384, RSA 2048/3072, AES and Triple DES (RustCrypto) |
| `pqpiv-host` | | PIV client for any maker's card, with in-process, vpcd TCP and PC/SC transports and slot discovery |
| `pqpiv-sim` | `pqpiv-sim` | The simulated card, with a state file |
| `pqpki` | `pqpki` | Test PKI with an ML-DSA-87 and a classical hierarchy: `init`, `enroll`, `certify` (another maker's card), `show` |
| `pqtls` | | rustls with ML-DSA-87 signers and verifiers, and card-held classical keys, in CNSA 2.0 settings |
| `pqbridge` | `pqbridge`, `safecac-bridge` | The browser bridge: does the post-quantum TLS 1.3 handshake for the browser, signed by the card. `safecac-bridge` keeps it running in the background ([docs/bridge.md](docs/bridge.md)) |
| `pqpkcs11` | `libpqpkcs11` | PKCS #11 3.2 module: classical keys on any PIV card, ML-DSA-87 and ML-KEM-1024 on SafeCAC cards |
| `pqksp` | `pqksp.dll`, `pqksp-setup` | Windows CNG key storage provider for the same cards ([docs/windows.md](docs/windows.md)) |
| `pqui` | | The bridge's pages |

The macOS token driver is a Swift CryptoTokenKit extension in [platform/macos](platform/macos) ([docs/macos.md](docs/macos.md)). [docs/architecture.md](docs/architecture.md) shows how the pieces fit, including the SafeCAC identity provider they sign in to.

## Not in this repository

The SafeCAC identity provider, the hosted test service, card management and the SafeCAC chip are SafeCAC's commercial products. try.safecac.com runs them for testing; for pilots and production, see [safecac.com](https://safecac.com) or write to alpha@safecac.com.

## Contributing

Bug reports, card compatibility reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and send a change, and [SECURITY.md](SECURITY.md) how to report a vulnerability privately.

## Status

Pre-release. The software backend has no side-channel or fault protection and is for the simulator only. The PIV algorithm identifiers for ML-DSA-87 and ML-KEM-1024 are provisional until NIST SP 800-78-6 is final. Nothing here is FIPS 140-3 validated.

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). The third-party crates SafeCAC uses keep their own licenses, all permissive; [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) has each one's text, and every release and installer includes it. The license does not cover the SafeCAC name and logo ([assets/brand](assets/brand/README.md)), which identify SafeCAC's own products.
