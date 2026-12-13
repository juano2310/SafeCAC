# Contributing to SafeCAC

Thank you for helping. SafeCAC protects people's identities, so changes are reviewed with care, and the most useful contributions are often the smallest: a card that misbehaves, a failing test, a clearer error.

## Ways to help

**Test with your card.** SafeCAC aims to work with any maker's PIV card. Run the steps in [docs/test-cards.md](docs/test-cards.md) with your card and reader, and open a "Card compatibility" issue with what worked and what did not. Never share a card's PIN, management key or private keys.

**Report a bug.** Open a "Bug report" issue with the commands you ran, what you expected and what happened. `RUST_LOG=debug` output helps; remove anything personal from it first.

**Send a change.** Fixes, tests, documentation and platform support are all welcome. For anything large, such as a new transport, algorithm or platform, open an issue first so we can agree on the approach before you write it.

Security problems never go in a public issue: see [SECURITY.md](SECURITY.md).

## Build and test

You need Rust and a C compiler. With rustup, cargo uses the version in `rust-toolchain.toml`, the one CI tests, so clippy and rustfmt match CI; any Rust from 1.85 builds the code. On Linux, also `libpcsclite-dev`, and `pcscd` to use a reader.

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The tests need no hardware: they run the card application in process and over the simulator's vpcd protocol. To test against PC/SC without a card, run the simulator into vsmartcard's `vpcd` with `pqpiv-sim --vpcd 127.0.0.1:35963 --state card.bin`. The Windows provider's Windows layer type-checks on any platform with `cargo clippy -p pqksp --features windows-check`.

To test a full sign-in, use the bridge against try.safecac.com as the README shows. The identity provider is not in this repository, so the hosted test service is the way to sign in end to end.

## Pull requests

- Keep each pull request to one change, with tests for what it fixes or adds.
- CI must pass: build and tests on Linux, Windows and macOS, clippy with warnings as errors, and rustfmt.
- Cryptography changes need a reference to the standard they implement (FIPS 203, FIPS 204, SP 800-73, SP 800-78) and test vectors where the standard has them.
- Don't add dependencies lightly. Each one becomes part of what people trust with their keys, and its license must be on the list in `about.toml`; CI checks every dependency against it. Each release regenerates THIRD-PARTY-LICENSES.md, and CI's "third-party-licenses" artifact has a current copy to commit.
- Write documentation in plain, short sentences.

## Sign your work

Every commit must carry a Developer Certificate of Origin sign-off: a line saying you wrote the change, or have the right to submit it, under the project's license. Add it with `git commit -s`, which appends:

```
Signed-off-by: Your Name <you@example.com>
```

The full text of the certificate is at https://developercertificate.org. Contributions are licensed under the Apache License 2.0, the same as the project.

## Code of conduct

Be respectful and constructive, assume good faith, and keep discussion on the work. Harassment of any kind isn't tolerated; report it to alpha@safecac.com.
