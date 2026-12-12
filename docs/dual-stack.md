# Dual-stack card: classical and post-quantum keys side by side

The move to post-quantum cryptography will take years, and most systems that accept a CAC today cannot verify ML-DSA. So the card carries two complete sets of keys. The classical set sits exactly where a CAC keeps its keys today, and the post-quantum set sits beside it. Systems that know nothing about post-quantum keep working, and systems that do can use the stronger keys. This follows NIST's direction: the June 2026 working drafts of SP 800-73 and SP 800-78 propose a dual-stack model that keeps the classical PIV keys and data objects and adds new key references and certificate containers for the post-quantum ones.

## Slots

| Role | Classical | Post-quantum | PIN |
|---|---|---|---|
| PIV authentication | 9A: ECC P-384 (or RSA) | BA: ML-DSA-87 | Once per session |
| Digital signature | 9C: ECC P-384 (or RSA) | BC: ML-DSA-87 | Before every signature |
| Key management | 9D: ECC P-384 ECDH (or RSA) | BD: ML-KEM-1024 | Once per session |
| Card authentication | 9E: ECC P-256 (or RSA) | BE: ML-KEM-1024 or ML-DSA-87 | Never |

Each stack keeps to its own algorithms: the classical slots accept RSA 2048, RSA 3072, ECC P-256 and ECC P-384 (the SP 800-78 identifiers `07`, `05`, `11` and `14`), and the post-quantum slots accept ML-DSA-87 and ML-KEM-1024 only. `pqpki enroll --classical p384|p256|rsa2048|rsa3072` picks the classical algorithm. RSA 2048 matches most CACs in use today, but SP 800-78 drops it after 2030.

The post-quantum key references (`BA`, `BC`, `BD`, `BE`), their certificate containers (`5FC1A5`, `5FC1AA`, `5FC1AB`, `5FC1A1`) and the algorithm identifiers (`D5` for ML-DSA-87, `E5` for ML-KEM-1024) are provisional, because NIST's drafts leave them TBD. Each is defined once, in `crates/pqpiv-core/src/consts.rs`.

## Two hierarchies

`pqpki init` creates two certificate hierarchies:

- An ECDSA P-384 root and ID CA that certify the classical keys.
- An ML-DSA-87 root and ID CA that certify the post-quantum keys.

Each chain uses a single algorithm family from top to bottom. A relying party that knows only ECDSA or RSA can validate the classical certificates without ever meeting an ML-DSA signature.

The two validators never mix stacks. `validate_chain` accepts ML-DSA-87 only, so the identity provider's post-quantum listener cannot be talked into a classical chain. `validate_classical_chain` accepts ECDSA and RSA only.

The certificates follow the CAC layout:

- Authentication certificates can sign in (client authentication, smart card logon).
- Signature certificates are for mail and documents (non-repudiation, email protection).
- Key management certificates cannot sign in.
- Card authentication certificates carry `id-PIV-cardAuth` and no personal name, because they work without the PIN.

## What works without any SafeCAC software

`scripts/legacy_check.sh` (Linux or WSL) puts the simulated card into PC/SC through vsmartcard's vpcd and checks the classical half with stock tools:

- OpenSC's built-in PIV driver identifies a Personal Identity Verification Card and lists the four classical keys and certificates. It ignores the post-quantum slots.
- A signature through OpenSC's PKCS #11 module with the 9A key verifies with OpenSSL, and the 9A certificate chains to the classical root.
- `ssh-add -s opensc-pkcs11.so` loads the card's keys into ssh-agent, and `git commit -S` with `gpg.format ssh` signs with the 9A key. `git verify-commit` reports a good signature.

For GitHub's Verified badge, add the printed key under Settings, SSH and GPG keys, as a signing key. Git then signs every commit with the card. The 9C key wants the PIN before every signature, and ssh-agent cannot prompt for it, so commits are signed with 9A. YubiKey users do the same.

Windows and macOS include PIV drivers, so the classical half of the physical card needs no middleware there either. Only the simulator needs a virtual reader: vpcd on Linux, or the Windows variant of vsmartcard on Windows.

## What still needs SafeCAC software

The post-quantum slots are invisible to today's middleware. Using them takes:

- the bridge (post-quantum TLS sign-in);
- the planned PKCS #11 3.2 module, which defines ML-DSA and ML-KEM mechanisms;
- for commits, a signer that adds an ML-DSA-87 signature beside the classical one, verified in CI, until GitHub and GitLab verify ML-DSA themselves.
