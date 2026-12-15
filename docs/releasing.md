# Releasing and signing

The Release workflow (`.github/workflows/release.yml`) builds the tools and installers for Linux, Windows and macOS and publishes them as a GitHub release. When the secrets below are set, it also signs the macOS and Windows programs and installers, and has Apple notarize the macOS installer, so Gatekeeper and Windows show who made them instead of warning about an unknown developer. Without the secrets, the release is built unsigned, as before. The release notes say which platforms were signed.

All secrets are repository secrets: Settings, Secrets and variables, Actions, New repository secret.

## What gets signed

| | Programs and libraries | Installer |
|---|---|---|
| macOS | `pqbridge`, `safecac-bridge`, `pqpki`, `pqpiv-sim`, `libpqpkcs11.dylib`, and the token driver `SafeCAC.app` and its extension with their sandbox entitlements: Developer ID Application, hardened runtime, secure timestamp | `SafeCAC-macos-arm64.pkg`: Developer ID Installer, notarized, ticket stapled. `SafeCAC.app`, in `safecac-VERSION-macos-token-driver.zip`: notarized, ticket stapled |
| Windows | `pqbridge.exe`, `safecac-bridge.exe`, `pqpki.exe`, `pqpiv-sim.exe`, `pqpkcs11.dll`, `pqksp.dll`, `pqksp-setup.exe`: Authenticode, SHA-256, timestamped | `SafeCAC-Setup-windows-x64.exe` and the uninstaller it installs |

The programs in the archives are the same signed files. On macOS, notarizing the package also covers the programs inside it, so Gatekeeper finds them notarized when it checks online. Without the Apple secrets, the token driver (`platform/macos`) comes unsigned, as `safecac-VERSION-macos-token-driver-unsigned.zip`.

## macOS: Developer ID and notarization

You need a membership of the Apple Developer Program, as the account holder.

1. **Two certificates.** In Xcode, Settings, Accounts, your team, Manage Certificates, add a **Developer ID Application** and a **Developer ID Installer** certificate. Only the account holder can create them.
2. **Export them.** In Keychain Access, My Certificates, select both, with their private keys, and export them as one `.p12` file with a password.
3. **A notary key.** In App Store Connect, Users and Access, Integrations, Team Keys, generate a key with the Developer role (the account holder first requests access to the App Store Connect API there, once). Download the `.p8` file, which Apple offers only once, and note the Key ID and the Issuer ID. A personal key does not work for notarization.
4. **Secrets:**

   | Secret | Value |
   |---|---|
   | `MACOS_CERTIFICATES_P12` | The `.p12` file in base64: `base64 -i SafeCAC.p12 \| pbcopy` |
   | `MACOS_CERTIFICATES_PASSWORD` | Its password |
   | `NOTARY_KEY_P8` | The text of the `.p8` file |
   | `NOTARY_KEY_ID` | The key's ID |
   | `NOTARY_ISSUER_ID` | The issuer ID |

The workflow puts the certificates in a keychain of the run's own and deletes it at the end.

### On your Mac

`scripts/sign_macos.sh` finds the certificates in your login keychain. Save the notary key once, then build, sign and notarize:

```bash
xcrun notarytool store-credentials safecac --key AuthKey_KEYID.p8 --key-id KEYID --issuer ISSUER-ID
cargo build --release -p pqbridge -p pqpki -p pqpiv-sim -p pqpkcs11
scripts/sign_macos.sh code target/release/pqbridge target/release/safecac-bridge target/release/pqpki \
  target/release/pqpiv-sim target/release/libpqpkcs11.dylib
cargo install --locked cargo-about --version 0.9.3 --features cli
cargo about generate --workspace --locked about.hbs -o THIRD-PARTY-LICENSES.md
MACOS_INSTALLER_IDENTITY="Developer ID Installer" NOTARY_PROFILE=safecac scripts/build_installer.sh v0.0.0 macos-arm64
spctl --assess --type install --verbose dist/SafeCAC-macos-arm64.pkg
```

The token driver, built as in [macos.md](macos.md) without a team (`CODE_SIGNING_ALLOWED=NO`), is signed and notarized the same way:

```bash
cd platform/macos
../../scripts/sign_macos.sh app build/Build/Products/Release/SafeCAC.app SafeCACTokenApp/SafeCACTokenApp.entitlements \
  SafeCACToken.appex=SafeCACToken/SafeCACToken.entitlements
NOTARY_PROFILE=safecac ../../scripts/sign_macos.sh notarize build/Build/Products/Release/SafeCAC.app
```

If your keychain holds more than one Developer ID certificate of a kind, give its full name in `MACOS_SIGN_IDENTITY` or `MACOS_INSTALLER_IDENTITY`, such as "Developer ID Application: Your Name (TEAMID)".

## Windows: Azure Artifact Signing

Artifact Signing (formerly Trusted Signing) is Microsoft's code signing service. Its key never leaves Microsoft's HSMs, and the workflow signs in to Azure with GitHub's OIDC token, so no key or password is stored in GitHub. The Basic plan is $9.99 a month for 5,000 signatures. Public Trust signing is open to organizations in the USA, Canada, the EU and the UK with three or more years of verifiable history, and to individual developers in the USA and Canada. The certificate carries the validated name: yours, if you sign as an individual.

1. **An Artifact Signing account.** In the Azure portal, create one in a region; its endpoint is that region's, such as `https://eus.codesigning.azure.net` for East US.
2. **Identity validation.** Give yourself the Artifact Signing Identity Verifier role on the account, then create a Public identity validation, individual or organization, and complete it.
3. **A certificate profile** of type Public Trust, for that identity.
4. **An app registration** in Microsoft Entra ID, for the workflow. Under Certificates & secrets, Federated credentials, add one for GitHub Actions: organization `juano2310`, repository `SafeCAC`, entity type Environment, environment `release`. The workflow's build job runs in that environment, and GitHub creates it on the first run.
5. **The signer role.** On the certificate profile, assign the Artifact Signing Certificate Profile Signer role to the app.
6. **Secrets:**

   | Secret | Value |
   |---|---|
   | `AZURE_CLIENT_ID` | The app's application (client) ID |
   | `AZURE_TENANT_ID` | The directory (tenant) ID |
   | `AZURE_SUBSCRIPTION_ID` | The subscription that holds the signing account |
   | `AZURE_SIGNING_ENDPOINT` | The account's endpoint, such as `https://eus.codesigning.azure.net` |
   | `AZURE_SIGNING_ACCOUNT` | The account's name |
   | `AZURE_SIGNING_PROFILE` | The certificate profile's name |

`scripts/windows/sign.ps1` does the signing, with Microsoft's ArtifactSigning PowerShell module. Inno Setup runs it for Setup and its uninstaller as it builds them.

### SmartScreen

A signature replaces "Unknown publisher" with the signer's name in Windows' prompts, and lets Smart App Control run the programs. SmartScreen can still show "Windows protected your PC" for a new release until enough people have downloaded it: Microsoft no longer gives any certificate, EV included, an immediate reputation.

## Checking a release

- macOS: `pkgutil --check-signature SafeCAC-macos-arm64.pkg`, `spctl --assess --type install --verbose SafeCAC-macos-arm64.pkg`, and `codesign --verify --strict --verbose=2 /usr/local/bin/pqbridge` after installing.
- Windows: the Digital Signatures tab of each file's properties, or `Get-AuthenticodeSignature` in PowerShell.
