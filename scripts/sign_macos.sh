#!/usr/bin/env bash
# Sign SafeCAC's macOS programs and the token driver app with a Developer ID,
# and have Apple notarize the installer and the app, so Gatekeeper opens them
# without a warning (docs/releasing.md).
#
#   scripts/sign_macos.sh code FILE...    sign programs and libraries: hardened
#                                         runtime and a secure timestamp
#   scripts/sign_macos.sh app APP ENTITLEMENTS [EXTENSION.appex=ENTITLEMENTS]...
#                                         sign an app the same way, each
#                                         extension in Contents/PlugIns first,
#                                         each with its entitlements
#   scripts/sign_macos.sh notarize FILE   send a signed .pkg or .app to Apple's
#                                         notary service, wait, and staple its
#                                         ticket
#   scripts/sign_macos.sh keychain        for the Release workflow: a keychain
#                                         of its own with the certificates, and
#                                         the notary key, from its secrets
#
# On your Mac it finds the certificates in your keychain. It reads:
#   MACOS_SIGN_IDENTITY   the certificate for programs (default
#                         "Developer ID Application"; give the full name if
#                         your keychain holds more than one)
#   MACOS_KEYCHAIN        a keychain to look in (the Release workflow's own)
# and, to notarize, either
#   NOTARY_PROFILE        a profile saved once with
#                         xcrun notarytool store-credentials (on your Mac), or
#   NOTARY_KEY NOTARY_KEY_ID NOTARY_ISSUER
#                         an App Store Connect API key: the .p8 file, its key
#                         ID and its issuer ID (the Release workflow)
# scripts/build_installer.sh signs the package itself with
# MACOS_INSTALLER_IDENTITY ("Developer ID Installer") and calls notarize.
set -euo pipefail

code() {
  local identity=${MACOS_SIGN_IDENTITY:-Developer ID Application}
  local keychain=()
  if [ -n "${MACOS_KEYCHAIN:-}" ]; then keychain=(--keychain "$MACOS_KEYCHAIN"); fi
  local file name
  for file in "$@"; do
    name=$(basename "$file")
    name=${name%.dylib}
    name=${name#lib}
    # bash 3.2, the one macOS ships, needs the + form for an empty array.
    codesign --force --options runtime --timestamp --sign "$identity" ${keychain[@]+"${keychain[@]}"} \
      --identifier "com.safecac.$name" "$file"
    codesign --verify --strict --verbose=1 "$file"
  done
}

# An app is signed inside out: its extensions, then the app around them. A
# bundle takes its identifier from its Info.plist, and its entitlements (the
# sandbox, smart cards) from the file given for it.
app() {
  local usage="usage: sign_macos.sh app APP ENTITLEMENTS [EXTENSION.appex=ENTITLEMENTS]..."
  local bundle=${1:?$usage} entitlements=${2:?$usage}
  shift 2
  local sign=(codesign --force --options runtime --timestamp --sign "${MACOS_SIGN_IDENTITY:-Developer ID Application}")
  if [ -n "${MACOS_KEYCHAIN:-}" ]; then sign+=(--keychain "$MACOS_KEYCHAIN"); fi
  local extension
  for extension in "$@"; do
    "${sign[@]}" --entitlements "${extension#*=}" "$bundle/Contents/PlugIns/${extension%%=*}"
  done
  "${sign[@]}" --entitlements "$entitlements" "$bundle"
  # --deep checks everything inside, so an extension left unsigned stops here.
  codesign --verify --deep --strict --verbose=2 "$bundle"
}

notarize() {
  local file=${1:?usage: sign_macos.sh notarize FILE}
  local auth=()
  if [ -n "${NOTARY_PROFILE:-}" ]; then
    auth=(--keychain-profile "$NOTARY_PROFILE")
    if [ -n "${MACOS_KEYCHAIN:-}" ]; then auth+=(--keychain "$MACOS_KEYCHAIN"); fi
  elif [ -n "${NOTARY_KEY:-}" ]; then
    auth=(--key "$NOTARY_KEY" --key-id "${NOTARY_KEY_ID:?set NOTARY_KEY_ID}" --issuer "${NOTARY_ISSUER:?set NOTARY_ISSUER}")
  else
    echo "sign_macos.sh: set NOTARY_PROFILE, or NOTARY_KEY, NOTARY_KEY_ID and NOTARY_ISSUER" >&2
    exit 1
  fi
  # The notary service takes a package, a disk image or a zip: an app goes up
  # as a zip, and its ticket is stapled to the app itself.
  local upload=$file zipped=''
  if [ -d "$file" ]; then
    zipped=$(mktemp -d)
    upload="$zipped/$(basename "$file").zip"
    ditto -c -k --keepParent "$file" "$upload"
  fi
  local answer status id
  answer=$(xcrun notarytool submit "$upload" "${auth[@]}" --wait --timeout 30m --output-format json) || true
  if [ -n "$zipped" ]; then rm -rf "$zipped"; fi
  status=$(field status "$answer")
  id=$(field id "$answer")
  if [ "$status" != Accepted ]; then
    echo "sign_macos.sh: Apple's notary service answered ${status:-nothing} for $file" >&2
    echo "$answer" >&2
    if [ -n "$id" ]; then xcrun notarytool log "$id" "${auth[@]}" >&2 || true; fi
    exit 1
  fi
  xcrun stapler staple "$file"
  xcrun stapler validate "$file"
  if [ -d "$file" ]; then
    spctl --assess --type execute --verbose=2 "$file"
  else
    pkgutil --check-signature "$file"
  fi
}

# A string field of notarytool's JSON answer.
field() {
  printf '%s\n' "$2" | sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p" | head -n 1
}

# For the Release workflow, from its secrets: CERTIFICATES (the .p12 in
# base64), CERTIFICATES_PASSWORD, NOTARY_KEY_P8, NOTARY_KEY_ID and
# NOTARY_ISSUER_ID. Each is checked, and a wrong one is named. What the later
# steps need goes to GITHUB_ENV.
keychain() {
  local store="$RUNNER_TEMP/signing.keychain-db" password
  password=$(openssl rand -hex 24)
  security create-keychain -p "$password" "$store"
  security set-keychain-settings -lut 21600 "$store"
  security unlock-keychain -p "$password" "$store"
  echo "MACOS_KEYCHAIN=$store" >>"$GITHUB_ENV"

  echo "Importing the Developer ID certificates"
  local p12="$RUNNER_TEMP/signing.p12"
  if ! printf '%s' "$CERTIFICATES" | tr -d '[:space:]' | base64 --decode >"$p12" || [ ! -s "$p12" ]; then
    echo "::error::MACOS_CERTIFICATES_P12 is not a .p12 file in base64 (base64 -i SafeCAC.p12 | pbcopy)"
    exit 1
  fi
  if ! security import "$p12" -k "$store" -f pkcs12 -P "$CERTIFICATES_PASSWORD" \
      -T /usr/bin/codesign -T /usr/bin/pkgbuild -T /usr/bin/productbuild; then
    echo "::error::The .p12 did not open: MACOS_CERTIFICATES_PASSWORD must be its export password, and MACOS_CERTIFICATES_P12 the whole file in base64"
    exit 1
  fi
  rm "$p12"
  security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$store" >/dev/null

  # codesign and pkgbuild look for identities through the search list, so this
  # keychain goes first. Line by line: read fails on input that does not end
  # in a newline, and set -e would then stop here without a word.
  local search=("$store") line
  while read -r line; do
    line=${line#\"}
    search+=("${line%\"}")
  done < <(security list-keychains -d user)
  security list-keychains -d user -s "${search[@]}"

  # The exact identities: codesign takes the hash, pkgbuild the name.
  security find-identity -v "$store"
  local application='' installer='' hash name
  while read -r _ hash name; do
    name=${name#\"}
    name=${name%\"}
    case "$name" in
      "Developer ID Application: "*) application=${application:-$hash} ;;
      "Developer ID Installer: "*) installer=${installer:-$name} ;;
    esac
  done < <(security find-identity -v "$store")
  if [ -z "$application" ] || [ -z "$installer" ]; then
    security find-identity "$store"
    echo "::error::MACOS_CERTIFICATES_P12 needs both Developer ID certificates, Application and Installer, each with its private key"
    exit 1
  fi

  echo "Checking the notary key with Apple"
  local key_id issuer
  key_id=$(printf '%s' "$NOTARY_KEY_ID" | tr -d '[:space:]')
  issuer=$(printf '%s' "$NOTARY_ISSUER_ID" | tr -d '[:space:]')
  printf '%s\n' "$NOTARY_KEY_P8" >"$RUNNER_TEMP/notary.p8"
  if ! grep -q 'BEGIN PRIVATE KEY' "$RUNNER_TEMP/notary.p8"; then
    echo "::error::NOTARY_KEY_P8 must be the whole text of the .p8 file, from its BEGIN line to its END line"
    exit 1
  fi
  if ! xcrun notarytool history --key "$RUNNER_TEMP/notary.p8" --key-id "$key_id" --issuer "$issuer" >/dev/null; then
    echo "::error::Apple refused the notary key: check NOTARY_KEY_P8, NOTARY_KEY_ID and NOTARY_ISSUER_ID (a team key with the Developer role)"
    exit 1
  fi
  {
    echo "MACOS_SIGN_IDENTITY=$application"
    echo "MACOS_INSTALLER_IDENTITY=$installer"
    echo "NOTARY_KEY=$RUNNER_TEMP/notary.p8"
    echo "NOTARY_KEY_ID=$key_id"
    echo "NOTARY_ISSUER=$issuer"
  } >>"$GITHUB_ENV"
}

command=${1:-}
[ $# -gt 0 ] && shift
case "$command" in
  code) code "$@" ;;
  app) app "$@" ;;
  notarize) notarize "$@" ;;
  keychain) keychain ;;
  *) echo "usage: sign_macos.sh code FILE... | app APP ENTITLEMENTS [EXTENSION.appex=ENTITLEMENTS]... | notarize FILE | keychain" >&2; exit 1 ;;
esac
