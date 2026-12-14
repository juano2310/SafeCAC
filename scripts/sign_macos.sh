#!/usr/bin/env bash
# Sign SafeCAC's macOS programs with a Developer ID, and have Apple notarize
# the installer, so Gatekeeper opens them without a warning (docs/releasing.md).
#
#   scripts/sign_macos.sh code FILE...    sign programs and libraries: hardened
#                                         runtime and a secure timestamp
#   scripts/sign_macos.sh notarize FILE   send a signed .pkg to Apple's notary
#                                         service, wait, and staple its ticket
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
  local answer status id
  answer=$(xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout 30m --output-format json) || true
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
  pkgutil --check-signature "$file"
}

# A string field of notarytool's JSON answer.
field() {
  printf '%s\n' "$2" | sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p" | head -n 1
}

command=${1:-}
[ $# -gt 0 ] && shift
case "$command" in
  code) code "$@" ;;
  notarize) notarize "$@" ;;
  *) echo "usage: sign_macos.sh code FILE... | notarize FILE" >&2; exit 1 ;;
esac
