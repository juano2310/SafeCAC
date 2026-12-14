#!/usr/bin/env bash
# Build the installer for one platform into dist/, under a name that stays the
# same from release to release, so a link to the latest release's asset of
# that name always downloads the newest one.
#
#   scripts/build_installer.sh v0.1.7 linux-x86_64     dist/safecac_amd64.deb
#   scripts/build_installer.sh v0.1.7 macos-arm64      dist/SafeCAC-macos-arm64.pkg
#   scripts/build_installer.sh v0.1.7 windows-x86_64   dist/SafeCAC-Setup-windows-x64.exe (needs Inno Setup)
#
# Each installer sets up the bridge in the background, safecac-bridge, to
# start each time someone signs in to the computer: a LaunchAgent on macOS,
# an XDG autostart entry on Linux, the Run key on Windows (docs/bridge.md).
#
# Signing, when its variables are set (docs/releasing.md). Sign the programs
# themselves first, before scripts/package_release.sh.
#   macOS    MACOS_INSTALLER_IDENTITY signs the package, and NOTARY_PROFILE
#            or NOTARY_KEY has Apple notarize it (scripts/sign_macos.sh).
#   Windows  SAFECAC_SIGNING_ACCOUNT signs the installer and its uninstaller
#            (scripts/windows/sign.ps1).
#
# Run after the release build (see .github/workflows/release.yml). Prints the
# installer's path.
set -euo pipefail

TAG=${1:?usage: build_installer.sh TAG PLATFORM}
PLATFORM=${2:?usage: build_installer.sh TAG PLATFORM}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
BUILD=${BUILD:-target/release}
# Installers take a plain version: v0.1.7 -> 0.1.7, v0.2.0-rc1 -> 0.2.0.
VERSION=$(echo "${TAG#v}" | sed -E 's/^([0-9]+\.[0-9]+\.[0-9]+).*/\1/')
mkdir -p dist
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

case "$PLATFORM" in
  linux-*)
    ROOTFS="$WORK/safecac"
    mkdir -p "$ROOTFS/DEBIAN" "$ROOTFS/usr/bin" "$ROOTFS/usr/lib/safecac" "$ROOTFS/usr/share/doc/safecac" \
      "$ROOTFS/etc/xdg/autostart"
    install -m 0755 "$BUILD/pqbridge" "$BUILD/pqpki" "$BUILD/safecac-bridge" "$ROOTFS/usr/bin/"
    install -m 0644 "$BUILD/libpqpkcs11.so" "$ROOTFS/usr/lib/safecac/"
    install -m 0644 installer/linux/safecac-bridge.desktop "$ROOTFS/etc/xdg/autostart/"
    install -m 0644 docs/bridge.md docs/test-cards.md docs/pkcs11.md LICENSE NOTICE THIRD-PARTY-LICENSES.md \
      "$ROOTFS/usr/share/doc/safecac/"
    echo /etc/xdg/autostart/safecac-bridge.desktop >"$ROOTFS/DEBIAN/conffiles"
    cat >"$ROOTFS/DEBIAN/control" <<CONTROL
Package: safecac
Version: $VERSION
Architecture: amd64
Maintainer: SafeCAC <support@safecac.com>
Depends: pcscd, libpcsclite1
Section: utils
Priority: optional
Homepage: https://safecac.com
Description: SafeCAC bridge and PKCS #11 module
 The SafeCAC bridge signs the post-quantum TLS sign-in with the card in your
 reader. It starts each time you sign in to the desktop; pqbridge start starts
 it now, and pqbridge logs on turns on its log. The PKCS #11 module is in
 /usr/lib/safecac/libpqpkcs11.so.
CONTROL
    OUT=dist/safecac_amd64.deb
    dpkg-deb --root-owner-group --build "$ROOTFS" "$OUT" >/dev/null
    ;;
  macos-*)
    ROOTFS="$WORK/root"
    SCRIPTS="$WORK/scripts"
    mkdir -p "$ROOTFS/usr/local/bin" "$ROOTFS/usr/local/lib/safecac" "$ROOTFS/usr/local/share/doc/safecac" \
      "$ROOTFS/Library/LaunchAgents" "$SCRIPTS"
    install -m 0755 "$BUILD/pqbridge" "$BUILD/pqpki" "$BUILD/safecac-bridge" "$ROOTFS/usr/local/bin/"
    install -m 0644 "$BUILD/libpqpkcs11.dylib" "$ROOTFS/usr/local/lib/safecac/"
    install -m 0644 installer/macos/com.safecac.bridge.plist "$ROOTFS/Library/LaunchAgents/"
    install -m 0755 installer/macos/postinstall "$SCRIPTS/"
    install -m 0644 docs/bridge.md LICENSE NOTICE THIRD-PARTY-LICENSES.md "$ROOTFS/usr/local/share/doc/safecac/"
    OUT=dist/SafeCAC-macos-arm64.pkg
    sign=()
    if [ -n "${MACOS_INSTALLER_IDENTITY:-}" ]; then
      sign=(--sign "$MACOS_INSTALLER_IDENTITY" --timestamp)
      if [ -n "${MACOS_KEYCHAIN:-}" ]; then sign+=(--keychain "$MACOS_KEYCHAIN"); fi
    fi
    # bash 3.2, the one macOS ships, needs the + form for an empty array.
    pkgbuild --root "$ROOTFS" --scripts "$SCRIPTS" --identifier com.safecac.tools --version "$VERSION" \
      --install-location / ${sign[@]+"${sign[@]}"} "$OUT" >/dev/null
    if [ -n "${MACOS_INSTALLER_IDENTITY:-}" ] && [ -n "${NOTARY_PROFILE:-}${NOTARY_KEY:-}" ]; then
      bash scripts/sign_macos.sh notarize "$OUT" >&2
    fi
    ;;
  windows-*)
    STAGE="$WORK/windows"
    mkdir -p "$STAGE"
    for file in pqbridge.exe pqpki.exe safecac-bridge.exe pqpkcs11.dll pqksp.dll pqksp-setup.exe; do
      cp "$BUILD/$file" "$STAGE/"
    done
    ISCC=${ISCC:-iscc}
    # The installer's SignTool line runs scripts/windows/sign.ps1 for Setup
    # and its uninstaller; Inno Setup only needs the tool's name defined.
    sign=()
    # shellcheck disable=SC2016 # $p is Inno Setup's, not the shell's.
    if [ -n "${SAFECAC_SIGNING_ACCOUNT:-}" ]; then sign=(/DSign '/Ssafecac=$p'); fi
    # Git Bash would turn /Q and /D... into paths; Inno Setup wants them as typed.
    MSYS2_ARG_CONV_EXCL='*' "$ISCC" /Q "/DAppVersion=$VERSION" "/DSourceDir=$(cygpath -w "$STAGE")" \
      "/DOutputDir=$(cygpath -w "$ROOT/dist")" ${sign[@]+"${sign[@]}"} \
      "$(cygpath -w "$ROOT/installer/windows/safecac.iss")" >/dev/null
    OUT=dist/SafeCAC-Setup-windows-x64.exe
    ;;
  *) echo "unknown platform $PLATFORM" >&2; exit 1 ;;
esac
test -s "$OUT"
echo "$OUT"
