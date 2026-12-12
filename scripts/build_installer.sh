#!/usr/bin/env bash
# Build the installer for one platform into dist/, under a name that stays the
# same from release to release, so a link to the latest release's asset of
# that name always downloads the newest one.
#
#   scripts/build_installer.sh v0.1.7 linux-x86_64     dist/safecac_amd64.deb
#   scripts/build_installer.sh v0.1.7 macos-arm64      dist/SafeCAC-macos-arm64.pkg
#   scripts/build_installer.sh v0.1.7 windows-x86_64   dist/SafeCAC-Setup-windows-x64.exe (needs Inno Setup)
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
    mkdir -p "$ROOTFS/DEBIAN" "$ROOTFS/usr/bin" "$ROOTFS/usr/lib/safecac" "$ROOTFS/usr/share/doc/safecac"
    install -m 0755 "$BUILD/pqbridge" "$BUILD/pqpki" "$ROOTFS/usr/bin/"
    install -m 0755 installer/unix/safecac-bridge "$ROOTFS/usr/bin/"
    install -m 0644 "$BUILD/libpqpkcs11.so" "$ROOTFS/usr/lib/safecac/"
    install -m 0644 docs/test-cards.md docs/pkcs11.md LICENSE NOTICE THIRD-PARTY-LICENSES.md "$ROOTFS/usr/share/doc/safecac/"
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
 reader; run safecac-bridge for try.safecac.com. The PKCS #11 module is in
 /usr/lib/safecac/libpqpkcs11.so.
CONTROL
    OUT=dist/safecac_amd64.deb
    dpkg-deb --root-owner-group --build "$ROOTFS" "$OUT" >/dev/null
    ;;
  macos-*)
    ROOTFS="$WORK/root"
    mkdir -p "$ROOTFS/usr/local/bin" "$ROOTFS/usr/local/lib/safecac" "$ROOTFS/usr/local/share/doc/safecac"
    install -m 0755 "$BUILD/pqbridge" "$BUILD/pqpki" installer/unix/safecac-bridge "$ROOTFS/usr/local/bin/"
    install -m 0644 "$BUILD/libpqpkcs11.dylib" "$ROOTFS/usr/local/lib/safecac/"
    install -m 0644 LICENSE NOTICE THIRD-PARTY-LICENSES.md "$ROOTFS/usr/local/share/doc/safecac/"
    OUT=dist/SafeCAC-macos-arm64.pkg
    pkgbuild --root "$ROOTFS" --identifier com.safecac.tools --version "$VERSION" \
      --install-location / "$OUT" >/dev/null
    ;;
  windows-*)
    STAGE="$WORK/windows"
    mkdir -p "$STAGE"
    for file in pqbridge.exe pqpki.exe pqpkcs11.dll pqksp.dll pqksp-setup.exe; do
      cp "$BUILD/$file" "$STAGE/"
    done
    ISCC=${ISCC:-iscc}
    # Git Bash would turn /Q and /D... into paths; Inno Setup wants them as typed.
    MSYS2_ARG_CONV_EXCL='*' "$ISCC" /Q "/DAppVersion=$VERSION" "/DSourceDir=$(cygpath -w "$STAGE")" \
      "/DOutputDir=$(cygpath -w "$ROOT/dist")" "$(cygpath -w "$ROOT/installer/windows/safecac.iss")" >/dev/null
    OUT=dist/SafeCAC-Setup-windows-x64.exe
    ;;
  *) echo "unknown platform $PLATFORM" >&2; exit 1 ;;
esac
test -s "$OUT"
echo "$OUT"
