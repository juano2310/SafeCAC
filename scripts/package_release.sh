#!/usr/bin/env bash
# Package one platform's release build into dist/.
#
#   scripts/package_release.sh v0.1.7 linux-x86_64
#
# Run after `cargo build --release` of the release packages (see
# .github/workflows/release.yml). Makes dist/safecac-<tag>-<platform>.tar.gz,
# or .zip on Windows, with the tools, the PKCS #11 module, the platform's
# driver where there is one, and the guides. SAFECAC_SIGNED=1 says in the
# README that the programs are signed (docs/releasing.md).
set -euo pipefail

TAG=${1:?usage: package_release.sh TAG PLATFORM}
PLATFORM=${2:?usage: package_release.sh TAG PLATFORM}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
BUILD=${BUILD:-target/release}
NAME="safecac-$TAG-$PLATFORM"
OUT="dist/$NAME"

EXE=""
case "$PLATFORM" in
  windows-*) EXE=.exe; LIBS="pqpkcs11.dll pqksp.dll"; EXTRA="pqksp-setup"; GUIDE=docs/windows.md ;;
  macos-*)   LIBS="libpqpkcs11.dylib"; EXTRA=""; GUIDE=docs/macos.md ;;
  linux-*)   LIBS="libpqpkcs11.so"; EXTRA=""; GUIDE="" ;;
  *) echo "unknown platform $PLATFORM" >&2; exit 1 ;;
esac

rm -rf "$OUT"
mkdir -p "$OUT/docs"
for bin in pqpiv-sim pqbridge safecac-bridge pqpki $EXTRA; do
  cp "$BUILD/$bin$EXE" "$OUT/"
done
for lib in $LIBS; do
  cp "$BUILD/$lib" "$OUT/"
done
cp docs/bridge.md docs/pkcs11.md docs/architecture.md docs/dual-stack.md docs/test-cards.md $GUIDE "$OUT/docs/"
cp LICENSE NOTICE THIRD-PARTY-LICENSES.md "$OUT/"

case "$PLATFORM" in
  windows-*) MODULE=pqpkcs11.dll ;;
  macos-*)   MODULE=libpqpkcs11.dylib ;;
  *)         MODULE=libpqpkcs11.so ;;
esac

if [ "${SAFECAC_SIGNED:-}" = 1 ]; then
  SIGNED="The programs are signed."
else
  SIGNED="The programs are not signed."
fi
cat >"$OUT/README.txt" <<EOF
SafeCAC $TAG for $PLATFORM

Open source under the Apache License 2.0 (LICENSE). $SIGNED
Source: https://github.com/juano2310/SafeCAC

  pqpiv-sim$EXE    The SafeCAC card, simulated: a dual-stack PIV card with
                 ML-DSA-87 and ML-KEM-1024 beside the classical slots.
  pqbridge$EXE     The browser bridge: signs the post-quantum TLS handshake
                 with a card (the simulator or any PIV card in a reader).
  safecac-bridge$EXE  The bridge for try.safecac.com with any reader, kept
                 running in the background; the installers start it when
                 you sign in. See docs/bridge.md.
  pqpki$EXE        Test PKI: make the CAs, enroll a card, show a card.
  $MODULE  The PKCS #11 3.2 module for any maker's PIV card.
EOF
if [ "${PLATFORM%%-*}" = windows ]; then
  cat >>"$OUT/README.txt" <<EOF
  pqksp.dll      The Windows key storage provider (CNG), and
  pqksp-setup.exe  its installer and self-test. See docs/windows.md.
EOF
fi
cat >>"$OUT/README.txt" <<EOF

Sign in to the sandbox with a simulated card on this machine:

  pqpiv-sim --listen 127.0.0.1:35964 --state hosted-card.bin
  pqbridge --hosted https://try.safecac.com --card 127.0.0.1:35964 --surname DOE --given-name JANE

Then open https://try.safecac.com/login and choose "connect your card reader".
With a card reader instead of a simulator, run safecac-bridge, which keeps
running, or pqbridge --hosted https://try.safecac.com --reader auto.
The PKCS #11 module: pkcs11-tool --module $MODULE -L
The guides are in docs/.
EOF

cd dist
case "$PLATFORM" in
  windows-*) rm -f "$NAME.zip"; 7z a -tzip -bd "$NAME.zip" "$NAME" >/dev/null; echo "dist/$NAME.zip" ;;
  *)         tar -czf "$NAME.tar.gz" "$NAME"; echo "dist/$NAME.tar.gz" ;;
esac
