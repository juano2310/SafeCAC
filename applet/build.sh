#!/bin/sh
# Build the SafeCAC PIV applet into a CAP file with Oracle's Java Card
# Development Kit tools (26.1 or later), which are not in this repository:
# download them from Oracle and point JCDK at the folder you unzipped them to.
#
#   JCDK=~/jcdk/tools applet/build.sh
#
# Needs a JDK 17 or later (javac). The CAP goes to applet/build/.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
: "${JCDK:?set JCDK to the unzipped Java Card Development Kit tools folder, the one with bin/ and lib/}"
api="$JCDK/lib/api_classic-preview.jar"
[ -f "$api" ] || { echo "no $api: JCDK must be the 26.1 tools folder or later" >&2; exit 1; }
if [ -z "${JAVA_HOME:-}" ]; then
    JAVA_HOME=$(dirname "$(dirname "$(realpath "$(command -v javac)")")")
    export JAVA_HOME
fi

build="$here/build"
rm -rf "$build"
mkdir -p "$build/classes"

# Java 8 class files against the Java Card API, the post-quantum Preview
# Features included, not the JDK's own classes.
"$JAVA_HOME/bin/javac" -source 8 -target 8 -nowarn -Xlint:-options -g:none \
    -bootclasspath "$api" -d "$build/classes" "$here"/src/com/safecac/piv/*.java

# The package and applet AIDs are SafeCAC's, in the proprietary range (F0);
# the applet is installed under the PIV AID, A000000308000010000100.
sh "$JCDK/bin/converter.sh" -nobanner -enable-preview -i \
    -classdir "$build/classes" -d "$build" -out CAP EXP \
    -applet 0xF0:0x53:0x41:0x46:0x45:0x43:0x41:0x43:0x01:0x01 com.safecac.piv.SafeCacPiv \
    com.safecac.piv 0xF0:0x53:0x41:0x46:0x45:0x43:0x41:0x43:0x01 1.0

cap=$(find "$build" -name '*.cap' | head -n 1)
cp "$cap" "$build/safecac-piv.cap"
echo "built $build/safecac-piv.cap"
