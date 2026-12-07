#!/bin/sh
# The first setup on Android on the computer: MakeOne and Places under SetupCheck.java, and the setup
# screen's code read for any clipboard use. setup_check.sh [ROOT] (default: this tree; mutants.sh gives a planted copy).
set -eu
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
self=$(CDPATH='' cd -- "$here/../.." && pwd)
root=${1:-$self}
. "$self/tools/env.sh"
command -v ${JAVA_HOME:+$JAVA_HOME/bin/}javac >/dev/null || { echo "no javac: install a JDK 17, or set JAVA_HOME" >&2; exit 1; }
j=${JAVA_HOME:+$JAVA_HOME/bin/}
src=$root/android/src/org/jste/vault
work=$(mktemp -d "${TMPDIR:-/tmp}/setup_check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
"${j}javac" -nowarn -encoding UTF-8 -d "$work" "$src/MakeOne.java" "$src/Places.java" "$here/SetupCheck.java"
"${j}java" -cp "$work" org.jste.vault.SetupCheck
# the setup screen (showMake to showSetupCopy) and MakeOne: no clipboard at all
setup=$(sed -n '/"Make one for me": MakeOne holds it/,/private void showSetupCopy/p' "$src/VaultActivity.java")
[ -n "$setup" ] || { echo "setup FAIL the setup screen's code was not found"; exit 1; }
if printf '%s\n' "$setup" | cat - "$src/MakeOne.java" | grep -nE 'Clip\.|ClipboardManager|ClipData|CLIPBOARD_SERVICE|setPrimaryClip'; then
    echo "setup FAIL the setup screen uses the clipboard"; exit 1
fi
echo "setup PASS no clipboard on the setup screen"
# Use this password fills the two fields and nothing more: the vault is made only by the screen's own Make
printf '%s\n' "$setup" | grep -qF 'use.setOnClickListener(v -> one.use(box(a), box(b)));' || { echo "setup FAIL Use this password does more than fill the fields"; exit 1; }
printf '%s\n' "$setup" | grep -c 'Native.call("create"' | grep -qx 1 || { echo "setup FAIL the vault is made other than by Make"; exit 1; }
echo "setup PASS Use fills the fields only"
