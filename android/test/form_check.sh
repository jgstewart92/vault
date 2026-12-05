#!/bin/sh
# Form.java (which app or site a sign-in screen is) checked on the computer: FormCheck.java under the stand-in Android
# classes in stubs/. The JDK as android/build.sh finds it. form_check.sh [FORM_JAVA] (default: the app's own).
set -eu
# CVE-2026-114938 (a Base64 overflow in unpatched JDKs): keeps the JDK off that fast path; harmless on patched JDKs
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
form=${1:-$here/../src/org/jste/vault/Form.java}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/tools/env.sh"
command -v ${JAVA_HOME:+$JAVA_HOME/bin/}javac >/dev/null || { echo "no javac: install a JDK 17, or set JAVA_HOME" >&2; exit 1; }
j=${JAVA_HOME:+$JAVA_HOME/bin/}
work=$(mktemp -d "${TMPDIR:-/tmp}/form_check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/src/org/jste/vault" "$work/classes"
cp "$form" "$work/src/org/jste/vault/Form.java"
"${j}javac" -nowarn -encoding UTF-8 -d "$work/classes" $(find "$here/stubs" -name '*.java') "$work/src/org/jste/vault/Form.java" "$here/FormCheck.java"
"${j}java" -cp "$work/classes" org.jste.vault.FormCheck
