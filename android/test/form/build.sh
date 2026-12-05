#!/bin/sh
# The test-only sign-in form app (org.jste.vault.testform), signed with vault's local debug key.
set -eu
# CVE-2026-114938 (a Base64 overflow in unpatched JDKs): keeps the JDK off that fast path; harmless on patched JDKs
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
. "$root/tools/env.sh"
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || { echo "set ANDROID_HOME to the Android SDK (build-tools 37.0.0, platforms/android-36)" >&2; exit 1; }
tools="$sdk/build-tools/37.0.0"
android="$sdk/platforms/android-36/android.jar"
if [ -n "${JAVA_HOME:-}" ]; then export JAVA_HOME; PATH="$JAVA_HOME/bin:$PATH"; export PATH; fi
out="$root/build/android"
mkdir -p "$out"
work=$(mktemp -d "$out/.form.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/classes"
"$tools/aapt2" link --manifest "$here/AndroidManifest.xml" -I "$android" -o "$work/app.apk"
javac --release 8 -encoding UTF-8 -Xlint:-options -nowarn -cp "$android" -d "$work/classes" "$here/FormActivity.java"
jar cf "$work/classes.jar" -C "$work/classes" .
java -Xmx256m -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 26 --lib "$android" --output "$work" "$work/classes.jar"
(cd "$work" && zip -q app.apk classes.dex)
"$tools/zipalign" -f -P 16 4 "$work/app.apk" "$work/aligned.apk"
java -Xmx128m -jar "$tools/lib/apksigner.jar" sign --ks "${XDG_DATA_HOME:-$HOME/.local/share}/vault/android-debug.p12" --ks-pass pass:android \
    --out "$out/vault-testform.apk" "$work/aligned.apk"
echo "$out/vault-testform.apk"
