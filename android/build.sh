#!/bin/sh
# The Android app: the C core with the JNI bridge for each ABI, the Java sources, resources, signed with a local debug key.
# build.sh [phone|emulator]: phone = arm64-v8a and armeabi-v7a (Android 7 and up), emulator = x86_64.
# Also keeps the package aligned and unsigned (vault-unsigned.apk, vault-emulator-unsigned.apk): test/repro.sh compares
# it between two clean builds, and release/sign.sh signs it with the release key.
set -eu
# CVE-2026-114938 (a Base64 overflow in unpatched JDKs): keeps the JDK off that fast path; harmless on patched JDKs
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
[ "$#" -le 1 ] || { echo "usage: build.sh [phone|emulator]" >&2; exit 2; }
target=${1:-phone}
case "$target" in
    phone) abis="arm64-v8a armeabi-v7a"; package=vault ;;
    emulator) abis="x86_64"; package=vault-emulator ;;
    *) echo "unknown target: $target" >&2; exit 2 ;;
esac
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
. "$root/tools/env.sh"
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || { echo "set ANDROID_HOME to the Android SDK (build-tools 37.0.0, platforms/android-36, ndk/30.0.16248370)" >&2; exit 1; }
ndk=${ANDROID_NDK_HOME:-"$sdk/ndk/30.0.16248370"}
tools="$sdk/build-tools/37.0.0"
android="$sdk/platforms/android-36/android.jar"
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
out="$root/build/android"
if [ -n "${JAVA_HOME:-}" ]; then export JAVA_HOME; PATH="$JAVA_HOME/bin:$PATH"; export PATH; fi
for tool in javac java jar keytool zip flock; do command -v "$tool" >/dev/null || { echo "missing build tool: $tool (javac, java, jar, keytool: a JDK 17, or JAVA_HOME)" >&2; exit 1; }; done
for file in "$android" "$tools/aapt2" "$tools/lib/d8.jar" "$tools/lib/apksigner.jar" "$tools/zipalign"; do
    [ -r "$file" ] || { echo "missing build input: $file" >&2; exit 1; }
done
mkdir -p "$out"
exec 9>"$out/.lock"
flock 9
work=$(mktemp -d "$out/.assemble.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/classes" "$work/gen"
for abi in $abis; do
    case "$abi" in
        arm64-v8a) compiler=aarch64-linux-android24-clang ;;
        armeabi-v7a) compiler=armv7a-linux-androideabi24-clang ;;
        x86_64) compiler=x86_64-linux-android24-clang ;;
    esac
    mkdir -p "$work/lib/$abi"
    "$toolchain/$compiler" -std=c23 -D_GNU_SOURCE -O2 -ffp-contract=off -fPIC -shared -Wall -Wextra -Werror \
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I"$root" \
        "$root/vault.c" "$root/json.c" "$root/tools.c" "$root/crypto.c" "$root/crypto_pq.c" "$root/session.c" "$root/nfc.c" "$root/selftest.c" \
        "$root/android/bridge.c" -lm \
        -Wl,-soname,libvault.so,-z,defs,-z,max-page-size=16384 -o "$work/lib/$abi/libvault.so"
done
"$tools/aapt2" compile --dir "$root/android/res" -o "$work/res.zip"
"$tools/aapt2" link --manifest "$root/android/AndroidManifest.xml" -I "$android" --java "$work/gen" \
    -o "$work/app.apk" "$work/res.zip"
javac --release 8 -encoding UTF-8 -Xlint:-options -nowarn -cp "$android" -d "$work/classes" \
    "$work/gen/org/jste/vault/R.java" "$root"/android/src/org/jste/vault/*.java
jar cf "$work/classes.jar" -C "$work/classes" .
java -Xmx256m -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 24 \
    --lib "$android" --output "$work" "$work/classes.jar"
# the same source makes the same package: fixed times (1980, in UTC), modes and no extra fields in what is added
(cd "$work" && chmod 644 classes.dex lib/*/libvault.so && touch -h -d @315532800 classes.dex lib/*/libvault.so &&
    TZ=UTC zip -q -X app.apk classes.dex && TZ=UTC zip -q -X -0 app.apk lib/*/libvault.so)
"$tools/zipalign" -f -P 16 4 "$work/app.apk" "$work/aligned.apk"
cp "$work/aligned.apk" "$out/$package-unsigned.apk.new" && mv -f "$out/$package-unsigned.apk.new" "$out/$package-unsigned.apk"
# A local debug identity only; its private key stays outside the tree.
keydir="${XDG_DATA_HOME:-$HOME/.local/share}/vault"
mkdir -p -m 700 "$keydir"
key="$keydir/android-debug.p12"
if [ ! -f "$key" ]; then
    (umask 077; keytool -genkeypair -noprompt -storetype PKCS12 -keystore "$key.new" -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname 'CN=Vault Local Debug')
    mv "$key.new" "$key"
fi
java -Xmx128m -jar "$tools/lib/apksigner.jar" sign --ks "$key" --ks-pass pass:android --v4-signing-enabled false \
    --out "$work/signed.apk" "$work/aligned.apk"
java -Xmx128m -jar "$tools/lib/apksigner.jar" verify "$work/signed.apk"
"$tools/zipalign" -c -P 16 4 "$work/signed.apk"
mv -f "$work/signed.apk" "$out/$package.apk"
echo "$out/$package.apk"
