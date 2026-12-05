#!/bin/sh
# release/sign.sh (make sign): makes and signs a vault release in one sitting at the terminal.
#  1. refuses unless make check passed on exactly this tree (build/check-passed: release/treesum.sh over the tree as
#     release/srctree.sh makes it; the notes, local.mk and firefox/signed/ are not part of it) and Mozilla's signed file
#     of this extension version is kept and holds these sources (test/signed.sh);
#  2. builds the release files from clean, in a fresh copy made by release/srctree.sh (the published file set, the
#     other projects' files under peers/);
#  3. signs the Android app with the release key (apksigner asks its passphrase: the person signing types it);
#  4. writes SHA256SUMS over every release file and signs it with both checksum keys: SHA256SUMS.sig with vault-sums
#     (Ed25519) and SHA256SUMS.pq.sig with vault-sums-pq (ssh-mldsa44-ed25519, made by make pq-key); ssh-keygen asks
#     each passphrase;
#  5. checks all three signatures against release-key/public.txt (release/verify.sh), then says what to upload where.
# release-key/public.txt is not part of what make check sums (make pq-key appends to it at the sitting): before anything
# is asked, its two checksum key lines must be exactly the key folder's two public halves.
# It stops at the first failure. Nothing here stores, reads or passes a passphrase; the keys never leave their folder.
# Takes: ANDROID_HOME (the Android SDK), JAVA_HOME or java on PATH, both from local.mk through make; VAULT_RELEASE_KEYS
# (default vault/release in the data folder of the home directory; test/sign_test.sh gives throwaway keys).
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
stop() { echo "sign: STOPPED: $*" >&2; exit 1; }
. "$root/tools/env.sh"
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
keys=${VAULT_RELEASE_KEYS:-${XDG_DATA_HOME:-$HOME/.local/share}/vault/release}
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || stop "set ANDROID_HOME to the Android SDK (build-tools 37.0.0), or run make sign"
apksigner="$sdk/build-tools/37.0.0/lib/apksigner.jar"
if [ -n "${JAVA_HOME:-}" ]; then export JAVA_HOME; PATH="$JAVA_HOME/bin:$PATH"; export PATH; fi
cd "$root"

# 1. what may be signed
for tool in java jq ssh-keygen sha256sum make bsdtar; do
    command -v "$tool" >/dev/null || stop "missing tool: $tool (java: a JDK 17, or JAVA_HOME; bsdtar: libarchive)"
done
[ -r "$apksigner" ] || stop "missing $apksigner (the Android SDK's build tools 37.0.0)"
[ -f build/check-passed ] || stop "make check has not passed in this tree (build/check-passed is missing): run make check"
for f in vault-release.p12 vault-sums; do [ -f "$keys/$f" ] || stop "no key $keys/$f"; done
[ -f "$keys/vault-sums-pq" ] || stop "no post-quantum checksum key $keys/vault-sums-pq: run make pq-key first"
[ -f release-key/public.txt ] || stop "no release-key/public.txt"
for t in ssh-ed25519:vault-sums ssh-mldsa44-ed25519:vault-sums-pq; do
    want=$(cut -d' ' -f1,2 "$keys/${t#*:}.pub")
    got=$(grep "^${t%%:*} " release-key/public.txt | cut -d' ' -f1,2)
    [ "$got" = "$want" ] || stop "release-key/public.txt does not name exactly the key $keys/${t#*:}.pub (one ${t%%:*} line)"
done
version=$(sed -n 's/^VERSION := //p' Makefile)
ext=$(jq -r .version firefox/manifest.json)
[ -n "$version" ] && [ -n "$ext" ] || stop "no version in Makefile or firefox/manifest.json"
signed="$root/firefox/signed/vault-$ext.xpi"
[ -f "$signed" ] || stop "the extension $ext is not signed by Mozilla yet (make upload, then make take-signed)"
mkdir -p build
work=$(mktemp -d "$root/build/release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
sh release/srctree.sh "$work/src" || stop "release/srctree.sh failed"
sum=$(sh release/treesum.sh "$work/src")
[ "$sum" = "$(cat build/check-passed)" ] || stop "the tree changed after make check passed: run make check again"
sh test/signed.sh "$signed" "$work/src/firefox" ||
    stop "firefox/signed/vault-$ext.xpi does not hold these sources: not the file Mozilla signed for them"
out="$root/build/release/vault-$version"
echo "sign: vault $version, extension $ext, tree $sum (make check passed on it)"

# 2. built from clean, with the tree's own peers/ (this computer's folders unset)
mkdir -p "$work/src/firefox/signed" && cp "$signed" "$work/src/firefox/signed/"
rm -f "$work/src/firefox/core.wasm"
echo "sign: building from clean in $work/src (a few minutes; log $work/build.log while it runs)"
(cd "$work/src" && env -u C23_MK -u CTG -u UI -u PALETTE_JSON sh -c 'make -s build/vault build/vault-gui firefox/core.wasm &&
    sh android/build.sh phone') > "$work/build.log" 2>&1 || stop "the build failed: $(tail -5 "$work/build.log")"
sh test/signed.sh "$work/src/firefox/signed/vault-$ext.xpi" "$work/src/firefox" ||
    stop "Mozilla's signed extension $ext does not hold the sources built here"
rm -rf "$out" && mkdir -p "$out"
cp "$work/src/build/vault" "$work/src/build/vault-gui" "$work/src/README.txt" "$out/"
cp "$signed" "$out/vault-firefox-$ext.xpi"

# 3. the Android app on the release key
echo
echo "Step 1 of 3: the Android release key. The next prompt says \"Keystore password for signer #1\": type the Android key's passphrase (the one remake.sh or make-keys.sh made, 6 or more characters)."
java -Xmx128m -jar "$apksigner" sign --ks "$keys/vault-release.p12" --ks-key-alias vault --v4-signing-enabled false \
    --out "$out/vault-android.apk" "$work/src/build/android/vault-unsigned.apk" || stop "apksigner sign failed"
rm -f "$out/vault-android.apk.idsig"
python3 -I tools/apkcmp.py "$out/vault-android.apk" "$work/src/build/android/vault-unsigned.apk" ||
    stop "the signed APK holds something other than the build signed"
mkdir -p "$work/xpi" && (cd "$work/xpi" && unzip -q "$out/vault-firefox-$ext.xpi") || stop "cannot unpack the signed extension"
sh test/package_check.sh "$out/vault-android.apk" "$out/vault" "$out/vault-gui" "$work/xpi" ||
    stop "the release packages fail the package check (SPEC row 12)"

# 4. the checksums, signed
(cd "$out" && sha256sum vault vault-gui vault-android.apk "vault-firefox-$ext.xpi" README.txt > SHA256SUMS) ||
    stop "sha256sum failed"
echo
echo "Step 2 of 3: the checksum key. The next prompt says \"Enter passphrase for .../vault-sums\": type the checksum key's passphrase."
ssh-keygen -Y sign -f "$keys/vault-sums" -n file "$out/SHA256SUMS" || stop "ssh-keygen -Y sign failed"
echo
echo "Step 3 of 3: the post-quantum checksum key. The next prompt says \"Enter passphrase for .../vault-sums-pq\": type the passphrase chosen at make pq-key."
cp "$out/SHA256SUMS" "$work/SHA256SUMS"
ssh-keygen -Y sign -f "$keys/vault-sums-pq" -n file "$work/SHA256SUMS" || stop "ssh-keygen -Y sign (post-quantum) failed"
mv "$work/SHA256SUMS.sig" "$out/SHA256SUMS.pq.sig"

# 5. the three signatures against the published public keys
sh "$work/src/release/verify.sh" "$out" "$work/src/release-key/public.txt" "$apksigner" ||
    stop "the signed release does not check against release-key/public.txt: do not upload it"
echo
echo "sign PASS vault $version is signed: $out"
(cd "$out" && ls -l)
echo
echo "Upload: on GitHub, the vault repository > Releases > Draft a new release, tag v$version on the commit of this tree"
echo "  (the public export made from it), attach all $(ls "$out" | wc -l) files of $out."
echo "  The extension in it is the file Mozilla signed; addons.mozilla.org already holds it (unlisted), nothing more to do there."
echo "  Phones with a test build (the local debug key): Android refuses this APK over it. Save a copy of the vault"
echo "  elsewhere first (Menu > Save a copy elsewhere), uninstall (that deletes the vault on the phone), install this"
echo "  APK, open the saved copy. Later releases on this key install over it."
