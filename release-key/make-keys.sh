#!/bin/sh
# make-keys.sh: makes vault's two release keys, once, on a computer with no network. Run it and type the passphrase;
# nothing here stores the passphrase. The keys stay in DIR (default .local/share/vault/release in the home directory),
# mode 700, never on a server.
#  1. vault-release.p12  the Android signing key (RSA 4096, PKCS#12, alias vault), for apksigner
#  2. vault-sums         the key that signs SHA256SUMS (Ed25519, OpenSSH; check with ssh-keygen -Y verify)
# It refuses to run if either exists (a second key would split the update path). Afterwards it writes the public halves to
# DIR/public.txt (these are published) and, when the computer has it, runs `protect snapshot`, a local backup command
# (NO_PROTECT=1 skips it). keytool: KEYTOOL, else JAVA_HOME's, else the one on PATH.
set -eu
DIR=${1:-${XDG_DATA_HOME:-$HOME/.local/share}/vault/release}
KT=${KEYTOOL:-${JAVA_HOME:+$JAVA_HOME/bin/}keytool}
command -v "$KT" >/dev/null || { echo "make-keys: no keytool: install a JDK 17, or set JAVA_HOME or KEYTOOL" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "make-keys: no ssh-keygen: install OpenSSH" >&2; exit 1; }
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
for f in "$DIR/vault-release.p12" "$DIR/vault-sums"; do [ ! -e "$f" ] || { echo "make-keys: $f exists already: nothing done" >&2; exit 1; }; done
mkdir -p "$DIR" && chmod 700 "$DIR"
echo "Step 1 of 2: the Android key. keytool asks \"Enter keystore password\" and \"Re-enter new password\": type a NEW passphrase (6 or more characters) both times; keep it in your own password store, it is not saved."
"$KT" -genkeypair -keystore "$DIR/vault-release.p12" -storetype PKCS12 -alias vault -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=vault" ${KT_PASS:+-storepass:env KT_PASS}
echo "Step 2 of 2: the checksum key. ssh-keygen asks \"Enter passphrase\" and \"Enter same passphrase again\": type a passphrase (not empty) both times."
ssh-keygen -q -t ed25519 -a 100 -C "vault release checksums" -f "$DIR/vault-sums" ${SSH_PASS+-N "$SSH_PASS"}
chmod 600 "$DIR"/*
# the certificate is public: read it from the keystore without the passphrase prompt being hidden (keytool asks on the terminal)
echo "Last step: keytool asks \"Enter keystore password\" once more: the Android passphrase from step 1, to print the key's public fingerprint."
cert=$("$KT" -list -v -keystore "$DIR/vault-release.p12" -alias vault ${KT_PASS:+-storepass:env KT_PASS} | grep -E 'SHA256:|Valid from')
{ echo "vault release keys, made $(date '+%F %H:%M %Z')"
  echo "Android signing certificate:"; echo "$cert"
  echo "Checksum key (OpenSSH, for ssh-keygen -Y verify -n file):"; cat "$DIR/vault-sums.pub"; } > "$DIR/public.txt"
cat "$DIR/public.txt"
[ -n "${NO_PROTECT:-}" ] || ! command -v protect >/dev/null || protect snapshot
echo "Done. Both keys are in $DIR. Without the passphrase they cannot sign; without the files no update can be signed: keep both."
