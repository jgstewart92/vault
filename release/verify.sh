#!/bin/sh
# Checks a signed vault release folder, as README.txt tells a user to: SHA256SUMS.sig made by the checksum key and
# SHA256SUMS.pq.sig made by the post-quantum checksum key, each named by exactly one line of public.txt (it fails if
# either fails, and names each that does), every file in the folder listed in SHA256SUMS and matching it, and, given the
# Android SDK's apksigner, vault-android.apk signed by exactly the certificate public.txt names.
# verify.sh FOLDER PUBLIC_TXT [APKSIGNER_JAR]
set -eu
dir=$1 public=$2 apksigner=${3:-}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
fail() { echo "verify FAIL $*"; exit 1; }
bad=
for t in ssh-ed25519:SHA256SUMS.sig ssh-mldsa44-ed25519:SHA256SUMS.pq.sig; do
    type=${t%%:*} sig=${t#*:}
    [ "$(grep -c "^$type " "$public")" = 1 ] || fail "not exactly one $type line in $public"
    echo "vault namespaces=\"file\" $(grep "^$type " "$public")" > "$tmp/allowed_signers"
    ssh-keygen -Y verify -f "$tmp/allowed_signers" -I vault -n file -s "$dir/$sig" < "$dir/SHA256SUMS" > "$tmp/ssh.log" 2>&1 ||
        bad="$bad${bad:+; }$sig is not the $type checksum key's signature of SHA256SUMS: $(tr '\n' ' ' < "$tmp/ssh.log")"
done
[ -z "$bad" ] || fail "$bad"
(cd "$dir" && sha256sum --strict -c SHA256SUMS) > "$tmp/sums.log" 2>&1 || fail "a file does not match SHA256SUMS: $(grep -v ': OK$' "$tmp/sums.log")"
for f in $(cd "$dir" && ls); do
    case $f in SHA256SUMS|SHA256SUMS.sig|SHA256SUMS.pq.sig) continue ;; esac
    cut -c67- "$dir/SHA256SUMS" | grep -qx -- "$f" || fail "$f is in the folder but not in SHA256SUMS"
done
n=$(wc -l < "$dir/SHA256SUMS")
keys="both checksum keys (Ed25519; ML-DSA-44 with Ed25519)"
if [ -n "$apksigner" ]; then
    want=$(sed -n 's/^[[:space:]]*SHA256: //p' "$public" | tr -d ':' | tr 'A-F' 'a-f')
    [ ${#want} = 64 ] || fail "no Android certificate SHA256 line in $public"
    java -Xmx128m -jar "$apksigner" verify --verbose --print-certs "$dir/vault-android.apk" > "$tmp/apk.log" 2>&1 ||
        fail "vault-android.apk: apksigner verify: $(tail -2 "$tmp/apk.log")"
    grep -qx 'Number of signers: 1' "$tmp/apk.log" || fail "vault-android.apk has not exactly one signer"
    got=$(sed -n 's/^.*[Ss]igner.* certificate SHA-256 digest: //p' "$tmp/apk.log" | sort -u)
    [ "$got" = "$want" ] || fail "vault-android.apk is signed by certificate ${got:-(none found)}, not the release key's $want"
    echo "verify PASS $n files match SHA256SUMS, signed by $keys; vault-android.apk signed by the release certificate $(echo "$want" | cut -c1-16)..."
else
    echo "verify PASS $n files match SHA256SUMS, signed by $keys (APK certificate not checked: no apksigner given)"
fi
