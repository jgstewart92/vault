#!/bin/sh
# A Bitwarden password-protected export made from a plain one with the openssl command alone, no code of vault's: the
# independent maker for the import checks (test/vault_test.c's kept files, test/cli.sh's fresh ones). As Bitwarden
# makes it (tools.c says where in Bitwarden's source): the salt is base64 of 16 random bytes and is used as that TEXT;
# key = PBKDF2-SHA256(password, salt) or Argon2id(password, SHA-256(salt), passes, MiB x 1024 KiB, lanes), 32 bytes;
# enc = HKDF-Expand-SHA256(key, "enc", 32), mac = HKDF-Expand-SHA256(key, "mac", 32); a sealed string is "2.IV|DATA|MAC"
# in base64, AES-256-CBC with PKCS#7 padding, HMAC-SHA256 over IV || DATA. The password check seals a random UUID.
#   sh test/bw_encrypt.sh PLAIN.json PASSWORD pbkdf2 ITERATIONS > OUT.json
#   sh test/bw_encrypt.sh PLAIN.json PASSWORD argon2id PASSES MIB LANES > OUT.json
set -eu
plain=$1 password=$2 kdf=$3
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
hexkdf() { openssl kdf "$@" | tr -d ':\n' | tr A-F a-f; }
unhex() { tr a-f A-F | basenc --base16 -d; }
salt=$(openssl rand -base64 16)
case $kdf in
    pbkdf2) key=$(hexkdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "pass:$password" -kdfopt "salt:$salt" -kdfopt "iter:$4" PBKDF2)
            settings="\"kdfType\": 0,
  \"kdfIterations\": $4," ;;
    argon2id) salt_hash=$(printf '%s' "$salt" | openssl dgst -sha256 -r | cut -d' ' -f1)
              key=$(hexkdf -keylen 32 -kdfopt "pass:$password" -kdfopt "hexsalt:$salt_hash" -kdfopt "iter:$4" \
                    -kdfopt "memcost:$(($5 * 1024))" -kdfopt "lanes:$6" ARGON2ID)
              settings="\"kdfType\": 1,
  \"kdfIterations\": $4,
  \"kdfMemory\": $5,
  \"kdfParallelism\": $6," ;;
    *) echo "bw_encrypt: pbkdf2 or argon2id" >&2; exit 2 ;;
esac
enc=$(hexkdf -keylen 32 -kdfopt digest:SHA256 -kdfopt mode:EXPAND_ONLY -kdfopt "hexkey:$key" -kdfopt info:enc HKDF)
mac=$(hexkdf -keylen 32 -kdfopt digest:SHA256 -kdfopt mode:EXPAND_ONLY -kdfopt "hexkey:$key" -kdfopt info:mac HKDF)
seal() {   # FILE: its sealed string
    iv=$(openssl rand -hex 16)
    openssl enc -aes-256-cbc -K "$enc" -iv "$iv" -in "$1" -out "$work/data"
    { printf '%s' "$iv" | unhex; cat "$work/data"; } > "$work/signed"
    tag=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:$mac" -binary < "$work/signed" | base64 -w0)
    printf '2.%s|%s|%s' "$(printf '%s' "$iv" | unhex | base64 -w0)" "$(base64 -w0 < "$work/data")" "$tag"
}
tr -d '\n' < /proc/sys/kernel/random/uuid > "$work/check"
printf '{\n  "encrypted": true,\n  "passwordProtected": true,\n  "salt": "%s",\n  %s\n  "encKeyValidation_DO_NOT_EDIT": "%s",\n  "data": "%s"\n}\n' \
    "$salt" "$settings" "$(seal "$work/check")" "$(seal "$plain")"
