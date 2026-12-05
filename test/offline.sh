#!/bin/sh
# On another computer: the folder copied to its local disk as from a USB stick, then a vault made, filled, read,
# damaged and recovered there; and a vault made on the first computer opened there. offline.sh BUNDLE VAULT_DATA PTYRUN
set -eu
bundle=$1 vaultdata=$2 ptyrun=$3
dst=$(mktemp -d /tmp/vault-usb.XXXXXX)
trap 'rm -rf -- "$dst"' EXIT
cp -a "$bundle/." "$dst/"
cp "$ptyrun" "$dst/ptyrun"
cd "$dst"
sha256sum -c SHA256SUMS --quiet
echo "on $(uname -n) ($(uname -r)), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
./vault version
./vault where | grep -q "^$dst/vault-data/passwords.vault$"
PW='offline test master'
play() { printf '%b' "$1" > p.txt; shift; ./ptyrun p.txt "$@" > out.txt 2>&1 || { cat out.txt; exit 1; }; }
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Made.\n" ./vault init
printf 'name,url,username,password,note\nRouter,http://10.0.0.1,admin,r0uter-pw,\n' > c.csv
play "expect Master password:\nsend $PW\nexpect Saved.\n" ./vault import c.csv
play "expect Master password:\nsend $PW\nexpect r0uter-pw\n" ./vault get router password
./vault check | grep -q "vault .*whole"
printf 'not a vault any more' > vault-data/passwords.vault
play "expect Master password:\nsend $PW\nexpect damaged\nexpect r0uter-pw\n" ./vault get router password
./vault check | grep -q "vault .*whole"
rm -rf vault-data && cp -a "$vaultdata" vault-data
play "expect Master password:\nsend moon sets\nexpect b4nk!\n" ./vault get bank password
./vault selftest > selftest.txt || { cat selftest.txt; exit 1; }
[ ! -e vault-data/vault-self-test ] && ! grep -q 'b4nk!\|moon sets\|r0uter' selftest.txt
grep -m1 '^unlock takes' selftest.txt
echo "offline PASS: copied folder runs, makes, imports, reads, recovers from damage, opens the first computer's vault, and its self-test passes"
