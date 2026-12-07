#!/bin/sh
# B7: every file vault ships, built twice from clean in two fresh folders (other paths, other times), comes out the same
# bit for bit: the terminal program, the window, the extension's WebAssembly core, the extension package and its source
# zip as `make upload` makes them, and the Android app before signing (aligned, unsigned: release/sign.sh signs that
# file). The iPhone app is not compared: it builds only on a Mac (GitHub's, once the repository is public); here there
# is none. Each folder is made by release/srctree.sh, as release/sign.sh makes its own: the other projects' files under
# peers/, so no shipped file names a folder of the computer that built it (checked too).  repro.sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
mkdir -p build
work=$(mktemp -d "$root/build/repro.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
ext=$(jq -r .version firefox/manifest.json)
host=$(uname -n)
files="build/vault build/vault-gui firefox/core.wasm build/upload/vault-$ext.xpi build/upload/vault-$ext-source.zip
    build/android/vault-unsigned.apk"
for side in a b; do
    sh release/srctree.sh "$work/$side"
    rm -f "$work/$side/firefox/core.wasm"
    if ! (cd "$work/$side" && env -u C23_MK -u CTG -u UI -u PALETTE_JSON sh -c 'make -s build/vault build/vault-gui upload &&
        sh android/build.sh phone') > "$work/$side.log" 2>&1; then
        echo "repro FAIL build $side on $host: $(tail -3 "$work/$side.log")"
        exit 1
    fi
done
n=0 bad=0
for f in $files; do
    if cmp -s "$work/a/$f" "$work/b/$f"; then n=$((n + 1)); else echo "repro FAIL $f differs between two clean builds on $host"; bad=1; fi
    if grep -q -a -F -e "$HOME/" -e "$root" "$work/a/$f"; then echo "repro FAIL $f names a folder of this computer (the home folder or the tree)"; bad=1; fi
done
# Package check: the packages as an attacker reads them (manifest, code, ELF hardening, the extension's openings)
mkdir -p "$work/xpi" && (cd "$work/xpi" && unzip -q "$work/a/build/upload/vault-$ext.xpi")
sh test/package_check.sh "$work/a/build/android/vault-unsigned.apk" "$work/a/build/vault" "$work/a/build/vault-gui" "$work/xpi" || bad=1
[ $bad = 0 ] || exit 1
echo "repro PASS $n files the same, bit for bit, built twice from clean on $host (vault, vault-gui, core.wasm, the .xpi and its source zip, the unsigned APK); iPhone not compared (no Mac here)"
