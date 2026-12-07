#!/bin/sh
# release/sign.sh end to end with throwaway keys made here (never the release keys): a copy of the tree as release/srctree.sh
# makes it, whose release-key/public.txt names throwaway key A; make check's mark written as make check writes it; key A's
# post-quantum checksum key made after that mark by release-key/make-pq-key.sh, as at the sitting;
# Mozilla's signed file stood in for by `make upload`'s unsigned .xpi (signed.sh compares contents only); the
# passphrases typed on a pseudo-terminal at the tools' own prompts (build/ptyrun). Each refusal and each failure must
# stop it; the good run (the signed file and a note added after make check: both allowed) must pass, and its folder
# must then fail release/verify.sh when tampered with, and pass README.txt's own check commands (the Ed25519 ones alone too,
# as a reader whose OpenSSH predates the post-quantum key type runs them).
# sign_test.sh [good|failures]   (default both; one part alone keeps a run under 5 min: good builds once, failures twice)
set -eu
part=${1:-both}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
ptyrun="$root/build/ptyrun"
[ -x "$ptyrun" ] || { echo "sign_test: no $ptyrun (make build/ptyrun)"; exit 1; }
. "$root/tools/env.sh"
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
if [ -n "${JAVA_HOME:-}" ]; then export JAVA_HOME; PATH="$JAVA_HOME/bin:$PATH"; export PATH; fi
command -v keytool >/dev/null || { echo "sign_test: no keytool (a JDK 17, or JAVA_HOME)"; exit 1; }
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || { echo "sign_test: set ANDROID_HOME to the Android SDK"; exit 1; }
apksigner="$sdk/build-tools/37.0.0/lib/apksigner.jar"
mkdir -p "$root/build"
work=$(mktemp -d "$root/build/signtest.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
pass=0 fail=0
ok() { echo "sign_test ok   $*"; pass=$((pass + 1)); }
bad() { echo "sign_test FAIL $*"; fail=$((fail + 1)); }

# throwaway keys A and B, each with public.txt as release-key/make-keys.sh writes it; B's post-quantum key (and A's, in
# the failures part) made here directly, its line as release-key/make-pq-key.sh writes it
addpq() {   # addpq K [MORE_PUBLIC_TXT...]
    k=$1; shift
    ssh-keygen -q -t ssh-mldsa44-ed25519 -N "throwaway-$k" -C "throwaway $k (post-quantum)" -f "$work/keys$k/vault-sums-pq"
    for f in "$work/keys$k/public.txt" "$@"; do
        { echo "Post-quantum checksum key (OpenSSH 10.6 or later, for ssh-keygen -Y verify -n file), made now:"
          cat "$work/keys$k/vault-sums-pq.pub"; } >> "$f"
    done
}
for k in A B; do
    d="$work/keys$k"; mkdir -m 700 "$d"
    keytool -genkeypair -noprompt -storetype PKCS12 -keystore "$d/vault-release.p12" -storepass "throwaway-$k" -alias vault \
        -keyalg RSA -keysize 2048 -validity 2 -dname "CN=throwaway $k" 2>/dev/null
    ssh-keygen -q -t ed25519 -N "throwaway-$k" -C "throwaway $k" -f "$d/vault-sums"
    { echo "throwaway keys $k (test/sign_test.sh)"; echo "Android signing certificate:"
      keytool -list -v -keystore "$d/vault-release.p12" -alias vault -storepass "throwaway-$k" 2>/dev/null | grep -E 'SHA256:|Valid from'
      echo "Checksum key (OpenSSH, for ssh-keygen -Y verify -n file):"; cat "$d/vault-sums.pub"; } > "$d/public.txt"
done
grep -q 'SHA256: ' "$work/keysA/public.txt" || { echo "sign_test: no certificate line from keytool"; exit 1; }
cp -a "$work/keysA" "$work/keysE"
addpq B

# the throwaway tree: this tree as published (its own peers/), public.txt of key A, the stand-in for Mozilla's file
repo="$work/repo"
sh "$root/release/srctree.sh" "$repo"
unset C23_MK CTG UI PALETTE_JSON
cp "$work/keysA/public.txt" "$repo/release-key/public.txt"
ext=$(jq -r .version "$repo/firefox/manifest.json")
signed="$repo/firefox/signed/vault-$ext.xpi"
(cd "$repo" && make -s upload > "$work/upload.log" 2>&1) || { echo "sign_test: make upload failed: $(tail -3 "$work/upload.log")"; exit 1; }
cp "$repo/build/upload/vault-$ext.xpi" "$work/standin.xpi"
# a "signed" file that does not hold these sources: popup.js changed inside it
mkdir "$work/bad" && bsdtar -xf "$work/standin.xpi" -C "$work/bad" && echo '/* changed */' >> "$work/bad/popup.js"
(cd "$work/bad" && TZ=UTC zip -q -X -D ../bad.xpi $(/usr/bin/find . -type f | LC_ALL=C sort))
# make check's mark, as make check writes it
stamp() { rm -rf "$work/st" && sh "$repo/release/srctree.sh" "$work/st" && sh "$repo/release/treesum.sh" "$work/st" > "$repo/build/check-passed"; }
mkdir -p "$repo/build" "$repo/firefox/signed"

# run NAME KEYS PASSPHRASE: sign.sh on a pseudo-terminal, the passphrase typed at both prompts; the log in $work/NAME.log.
# ptyrun's exit code says nothing of a stop (it reports 0 when the program ends after the script's last line): the
# cases read sign.sh's own words, "sign: STOPPED" and "sign PASS".
run() {
    printf 'expect Keystore password for signer #1:\nsend %s\nexpect Enter passphrase for "/\nsend %s\nexpect Enter passphrase for "/\nsend %s\n' \
        "$3" "$3" "$3" > "$work/$1.script"
    code=0
    PTYRUN_WAIT=1800 VAULT_RELEASE_KEYS="$2" "$ptyrun" "$work/$1.script" /bin/sh "$repo/release/sign.sh" > "$work/$1.log" 2>&1 || code=$?
    tr -d '\r' < "$work/$1.log" > "$work/$1.txt"
}
# pqkey NAME KEYS PASSPHRASE: release-key/make-pq-key.sh on a pseudo-terminal, the passphrase typed twice
pqkey() {
    printf 'expect empty for no passphrase\nsend %s\nexpect same passphrase again\nsend %s\n' "$3" "$3" > "$work/$1.script"
    "$ptyrun" "$work/$1.script" /bin/sh "$repo/release-key/make-pq-key.sh" "$2" 2>&1 | tr -d '\r' > "$work/$1.txt"
}
# readme ERE FOLDER PUBLIC_TXT: README.txt's two signature check commands whose lines match ERE, run as written in FOLDER
readme() {
    rm -f "$2/public.txt" "$2"/allowed_signers*; cp "$3" "$2/public.txt"
    grep -E "^    (grep '\^ssh-|ssh-keygen -Y verify )" "$repo/README.txt" | grep -E -- "$1" | sed 's/^    //' > "$work/readme.sh"
    [ "$(wc -l < "$work/readme.sh")" = 2 ] || { echo "README.txt: not 2 lines for $1"; return 2; }
    (cd "$2" && sh -e "$work/readme.sh") 2>&1; r=$?
    rm -f "$2/public.txt" "$2"/allowed_signers*; return $r
}
# refused NAME TEXT: sign.sh stopped with TEXT, before any prompt
refused() {
    run "$1" "$work/keysA" "throwaway-A"
    if grep -q '^sign: STOPPED' "$work/$1.txt" && grep -qF "$2" "$work/$1.txt" && ! grep -q '^Keystore password for signer #1:' "$work/$1.txt"; then ok "$1: refused ($2)"
    else bad "$1: not refused with \"$2\" (exit $code): $(tail -3 "$work/$1.txt")"; fi
}

if [ "$part" != failures ]; then
cp "$work/standin.xpi" "$signed"
refused no-check "make check has not passed"
# make check's mark, with no signed file and no post-quantum key: as the tree is at the start of the sitting
rm "$signed" && stamp && cp "$work/standin.xpi" "$signed"
refused no-pq-key "run make pq-key first"
pqkey pq-empty "$work/keysE" ""
if grep -q 'had no passphrase' "$work/pq-empty.txt" && [ ! -e "$work/keysE/vault-sums-pq" ] && ! grep -q '^ssh-mldsa44' "$repo/release-key/public.txt"
then ok "pq-empty: a key without passphrase removed"; else bad "pq-empty: $(tail -3 "$work/pq-empty.txt")"; fi
pqkey pq-key "$work/keysA" "throwaway-A"
if grep -q '^make-pq-key: done' "$work/pq-key.txt" && [ "$(grep -c '^ssh-mldsa44-ed25519 ' "$repo/release-key/public.txt")" = 1 ] &&
    [ "$(grep '^ssh-mldsa44' "$work/keysA/public.txt")" = "$(cat "$work/keysA/vault-sums-pq.pub")" ] &&
    ! ssh-keygen -y -P '' -f "$work/keysA/vault-sums-pq" >/dev/null 2>&1
then ok "pq-key: made under its passphrase, its line in both public.txt"; else bad "pq-key: $(tail -3 "$work/pq-key.txt")"; fi
pqkey pq-again "$work/keysA" "throwaway-A"
if grep -q 'exists already: nothing done' "$work/pq-again.txt" && [ "$(grep -c '^ssh-mldsa44' "$repo/release-key/public.txt")" = 1 ]
then ok "pq-again: refused"; else bad "pq-again: $(tail -3 "$work/pq-again.txt")"; fi
cp "$repo/cli.c" "$work/cli.c.keep" && echo '/* changed after make check */' >> "$repo/cli.c"
refused changed-source "the tree changed after make check passed"
cp "$work/cli.c.keep" "$repo/cli.c"
echo 'new' > "$repo/test/added-after-check.txt"
refused added-file "the tree changed after make check passed"
rm "$repo/test/added-after-check.txt"
rm "$signed"
refused unsigned-extension "is not signed by Mozilla yet"
cp "$work/bad.xpi" "$signed"
refused bad-signed "does not hold these sources"

# the good run: make check passed with no signed file and no post-quantum key; Mozilla's file, make pq-key's line in
# public.txt and a note added after it; key A, public.txt of A
cp "$work/standin.xpi" "$signed" && echo 'a note written after make check' > "$repo/NOTES.md"
run good "$work/keysA" "throwaway-A"
out="$repo/build/release/vault-$(sed -n 's/^VERSION := //p' "$repo/Makefile")"
if [ $code = 0 ] && grep -q '^sign PASS' "$work/good.txt" && grep -q '^verify PASS 5 files' "$work/good.txt" &&
    [ -f "$out/SHA256SUMS.sig" ] && [ -f "$out/SHA256SUMS.pq.sig" ]; then ok "good: signed file and a note added after make check, signed and checked ($(grep '^verify PASS' "$work/good.txt"))"
else bad "good: exit $code: $(tail -5 "$work/good.txt")"; fi

# the signed folder, changed after signing: release/verify.sh (README.txt's check) must fail each way
if [ ! -f "$out/SHA256SUMS" ]; then bad "no signed folder $out: the checks of a signed folder not run"; else
tamper() {
    rm -rf "$work/t" && cp -a "$out" "$work/t"
    eval "$2"
    if r=$(sh "$repo/release/verify.sh" "$work/t" "$3" "$apksigner"); then bad "$1: verify passed: $r"
    elif echo "$r" | grep -qF "$4"; then ok "$1: caught ($r)"; else bad "$1: failed for another reason: $r"; fi
}
A="$work/keysA/public.txt"
B="$work/keysB/public.txt"
# public.txt with one line from key B: lines matching $1 from B, the rest from A
mix() { { grep -v -E "$1" "$A"; grep -E "$1" "$B"; } > "$work/$2.txt"; }
mix 'SHA256:|Valid from' certB; mix '^ssh-ed25519 ' sumsB; mix '^ssh-mldsa44-ed25519 ' pqB
grep -v '^ssh-mldsa44-ed25519 ' "$A" > "$work/edonly.txt"
tamper changed-file 'printf x >> "$work/t/vault"' "$A" "does not match SHA256SUMS"
resum='(cd "$work/t" && printf x >> vault && sha256sum vault vault-gui vault-android.apk vault-firefox-*.xpi README.txt > SHA256SUMS)'
tamper changed-sums "$resum" "$A" "SHA256SUMS.sig is not the ssh-ed25519 checksum key's signature"
tamper changed-sums-pq "$resum" "$A" "SHA256SUMS.pq.sig is not the ssh-mldsa44-ed25519 checksum key's signature"
tamper extra-file 'echo hi > "$work/t/run-me.sh"' "$A" "is in the folder but not in SHA256SUMS"
tamper no-pq-sig 'rm -f "$work/t/SHA256SUMS.pq.sig"' "$A" "SHA256SUMS.pq.sig is not the ssh-mldsa44-ed25519"
tamper ed-sig-as-pq 'cp "$work/t/SHA256SUMS.sig" "$work/t/SHA256SUMS.pq.sig"' "$A" "SHA256SUMS.pq.sig is not the ssh-mldsa44-ed25519"
tamper other-apk-cert : "$work/certB.txt" "not the release key's"
tamper other-sums-key : "$work/sumsB.txt" "SHA256SUMS.sig is not the ssh-ed25519 checksum key's signature"
tamper other-pq-key : "$work/pqB.txt" "SHA256SUMS.pq.sig is not the ssh-mldsa44-ed25519 checksum key's signature"
tamper no-pq-line : "$work/edonly.txt" "not exactly one ssh-mldsa44-ed25519 line"
r=$(sh "$repo/release/verify.sh" "$out" "$A" "$apksigner") && ok "untouched copy verifies ($r)" || bad "untouched copy: $r"
# README.txt's commands as written: each signature alone; an older OpenSSH's reader with only the Ed25519 line
rm -rf "$work/t" && cp -a "$out" "$work/t"
ed='allowed_signers( |$)' pq='allowed_signers_pq( |$)'
for c in "ed25519:$ed:$A" "post-quantum:$pq:$A" "ed25519, public.txt without the post-quantum line:$ed:$work/edonly.txt"; do
    name=${c%%:*} file=${c##*:} ere=${c#*:}; ere=${ere%:*}
    if r=$(readme "$ere" "$work/t" "$file") && echo "$r" | grep -q '^Good "file" signature for vault'
    then ok "README.txt check, $name: $(echo "$r" | cut -c1-60)"; else bad "README.txt check, $name: $r"; fi
done
eval "$resum"
for c in "ed25519:$ed" "post-quantum:$pq"; do
    if r=$(readme "${c#*:}" "$work/t" "$A"); then bad "README.txt check, ${c%%:*}, changed SHA256SUMS: passed: $r"
    else ok "README.txt check, ${c%%:*}, changed SHA256SUMS: caught ($(echo "$r" | tail -1 | cut -c1-50))"; fi
done
fi

fi

if [ "$part" != good ]; then
[ -f "$signed" ] || cp "$work/standin.xpi" "$signed"
[ -f "$work/keysA/vault-sums-pq" ] || addpq A "$repo/release-key/public.txt"
A="$work/keysA/public.txt" B="$work/keysB/public.txt"
mix() { { grep -v -E "$1" "$A"; grep -E "$1" "$B"; } > "$work/$2.txt"; }
stamp
# through sign.sh: a wrong passphrase, and a release key other than the one public.txt names
run wrong-passphrase "$work/keysA" "not-the-passphrase"
if grep -q 'apksigner sign failed' "$work/wrong-passphrase.txt" && ! grep -q '^sign PASS' "$work/wrong-passphrase.txt"
then ok "wrong-passphrase: stopped"; else bad "wrong-passphrase: exit $code: $(tail -3 "$work/wrong-passphrase.txt")"; fi
mix 'SHA256:|Valid from' certB && cp "$work/certB.txt" "$repo/release-key/public.txt"
run wrong-key "$work/keysA" "throwaway-A"
if grep -q 'do not upload it' "$work/wrong-key.txt" && ! grep -q '^sign PASS' "$work/wrong-key.txt"
then ok "wrong-key: stopped ($(grep -m1 '^verify FAIL' "$work/wrong-key.txt" | cut -c1-90))"
else bad "wrong-key: exit $code: $(tail -3 "$work/wrong-key.txt")"; fi
mix '^ssh-mldsa44-ed25519 ' pqB && cp "$work/pqB.txt" "$repo/release-key/public.txt"
refused other-pq-line "does not name exactly the key $work/keysA/vault-sums-pq.pub"

fi

[ $fail = 0 ] && echo "sign_test PASS $pass cases" && exit 0
echo "sign_test FAIL $fail of $((pass + fail)) cases (logs: kept in $work.kept)"
cp -a "$work" "$work.kept"
exit 1
