#!/bin/sh
# Documentation and WASM boundary drift check:
# 1. Any release-key fingerprint printed in README.md or README.txt must match release-key/public.txt (single source of truth).
# 2. Android browser-pinning descriptions in README.md and THREATS.md must match android/src/org/jste/vault/Form.java.
# 3. wasm.c must export only vault_* symbols (no unrelated raw crypto exports such as mlkem1024_encaps).
set -eu
root=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)}
cd "$root"
bad=0 n=0
fail() { echo "docs FAIL: $*"; bad=1; }
ok() { n=$((n + 1)); }

# 1. Single source of truth for release keys
pub="release-key/public.txt"
[ -r "$pub" ] && ok || fail "missing $pub"
want_apk=$(grep -m1 'SHA256:' "$pub" | sed 's/.*SHA256:[[:space:]]*//' | tr -d '\r')
want_ed=$(grep -m1 '^ssh-ed25519 ' "$pub" | ssh-keygen -lf - | awk '{print $2}')
[ -n "$want_apk" ] && [ -n "$want_ed" ] && ok || fail "could not parse fingerprints from $pub"

for doc in README.md README.txt; do
    grep -q 'release-key/public\.txt' "$doc" && ok || fail "$doc does not point to release-key/public.txt"
    for fp in $(grep -oE 'SHA256:[A-Za-z0-9+/=]{32,}' "$doc" 2>/dev/null || true); do
        [ "$fp" = "$want_ed" ] || fail "$doc contains mismatched SSH fingerprint $fp (public.txt has $want_ed)"
    done
    for fp in $(grep -oE '([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}' "$doc" 2>/dev/null || true); do
        [ "$(printf '%s' "$fp" | tr 'a-f' 'A-F')" = "$(printf '%s' "$want_apk" | tr 'a-f' 'A-F')" ] ||
            fail "$doc contains mismatched APK SHA-256 $fp (public.txt has $want_apk)"
    done
    ok
done

# 2. Android browser-pinning count matches Form.java
pinned=$(grep -cE 'BROWSERS\.put\("[^"]+", "[0-9a-f]{64}"\);' android/src/org/jste/vault/Form.java || true)
[ "$pinned" -gt 0 ] && ok || fail "unexpected pinned browser count ($pinned) in Form.java"
if tr '\n' ' ' < README.md | grep -qi "no browser's certificate is pinned" ||
   tr '\n' ' ' < THREATS.md | grep -qi "no browser's certificate is pinned"; then
    fail "docs claim no browser certificate is pinned, but Form.java pins $pinned"
else
    ok
fi
case "$pinned" in
    4) word="four" ;;
    *) word="$pinned" ;;
esac
for doc in README.md THREATS.md; do
    grep -qiE "(pins? |)(${word}|${pinned})( browsers?| \()" "$doc" && ok ||
        fail "$doc does not state the pinned browser count ($pinned / $word) from Form.java"
done

# 3. wasm.c exports only vault_* symbols (decoupled from unrelated raw ML-KEM exports)
exports=$(grep -oE '(EXPORT|export_name)\("[^"]+"\)' wasm.c | sed -E 's/^(EXPORT|export_name)\("//; s/"\)$//' || true)
[ -n "$exports" ] && ok || fail "no exported symbols found in wasm.c"
for sym in $exports; do
    case "$sym" in
        vault_*) ok ;;
        *) fail "wasm.c exports non-vault symbol: $sym" ;;
    esac
done
if grep -q 'mlkem1024_encaps' wasm.c; then
    fail "wasm.c still references mlkem1024_encaps"
else
    ok
fi

[ $bad = 0 ] && echo "docs PASS $n checks (release keys, $pinned pinned Android browsers, wasm.c exports)"
exit $bad
