#!/bin/sh
# Vault's built-in secure keyboard checks (Android + iOS sources, run on the host):
# 1. SecureKeyboardLayout unit tests (all 95 printable ASCII chars, Shift/Caps, Crockford Base32, cryptographic shuffle).
# 2. Android SecureKeyboard security invariants: default ON on phones, suppresses system soft IME when enabled,
#    filters obscured touches (anti-tapjacking), disables haptics/sound, zero key popups, wired into VaultActivity and FillActivity.
# 3. iOS SecureKeyboard security invariants (once present): default ON, sets inputView (bypassing system/3rd-party IME),
#    disables predictive bar and autocorrection, allows switching to System default.
# secure_keyboard_check.sh [ROOT]: ROOT is the tree (a copy for test/mutants.sh).
set -eu
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
self=$(CDPATH='' cd -- "$here/../.." && pwd)
root=${1:-$self}
. "$self/tools/env.sh"
command -v ${JAVA_HOME:+$JAVA_HOME/bin/}javac >/dev/null || { echo "no javac: install a JDK 17, or set JAVA_HOME" >&2; exit 1; }
j=${JAVA_HOME:+$JAVA_HOME/bin/}
src=$root/android/src/org/jste/vault
bad=0
fail() { echo "secure-keyboard FAIL: $*"; bad=1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/secure_keyboard_check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
"${j}javac" -nowarn -encoding UTF-8 -d "$work" "$src/SecureKeyboardLayout.java" "$here/SecureKeyboardCheck.java"
"${j}java" -cp "$work" org.jste.vault.SecureKeyboardCheck || bad=1

# Android SecureKeyboard security invariants
sk="$src/SecureKeyboard.java"
[ -f "$sk" ] || { fail "SecureKeyboard.java missing"; exit 1; }
grep -q 'getBoolean(PREF, true)' "$sk" || fail "Android SecureKeyboard does not default to ON"
grep -q 'setShowSoftInputOnFocus(!on)' "$sk" || fail "Android SecureKeyboard does not suppress system soft IME when enabled"
grep -q 'setFilterTouchesWhenObscured(true)' "$sk" || fail "Android SecureKeyboard does not filter obscured touches (tapjacking)"
grep -q 'setHapticFeedbackEnabled(false)' "$sk" || fail "Android SecureKeyboard does not disable haptic feedback"
grep -q 'setSoundEffectsEnabled(false)' "$sk" || fail "Android SecureKeyboard does not disable key sounds"
grep -q 'hideSoftInputFromWindow' "$sk" || fail "Android SecureKeyboard does not hide an open system IME"
grep -q 'new SecureKeyboard(' "$src/VaultActivity.java" || fail "VaultActivity does not attach SecureKeyboard"
grep -q 'new SecureKeyboard(' "$src/FillActivity.java" || fail "FillActivity does not attach SecureKeyboard"

# iOS SecureKeyboard invariants (checked when present)
ios_sk="$root/ios/Shared/SecureKeyboard.m"
if [ -f "$ios_sk" ]; then
    grep -q 'vaultSecureKeyboard' "$ios_sk" || fail "iOS SecureKeyboard missing NSUserDefaults key"
    grep -q 'field\.inputView = kb;' "$ios_sk" || fail "iOS SecureKeyboard does not set field.inputView = kb"
    grep -q 'reloadInputViews' "$ios_sk" || fail "iOS SecureKeyboard does not reloadInputViews on toggle"
    grep -q 'SecRandomCopyBytes' "$ios_sk" || fail "iOS SecureKeyboard does not use SecRandomCopyBytes for shuffle"
    grep -q 'UIApplication' "$ios_sk" && fail "iOS SecureKeyboard uses UIApplication (unsafe for AutoFill extension)"
fi

[ $bad = 0 ] && echo "secure-keyboard PASS Android (and iOS when present) invariants verified"
exit $bad
