#!/bin/sh
# A device with no keyboard app (no input method enabled, as on a Rigol oscilloscope's Android 7.1.2) can type into
# vault only from a USB keyboard, so vault says so wherever it must be typed into. Read and run from the sources, on the
# computer:
# - Ui.noKeyboard, its own text, under stand-in Android classes (KeyboardCheck.java, stubs/): no input method listed,
#   no list or no service is no keyboard app; one or two listed is one;
# - Ui.keyboardLine says the line asked for, and is gone unless there is no keyboard app; nothing else asks noKeyboard
#   (no field is turned off by it: a USB keyboard types into them without a keyboard app);
# - every method of VaultActivity and FillActivity that makes a field for a password or a recovery code (Ui.PASSWORD,
#   Ui.CODE; the item editor has them) adds the line: Ui.keyboardLine, or fieldBox for a dialog's one field.
# Each rule fails naming what changed. keyboard_check.sh [ROOT]: ROOT is the tree (a copy for test/mutants.sh).
set -eu
# CVE-2026-114938 (a Base64 overflow in unpatched JDKs): keeps the JDK off that fast path; harmless on patched JDKs
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-XX:-UseBASE64Intrinsics"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=${1:-$(CDPATH='' cd -- "$here/../.." && pwd)}
src=$root/android/src/org/jste/vault
bad=0
fail() { echo "keyboard FAIL: $*"; bad=1; }
body() {   # FILE DECLARATION: that method's lines, from its declaration to its closing brace (four spaces in)
    awk -v sig="$2" 'index($0, sig) { on = 1 } on { print } on && /^    }$/ { exit }' "$1"
}

grep -qF 'static final String NO_KEYBOARD = "This device has no keyboard app. Plug in a USB keyboard to type.";' "$src/Ui.java" ||
    fail "Ui.NO_KEYBOARD is not the line asked for"
k=$(body "$src/Ui.java" 'static TextView keyboardLine(Context c)')
if [ -z "$k" ]; then fail "Ui.keyboardLine is missing"
else
    printf '%s\n' "$k" | grep -q '^ *TextView t = text(c, NO_KEYBOARD, ' || fail "Ui.keyboardLine does not say Ui.NO_KEYBOARD"
    printf '%s\n' "$k" | grep -q '^ *if (!noKeyboard(c)) t\.setVisibility(View\.GONE);$' ||
        fail "Ui.keyboardLine is not gone exactly when the device has a keyboard app: if (!noKeyboard(c)) t.setVisibility(View.GONE);"
fi
uses=$(cat "$src"/*.java | grep -v '^ *\(/\*\|\*\|//\)' | grep -c 'noKeyboard(' || true)
[ "$uses" = 2 ] || fail "noKeyboard( is named $uses times: only its declaration and Ui.keyboardLine may (no field is turned off by it)"
b=$(body "$src/VaultActivity.java" 'private LinearLayout fieldBox(EditText field)')
printf '%s\n' "$b" | awk '/^ *box\.addView\(Ui\.keyboardLine\(this\)\);$/ { line = 1 } /^ *box\.addView\(field\);$/ && line { ok = 1 } END { exit !ok }' ||
    fail "VaultActivity.fieldBox does not put the line above its field"

# Each method that makes a password or code field shows the line (one screen or dialog a method)
gaps=$(awk '
    function flush() { if (name != "" && secret) { n++; if (!line) print "gap " file ": " name } }
    FNR == 1 { flush(); file = FILENAME; sub(/.*\//, "", file); name = ""; secret = 0; line = 0; incomment = 0 }
    incomment { if (index($0, "*/")) incomment = 0; next }
    /^[ \t]*\/\*/ { if (!index($0, "*/")) incomment = 1; next }
    /^[ \t]*(\*|\/\/)/ { next }
    /^    [A-Za-z@]/ && index($0, "(") && $0 !~ /;[ \t]*(\/\/.*)?$/ {
        flush(); name = $0; sub(/\(.*/, "", name); sub(/.* /, "", name); secret = 0; line = 0 }
    /Ui\.(PASSWORD|CODE)([^A-Za-z0-9_]|$)/ { secret = 1 }
    /Ui\.keyboardLine\(this\)|fieldBox\(/ { line = 1 }
    END { flush(); print "methods " n + 0 }' "$src/VaultActivity.java" "$src/FillActivity.java")
printf '%s\n' "$gaps" | sed -n 's/^gap \(.*\)/keyboard FAIL: \1 makes a field for a password or code but shows no line for a device with no keyboard app (Ui.keyboardLine, or fieldBox)/p'
printf '%s\n' "$gaps" | grep -q '^gap ' && bad=1
methods=$(printf '%s\n' "$gaps" | sed -n 's/^methods //p')
[ "$methods" -gt 0 ] || fail "no method found that makes a password or code field (the reading of the sources is broken)"

# Ui.noKeyboard itself, run under the stand-ins
tree=$root; root=$(CDPATH='' cd -- "$here/../.." && pwd); . "$root/tools/env.sh"; root=$tree   # JAVA_HOME as the Makefile has it
command -v ${JAVA_HOME:+$JAVA_HOME/bin/}javac >/dev/null || { echo "no javac: install a JDK 17, or set JAVA_HOME" >&2; exit 1; }
j=${JAVA_HOME:+$JAVA_HOME/bin/}
work=$(mktemp -d "${TMPDIR:-/tmp}/keyboard_check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
m=$(body "$src/Ui.java" 'static boolean noKeyboard(Context c)')
logic=""
if [ -z "$m" ]; then fail "Ui.noKeyboard is missing"
else
    mkdir -p "$work/classes"
    { printf 'package org.jste.vault;\nimport android.content.Context;\nimport android.view.inputmethod.InputMethodInfo;\n'
      printf 'import android.view.inputmethod.InputMethodManager;\nimport java.util.List;\nfinal class KeyboardProbe {\n%s\n}\n' "$m"; } > "$work/KeyboardProbe.java"
    "${j}javac" -nowarn -encoding UTF-8 -d "$work/classes" "$here/stubs/android/content/Context.java" \
        "$here"/stubs/android/view/inputmethod/*.java "$work/KeyboardProbe.java" "$here/KeyboardCheck.java"
    "${j}java" -cp "$work/classes" org.jste.vault.KeyboardCheck > "$work/logic" || bad=1
    sed -n 's/^FAIL /keyboard FAIL: /p' "$work/logic"
    logic=$(sed -n 's/^keyboard logic //p' "$work/logic")
fi

[ $bad = 0 ] && echo "keyboard PASS no keyboard app found by Ui.noKeyboard in $logic cases; the line said only then; $methods methods that make a password or code field show it; no field depends on it"
exit $bad
