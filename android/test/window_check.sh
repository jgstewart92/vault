#!/bin/sh
# vault's own windows, read from the sources (no phone): every activity's and dialog's window is unimportant for autofill
# (no other password manager is asked to fill or save vault's fields; Android 8 and up) and every field and check box has no
# autofill type (Android 14 and up ask for views not important for autofill too), every activity's content is kept
# clear of the system bars on Android 15 and up (edge to edge) and older Android is left as it was, and the iPhone app's
# fields ask Password AutoFill for nothing. Each rule fails naming what changed.
# window_check.sh [ROOT]: ROOT is the tree (a copy for the planted faults in test/mutants.sh).
set -eu
root=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)}
src=$root/android/src/org/jste/vault
bad=0
fail() { echo "window FAIL: $*"; bad=1; }
body() {   # FILE DECLARATION: that method's lines, from its declaration to its closing brace (four spaces in)
    awk -v sig="$2" 'index($0, sig) { on = 1 } on { print } on && /^    }$/ { exit }' "$1"
}

# Autofill: Native.secure marks the window's root, and every window passes through it
s=$(body "$src/Native.java" 'static void secure(Context c, Window w)')
printf '%s\n' "$s" | awk '/^ *if \(Build\.VERSION\.SDK_INT >= 26\)/ { guard = NR }
    /^ *w\.getDecorView\(\)\.setImportantForAutofill\(View\.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS\);/ && guard == NR - 1 { found = 1 }
    END { exit !found }' ||
    fail "vault's windows are open to other autofill services: Native.secure does not mark the window IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS (Android 8 and up)"
# Screenshots and overlays (SPEC row 11 tried both on the emulator): every window FLAG_SECURE unless the person allowed
# screenshots, and no tap taken through another app's window drawn over it (tapjacking)
printf '%s\n' "$s" | grep -q '^ *else w\.addFlags(WindowManager\.LayoutParams\.FLAG_SECURE);' ||
    fail "vault's windows can be captured: Native.secure does not add FLAG_SECURE (screenshots, recordings, the recent-apps picture)"
printf '%s\n' "$s" | grep -q '^ *w\.getDecorView()\.setFilterTouchesWhenObscured(true);' ||
    fail "taps go through another app's window drawn over vault's (tapjacking): Native.secure does not setFilterTouchesWhenObscured(true)"
# The search for a login (an autofill entry): says who asks, and a login not saved for that app or site fills only
# after the person says so (SPEC row 11: a look-alike app was filled from the search with no word of who asked)
p=$(body "$src/FillActivity.java" 'private void pick()')
printf '%s\n' "$p" | grep -q '^ *page\.addView(Ui\.text(this, "Asked by " + asker' ||
    fail "FillActivity.pick does not say who asks (Asked by ...)"
printf '%s\n' "$p" | grep -q '^ *ui\.post(() -> { if (saved) take(chosen); else notSavedFor(chosen, asker, () -> take(chosen)); });' ||
    fail "FillActivity.pick fills a login not saved for the app or site that asks without asking first (notSavedFor)"
printf '%s\n' "$p" | grep -q 'Fill\.dataset' && fail "FillActivity.pick fills straight from the list, past savedFor and notSavedFor"
# After a lock the Java strings the open vault left are collected at once (SPEC row 11: a scan of the app's memory after
# a lock found the master password and a shown password; after a collection, none)
body "$src/VaultActivity.java" 'private void showLocked(String note)' | grep -q '^ *c\.post(() -> Runtime\.getRuntime()\.gc());' ||
    fail "VaultActivity.showLocked does not collect the open vault's strings after a lock (Runtime.getRuntime().gc())"
body "$src/Native.java" 'static void quiet(Context c, Dialog d)' | grep -q '^ *secure(c, w);' ||
    fail "dialogs skip Native.secure: Native.quiet does not call it"
activities=$(grep -o '<activity android:name="\.[A-Za-z]*"' "$root/android/AndroidManifest.xml" | sed 's/.*"\.//; s/"$//')
[ -n "$activities" ] || fail "no activity in AndroidManifest.xml"
n=0
for a in $activities; do
    f=$src/$a.java
    [ -f "$f" ] || { fail "$a: no source"; continue; }
    o=$(body "$f" 'protected void onCreate(Bundle')
    printf '%s\n' "$o" | grep -q '^ *Native\.secure(this);' ||
        fail "$a: onCreate does not call Native.secure(this): its window is open to other autofill services"
    v=$(printf '%s\n' "$o" | sed -n 's/^ *setContentView(\([A-Za-z]*\));.*/\1/p')
    [ -n "$v" ] || { fail "$a: no setContentView(view) in onCreate"; continue; }
    printf '%s\n' "$o" | grep -q "^ *Ui\\.clearOfBars($v);" ||
        fail "$a: its content ($v) is not kept clear of the system bars (Ui.clearOfBars) on Android 15 and up"
    n=$((n + 1))
done
[ "$(cat "$src"/*.java | grep -c 'setContentView(')" = "$n" ] || fail "setContentView outside the activities' onCreate: content not kept clear of the bars"
if grep -n -E 'new (Dialog|PopupWindow|PopupMenu|ListPopupWindow|[A-Za-z]+Dialog)\(' "$src"/*.java; then
    fail "a window made outside AlertDialog.Builder and Native.quiet"
fi
if grep -n ')\.show()' "$src"/*.java | grep -v 'Toast\.makeText'; then
    fail "a dialog shown straight from its builder, past Native.quiet"
fi
shown=$(awk 'FNR == 1 { split("", state) }
    match($0, /(AlertDialog|Dialog) [a-z][A-Za-z0-9]* = /) { split(substr($0, RSTART, RLENGTH), p, " "); state[p[2]] = "made" }
    match($0, /Native\.quiet\([a-z]+, [a-z][A-Za-z0-9]*\)/) { q = substr($0, RSTART, RLENGTH); sub(/^[^,]*, /, "", q); sub(/\)$/, "", q); state[q] = "quiet" }
    match($0, /[a-z][A-Za-z0-9]*\.show\(\)/) { d = substr($0, RSTART, RLENGTH); sub(/\.show\(\)$/, "", d)
        if (d in state) { k++; if (state[d] != "quiet") print "unquiet " FILENAME ":" FNR } }
    END { print "shown " k + 0 }' "$src"/*.java)
printf '%s\n' "$shown" | grep '^unquiet ' | while read -r _ at; do echo "window FAIL: a dialog shown without Native.quiet: $at"; done
printf '%s\n' "$shown" | grep -q '^unquiet ' && bad=1
dialogs=$(printf '%s\n' "$shown" | sed -n 's/^shown //p')
[ "$dialogs" -gt 0 ] || fail "no dialog found to check (the reading of the sources is broken)"
# ... and each view of a kind autofill fills has no autofill type: Android 14 and up may ask the service for views not
# important for autofill too (autofill/trigger_fill_request_on_unimportant_view), past the windows' flag
kinds='EditText|CheckBox|AutoCompleteTextView|MultiAutoCompleteTextView|RadioButton|RadioGroup|Switch|ToggleButton|CompoundButton|Spinner|DatePicker|TimePicker|NumberPicker|SearchView'
typed=$(awk -v kinds="$kinds" '
    pending { if ($0 ~ /^ *@Override public int getAutofillType\(\) \{ return AUTOFILL_TYPE_NONE; \}$/) none++; else print "typed " at; pending = 0 }
    $0 ~ "new (" kinds ")\\(" { k++; at = FILENAME ":" FNR; if ($0 ~ /\) \{( *\/\/.*)?$/) pending = 1; else print "typed " at }
    END { print "views " k + 0 " " none + 0 }' "$src"/*.java)
printf '%s\n' "$typed" | sed -n 's/^typed /window FAIL: a field or check box another autofill service may fill or save (no getAutofillType() returning AUTOFILL_TYPE_NONE): /p'
printf '%s\n' "$typed" | grep -q '^typed ' && bad=1
views=$(printf '%s\n' "$typed" | sed -n 's/^views \([0-9]*\) .*/\1/p')
[ "$views" -gt 0 ] || fail "no field found to check (the reading of the sources is broken)"
if grep -l -E "<($kinds)[ />]" "$root"/android/res/layout/*.xml 2>/dev/null; then
    fail "a field or check box in a layout file, where it keeps its autofill type"
fi

# Insets: Android 15 and up only, the bars, the cutout and the keyboard, added to the view's own padding
u=$(body "$src/Ui.java" 'static void clearOfBars(View v)')
if [ -z "$u" ]; then fail "Ui.clearOfBars is missing"
else
    printf '%s\n' "$u" | sed -n 2p | grep -q '^ *if (Build\.VERSION\.SDK_INT < 35) return;$' ||
        fail "the insets would reach Android before 15 and change its layout: Ui.clearOfBars must start with if (Build.VERSION.SDK_INT < 35) return;"
    for t in systemBars displayCutout ime; do
        printf '%s\n' "$u" | grep -q "WindowInsets\\.Type\\.$t()" || fail "Ui.clearOfBars leaves out WindowInsets.Type.$t()"
    done
    printf '%s\n' "$u" | grep -q 'view\.setPadding(left + bars\.left, top + bars\.top, right + bars\.right, bottom + bars\.bottom);' ||
        fail "Ui.clearOfBars does not add the insets to the view's own padding"
fi

# iPhone: no field of vault's own asks Password AutoFill (iCloud Keychain or another manager) for its logins
if grep -rn -E 'UITextContentType(Password|NewPassword|Username|OneTimeCode)|textContentType *= *\.(password|newPassword|username|oneTimeCode)' \
        "$root/ios/App" "$root/ios/Shared" "$root/ios/AutoFill"; then
    fail "the iPhone app asks Password AutoFill to fill its own fields (textContentType)"
fi

[ $bad = 0 ] && echo "window PASS $n activities and $dialogs dialog show sites closed to other autofill services, $views places that make a field or check box each giving it no autofill type (Android 8 and up); activities clear of the bars, cutout and keyboard on Android 15 and up only; no iPhone field asks AutoFill"
exit $bad
