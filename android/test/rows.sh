#!/bin/sh
# On an Android emulator (never a phone: it clears the app's data): a new vault offers a copy
# elsewhere as setup's last step; a recovery code and an export ask the master password first (a wrong one makes
# nothing); the code is shown with "Print a page", which opens Android's print service, and the code stays shown.
# A = the adb command for the emulator; APK = the emulator build. The app's data is kept first and put back after.
set -u
. "$(dirname "$0")/ui.sh"
n=0; bad=0
ok() { n=$((n + 1)); echo "PASS $1"; }
no() { bad=$((bad + 1)); echo "FAIL $1"; }
tap_ci() {   # the first node whose text is $1, any case (dialog buttons may be shown in capitals)
    set -- $(dump | grep -i -F -- "text=\"$1\"" | head -1 | grep -o 'bounds="[^"]*"' | grep -o '[0-9][0-9]*' | tr '\n' ' ')
    [ $# -eq 4 ] || return 1
    tap_at "$@"
}
PW='emulator rows password'
$A root > /dev/null 2>&1; sleep 3
$A shell 'cd /data/data && tar -cf /data/local/tmp/vault-kept.tar org.jste.vault' || { echo "FAIL could not keep the app's data"; exit 1; }
$A install -r "$APK" | tail -1
$A shell pm clear org.jste.vault > /dev/null
$A shell am start -n org.jste.vault/.VaultActivity > /dev/null
wait_see "Make a new vault" 30 && tap "Make a new vault"
tap_hint "Master password"; put "$PW"; tap_hint "Again"; put "$PW"
$A shell input keyevent 4 2>/dev/null; settle   # the keyboard away
tap "Make"
if wait_see "One more step: a copy elsewhere" 60 && see "Save a copy now"; then ok "setup ends with a copy elsewhere offered"; else no "setup ends with a copy elsewhere offered"; fi
tap "Not now"
if wait_see "Not now: Menu, then Save a copy elsewhere" 20; then ok "not now says how to make one later"; else no "not now says how to make one later"; fi
code_asks() {   # $1 the password typed
    tap "Menu"; wait_see "Recovery code: none (tap to make one)" 10 && tap "Recovery code: none (tap to make one)"
    wait_see "A recovery code: the master password first" 10 || return 1
    tap_hint "Master password"; put "$1"; tap_ci "OK"
}
if code_asks "not the password" && wait_see "Wrong master password: no code made." 40; then ok "a recovery code asks the master password; a wrong one makes none"
else no "a recovery code asks the master password; a wrong one makes none"; fi
if code_asks "$PW" && wait_see "Recovery code: shown this once" 90 && see "Print a page" || texts | grep -qi "print a page"; then ok "the right one shows the code, with Print a page"
else no "the right one shows the code, with Print a page"; fi
tap_ci "Print a page"
if wait_see "PDF" 30 || texts | grep -qi "print"; then ok "Print a page opens Android's print service"; else no "Print a page opens Android's print service"; fi
texts | grep -i -E "pdf|print|copies" | head -4 | sed 's/^/  print screen: /'
$A shell input keyevent 4; settle; $A shell sleep 2
if wait_see "Recovery code: shown this once" 20; then ok "after printing the code is still shown"; else no "after printing the code is still shown"; fi
tap_ci "Not now"
if wait_see "No code was made." 20; then ok "not now: no code made"; else no "not now: no code made"; fi
tap "Menu"; wait_see "Export, not encrypted" 10 && tap "Export, not encrypted"
wait_see "Export everything, not encrypted?" 10 && tap_ci "Export"
if wait_see "Export: the master password first" 10; then
    tap_hint "Master password"; put "not the password"; tap_ci "OK"
    if wait_see "Wrong master password: nothing exported." 40; then ok "an export asks the master password; a wrong one exports nothing"
    else no "an export asks the master password; a wrong one exports nothing"; fi
else no "an export asks the master password; a wrong one exports nothing"; fi
# the app's data as it was
$A shell am force-stop org.jste.vault
$A shell pm clear org.jste.vault > /dev/null
$A shell 'u=$(stat -c %u /data/data/org.jste.vault); cd /data/data && rm -rf org.jste.vault && tar -xf /data/local/tmp/vault-kept.tar && chown -R $u:$u org.jste.vault && restorecon -R org.jste.vault && rm /data/local/tmp/vault-kept.tar' \
    && echo "the app's data put back" || echo "FAIL the app's data was not put back: /data/local/tmp/vault-kept.tar"
echo "android rows: $n passed, $bad failed"
[ $bad -eq 0 ]
