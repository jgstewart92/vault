#!/bin/sh
# phone-selftest.sh SERIAL OUTFILE: vault's APK on one phone, then its Self-test from the first screen, its report read
# from the screen's text (the app forbids screenshots); the front app and the screen put back after.
s=$1; out=$2
apk=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)/build/android/vault.apk
a() { timeout 120 adb -P 5037 -s "$s" "$@" < /dev/null; }
dump() { a shell uiautomator dump /sdcard/vault-ui.xml > /dev/null 2>&1; a shell cat /sdcard/vault-ui.xml; }
front=$(a shell dumpsys activity activities | grep -m1 -E 'mResumedActivity|topResumedActivity' | grep -oE '[a-zA-Z0-9_.]+/[a-zA-Z0-9_.$]+' | head -1)
awake=$(a shell dumpsys power | grep -m1 -oE 'mWakefulness=[A-Za-z]+')
a shell input keyevent KEYCODE_WAKEUP
echo "== $s $(a shell getprop ro.product.model | tr -d '\r'), Android $(a shell getprop ro.build.version.release | tr -d '\r')"
echo "install: $(a install -r "$apk" 2>&1 | tail -1) $(a shell dumpsys package org.jste.vault | grep -m1 versionName | tr -d ' \r')"
a shell am force-stop org.jste.vault
a shell am start -W -n org.jste.vault/.VaultActivity > /dev/null
sleep 3
xy=""; i=0
while [ -z "$xy" ] && [ $i -lt 4 ]; do   # below the fold on a small screen: scrolled into view
    xy=$(dump | tr '>' '\n' | grep 'Self-test (a report to send)' | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | head -1 | grep -oE '[0-9]+' | tr '\n' ' ')
    [ -z "$xy" ] && a shell input swipe 500 1500 500 500 300 && sleep 1
    i=$((i + 1))
done
if [ -n "$xy" ]; then
    set -- $xy
    a shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
    t=""; i=0
    while [ -z "$t" ] && [ $i -lt 40 ]; do sleep 3; t=$(dump | grep -oE 'Self-test: [0-9]+ passed, [0-9]+ failed' | head -1); i=$((i + 1)); done
    echo "self-test: ${t:-no result in 120 s}"
    dump | tr '>' '\n' | grep -oE 'text="[^"]*"' | sed 's/&#10;/\n/g' > "$out"
    grep -E 'FAIL' "$out" | head -5
else echo "self-test: no Self-test button found"; fi
a shell rm -f /sdcard/vault-ui.xml
a shell am force-stop org.jste.vault
case "$front" in */*) a shell am start -n "$front" > /dev/null 2>&1 ;; esac
case "$awake" in *Dozing*|*Asleep*) a shell input keyevent KEYCODE_SLEEP ;; esac
echo "front restored: $front"
