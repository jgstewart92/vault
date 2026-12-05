# Sourced by the Android checks: drive a device's screen through adb and the view hierarchy (FLAG_SECURE blanks
# screenshots of the vault, not its accessibility tree). A = the adb command for the device.
dump() { $A shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; $A shell cat /sdcard/ui.xml | tr '>' '\n'; }
texts() { dump | grep -o 'text="[^"]*"' | sed 's/^text="//; s/"$//' | grep -v '^$'; }
bounds_of() { dump | grep -F -- "$1" | head -1 | grep -o 'bounds="[^"]*"' | grep -o '[0-9][0-9]*' | tr '\n' ' '; }
settle() { $A shell sleep 0.4; }
tap_at() { $A shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 )); settle; }
tap() {   # the first node whose text is exactly $1
    what=$1
    set -- $(bounds_of "text=\"$what\"")
    [ $# -eq 4 ] || { echo "ui: nothing reads \"$what\"" >&2; return 1; }
    tap_at "$@"
}
tap_hint() {   # an empty field, by the hint it shows (never the label beside it)
    hint=$1
    set -- $(dump | grep 'class="android.widget.EditText"' | grep -F -e "hint=\"$hint\"" -e "text=\"$hint\"" | head -1 \
        | grep -o 'bounds="[^"]*"' | grep -o '[0-9][0-9]*' | tr '\n' ' ')
    [ $# -eq 4 ] || { echo "ui: no field \"$hint\"" >&2; return 1; }
    tap_at "$@"
}
put() {   # typed into the focused field (spaces and shell characters escaped for input text)
    $A shell input text "$(printf '%s' "$1" | sed -e 's/ /%s/g' -e 's/[]&|;<>()$`\\"'"'"'*?#~![]/\\&/g')"
    settle
}
see() { texts | grep -qF -- "$1"; }
wait_see() {   # up to $2 looks (half a second apart, timed on the device) for text $1
    n=${2:-20}
    while [ "$n" -gt 0 ]; do see "$1" && return 0; $A shell sleep 0.5; n=$((n - 1)); done
    echo "ui: never saw \"$1\"" >&2
    return 1
}
scroll_down() { $A shell input swipe 240 400 240 80 500; $A shell sleep 0.8; }
