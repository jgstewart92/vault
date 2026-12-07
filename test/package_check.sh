#!/bin/sh
# Package check: what an attacker reads in the packages people install, checked on the built files, not the sources.
# package_check.sh APK VAULT VAULT_GUI FOXDIR (FOXDIR: the extension's files, e.g. the .xpi unpacked). Each rule fails
# naming what it found. Needs ANDROID_HOME (aapt2, dexdump of build-tools 37.0.0), readelf, jq.
set -eu
[ $# = 4 ] || { echo "usage: package_check.sh APK VAULT VAULT_GUI FOXDIR" >&2; exit 2; }
apk=$1 cli=$2 gui=$3 fox=$4
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
. "$root/tools/env.sh"
tools="${ANDROID_HOME:?set ANDROID_HOME}/build-tools/37.0.0"
bad=0 n=0
fail() { echo "package FAIL: $*"; bad=1; }
ok() { n=$((n + 1)); }
work=$(mktemp -d "${TMPDIR:-/tmp}/package_check.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

# The Android manifest as the phone reads it
"$tools/aapt2" dump xmltree --file AndroidManifest.xml "$apk" > "$work/manifest" || fail "aapt2 cannot read $apk"
attr() { grep -E ":$1\(0x[0-9a-f]+\)=" "$work/manifest" | sed -E 's/.*\)=//; s/ \(Raw.*//' | head -1; }
[ "$(attr allowBackup)" = "false" ] && ok || fail "allowBackup is not false"
for a in debuggable testOnly usesCleartextTraffic allowTaskReparenting; do
    grep -qE ":$a\(0x[0-9a-f]+\)=true" "$work/manifest" && fail "$a=true in the manifest" || ok
done
perms=$(grep -A1 'E: uses-permission' "$work/manifest" | sed -nE 's/.*:name\(0x[0-9a-f]+\)="([^"]*)".*/\1/p' | sort | tr '\n' ' ')
[ "$perms" = "android.permission.USE_BIOMETRIC " ] && ok || fail "permissions: $perms"
# Exported components: only the launcher screen and the autofill service behind the system's permission.
# Every activity has taskAffinity "" (no other app's task can take it in: StrandHogg 1 on Android 10 and older).
awk '
/ E: / { if (kind != "") out(); kind = ""; if ($2 ~ /^(activity|activity-alias|service|receiver|provider)$/) { kind = $2; name = ""; xp = ""; perm = ""; aff = "unset" } ; next }
kind != "" && /:name\(0x01010003\)=/ { s = $0; sub(/.*\)="/, "", s); sub(/".*/, "", s); name = s }
kind != "" && /:exported\(0x01010010\)=/ { xp = ($0 ~ /=true/) ? "true" : "false" }
kind != "" && /:permission\(0x01010006\)=/ { s = $0; sub(/.*\)="/, "", s); sub(/".*/, "", s); perm = s }
kind != "" && /:taskAffinity\(0x01010012\)=/ { s = $0; sub(/.*\)=/, "", s); sub(/ \(Raw.*/, "", s); aff = s }
function out() {
    if (kind == "activity" && aff != "\"\"") print "package FAIL: activity " name " has no taskAffinity \"\" (is " aff ")"
    if (xp != "true") return
    if (kind == "activity" && name == ".VaultActivity") return
    if (kind == "service" && name == ".FillService" && perm == "android.permission.BIND_AUTOFILL_SERVICE") return
    print "package FAIL: exported " kind " " name (perm != "" ? " (permission " perm ")" : " (no permission)")
}
END { if (kind != "") out() }' "$work/manifest" > "$work/components"
[ -s "$work/components" ] && { cat "$work/components"; bad=1; } || ok
# Data extraction (Android 12 and up): allowBackup=false leaves device-to-device transfer on with some makers, so the
# vault's files are excluded from it and from cloud backup by name.
if grep -qE ':dataExtractionRules\(0x[0-9a-f]+\)=' "$work/manifest"; then
    ok
    found=0
    for x in $(unzip -Z1 "$apk" 'res/xml/*' 2>/dev/null); do
        "$tools/aapt2" dump xmltree --file "$x" "$apk" > "$work/rules" 2>/dev/null || continue
        grep -q 'E: data-extraction-rules' "$work/rules" || continue
        found=1
        for part in cloud-backup device-transfer; do
            awk -v part="$part" '
            / E: / { inpart = ($2 == part) ? 1 : (($2 == "cloud-backup" || $2 == "device-transfer") ? 0 : inpart); ex = ($2 == "exclude"); d = ""; next }
            inpart && ex && /domain=/ { d = $0; sub(/.*domain="/, "", d); sub(/".*/, "", d) }
            inpart && ex && d == "file" && /path="\."/ { hit = 1 }
            END { exit hit ? 0 : 1 }' "$work/rules" && ok || fail "data extraction rules: $part does not exclude the files folder (domain file, path .)"
        done
    done
    [ $found = 1 ] || fail "dataExtractionRules names no data-extraction-rules file in res/xml"
else
    fail "no dataExtractionRules: device-to-device transfer copies passwords.vault and its wait count off the phone"
fi

# The code: no logging, no code loaded at run time, no reflection, no shell, no network, no JavaScript bridge
unzip -q -o "$apk" 'classes*.dex' 'lib/*' -d "$work/apk"
for d in "$work"/apk/classes*.dex; do "$tools/dexdump" -d "$d"; done > "$work/dex" 2>/dev/null
for api in 'Landroid/util/Log;' 'Ldalvik/system/[A-Za-z]*ClassLoader;' 'Ljava/lang/reflect/' 'Ljava/lang/Class;\.forName' \
           'Ljava/lang/Runtime;\.exec' 'Ljava/lang/ProcessBuilder;' 'Ljava/net/' 'Ljavax/net/' 'Landroid/net/http' \
           'addJavascriptInterface' 'setAllowFileAccess' 'setAllowUniversalAccessFromFileURLs' 'Ljava/lang/Throwable;\.printStackTrace' \
           'Ljava/lang/System;->out|Ljava/lang/System;\.out' 'MODE_WORLD_'; do
    grep -qE "$api" "$work/dex" && fail "classes.dex uses $api" || ok
done

# Native code and the desktop programs: position independent, read-only after start (all of the GOT), no executable
# stack, the stack protector in, no text relocations
elf() {   # FILE: the ELF rules
    f=$1
    readelf -hW "$f" | grep -q 'Type:.*DYN' && ok || fail "$f is not position independent"
    relro=$(readelf -lW "$f" | awk '$1 == "GNU_RELRO" { printf "%d %d\n", strtonum($3), strtonum($6) }')
    [ -n "$relro" ] && ok || fail "$f has no GNU_RELRO"
    readelf -lW "$f" | awk '$1 == "GNU_STACK"' | grep -q 'RWE' && fail "$f has an executable stack" || ok
    readelf -dW "$f" | grep -qE 'FLAGS_1.*NOW|BIND_NOW' && ok || fail "$f is not bound at start (no -z now): part of its GOT stays writable"
    readelf -dW "$f" | grep -q TEXTREL && fail "$f has text relocations" || ok
    readelf -sW "$f" | grep -q ' __stack_chk_fail' && ok || fail "$f has no stack protector"
    set -- $relro
    end=$(( ($1 + $2) / 4096 * 4096 ))
    readelf -SW "$f" | sed 's/\[ */[/' | awk -v end="$end" -v f="$f" '
        $2 == ".got" || $2 == ".got.plt" { a = strtonum("0x" $4); s = strtonum("0x" $6); if (s > 0 && a + s > end) print "package FAIL: " f " " $2 " is outside RELRO (writable after start)" }' > "$work/got"
    [ -s "$work/got" ] && { cat "$work/got"; bad=1; } || ok
}
for so in "$work"/apk/lib/*/*.so; do elf "$so"; done
elf "$cli"
elf "$gui"

# The extension: no page or other extension can reach it, no remote code, no code made from strings in its own pages
m="$fox/manifest.json"
[ "$(jq -r '.web_accessible_resources // "none"' "$m")" = none ] && ok || fail "web_accessible_resources in the extension's manifest"
[ "$(jq -r '.externally_connectable // "none"' "$m")" = none ] && ok || fail "externally_connectable in the extension's manifest"
[ "$(jq '[.content_scripts[]? | select(.all_frames == true or .match_about_blank == true or .match_origin_as_fallback == true)] | length' "$m")" = 0 ] &&
    ok || fail "a content script runs in frames"
[ "$(jq -r .content_security_policy "$m")" = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'self'; connect-src 'self';" ] &&
    ok || fail "the extension's content security policy changed: $(jq -r .content_security_policy "$m")"
[ "$(jq -c '.permissions | sort' "$m")" = '["<all_urls>","clipboardRead","clipboardWrite","nativeMessaging","storage"]' ] &&
    ok || fail "the extension's permissions changed: $(jq -c .permissions "$m")"
for p in 'onMessageExternal' 'onConnectExternal' '[^.a-zA-Z_]eval\(' 'new Function' '\.innerHTML' '\.outerHTML' 'insertAdjacentHTML' \
         'document\.write' 'importScripts' 'https?://' 'javascript:'; do
    grep -nE "$p" "$fox"/*.js "$fox"/*.html > "$work/js" 2>/dev/null && { fail "the extension's code has $p: $(head -1 "$work/js")"; } || ok
done

[ $bad = 0 ] || exit 1
echo "package PASS $n rules on $(basename "$apk"), $(basename "$cli"), $(basename "$gui") and the extension in $(basename "$fox")"
