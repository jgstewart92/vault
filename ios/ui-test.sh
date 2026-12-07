#!/bin/sh
# Apple's UI tests for the iPhone app (ios/UITests): an Xcode project generated from ios/project.yml by XcodeGen
# (ios/Vault.xcodeproj, its paths relative to ios/), built and run by xcodebuild on an erased iPhone simulator, with
# ios/UITests/web served on localhost:8765 for the AutoFill test and ios/UITests/files put in Files' On My iPhone for
# the Files test. Afterwards the copy and the export the Files test saved there are checked, the app is removed, and
# test5BringIn runs alone on a fresh install. Each screenshot and element list the tests keep lands in OUT/shots under
# the test's name for it.
# Usage: ios/ui-test.sh [OUT] (default build/ui). Needs a Mac with Xcode, XcodeGen (brew install xcodegen) and jq.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$root/build/ui"}
rm -rf "$out"
mkdir -p "$out/shots"
out=$(cd "$out" && pwd)

udid=$(xcrun simctl list devices available | grep -m1 -E '^ +iPhone' | grep -o -E '[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}')
[ -n "$udid" ] || { echo "no iPhone simulator available"; exit 1; }
xcrun simctl list devices available | grep "$udid"
xcrun simctl shutdown "$udid" 2>/dev/null || true
xcrun simctl erase "$udid"
xcrun simctl bootstatus "$udid" -b > /dev/null

# Files' On My iPhone is a folder of the Files app's group container, made when Files first runs
xcrun simctl launch "$udid" com.apple.DocumentsApp > /dev/null 2>&1 || true
sleep 5
xcrun simctl terminate "$udid" com.apple.DocumentsApp > /dev/null 2>&1 || true
storage=$(xcrun simctl get_app_container "$udid" com.apple.DocumentsApp groups 2>/dev/null | awk '/FileProvider.LocalStorage/ {print $NF}')
files="$storage/File Provider Storage"
if [ -n "$storage" ] && mkdir -p "$files" && cp "$root/ios/UITests/files/"* "$files/"; then
    echo "On My iPhone: $(ls "$files" | tr '\n' ' ')"
else
    echo "On My iPhone not found; Files' group containers:"
    xcrun simctl get_app_container "$udid" com.apple.DocumentsApp groups || true
fi

python3 -m http.server 8765 --bind 127.0.0.1 --directory "$root/ios/UITests/web" > "$out/web.log" 2>&1 &
web=$!
trap 'kill "$web" 2>/dev/null || true' EXIT

xcodegen generate --spec "$root/ios/project.yml" --quiet
# the GPL-3.0 fixture left out of the published tree: xcodebuild hands TEST_RUNNER_ variables to the tests without the prefix
[ -f "$root/ios/UITests/files/bitwarden-protected.json" ] || export TEST_RUNNER_VAULT_SKIP_PROTECTED=1
status=0
last=VaultUITests/VaultUITests/test5BringIn
xcodebuild test -project "$root/ios/Vault.xcodeproj" -scheme Vault -destination "platform=iOS Simulator,id=$udid" \
    -derivedDataPath "$out/derived" -resultBundlePath "$out/ui.xcresult" -parallel-testing-enabled NO -skip-testing:"$last" \
    CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO > "$out/xcodebuild.log" 2>&1 || status=$?
grep -E "^Test Case .*(passed|failed)|error: |\*\* (TEST|BUILD)" "$out/xcodebuild.log" || true

# what test4Files saved in On My iPhone: a copy of the vault file and a plain export holding every item
echo "On My iPhone after the tests: $(ls "$files" 2>/dev/null | tr '\n' ' ')"
if case "$(head -c 7 "$files/passwords.vault" 2>/dev/null)" in vaultv1|vaultv2|vaultv4) true;; *) false;; esac &&
   items=$(jq '.items | length' "$files/vault-export.json" 2>/dev/null) && [ "${items:-0}" -gt 0 ]; then
    echo "files PASS passwords.vault is a vault file; vault-export.json holds $items items"
else
    echo "files FAIL no vault file copy or no export in On My iPhone"
    status=1
fi

xcrun simctl uninstall "$udid" org.jste.vault || true
xcodebuild test-without-building -project "$root/ios/Vault.xcodeproj" -scheme Vault -destination "platform=iOS Simulator,id=$udid" \
    -derivedDataPath "$out/derived" -resultBundlePath "$out/ui2.xcresult" -only-testing:"$last" \
    CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO > "$out/xcodebuild2.log" 2>&1 || status=$?
grep -E "^Test Case .*(passed|failed)|error: |\*\* (TEST|BUILD)" "$out/xcodebuild2.log" || true

for result in ui ui2; do
    if [ -d "$out/$result.xcresult" ] &&
       xcrun xcresulttool export attachments --path "$out/$result.xcresult" --output-path "$out/attachments-$result" > "$out/export-$result.log" 2>&1; then
        jq -r '.[].attachments[] | [.exportedFileName, .suggestedHumanReadableName] | @tsv' "$out/attachments-$result/manifest.json" |
        while IFS="$(printf '\t')" read -r file name; do cp "$out/attachments-$result/$file" "$out/shots/$name"; done
    else
        echo "no attachments exported from $result: $(tail -2 "$out/export-$result.log" 2>/dev/null)"
    fi
done
echo "$(ls "$out/shots" | wc -l | tr -d ' ') screenshots and element lists in $out/shots"
exit $status
