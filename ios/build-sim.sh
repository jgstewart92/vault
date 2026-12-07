#!/bin/sh
# Vault for the iOS Simulator with Xcode's command-line tools and no project file: the C core and the Objective-C
# compiled, the app and its AutoFill extension linked and bundled, the entitlements embedded as the simulator reads
# them, both signed to run locally (no developer account). Then, on an available iPhone simulator: the core's tests run
# inside it, and the app is installed, launched and photographed after a few seconds. Every source is compiled before
# a failure stops the script, so one run lists every compile error.
# Usage: ios/build-sim.sh [OUT] (default build/sim). Needs a Mac with Xcode.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$root/build/sim"}
sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
target="$(uname -m)-apple-ios16.0-simulator"
cc="xcrun --sdk iphonesimulator clang -target $target -isysroot $sdk"
core="-std=c2x -D_DARWIN_C_SOURCE -g -O1 -ffp-contract=off -Wall -Wextra -Werror -ferror-limit=0 -I$root"
objc="-fobjc-arc -g -O1 -Wall -Wextra -Wno-unused-parameter -ferror-limit=0 -I$root -I$root/ios/Shared -I$root/ios/App -I$root/ios/AutoFill"
frameworks="-framework Foundation -framework UIKit -framework AuthenticationServices -framework LocalAuthentication -framework Security -framework UniformTypeIdentifiers -framework CoreGraphics -framework QuartzCore"
rm -rf "$out"
mkdir -p "$out/core" "$out/app" "$out/ext"
out=$(cd "$out" && pwd)
bad=

echo "== the C core"
for f in vault json tools crypto crypto_pq session nfc selftest; do
    $cc $core -c "$root/$f.c" -o "$out/core/$f.o" || bad="$bad $f.c"
done
echo "== the core's tests, built for the simulator"
$cc $core "$root/test/crypto_test.c" "$root/crypto.c" "$root/crypto_pq.c" -o "$out/crypto_test" || bad="$bad test/crypto_test.c"
$cc $core "$root/test/vault_test.c" "$root/vault.c" "$root/json.c" "$root/tools.c" "$root/crypto.c" "$root/crypto_pq.c" "$root/session.c" \
    "$root/nfc.c" "$root/selftest.c" -lm \
    -o "$out/vault_test" || bad="$bad test/vault_test.c"
echo "== the app's Objective-C"
for f in "$root"/ios/App/*.m "$root"/ios/Shared/*.m; do
    $cc $objc -c "$f" -o "$out/app/$(basename "$f" .m).o" || bad="$bad ${f#"$root"/}"
done
echo "== the extension's Objective-C"
for f in "$root"/ios/AutoFill/*.m "$root"/ios/Shared/*.m; do
    $cc $objc -fapplication-extension -c "$f" -o "$out/ext/$(basename "$f" .m).o" || bad="$bad ${f#"$root"/}(extension)"
done
[ -z "$bad" ] || { echo "did not compile:$bad"; exit 1; }

# Entitlements as the simulator reads them: in a __TEXT,__entitlements section of the executable. No team, so the
# Keychain group is named without a team prefix.
entitlements() {   # SOURCE OUT
    sed 's/\$(AppIdentifierPrefix)//' "$1" > "$2"
}
app="$out/Vault.app"
ext="$app/PlugIns/AutoFill.appex"
mkdir -p "$ext"
entitlements "$root/ios/App/Vault.entitlements" "$out/app.entitlements"
entitlements "$root/ios/AutoFill/AutoFill.entitlements" "$out/ext.entitlements"

echo "== linking"
$cc -fobjc-arc -fobjc-link-runtime "$out"/app/*.o "$out"/core/*.o $frameworks \
    -Wl,-sectcreate,__TEXT,__entitlements,"$out/app.entitlements" -o "$app/Vault"
$cc -fobjc-arc -fobjc-link-runtime -fapplication-extension -e _NSExtensionMain "$out"/ext/*.o "$out"/core/*.o $frameworks \
    -Wl,-sectcreate,__TEXT,__entitlements,"$out/ext.entitlements" -o "$ext/AutoFill"

echo "== bundles"
plist() {   # SOURCE OUT EXECUTABLE IDENTIFIER
    sed -e "s/\$(EXECUTABLE_NAME)/$3/" -e "s/\$(PRODUCT_BUNDLE_IDENTIFIER)/$4/" "$1" > "$2"
    plutil -replace MinimumOSVersion -string 16.0 "$2"
    plutil -replace CFBundleSupportedPlatforms -json '["iPhoneSimulator"]' "$2"
    plutil -replace UIDeviceFamily -json '[1,2]' "$2"
    plutil -replace DTPlatformName -string iphonesimulator "$2"
    plutil -lint "$2"
}
plist "$root/ios/App/Info.plist" "$app/Info.plist" Vault org.jste.vault
plist "$root/ios/AutoFill/Info.plist" "$ext/Info.plist" AutoFill org.jste.vault.autofill
cp "$root/ios/PrivacyInfo.xcprivacy" "$app/"
cp "$root/ios/PrivacyInfo.xcprivacy" "$ext/"
if xcrun actool "$root/ios/Assets.xcassets" --compile "$app" --platform iphonesimulator --minimum-deployment-target 16.0 \
       --target-device iphone --target-device ipad --app-icon AppIcon --output-partial-info-plist "$out/assets.plist" \
       > "$out/actool.log" 2>&1; then
    /usr/libexec/PlistBuddy -c "Merge $out/assets.plist" "$app/Info.plist"
else
    echo "the icon was left out: $(tail -3 "$out/actool.log")"
fi

echo "== signing to run locally"
codesign --force --sign - --timestamp=none "$ext"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --deep --verbose=1 "$app"

echo "== a simulator"
udid=$(xcrun simctl list devices available | grep -m1 -E '^ +iPhone' | grep -o -E '[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}')
[ -n "$udid" ] || { echo "no iPhone simulator available"; exit 1; }
xcrun simctl list devices available | grep "$udid"
xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" -b
result=0

echo "== the core's tests inside the simulator"
for t in crypto_test vault_test; do
    if SIMCTL_CHILD_VAULT_TEST_ROOT="$root" xcrun simctl spawn "$udid" "$out/$t"; then echo "$t: passed in the simulator"
    else echo "$t: FAILED in the simulator"; result=1; fi
done

echo "== the app"
xcrun simctl install "$udid" "$app"
if launched=$(xcrun simctl launch "$udid" org.jste.vault); then echo "$launched"; else echo "the app did not launch"; result=1; fi
sleep 8
pid=$(echo "${launched:-}" | grep -o -E '[0-9]+$' || true)
xcrun simctl io "$udid" screenshot "$out/launch.png"
echo "screenshot: $out/launch.png"
xcrun simctl spawn "$udid" log show --style compact --last 3m --predicate 'process == "Vault" OR process == "AutoFill"' \
    > "$out/app-log.txt" 2>&1 || true
xcrun simctl spawn "$udid" pluginkit -m -v -p com.apple.authentication-services-credential-provider-ui \
    > "$out/pluginkit.txt" 2>&1 || true
if [ -n "$pid" ] && ps -p "$pid" > /dev/null; then echo "the app is running after 8 s: pid $pid"
else echo "the app is NOT RUNNING after 8 s"; result=1; fi
grep -q 'org.jste.vault.autofill' "$out/pluginkit.txt" && echo "the AutoFill extension is registered" \
    || echo "the AutoFill extension is not listed by pluginkit (see pluginkit.txt)"
exit $result
