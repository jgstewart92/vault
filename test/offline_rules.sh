#!/bin/sh
# vault never goes online: no app asks for the network and no code of ours reaches for it. Each rule fails naming what
# changed. offline_rules.sh [ROOT [EXTRA_CFLAGS]]: ROOT is the tree (a copy for the negative controls); EXTRA_CFLAGS
# lets gui.c compile (SDL, the view shell).
set -eu
root=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)}
extra=${2:-}
cd "$root"
bad=0
fail() { echo "offline FAIL: $*"; bad=1; }

# Android: the one permission is the fingerprint's
perms=$(grep -o '<uses-permission[^>]*android:name="[^"]*"' android/AndroidManifest.xml | sed 's/.*android:name="//; s/"$//' | sort | tr '\n' ' ')
[ "$perms" = "android.permission.USE_BIOMETRIC " ] || fail "the Android app asks for: $perms"
if grep -rn -E 'java\.net\.|javax\.net\.|HttpURLConnection|android\.net\.(Uri\.Builder|ConnectivityManager)|Socket\(' android/src; then
    fail "Android code reaches for the network"
fi

# iOS has no switch that takes the network from an app: no entitlement may name it and no code may use it
if grep -rn -E 'network|NSURLSession|NSURLConnection|NSStream|CFStream|CFSocket|nw_connection|SCNetworkReachability|URLRequest' \
        ios/App ios/Shared ios/AutoFill; then
    fail "the iPhone app reaches for the network"
fi

# Firefox: the permissions it has, a policy that lets its pages connect only to the extension itself, and no request
# in its code but the one for its own core.wasm
want='<all_urls> clipboardRead clipboardWrite nativeMessaging storage '   # no tabs or activeTab: <all_urls> covers what they gave
have=$(jq -r '.permissions[]' firefox/manifest.json | LC_ALL=C sort | tr '\n' ' ')
[ "$have" = "$want" ] || fail "the extension's permissions are: $have"
jq -r '.content_security_policy' firefox/manifest.json | grep -q "connect-src 'self'" || fail "the extension's pages may connect elsewhere"
if grep -n -E 'XMLHttpRequest|WebSocket|sendBeacon|EventSource|RTCPeerConnection|importScripts|navigator\.connection' firefox/*.js; then
    fail "the extension's code reaches for the network"
fi
if grep -n 'fetch(' firefox/*.js | grep -v 'fetch(browser\.runtime\.getURL("core\.wasm"))'; then
    fail "the extension fetches something other than its core"
fi

# C: no object of the core or the programs calls a network function
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for f in vault json tools crypto crypto_pq session nfc selftest cli; do
    cc -std=c23 -D_GNU_SOURCE -I. --embed-dir=. -c "$f.c" -o "$tmp/$f.o" || fail "$f.c does not compile here"
done
# the entry points for Android (JNI) and WebAssembly (WASI) need their own toolchains: read for the same calls
if grep -nwE 'socket|connect|getaddrinfo|gethostbyname|sendto|recvfrom' android/bridge.c wasm.c; then
    fail "the Android or WebAssembly entry points call the network"
fi
if [ -n "$extra" ]; then
    # shellcheck disable=SC2086
    cc -std=c23 -D_GNU_SOURCE -I. $extra -c gui.c -o "$tmp/gui.o" || fail "gui.c does not compile here"
fi
calls=$(nm -u "$tmp"/*.o 2>/dev/null | grep -woE 'socket|socketpair|connect|bind|listen|accept4?|getaddrinfo|gethostbyname|getnameinfo|sendto|sendmsg|recvfrom|recvmsg|curl_[a-z_]+|SDL_Net[A-Za-z]*' | sort -u | tr '\n' ' ')
[ -z "$calls" ] || fail "C code calls: $calls"

[ $bad = 0 ] && echo "offline PASS no network permission, policy or call in the Android, iPhone, Firefox or C code"
exit $bad
