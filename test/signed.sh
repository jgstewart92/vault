#!/bin/sh
# The Mozilla-signed extension against its sources: the same files, each with the same bytes (manifest.json as the same
# JSON: Mozilla re-indents it), nothing else but the signature in META-INF. signed.sh SIGNED_XPI SOURCE_FOLDER
set -eu
xpi=$1 src=$2
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
bsdtar -xf "$xpi" -C "$tmp"
bad=0
for f in $(cd "$tmp" && /usr/bin/find . -type f ! -path './META-INF/*' | sed 's|^\./||' | sort); do
    [ -f "$src/$f" ] || { echo "signed: $f is not among the sources"; bad=1; continue; }
done
for f in manifest.json $(cd "$src" && ls *.js *.html *.css *.svg *.wasm); do
    [ -f "$tmp/$f" ] || { echo "signed: $f is missing from the signed file"; bad=1; continue; }
    if [ "$f" = manifest.json ]; then
        [ "$(jq -S . "$tmp/$f")" = "$(jq -S . "$src/$f")" ] || { echo "signed: manifest.json differs"; bad=1; }
    else
        cmp -s "$tmp/$f" "$src/$f" || { echo "signed: $f differs: raise the version in manifest.json and have Mozilla sign it"; bad=1; }
    fi
done
[ $bad = 0 ] && echo "signed PASS $(basename "$xpi") holds the sources as they are"
exit $bad
