#!/bin/bash
# Negative control: the CLI and window re-prompt gates removed, their tests must fail.
cd "$(dirname "$0")/.." || exit 2
d=build/gatectl; rm -rf "$d"; mkdir -p "$d/test" "$d/build"
cp test/cli.sh "$d/test/"; cp build/ptyrun "$d/build/"
sed 's/    if (!item_reprompt(it)) return true;/    return true;/' cli.c > "$d/cli.c"
cmp -s cli.c "$d/cli.c" && { echo "cli mutant changed nothing"; exit 1; }
cc -std=c23 -O2 -D_GNU_SOURCE -pthread -I. "$d/cli.c" vault.c json.c tools.c crypto.c crypto_pq.c session.c nfc.c selftest.c -lm -static-pie -o "$d/build/vault" || exit 1
if sh "$d/test/cli.sh" > "$d/cli.log" 2>&1; then echo "MISSED cli gate"; else echo "caught cli gate: $(grep -m1 'cli FAIL' "$d/cli.log")"; fi
sed 's/    if (!item_reprompt(it) || it == verified) { perform(action, arg); return; }/    { perform(action, arg); return; }/' gui.c > "$d/gui.c"
cmp -s gui.c "$d/gui.c" && { echo "gui mutant changed nothing"; exit 1; }
mkdir -p "$d/sub"; cp test/gui_test.c "$d/sub/gui_test.c"
root=$(pwd); . tools/env.sh   # CTG and UI, as the Makefile finds them
cc -std=c23 -D_GNU_SOURCE -ffp-contract=off -O1 -pthread -I"$d" -I. -I"$CTG" -I"$UI" $(pkg-config --cflags sdl3 freetype2 fontconfig 2>/dev/null) \
   "$d/sub/gui_test.c" vault.c json.c tools.c crypto.c crypto_pq.c session.c nfc.c selftest.c "$CTG/view.c" $(pkg-config --libs sdl3 freetype2 fontconfig 2>/dev/null) -lm -o "$d/gui_test" || exit 1
if "$d/gui_test" > "$d/gui.log" 2>&1; then echo "MISSED gui gate"; else echo "caught gui gate: $(grep -m1 FAIL "$d/gui.log" | cut -c1-120)"; fi
