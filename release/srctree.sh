#!/bin/sh
# srctree.sh DEST: makes DEST (a new folder) the tree as it is published and as a release is built: every file but the
# build outputs, the Mozilla-signed packages (firefox/signed/), the working notes (NOTES.md, SPEC.md), this computer's
# local.mk, the GPL-3.0 Bitwarden fixtures, backups and locks; and the other projects' files the build takes, under
# peers/ (the C flags, the window's view, the palette) from where the Makefile finds them (C23_MK, CTG, UI,
# PALETTE_JSON), unless the tree has its own peers/.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
dst=$1
[ ! -e "$dst" ] || { echo "srctree: $dst exists" >&2; exit 1; }
mkdir -p "$dst"
cd "$root"
/usr/bin/find . \( -path ./build -o -path ./.git -o -path ./.github -o -path ./firefox/signed -o -name archive \) -prune -o \
    -type f -print | sed 's|^\./||' |
    grep -v -x -E 'NOTES\.md|SPEC\.md|local\.mk|\.lock|.*\.orig|.*\.bak.*|.*~|.*\.rej|test/bitwarden/bitwarden-password-protected\.json|ios/UITests/files/bitwarden-protected\.json' |
    LC_ALL=C sort | tar -cf - -T - | tar -C "$dst" -xf -
if [ ! -d peers ]; then
    . "$root/tools/env.sh"
    for v in C23_MK CTG UI PALETTE_JSON; do
        eval "[ -n \"\${$v:-}\" ]" || { echo "srctree: $v is not set (local.mk, or the environment)" >&2; exit 1; }
    done
    p=$dst/peers
    mkdir -p "$p/ctg/test" "$p/ui"
    cp -p "$C23_MK" "$p/c23.mk"
    cp -p "$CTG/view.c" "$CTG/view.h" "$CTG/launchwindow.h" "$p/ctg/"
    cp -p "$CTG/test/palette_check.c" "$p/ctg/test/"
    cp -p "$UI/esc2.h" "$UI/palette.h" "$UI/launchscreen.h" "$p/ui/"
    cp -p "$PALETTE_JSON" "$p/palette.json"
fi
