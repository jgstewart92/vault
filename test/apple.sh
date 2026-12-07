#!/bin/sh
# The C core's Apple branches compiled on Linux: __APPLE__ defined, Linux's libc standing in for Apple's (arc4random_buf
# is in glibc), F_FULLFSYNC's value and a one-line <mach-o/dyld.h> stub given. Catches what would otherwise first show
# on a Mac: a typo, a missing declaration, a type mismatch. It does not prove Apple's own headers agree.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$root/build/apple.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/mach-o"
printf '#include <stdint.h>\nint _NSGetExecutablePath(char *buf, uint32_t *bufsize);\n' > "$work/mach-o/dyld.h"
for c23 in -std=c23 -std=c2x; do
    for f in vault.c crypto.c crypto_pq.c session.c json.c tools.c nfc.c selftest.c cli.c; do
        cc $c23 -D_GNU_SOURCE -D__APPLE__ -DF_FULLFSYNC=51 -Wall -Wextra -Werror -Wno-unused-macros -I"$work" -I"$root" -fsyntax-only "$root/$f"
    done
done
echo "apple PASS the core's Apple branches compile (c23 and c2x)"
