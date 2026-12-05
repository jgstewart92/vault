#!/bin/sh
# Argon2id against the reference argon2 tool at 1 MiB and at the vault's own 256 MiB.
set -eu
cd "$(dirname "$0")/.."
for m in 10 18; do
    ours=$(./build/argon_print "correct horse" saltsaltsalt $m 3 4)
    ref=$(printf %s "correct horse" | argon2 saltsaltsalt -id -t 3 -m $m -p 4 -l 32 -r)
    [ "$ours" = "$ref" ] || { echo "argon2 FAIL m=2^$m: $ours vs $ref"; exit 1; }
done
echo "argon2 PASS the reference tool agrees at 1 MiB and 256 MiB"
