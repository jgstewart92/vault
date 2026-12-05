#!/bin/sh
# One sha256 over every file of a tree (names and bytes), build/, .git/ and firefox/signed/ left out (Mozilla's signed
# file comes after make check; release/sign.sh checks it against the sources itself), and release-key/public.txt (the
# post-quantum checksum key's public half is added to it at the signing sitting, by release-key/make-pq-key.sh;
# release/sign.sh checks every key in it against the key folder before it signs, and verifies the release against it
# after). make check writes it, over the tree as release/srctree.sh makes it, to build/check-passed when every check
# passed; release/sign.sh builds only a tree that gives the same.  treesum.sh DIR
set -eu
cd "$1"
/usr/bin/find . \( -path ./build -o -path ./.git -o -path ./firefox/signed -o -path ./release-key/public.txt \) -prune -o -type f ! -name .lock -print0 |
    LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
