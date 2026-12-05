#!/bin/sh
# make-pq-key.sh (make pq-key): makes vault's post-quantum checksum key, once, at the signing sitting. Run it and type a
# new passphrase twice; nothing here stores the passphrase. The key stays in DIR (default .local/share/vault/release in
# the home directory, where release-key/make-keys.sh made the other two), never on a server.
#   vault-sums-pq   signs SHA256SUMS beside vault-sums (ssh-mldsa44-ed25519: ML-DSA-44 and Ed25519 together, OpenSSH 10.6
#                   or later; check with ssh-keygen -Y verify)
# It refuses if the key exists or a post-quantum line is already in DIR/public.txt or release-key/public.txt (a second
# key would split the check path), and removes the key again if it was given no passphrase. Its public half is appended
# to both public.txt files; release-key/public.txt is not part of what make check sums (release/treesum.sh), so make sign
# may follow without another make check. Then: protect snapshot (a local backup command), by hand.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DIR=${1:-${XDG_DATA_HOME:-$HOME/.local/share}/vault/release}
key=$DIR/vault-sums-pq
stop() { echo "make-pq-key: $*: nothing done" >&2; exit 1; }
command -v ssh-keygen >/dev/null || stop "no ssh-keygen: install OpenSSH 10.6 or later"
ssh -Q key | grep -qx ssh-mldsa44-ed25519 || stop "this OpenSSH ($(ssh -V 2>&1)) has no ssh-mldsa44-ed25519 key type"
[ -f "$DIR/vault-sums" ] && [ -f "$DIR/public.txt" ] || stop "no $DIR/vault-sums or $DIR/public.txt: run release-key/make-keys.sh first"
for f in "$key" "$key.pub"; do [ ! -e "$f" ] || stop "$f exists already"; done
for f in "$DIR/public.txt" "$root/release-key/public.txt"; do
    ! grep -q '^ssh-mldsa44-ed25519 ' "$f" || stop "$f has a post-quantum key line already"
done
echo "The post-quantum checksum key. ssh-keygen asks \"Enter passphrase\" and \"Enter same passphrase again\": type a NEW passphrase (not empty) both times; keep it in your own password store, it is not saved."
ssh-keygen -q -t ssh-mldsa44-ed25519 -a 100 -C "vault release checksums (post-quantum)" -f "$key"
if ssh-keygen -y -P '' -f "$key" >/dev/null 2>&1; then
    rm -f -- "$key" "$key.pub"; stop "the key had no passphrase, so it was removed again: run make pq-key again and type one"
fi
chmod 600 "$key" "$key.pub"
for f in "$DIR/public.txt" "$root/release-key/public.txt"; do
    { echo "Post-quantum checksum key (OpenSSH 10.6 or later, for ssh-keygen -Y verify -n file), made $(date '+%F %H:%M %Z'):"
      cat "$key.pub"; } >> "$f"
done
ssh-keygen -lf "$key.pub"
echo "make-pq-key: done. Its public half is now in $DIR/public.txt and release-key/public.txt."
echo "Next: protect snapshot   (the backup of the key folder, as after the first keys), then the Mozilla upload."
