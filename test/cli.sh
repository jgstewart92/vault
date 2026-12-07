#!/bin/sh
# The vault command as a person uses it, on a pseudo-terminal: make, import, list, show, get, code, copy, edit, trash,
# restore, change the master password, check, export, and an interactive session. A fresh portable folder under build/.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
T=${VAULT_CLI_DIR:-build/cli-test}; B=${VAULT_BUILD:-build}   # mutants.sh runs a planted fault's build in a folder of its own
rm -rf "$T"; mkdir -p "$T/vault-data"; cp "$B/vault" "$B/vault-asan" "$T/"
V="$T/vault"; P="$T/play.txt"; n=0
pass() { n=$((n + 1)); }
fail() { echo "cli FAIL: $1"; cat "$T/out" 2>/dev/null | tail -20; exit 1; }
play() { printf '%b' "$1" > "$P"; shift; build/ptyrun "$P" "$@" > "$T/out" 2>&1; }
PW='sun rises over the hill'
export PTYRUN_WAIT=${PTYRUN_WAIT:-30}   # an expect waits 30 s: three Argon2id unlocks in one play can pass 10 s on a loaded computer
unlock="expect Master password:\nsend $PW\n"

play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Made.\n" "$V" init || fail init; pass
play "" "$V" init || true; grep -q "already exists" "$T/out" || fail "init twice"; pass
# setup's last step offers a copy elsewhere: Enter is "not now"; a folder given saves one there and records it
S1="$T/setup"; rm -rf "$S1"; mkdir -p "$S1/vault-data" "$S1/stick" "$S1/n/vault-data"; cp "$B/vault" "$S1/"; cp "$B/vault" "$S1/n/"
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Save a copy elsewhere now?\nsend \nexpect Not now" "$S1/n/vault" init || fail "init, not now"
grep -q "Not now: .vault save-copy DEST" "$T/out" || fail "init offers a copy elsewhere (not now)"; pass
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Save a copy elsewhere now?\nsend $S1/stick\nexpect A copy of save" "$S1/vault" init || fail "init saves the copy it offers"
[ -f "$S1/stick/passwords.vault" ] || fail "the copy offered at setup is there"
"$S1/vault" check > "$T/check"; grep -q "^copies   last copy" "$T/check" || fail "the copy offered at setup is recorded"; pass
cat > "$T/bw.csv" <<'CSV'
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
Mail,,login,Mailbox,,,0,https://mail.example.test,me@example.test,"mail,pass",GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
,,login,Bank,,,0,https://bank.test,saver,b4nk!,
,,note,Wifi,ssid home password tiger,,0,,,,
CSV
play "$unlock expect Saved." "$V" import "$T/bw.csv" || fail import; grep -q "Imported 3" "$T/out" || fail "import count"; pass
{ printf '\030\000\000\000{"rid":1,"cmd":"status"}\030\000\000\000{"rid":2,"cmd":"status"}'; sleep 3; } | { timeout 2 "$V" native-host > "$T/nm" || true; }
grep -aq '"rid":2' "$T/nm" || fail "native host: a request sent with the one before is answered"; pass
play "$unlock expect ADDRESS" "$V" list || fail list
grep -q "Mailbox.*me@example.test.*mail.example.test" "$T/out" && grep -q "Wifi.*(note)" "$T/out" || fail "list rows"; pass
play "$unlock expect Password" "$V" show mailbox || fail show; grep -q "\*\*\*\*" "$T/out" && ! grep -q "mail,pass" "$T/out" || fail "show hides"; pass
play "$unlock expect mail,pass" "$V" show mailbox --reveal || fail "reveal"; pass
play "$unlock expect b4nk!" "$V" get bank password || fail "get password"; pass
play "$unlock expect s left" "$V" code mailbox || fail "code"; grep -Eq '^[0-9]{6}' "$T/out" || grep -Eq '[0-9]{6}' "$T/out" || fail "code digits"; pass
play "$unlock expect clipboard" "$V" copy bank || fail copy; grep -q "]52;c;YjRuayE=" "$T/out" || fail "OSC 52 carries the password"; pass
play "$unlock expect Name\nsend \nexpect User\nsend new-saver\nexpect Password\nsend \nexpect Address\nsend \nexpect Authenticator\nsend \nexpect Notes\nsend \n" "$V" edit bank || fail edit
play "$unlock expect new-saver" "$V" get bank user || fail "edit kept"; pass
play "$unlock expect in the trash" "$V" rm wifi || fail rm
play "$unlock expect ADDRESS" "$V" list || true; ! grep -q Wifi "$T/out" || fail "trashed item listed"; pass
play "$unlock expect Wifi" "$V" trash || fail "trash list"; pass
play "$unlock" "$V" restore wifi || fail restore; pass
play "$unlock expect Wifi" "$V" list || fail "restored"; pass
play "$unlock expect nothing matches" "$V" get "no such thing" password || true; grep -q "nothing matches" "$T/out" || fail "no match message"; pass
play "expect Master password:\nsend wrong one\nexpect Wrong master password\nexpect Master password:\nsend $PW\nexpect saver" "$V" get bank user || fail "retry after a wrong password"; pass
play "$unlock expect The master password now\nexpect Master password:\nsend wrong one\nexpect wrong master password" "$V" passwd || true
grep -q "nothing was changed" "$T/out" || fail "passwd asks the master password first"; pass
play "$unlock expect The master password now\nexpect Master password:\nsend $PW\nexpect New master password:\nsend moon sets low tonight\nexpect Again:\nsend moon sets low tonight\nexpect Changed." "$V" passwd || fail passwd; pass
play "expect Master password:\nsend moon sets low tonight\nexpect b4nk!" "$V" get bank password || fail "new password opens"; pass
"$V" check > "$T/check" || fail "check"; grep -q "whole" "$T/check" || fail "check whole"; pass
cat > "$T/rp.json" <<'JSON'
{"encrypted":false,"folders":[],"items":[{"id":"rp1","type":1,"reprompt":1,"name":"Safe box","login":{"uris":[],"username":"keeper","password":"s4fe!"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}
JSON
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/rp.json" || fail "import re-prompt item"
play "expect Master password:\nsend moon sets low tonight\nexpect asks for the master password\nsend wrong\nexpect wrong master password" "$V" get "safe box" password || true
! grep -q "s4fe!" "$T/out" || fail "a wrong re-prompt shows nothing"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect asks for the master password\nsend moon sets low tonight\nexpect s4fe!" "$V" get "safe box" password || fail "re-prompt then shown"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect keeper" "$V" get "safe box" user || fail "the username needs no re-prompt"; pass
# a string holding U+0000 is shown with it marked and given whole by show, list and get
cat > "$T/nul.json" <<'JSON'
{"encrypted":false,"folders":[],"items":[{"id":"nul1","type":1,"name":"Nul\u0000box","notes":"x\u0000y","login":{"uris":[],"username":"nul","password":"a\u0000b"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}
JSON
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/nul.json" || fail "import U+0000"
play "expect Master password:\nsend moon sets low tonight\nexpect Updated" "$V" show "nul" --reveal || fail "show U+0000"
grep -aq 'x\\u0000y' "$T/out" && grep -aq 'a\\u0000b' "$T/out" && grep -aq 'Nul\\u0000box' "$T/out" || fail "show marks U+0000"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect ADDRESS" "$V" list || fail "list U+0000"; grep -aq 'Nul\\u0000box' "$T/out" || fail "list marks U+0000"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect b" "$V" get "nul" password || fail "get U+0000"
od -An -c "$T/out" | tr -s ' ' | grep -q 'a \\0 b' || fail "get gives U+0000 whole"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect unencrypted\nexpect Master password:\nsend not it\nexpect wrong master password" "$V" export "$T/no.json" || true
[ ! -e "$T/no.json" ] || fail "export asks the master password first"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect unencrypted\nexpect Master password:\nsend moon sets low tonight\nexpect NOT encrypted" "$V" export "$T/out.json" || fail export
grep -q '"password": "b4nk!"' "$T/out.json" && [ "$(stat -c %a "$T/out.json")" = 600 ] || fail "export content and mode"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect items.\nsend bank\nexpect saver\nsend show 1\nexpect User\nsend lock\nexpect Locked\nsend quit\n" "$V" || fail interactive; pass
"$V" gen -n 32 > "$T/gen" 2>/dev/null && [ "$(wc -c < "$T/gen")" -eq 33 ] || fail "gen length"; pass
"$V" gen --words 4 > "$T/gen" 2>/dev/null && grep -Eq '^[A-Za-z0-9]+(-[A-Za-z0-9]+){3}$' "$T/gen" || fail "passphrase"; pass
# copies elsewhere: one saved and recorded, checked with the vault's key, merged back without a second password
mkdir -p "$T/stick"
"$V" save-copy "$T/stick" > "$T/out" 2>&1 || fail "save-copy"; grep -q "A copy of save" "$T/out" || fail "save-copy says what it did"; pass
"$V" check > "$T/check"; grep -q "^copies   last copy" "$T/check" || fail "check says the last copy"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect vault merge" "$V" check-copy "$T/stick/passwords.vault" || fail "check-copy"
grep -q "opens with this vault's key" "$T/out" && grep -q "the same" "$T/out" || fail "check-copy compares"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect Merged" "$V" merge "$T/stick/passwords.vault" || fail "merge a copy without asking its password"; pass
# a number from the last list names the item as it is now: a merge that replaced it (the copy edited elsewhere) leaves
# `edit 2` editing the item in the vault, not one that is no longer there
play "expect Master password:\nsend moon sets low tonight\nexpect Name\nsend \nexpect User\nsend copy-user\nexpect Password\nsend \nexpect Address\nsend \nexpect Authenticator\nsend \nexpect Notes\nsend \n" "$V" --vault "$T/stick/passwords.vault" edit bank || fail "edit the copy"
play "expect Master password:\nsend moon sets low tonight\nexpect items.\nsend list\nexpect ADDRESS\nsend merge $T/stick/passwords.vault\nexpect Merged\nsend edit 2\nexpect Name\nsend \nexpect User\nsend after-merge\nexpect Password\nsend \nexpect Address\nsend \nexpect Authenticator\nsend \nexpect Notes\nsend \nexpect vault>\nsend quit\n" "$V" || fail "list, merge, edit 2"
play "expect Master password:\nsend moon sets low tonight\nexpect after-merge" "$V" get bank user || fail "the edit after a merge is in the vault"; pass
# a line of spaces, and 16 words, at the prompt: nothing read past what was typed (the build with ASan says so)
play "expect Master password:\nsend moon sets low tonight\nexpect items.\nsend  \nexpect vault>\nsend a b c d e f g h i j k l m n o p\nexpect Nothing matches\nsend quit\n" "$T/vault-asan" || fail "spaces and 16 words at the prompt"
! grep -q "Sanitizer" "$T/out" || fail "spaces and 16 words: a sanitizer report"; pass
# recover while the vault is open: a wrong code leaves it locked, and the next command asks the master password
play "expect Master password:\nsend moon sets low tonight\nexpect items.\nsend recover\nexpect Recovery code:\nsend 0410-6105-0R3G-G28A-1C60-T3GF-208H-4VM8\nexpect Wrong recovery code\nsend list\nexpect Master password:\nsend moon sets low tonight\nexpect ADDRESS\nsend quit\n" "$V" || fail "recover while open, a wrong code, then list"; pass
# an address added to an item whose uris are null (from an import) is kept
cat > "$T/nulluris.json" <<'JSON'
{"encrypted":false,"folders":[],"items":[{"id":"nu1","type":1,"name":"Null uris","login":{"uris":null,"username":"nu","password":"nu-1"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}
JSON
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/nulluris.json" || fail "import null uris"
play "expect Master password:\nsend moon sets low tonight\nexpect Name\nsend \nexpect User\nsend \nexpect Password\nsend \nexpect Address\nsend https://null.test/\nexpect Authenticator\nsend \nexpect Notes\nsend \n" "$V" edit "null uris" || fail "edit null uris"
play "expect Master password:\nsend moon sets low tonight\nexpect null.test" "$V" get "null uris" address || fail "the address is kept"; pass
# a re-prompt item shown without the master password: no code, notes or fields
cat > "$T/closed.json" <<'JSON'
{"encrypted":false,"folders":[],"items":[{"id":"rp2","type":1,"reprompt":1,"name":"Closed box","notes":"secret-note","fields":[{"name":"pin","value":"field-secret","type":0}],"login":{"uris":[],"username":"kc","password":"closed-1","totp":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}
JSON
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/closed.json" || fail "import closed box"
play "expect Master password:\nsend moon sets low tonight\nexpect asks for the master password before its secrets" "$V" show "closed box" || fail "show a re-prompt item"
! grep -q "secret-note" "$T/out" && ! grep -q "field-secret" "$T/out" && ! grep -Eq 'Code +[0-9]{6}' "$T/out" || fail "show hides a re-prompt item's code, notes and fields"; pass
# a stored name with terminal controls (an escape sequence) is shown, never sent to the terminal
printf '{"encrypted":false,"folders":[],"items":[{"id":"esc1","type":1,"name":"Esc\\u001b]0;pwned\\u0007box","login":{"uris":[],"username":"e","password":"e-1"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}\n' > "$T/esc.json"
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/esc.json" || fail "import an escape"
play "expect Master password:\nsend moon sets low tonight\nexpect ADDRESS" "$V" list || fail "list with an escape"
grep -q 'Esc\\u001b\]0;pwned\\u0007box' "$T/out" && ! grep -q "$(printf '\033]0;pwned')" "$T/out" || fail "list shows controls, sends none"; pass
# a stored identity member name with terminal controls is shown marked, never sent to the terminal
printf '{"encrypted":false,"folders":[],"items":[{"id":"idesc1","type":4,"name":"IdEsc","identity":{"title\\u001b]0;pwned\\u0007x":"Mr"},"revisionDate":"2026-01-01T00:00:00.000Z"}]}\n' > "$T/idesc.json"
play "expect Master password:\nsend moon sets low tonight\nexpect Saved." "$V" import "$T/idesc.json" || fail "import an identity escape"
play "expect Master password:\nsend moon sets low tonight\nexpect Mr" "$V" show IdEsc || fail "show an identity escape"
grep -q 'title\\u001b\]0;pwned\\u0007x' "$T/out" && ! grep -q "$(printf '\033]0;pwned')" "$T/out" || fail "show marks a member name's controls"; pass
# an add whose input ends before every question is answered saves nothing
play "expect Master password:\nsend moon sets low tonight\nexpect Name\neof" "$V" add || true
grep -q "nothing was saved" "$T/out" || fail "add says nothing was saved"
play "expect Master password:\nsend moon sets low tonight\nexpect ADDRESS" "$V" list || fail "list after"
! grep -q Unnamed "$T/out" || fail "no empty login was saved"; pass
# a recovery code: shown once, it opens the vault when the master password is forgotten, then a new one is set (here the
# same one again, so the rows after go on as they were)
# shown, then "no": nothing is made; shown again, then "yes": in force
play "expect Master password:\nsend moon sets low tonight\nexpect second way in\nexpect Master password:\nsend moon sets low tonight\nexpect shown this once\nexpect Type yes\nsend no\nexpect No code was made" "$V" recovery || fail "recovery, not written down"
"$V" check > "$T/check"; grep -q "^recovery none" "$T/check" || fail "a code shown and not written down is not made"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect second way in\nexpect Master password:\nsend moon sets low tonight\nexpect shown this once\nexpect Type yes\nsend yes\nexpect In force" "$V" recovery || fail "recovery"
CODE=$(grep -o '[0-9A-Z]\{4\}\(-[0-9A-Z]\{4\}\)\{13\}' "$T/out" | head -1)
[ -n "$CODE" ] || fail "recovery shows a code"; pass
# a page to print: written where its owner says (a new file, owner only), holding the code; asked again after
play "expect Master password:\nsend moon sets low tonight\nexpect second way in\nexpect Master password:\nsend moon sets low tonight\nexpect Type yes to make\nsend yes\nexpect shown this once\nexpect Type yes\nsend p\nexpect A new file\nsend $T/sheet.txt\nexpect Written down or printed?\nsend yes\nexpect In force" "$V" recovery || fail "recovery with a page to print"
CODE=$(grep -o '[0-9A-Z]\{4\}\(-[0-9A-Z]\{4\}\)\{13\}' "$T/out" | head -1)
grep -q "    $CODE" "$T/sheet.txt" && grep -q "passwords.vault" "$T/sheet.txt" && grep -q "Where to keep it" "$T/sheet.txt" || fail "the page holds the code and what it opens"
[ "$(stat -c %a "$T/sheet.txt")" = 600 ] || fail "the page is the owner's only"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect second way in\nexpect Master password:\nsend moon sets low tonight\nexpect Type yes to make\nsend yes\nexpect shown this once\nexpect Type yes\nsend p\nexpect A new file\nsend $T/sheet.txt\nexpect Written down or printed?\nsend no\nexpect No new code" "$V" recovery || fail "a page is never written over"
grep -q "a file is there already" "$T/out" && grep -q "    $CODE" "$T/sheet.txt" || fail "the page already there is kept"; pass
"$V" check > "$T/check"; grep -q "^recovery a code is set (post-quantum ML-KEM-1024" "$T/check" && grep -q "format 4" "$T/check" || fail "check says format 4 and PQ code"; pass
play "expect Recovery code:\nsend $CODE\nexpect New master password:\nsend moon sets low tonight\nexpect Again:\nsend moon sets low tonight\nexpect Changed" "$V" recover || fail "recover"; pass
play "expect Recovery code:\nsend AAAA-BBBB\nexpect as typed" "$V" recover || true; grep -q "not a recovery code as typed" "$T/out" || fail "a mistyped code is said to be one"; pass
# another vault's code (the golden format 2 sample's): well formed, so it is tried, and wrong here
play "expect Recovery code:\nsend 0410-6105-0R3G-G28A-1C60-T3GF-208H-4VM8\nexpect Wrong recovery code" "$V" recover || true; grep -q "Wrong recovery code" "$T/out" || fail "a wrong code is refused"; pass
# format 4: a new master password made with the password rotates the data key AND re-wraps it for the PQ recovery code,
# so the printed recovery code keeps working across password changes!
play "expect Master password:\nsend moon sets low tonight\nexpect The master password now\nexpect Master password:\nsend moon sets low tonight\nexpect New master password:\nsend moon sets low tonight\nexpect Again:\nsend moon sets low tonight\nexpect re-wrapped" "$V" passwd || fail "passwd keeps PQ recovery code"; pass
"$V" check > "$T/check"; grep -q "^recovery a code is set (post-quantum ML-KEM-1024" "$T/check" && grep -q "format 4" "$T/check" || fail "check still says format 4 and PQ code"; pass
play "expect Recovery code:\nsend $CODE\nexpect New master password:\nsend moon sets low tonight\nexpect Again:\nsend moon sets low tonight\nexpect Changed" "$V" recover || fail "existing PQ recovery code survives passwd"; pass
play "expect Master password:\nsend moon sets low tonight\nexpect second way in\nexpect Master password:\nsend moon sets low tonight\nexpect Type yes to make\nsend yes\nexpect shown this once\nexpect Type yes\nsend yes\nexpect In force" "$V" recovery || fail "a replacement code"; pass
printf 'garbage' > "$T/vault-data/passwords.vault"
play "expect Master password:\nsend moon sets low tonight\nexpect damaged\nexpect b4nk!" "$V" get bank password || fail "damaged vault opens from backup"; pass
"$V" check > "$T/check" && grep -q whole "$T/check" || fail "repaired"; pass
# Enter alone at init makes one (row 17): shown on the terminal only (stdout to a file holds none of it), 8 EFF words, then
# 20 characters on c; nothing is made until the person types a password twice; weak and leaked passwords (row 16) are asked again
E="$T/empty"; rm -rf "$E"; mkdir -p "$E/vault-data"; cp "$B/vault" "$E/"
play "expect Master password:\nsend \nexpect only way in besides the recovery code\nexpect Master password:\nsend c\nexpect 8 words instead\nexpect Master password:\nsend short one\nexpect at least 12 characters (this one has 9)\nexpect Master password:\nsend aaaaaaaaaaaaaa\nexpect straight run\nexpect Master password:\nsend password1234\nexpect common leaked password\nexpect Master password:\neof" /bin/sh -c "\"\$0\" init > \"\$1\"" "$E/vault" "$E/stdout.txt" || true
tr -d '\r' < "$T/out" > "$T/out.lines"
words=$(grep -E '^    [A-Z][A-Za-z0-9]+(-[A-Za-z0-9]+){7,}$' "$T/out.lines" | head -1 | tr -d ' ')
chars=$(grep -E '^    [[:graph:]]{20}$' "$T/out.lines" | head -1 | tr -d ' ')
[ ${#words} -ge 24 ] && [ ${#chars} -eq 20 ] && grep -q "about 109 bits: a single 4070-class graphics card would need about .* years on average" "$T/out" ||
    fail "init: Enter alone shows 8 EFF words with a number, c 20 characters, and their bits in words"
[ ! -e "$E/vault-data/passwords.vault" ] || fail "init: nothing is made from a shown password alone"
! grep -rqF -- "$words" "$E" && ! grep -rqF -- "$chars" "$E" || fail "init: a shown password reached a file"
grep -q "Enter alone" "$E/stdout.txt" || fail "init: stdout carries the rest"; pass
play "expect Master password:\nsend \nexpect only way in\nexpect Master password:\nsend $PW\nexpect Again:\nsend $PW and more\nexpect do not match" "$E/vault" init || true
[ ! -e "$E/vault-data/passwords.vault" ] || fail "init: two that differ make nothing"; pass
# a long master password is read whole, not cut at 1023 bytes
L="$T/long"; rm -rf "$L"; mkdir -p "$L/vault-data"; cp "$B/vault" "$L/"
LONG=$(head -c 3000 /dev/zero | tr '\0' 'k' | sed 's/kkkk/kq7z/g')   # no run (row 16)
play "expect Master password:\nsend $LONG\nexpect Again:\nsend $LONG\nexpect Made.\n" "$L/vault" init || fail "init with a 3000-byte password"; pass
printf 'name,url,username,password\nRouter,http://10.0.0.1,admin,r0uter-pw\n' > "$L/r.csv"
play "expect Master password:\nsend $LONG\nexpect Saved." "$L/vault" import "$L/r.csv" || fail "a 3000-byte password opens"; pass
play "expect Master password:\nsend $(printf '%.1023s' "$LONG")\nexpect Wrong" "$L/vault" list || true
grep -q "Wrong master password" "$T/out" || fail "its first 1023 bytes do not open it"; pass
# a Bitwarden export protected by a file password, sealed afresh by the openssl command alone (test/bw_encrypt.sh, a new
# salt and IVs each run): the file password is asked (again after a wrong one), and the vault it makes exports byte for
# byte what the plain export's vault does
X="$T/bw"; rm -rf "$X"; FP='a file pass phrase'
for d in p e a w; do
    mkdir -p "$X/$d/vault-data"; cp "$B/vault" "$X/$d/"
    play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Made.\n" "$X/$d/vault" init || fail "init $d"
done
sh test/bw_encrypt.sh test/bitwarden/plain.json "$FP" pbkdf2 600000 > "$X/e.json" || fail "bw_encrypt.sh pbkdf2"
sh test/bw_encrypt.sh test/bitwarden/plain.json "$FP" argon2id 3 64 4 > "$X/a.json" || fail "bw_encrypt.sh argon2id"
play "$unlock expect Saved." "$X/p/vault" import test/bitwarden/plain.json || fail "the plain export"
play "$unlock expect File password\nsend not it\nexpect Wrong file password\nexpect File password\nsend $FP\nexpect Saved." "$X/e/vault" import "$X/e.json" ||
    fail "a protected export (PBKDF2): a wrong file password, then the right one"
grep -q "Imported 8 new.*password-protected Bitwarden export" "$T/out" && grep -q "behind its file password alone" "$T/out" || fail "protected import report"; pass
play "$unlock expect File password\nsend $FP\nexpect Saved." "$X/a/vault" import "$X/a.json" || fail "a protected export (Argon2id)"; pass
for d in p e a; do
    play "$unlock expect unencrypted\nexpect Master password:\nsend $PW\nexpect NOT encrypted" "$X/$d/vault" export "$X/$d.out.json" || fail "export $d"
done
cmp -s "$X/p.out.json" "$X/e.out.json" && cmp -s "$X/p.out.json" "$X/a.out.json" && [ "$(jq '.items | length' "$X/e.out.json")" = 6 ] ||
    fail "the opened exports give the plain export's vault"; pass
play "$unlock expect File password\nsend one\nexpect Wrong\nexpect File password\nsend two\nexpect Wrong\nexpect File password\nsend three\nexpect Wrong" \
    "$X/w/vault" import "$X/e.json" || true
[ "$(grep -c "Wrong file password" "$T/out")" = 3 ] && ! grep -q Saved "$T/out" || fail "three wrong file passwords: asked three times"
play "$unlock expect The vault is empty" "$X/w/vault" list || fail "three wrong file passwords: nothing imported"; pass
play "$unlock expect Account restricted" "$X/w/vault" import test/bitwarden/account-restricted.json || true
grep -q "Password protected" "$T/out" && ! grep -q Saved "$T/out" || fail "an account-restricted export is refused, with how to export again"; pass
# growing waits after wrong secrets: 5 wrong in a row, then each try waits (30 s, doubling, 1 hour at
# most), counted in vault-data/passwords.vault.wait across runs; time moves here by back-dating that file (the clocks
# its two numbers are: the date, and seconds since the computer started, as /proc/uptime counts them)
G="$T/wait"; rm -rf "$G"; mkdir -p "$G/vault-data"; cp "$B/vault" "$G/"; W="$G/vault-data/passwords.vault.wait"
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Save a copy elsewhere now?\nsend \nexpect Not now" "$G/vault" init || fail "wait: init"
play "expect Master password:\nsend no 1\nexpect Master password:\nsend no 2\nexpect Master password:\nsend no 3\nexpect Wrong" "$G/vault" list || true
[ "$(grep -c "Wrong master password" "$T/out")" = 3 ] && ! grep -q "Next try" "$T/out" || fail "wait: 3 wrong, no wait"
grep -q "^vault wait 1 wrong 3 wall " "$W" || fail "wait: 3 wrong counted in $W"; pass
play "expect Master password:\nsend no 4\nexpect Master password:\nsend no 5\nexpect Next try at" "$G/vault" list || true
wall=$(sed -n 's/^vault wait 1 wrong 5 wall \([0-9]*\) boot \([0-9]*\)$/\1/p' "$W"); boot=$(sed -n 's/^.* boot \([0-9]*\)$/\1/p' "$W")
[ -n "$wall" ] || fail "wait: the 5th wrong counted"
grep -Eq "Wrong master password. Wrong 5 times. Next try at ($(date -d "@$((wall + 30))" +%T)|$(date -d "@$((wall + 31))" +%T))" "$T/out" ||
    fail "wait: the 5th wrong starts 30 s, its end on the local clock ($(date -d "@$((wall + 30))" +%T))"
[ "$(grep -c "Master password:" "$T/out")" = 2 ] || fail "wait: no third prompt once a wait runs"; pass
play "expect Wrong 5 times. Next try at" "$G/vault" list || true
grep -q "Wrong 5 times. Next try at" "$T/out" && ! grep -q "Master password:" "$T/out" || fail "wait: a new run waits too, before asking"; pass
play "expect Wrong 5 times" "$G/vault" recover || true
grep -q "Wrong 5 times. Next try at" "$T/out" && ! grep -q "Recovery code:" "$T/out" || fail "wait: a recovery code waits too"; pass
printf 'vault wait 1 wrong 5 wall %s boot %s\n' "$((wall - 30))" "$((boot - 30))" > "$W"
play "$unlock expect The vault is empty" "$G/vault" list || fail "wait: 30 s on, the right password opens"
[ ! -e "$W" ] || fail "wait: a right password ends the count"; pass
far=99999999999   # a boot clock ahead of this one: a computer restarted since, so the date alone counts
now=$(date +%s); printf 'vault wait 1 wrong 6 wall %s boot %s\n' "$((now - 10))" "$far" > "$W"
play "expect Next try at" "$G/vault" list || true
grep -q "Wrong 6 times. Next try at $(date -d "@$((now + 50))" +%T)" "$T/out" || fail "wait: 6 wrong wait 60 s"; pass
printf 'vault wait 1 wrong 40 wall %s boot %s\n' "$((now - 1000))" "$far" > "$W"
play "expect Next try at" "$G/vault" list || true
grep -q "Wrong 40 times. Next try at $(date -d "@$((now + 2600))" +%T)" "$T/out" || fail "wait: 40 wrong wait 1 hour, no more"; pass
printf 'vault wait 1 wrong 40 wall soon boot 0\n' > "$W"
play "expect Master password:\nsend no 1\nexpect Wrong master password\nexpect Master password:\n" "$G/vault" list || true
grep -q "Wrong master password" "$T/out" && ! grep -q "Next try" "$T/out" && grep -q "^vault wait 1 wrong 1 wall" "$W" || fail "wait: a damaged counter file counts from 0"; pass
rm -f "$W"
play "expect Master password:\nsend no 1\nexpect Wrong master password\nexpect Master password:\n" "$G/vault" list || true
! grep -q "Next try" "$T/out" && grep -q "^vault wait 1 wrong 1 wall" "$W" || fail "wait: a missing counter file counts from 0"; pass
# optional 256-bit keyfile: keyfile-new (0600, no overwrite), init --keyfile, check, refusal without/wrong keyfile, unlock with --keyfile and VAULT_KEYFILE
KF="$T/kf"; rm -rf "$KF"; mkdir -p "$KF"; cp "$B/vault" "$KF/"
"$KF/vault" keyfile-new "$KF/my.key" > "$T/out" 2>&1 || fail "keyfile-new"
[ "$(stat -c %a "$KF/my.key")" = 600 ] && [ "$(wc -c < "$KF/my.key")" -eq 32 ] || fail "keyfile mode and size"; pass
if "$KF/vault" keyfile-new "$KF/my.key" > "$T/out" 2>&1; then fail "keyfile-new refuses overwrite"; fi; pass
"$KF/vault" keyfile-new "$KF/other.key" > "$T/out" 2>&1 || fail "second keyfile"
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Keyfile bound:\nexpect Save a copy elsewhere now?\nsend \nexpect Not now" "$KF/vault" --vault "$KF/kf.vault" --keyfile "$KF/my.key" init || fail "init with keyfile"; pass
"$KF/vault" --vault "$KF/kf.vault" check > "$T/check" && grep -q "^keyfile  required" "$T/check" || fail "check reports keyfile required"; pass
play "$unlock expect requires its keyfile" "$KF/vault" --vault "$KF/kf.vault" list || true
grep -q "requires its keyfile" "$T/out" || fail "opening keyfile vault without keyfile refuses"; pass
play "$unlock expect Wrong master password" "$KF/vault" --vault "$KF/kf.vault" --keyfile "$KF/other.key" list || true
grep -q "Wrong master password" "$T/out" || fail "wrong keyfile refused"; pass
play "$unlock expect The vault is empty" "$KF/vault" --vault "$KF/kf.vault" --keyfile "$KF/my.key" list || fail "right keyfile opens"; pass
VAULT_KEYFILE="$KF/my.key" play "$unlock expect The vault is empty" "$KF/vault" --vault "$KF/kf.vault" list || fail "VAULT_KEYFILE env opens"; pass
# offline password health audit: detects leaked, reused, weak passwords with zero plaintext secrets in text or JSON output
AU="$T/audit"; rm -rf "$AU"; mkdir -p "$AU"; cp "$B/vault" "$AU/"
play "expect Master password:\nsend $PW\nexpect Again:\nsend $PW\nexpect Save a copy elsewhere now?\nsend \nexpect Not now" "$AU/vault" --vault "$AU/a.vault" init || fail "audit: init"
printf 'name,url,username,password\nGood,https://good.test,u1,Strong-Unique-99!#\nLeaked,https://leak.test,u2,password1234\nReuse1,https://r1.test,u3,SamePass-Unique-42!\nReuse2,https://r2.test,u4,SamePass-Unique-42!\nShort,https://s.test,u5,tiny7!\n' > "$AU/in.csv"
play "$unlock expect Saved." "$AU/vault" --vault "$AU/a.vault" import "$AU/in.csv" || fail "audit: import"; pass
play "$unlock expect Password health:" "$AU/vault" --vault "$AU/a.vault" audit || fail "audit: text report"
grep -q "Leaked" "$T/out" && grep -q "Reuse1" "$T/out" && grep -q "Reuse2" "$T/out" && grep -q "Short" "$T/out" || fail "audit: names flagged logins"
! grep -q "password1234" "$T/out" && ! grep -q "SamePass-Unique-42!" "$T/out" && ! grep -q "tiny7!" "$T/out" && ! grep -q "Strong-Unique-99!#" "$T/out" ||
    fail "audit: text output leaked a password!"; pass
play "$unlock expect \"issues\"" "$AU/vault" --vault "$AU/a.vault" audit --json || fail "audit: json report"
grep -q '"flagged": 4' "$T/out" && grep -q '"leaked": 1' "$T/out" && grep -q '"reused": 2' "$T/out" || fail "audit: json counts"
! grep -q "password1234" "$T/out" && ! grep -q "SamePass-Unique-42!" "$T/out" && ! grep -q "tiny7!" "$T/out" || fail "audit: json output leaked a password!"; pass
echo "cli PASS $n checks"
