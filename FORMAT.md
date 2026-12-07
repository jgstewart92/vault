# The vault file, formats 1, 2 and 4

Everything a program needs to read a vault file without vault's code: the bytes, the keys, the document inside, the
files kept beside it, and what a reader must refuse. All numbers are little-endian. Vault 0.8.0 writes format 4 from
the first save (with variable-length key slots, 16 KiB plaintext padding, optional 256-bit keyfile support, and a
256-bit post-quantum ML-KEM-1024 recovery slot that survives master password changes), while reading legacy format 1
(vault 0.1.0 to 0.4.6) and format 2 (vault 0.5.0 to 0.6.3) files unchanged. Format 3 (`vaultv3\n`) is reserved and
refused as another format.

## Bytes

| offset | size | what |
| --- | --- | --- |
| 0 | 8 | magic and format: the ASCII bytes `vaultv1` and a line feed (`76 61 75 6c 74 76 31 0a`) |
| 8 | 4 | m: Argon2id memory in KiB (u32) |
| 12 | 4 | t: Argon2id passes (u32) |
| 16 | 4 | p: Argon2id lanes (u32) |
| 20 | 16 | salt |
| 36 | 16 | check: tells a wrong password from a damaged file (below) |
| 52 | 8 | generation: the save counter (u64) |
| 60 | 8 | saved: the writer's clock at the save, Unix seconds (i64) |
| 68 | 24 | nonce, random for each save |
| 92 | 8 | N: length of the sealed part (u64), the document's length plus 16 |
| 100 | N | sealed: XChaCha20-Poly1305 of the document, the 16-byte tag last |
| 100 + N | 32 | SHA-256 of bytes 0 to 100 + N - 1 |

The file is 132 + N bytes. Bytes 0 to 99 (the header) are the cipher's associated data, so no setting or counter can
be changed without the tag failing.

Settings vault writes: m = 262144 (256 MiB), t = 3, p = 4. Readers take whatever the file holds within the limits below.
A save keeps the file's own settings and salt, so a vault made with smaller ones keeps them: `vault check` says so, and
a new master password (or the same one set again) writes vault's own.

## Keys

1. The password's bytes P. When the password is valid UTF-8, P is its Unicode Normalization Form C (NFC; vault uses the
   Unicode 17.0.0 tables; NFC of a string of assigned characters does not change in later versions). A password that is
   not valid UTF-8 is used as its bytes. Vaults written by vault 0.1.0 to 0.3.6 used the bytes as typed, which may have
   been decomposed (some keyboards send letters and accents apart). A reader tries, in this order and each only when it
   differs from those before, while the check says the password is wrong: the NFC form, the bytes as typed, and the
   Normalization Form D (NFD) of what was typed. Such a vault keyed from text in neither form (marks in another order)
   opens only when typed as it was then.
2. master = Argon2id version 0x13 (RFC 9106) of P with the file's salt, m, t and p; no secret value, no associated
   data; a 32-byte tag.
3. enc = BLAKE2b (RFC 7693) with a 32-byte output, keyed with master (32 bytes), over the 13 ASCII bytes `vault encrypt`.
4. check = BLAKE2b with a 16-byte output, keyed with master, over the 11 ASCII bytes `vault check`.

The document is sealed with XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03: HChaCha20 of enc and the nonce's first 16
bytes gives the ChaCha20-Poly1305 key of RFC 8439; its 12-byte nonce is 4 zero bytes and the nonce's last 8), with enc,
the nonce at offset 68 and the header as associated data.

## Reading, and what to refuse

In this order; each refusal names its cause, and none of the first five needs the password:

1. Shorter than 148 bytes (an empty document still has a tag): too short.
2. Bytes 0 to 7 other than the magic: not a vault file. When bytes 0 to 5 are `vaultv` and the bytes after them are
   ASCII digits (any number of them) followed by a line feed, the digits name the file's format, compared as text: only
   exactly `1` is format 1, and anything else (`vaultv10`, `vaultv01`, `vaultv0`) is another format.
3. N other than the file's length minus 132: cut short or with extra bytes.
4. The SHA-256 at the end not matching: its bytes have changed (the checksum).
5. Settings out of range: p from 1 to 16, t from 1 to 64, m from 8 x p to 4194304 (4 GiB). Otherwise: key settings
   out of range. vault makes no key outside these limits (a new vault, a new master password or a new code): no
   reader would open it.
6. Derive the keys. A check (compared in constant time) other than the file's: the wrong password.
7. The tag not verifying with the right check: the sealed contents do not open.
8. The document not JSON (RFC 8259, UTF-8) whose top level is an object: not a vault document. One byte order mark
   (`ef bb bf`) as its very first bytes is skipped; two, or anything before one, are not JSON. At most 128 levels: the top-level object is the first, and a value deeper than
   the 128th is refused. A string escaping half of a surrogate pair (`\ud800` alone) is refused, and so is any byte
   sequence that is not UTF-8.

Damage is 1, 3, 4, 7, and 2 when it is not another format; so is a missing file with backups beside it. A reader may
then open the newest backup that opens with the password (below), keep the damaged file beside it and write the
backup's contents over it, unless a newer backup than that one opens only with another secret (the password was
changed, or the code replaced) or is not one it reads: then an older one would bring back the secret replaced and drop
the saves after it, so nothing opens and nothing is written. A newer backup that cannot be read (the disk refuses it)
leaves the vault opened from the older one, and nothing is saved until it reads. The others are not damage: another format, key settings out of range (the checksum fits
them, so the file was written so), the wrong password, and a document that is not a vault document under the right key
(the tag verified, so those are the bytes written). A reader refuses them as they are and changes nothing, so an older
reader never rolls a newer file back to a backup.

## The document

Bitwarden's unencrypted JSON export, so Bitwarden and most password managers import it as it is, plus one member of
vault's own. A member that is absent reads as null. Members a reader does not know are kept as they are when it writes
the document again (vault keeps every member, its order and each number's text).

```
{
  "encrypted": false,
  "folders": [ { "id": UUID, "name": string } ],
  "items": [ item ],
  "vault": { "purged": [ { "id": UUID, "date": time } ] }
}
```

How vault reads what the shape above leaves open:

- `encrypted` is false in every document vault writes; a reader takes the document as plain whatever it says.
- `items` or `folders` that is not an array holds none: vault reads it as an empty array, so the next save writes one.
- An element of `items` that is not an object is kept as it is, and is no item: nothing lists it.
- `vault` that is not an object holds nothing (no purged items); vault writes an object there once it records a purge.
- A member name given twice in one object: the last value, in the first one's place (as JavaScript, and so Bitwarden,
  reads it).
- A number is read by its value as a double, as JavaScript reads it: `"type": 1.0`, `1e0` and `1.0000000000000000001`
  are a login.
- `deletedDate` that is a string other than empty puts the item in the trash (vault writes a time there); null, absent,
  an empty string or anything not a string does not.
- A string may hold any Unicode scalar value, U+0000 included (written `\u0000`).

`vault` is vault's own (left out of exports to other managers): `purged` lists items deleted for good, so that a merge
does not bring them back from an older copy. A purge without a `date`, or one dated more than a day after the reader's
now, is none; an import (a Bitwarden export brought in) never brings purges, only a copy of this vault does. Times are RFC 3339; vault writes them in UTC with milliseconds,
`2001-02-03T04:05:06.123Z`. A reader compares times as instants: the date (years 0000 to 9999; a day its month has:
2026-02-30 does not read), `T` or `t`, the time (hours 00 to 23; a second of 60 reads, as the next minute's 00, so 23:59:60 is the next
day's 00:00:00), a fraction of any number of digits compared digit by digit (the first 31 count), then `Z`, `z` or an
offset such as `+02:00` (`-00:00` is UTC). Each number is exactly its digits: a sign or a space in one
(`2026- 2-01`) does not read, nor does a space in place of the `T`. A time that does not read is older than
any that does, and two that do not read are the same.
UUIDs are lowercase with hyphens.

An item:

| member | type | meaning |
| --- | --- | --- |
| id | UUID | |
| organizationId | null | |
| folderId | UUID or null | a folder of `folders` |
| type | number | 1 login, 2 secure note, 3 card, 4 identity |
| reprompt | number | 1: ask for the master password again before showing or using its secrets |
| name | string | |
| notes | string or null | |
| favorite | boolean | |
| fields | array | custom fields: `{ "name", "value", "type" (0 text, 1 hidden, 2 boolean, 3 linked), "linkedId" }` |
| login | object | type 1: `{ "uris": [ { "match": null or 0 to 5, "uri": string } ], "username", "password", "passwordRevisionDate", "totp" }`, strings (the date a time) or null |
| secureNote | object | type 2: `{ "type": 0 }` |
| card | object | type 3: cardholderName, brand, number, expMonth, expYear, code: strings or null |
| identity | object | type 4: title, firstName, middleName, lastName, address1, address2, address3, city, state, postalCode, country, company, email, phone, ssn, username, passportNumber, licenseNumber: strings or null |
| passwordHistory | array or absent | earlier passwords of a login, newest first, 5 kept: `{ "lastUsedDate": time, "password": string }` |
| collectionIds | null | |
| revisionDate | time | the last change |
| creationDate | time | |
| deletedDate | time or null | set: in the trash |
| vaultVersion | string, or absent | vault's own: this version, as below; absent on an item not edited since it was made or brought in |
| vaultRevisions | array of strings, or absent | vault's own: the versions this one grew from, newest first, at most 64; an entry of a time alone is a version that had no digest |
| vaultConflictOf | UUID, or absent | vault's own: this item is the older side of a conflict, kept beside the item of that id |

The match rule of an address, as Bitwarden numbers it: null or 0 the site (the host and the hosts under it, never a
sibling under a shared suffix), 1 the host and port, 2 the start of the address (when that start ends inside the host's
  name or its port, the page's host or port ends there too: `https://bank.test` is not offered on
  `https://bank.test.example`, nor `https://bank.test:84` on `https://bank.test:8443`), 3 the whole address, 4 a regular
expression (JavaScript's syntax, flag i; one that does not compile, or whose program would be more than 65536
instructions once its counted repetitions are written out, `x{3}` as `xxx`, matches nothing), 5 never. A login saved for an `https` address is never offered on the plain `http`
page of its host.

## Versions, and merging two copies

An item's version is its `revisionDate` (its first 32 bytes when it is longer, cut before a character they would split;
vault's own times are 24 bytes), one space, and 32 lowercase hex digits: BLAKE2b with a 16-byte output, keyed with the
13 ASCII bytes `vault version`, over the item without its stamps (`revisionDate`, `vaultRevisions`,
`vaultVersion`, the login's `passwordRevisionDate`, each `passwordHistory` entry's `lastUsedDate`), encoded as: null
`n`; false `f`; true `t`; a number `d`, its text's length (u32) and its text as written; a string `s`, its UTF-8 length
(u32) and its bytes; an array `a`, its count (u32) and each element; an object `o`, the count of its members kept (u32)
and, for each in the item's own order, `k`, the name's length (u32), the name and its value. Each tag is one ASCII byte.

Each edit puts the item's version before the edit (`vaultVersion`, at most 79 bytes, or the `revisionDate` alone, cut as
in a version, when it has none; each cut before a character it would split) at the front of `vaultRevisions` (an entry
of a time alone holds any version of that instant, however the time is written), sets `revisionDate` to the time of the
edit and always after the one it replaces (one
millisecond after it when the clock has not moved on), and records the new `vaultVersion`. Two versions stamped the same
millisecond differ by what they hold, so neither is taken for the other.

A reader that merges two copies of one vault takes, item by item (by id): an item only one side has; this side's when
the two are the same version or when this side's `vaultRevisions` holds the other's version (an entry of a time alone
holds any version of that instant); the other side's when its `vaultRevisions` holds this side's version, or when the two
are the same but for their stamps (the later `revisionDate` wins; of two the same instant, the greater version, compared
byte by byte); and, when both changed apart, both: the newer under the id (the later `revisionDate`; of two the same
instant, the greater version), the older as a new item named `NAME (conflict copy)` with `vaultConflictOf` set and an id
made from the id and the older version (BLAKE2b-128 keyed `vault conflict` over the id, a line feed and the version, as
an RFC 9562 version 8 UUID), so that merging again adds no second copy. The conflict copy keeps the older side's
`vaultRevisions` as they were, and its `vaultVersion` is its own version (its name differs from the item it was copied
from). When the other side's version is taken, or both are kept,
the item under the id adds the other's version and its `vaultRevisions` to its own. Both sides choose alike, so two
copies merged either way agree. An item in `purged` with a date at or after the other side's `revisionDate` stays gone.

## Files beside a vault

For a vault at `PATH`:

- `PATH.backups/YYYYMMDDTHHMMSSZ-gGENERATION.vault`: a whole copy of each save (UTC time and generation in its name),
  written before the vault itself. Kept: the 50 of the highest generations, and the newest of each of the last 100
  days that have one (which may reach back further than 100 days).
- `PATH.new-PID`: a save being written by the program of that process id, made new (never through a file or link
  already there); flushed, read back and compared, then renamed over `PATH`. Any one left is the rest of a cut save and
  is never read. When `PATH` is a link, the file it names is `PATH` here: saves replace that file, never the link.
- `PATH.lock`: the lock two programs take turns on while saving (advisory, empty).
- `PATH.damaged-YYYYMMDDTHHMMSSZ`: a damaged vault file, kept as it was before anything was written over it. One copy
  of the same bytes is kept, however often it is met.
- `PATH.copies`: copies made elsewhere, one JSON object a line: `at` (Unix seconds), `save` (the generation copied),
  `how` (`copy`, `same disk` for one on the vault's own disk, the app that wrote it, or `merged` for a copy brought in
  here), `place` (where it went, or empty), `sha` (the copy's last 32 bytes, its checksum, in hex) and, for a merged
  copy, `into` (the first save here that holds it). A line that does not read is skipped. Nothing in it is secret, and
  a reader of the vault never needs it.

A copy elsewhere is the vault file, byte for byte. vault writes one where nothing is, or over an older copy of this
same vault (the same salt and check, a generation no later than the vault's) that holds a save this vault has: one of
its backups, a copy it wrote (its `sha` recorded), or a merged copy once a save at or after its `into` holds it. Over
nothing else: not the vault itself by any name or link, not a file that is not a vault, not a vault with another key,
not a later save of this one, and not a copy edited elsewhere that this vault has not brought in (merge it first).
It reads the copy back before recording it. The vault's own disk is the filesystem (device) its folder is on. Checking
a copy reads it into memory with the open vault's key and writes nothing to it; restoring is merging it.

A save first reads `PATH`:

- missing, or the file this copy was read from or last wrote (the same checksum at its end): written over;
- damaged (as above, or the sealed contents not opening with this copy's key): kept as `PATH.damaged-...`, then written
  over, after the newest backup saved since this copy read the vault (it may hold another program's saves) is merged
  in; such a backup that cannot be read, or is not one this program reads, refuses the save;
- a newer format, key settings out of range, another master password, or not a vault document: nothing is written;
- any other whole vault (another generation, or the same generation with other bytes: two copies saved apart): the two
  are merged first.

Before it writes, a save reads back the document it would seal, as a reader will: one that would not read (deeper than
128 levels, say) is never written.

A save writes one more than the larger of this copy's generation and the file's, when the file's checksum fits (its
seal may still fail: its counter is then counted, so the generation does not go down). A file cut short or with changed
bytes has no counter that is trusted: a repair then writes one more than the backup's, the generation on disk can go
down, and a copy that meets a generation other than its own (lower or higher) merges first, so nothing is lost.
A new master password writes a new salt and vault's own key settings, with the document sealed again.

## Format 2: a recovery code beside the master password

A format 2 file seals its document under a random data key, and keeps that key wrapped once for each way in: the master
password, and a recovery code. vault writes format 2 once a recovery code is made for a vault (a vault without one stays
format 1); a new master password set with the master password takes it back to format 1, the code dropped (below). A
reader of format 1 only refuses a format 2 file as another format.

| offset | size | what |
| --- | --- | --- |
| 0 | 8 | magic and format: the ASCII bytes `vaultv2` and a line feed (`76 61 75 6c 74 76 32 0a`) |
| 8 | 8 | generation: the save counter (u64) |
| 16 | 8 | saved: the writer's clock at the save, Unix seconds (i64) |
| 24 | 24 | nonce of the document's seal, random for each save |
| 48 | 8 | N: length of the sealed part (u64), the document's length plus 16 |
| 56 | 4 | S: the number of key slots (u32), 1 to 8 |
| 60 | 120 S | the key slots, below |
| 60 + 120 S | N | sealed: XChaCha20-Poly1305 of the document, the 16-byte tag last |
| 60 + 120 S + N | 32 | SHA-256 of all before it |

The header is bytes 0 to 60 + 120 S - 1, the document seal's associated data. A key slot:

| offset in the slot | size | what |
| --- | --- | --- |
| 0 | 4 | kind (u32): 1 the master password, 2 a recovery code |
| 4 | 4 | m: Argon2id memory in KiB (u32) |
| 8 | 4 | t: Argon2id passes (u32) |
| 12 | 4 | p: Argon2id lanes (u32) |
| 16 | 16 | salt |
| 32 | 16 | check |
| 48 | 24 | nonce of the wrap, random for each wrap |
| 72 | 48 | the data key (32 bytes), XChaCha20-Poly1305, the 16-byte tag last |

A file vault writes holds one slot of kind 1 and at most one of kind 2; a reader opens the first slot of each kind, and
the settings of every slot of kinds 1 and 2, the second of a kind too, are within format 1's limits (one out of range:
key settings out of range). A slot of another kind (a later vault's) is never opened and its settings are not read; a
plain save keeps it byte for byte, and vault leaves it out when a new secret builds the slots again (below).

Keys, for a slot:

1. The secret: the master password in its forms as in format 1; a recovery code as its 32 characters, below.
2. master = Argon2id version 0x13 of the secret with the slot's salt, m, t and p; a 32-byte tag.
3. check = BLAKE2b-128 keyed with master over `vault check`, as in format 1.
4. wrap = BLAKE2b-256 keyed with master over the 10 ASCII bytes `vault wrap`. The data key is sealed under wrap with the
   slot's nonce; the associated data is the file's bytes 0 to 7 and the slot's bytes 0 to 71.

The document: enc = BLAKE2b-256 keyed with the data key over `vault encrypt`, sealed as in format 1 with the nonce at 24
and the header as associated data.

A recovery code is 20 bytes: 18 random bytes (144 bits), then a check, the 2-byte BLAKE2b keyed with the 10 ASCII bytes
`vault code` over those 18. It is written in Crockford's base32 (`0` to `9` and `A` to `Z` without `I`, `L`, `O` and `U`;
5 bits a character, the first byte's top bit first): 32 characters, shown in eight groups of four joined by `-`. Read
back, case is ignored, spaces (U+0020) and `-` are dropped, and `I` and `L` read as `1`, `O` as `0`; any other character
(a tab among them) is refused. A code that is not 32 such characters, or whose check does not match, is refused before
any file is read: "not a recovery code as typed". The check is 16 bits, so about one typo in 65,536 passes it and then
reads as a wrong code after a key derivation. Its secret is the 32 characters in upper case, without the groups' `-`. vault gives a code's slot its own key settings (by default 256 MiB, 3 passes, 4 lanes; an app may ask a smaller memory within the limits): a
reader takes them from the slot, as for the master password's.

Reading a format 2 file, in this order (each refusal named as in format 1):

1. Shorter than 228 bytes (one slot and a tag): too short.
2. Not the magic: as format 1's refusal 2.
3. S from 1 to 8, and the file shorter than 60 + 120 S + 16 + 32 bytes (its slots and a tag), or N other than its
   length minus 92 minus 120 S: cut short or with extra bytes. The length is compared first, so the subtraction cannot
   wrap.
4. The SHA-256 at the end not matching: its bytes have changed (the checksum).
5. S outside 1 to 8 (the checksum fitting it), a slot's settings out of range, or no slot of kind 1: key settings out
   of range.
6. Derive a slot's keys from what was typed: the master password (its forms) against the first kind 1 slot, or a
   recovery code against the first kind 2 slot. No check matching: the wrong password (or code), not damage.
7. The wrap's tag, or the document's, not verifying with the right check: the sealed contents do not open.
8. The document as in format 1.

Which file starts with what, decided by its first bytes before its length: `vaultv2` and a line feed is read as above.
Any other `vaultv`, digits and a line feed is another format at any length (a 100-byte `vaultv3` file too), refused as
it is and never repaired, unless it is one digit whose file's checksum fits with that digit read as `1` or `2`: that is
a format 1 or 2 file with byte 6 changed, damage (a newer program writes its own number into what its checksum covers); `vaultv` with no digits, and anything else, is read as format 1, whose least length is 148
bytes.

Damage and repair are as in format 1: a damaged file opens from the newest backup that opens with the secret typed (the
master password or the code), and is kept aside before it is written over. A key kept by a device for the master
password (its master, salt and settings) opens the slot with that salt.

Every change of a secret gives the document a new data key and builds the slots again for it, so an old secret with a
file made before it opens nothing saved after:
- A new recovery code, made by a vault opened with the master password (or a key kept for it): the kind 1 slot is
  wrapped again for the new data key (its salt, check and settings stay, so the password and a kept key go on opening
  it), and the new code's slot takes the old one's place. The old code then opens only backups and copies made before.
  A vault opened by its code makes no new code before it has a new master password. vault shows a new code first and
  writes it only when its owner says it is written down (the session's "makecode", then "keepcode"): until then nothing
  in the file changes, and the code held goes on opening the vault, whatever stops the program in between.
- A new master password set by a vault opened with the recovery code: a new kind 1 slot, and the code's slot wrapped
  again with the code's own key, so the code goes on opening the vault.
- A new master password set by a vault opened with the master password: the code's key is not there to wrap the new
  data key, so the code is dropped and the file goes back to format 1; vault says so, and a new code can be made at
  once.
Backups and copies made before keep the slots of their time and open with those secrets.

Merging and saving are as in format 1. A save over a file saved elsewhere since this copy read it: when the secret this
copy was opened with still has its slot there (the same salt and check), the file's slots and data key are taken (a
code or password changed there stands) and the two documents merged, except at the save that puts this copy's own new
code or password in force: then slots changed there too refuse it (close, open again, make the change again), and
slots unchanged there are written over by this copy's; when it has not (a new master password there, or a new code while this copy was opened by the
old one), nothing is written, the message names which of the two it was, and the copy must be closed and opened again.

A copy is checked or merged with the open vault's key: the master key of the secret it was opened with, which opens the
copy's slot with the same salt. An older format 1 copy of this vault, saved before its first code, has the master
password's salt and check, so it counts as this vault: save-copy writes over it when it is the older.

## Format 4: unified key slots, 16 KiB padding, optional keyfile and post-quantum recovery

Format 4 is the default format written by vault 0.8.0 from the very first save. Every format 4 file seals its document
under a random 256-bit data key, pads the JSON plaintext with trailing ASCII spaces to a multiple of 16,384 bytes
(16 KiB), and stores 1 to 8 variable-length key slots in its header.

| offset | size | what |
| --- | --- | --- |
| 0 | 8 | magic and format: the ASCII bytes `vaultv4` and a line feed (`76 61 75 6c 74 76 34 0a`) |
| 8 | 8 | generation: the save counter (u64) |
| 16 | 8 | saved: the writer's clock at the save, Unix seconds (i64) |
| 24 | 24 | nonce of the document's seal, random for each save |
| 48 | 8 | N: length of the sealed part (u64), padded document length plus 16 |
| 56 | 4 | S: the number of key slots (u32), 1 to 8 |
| 60 | L | the S variable-length TLV key slots, back to back (total length L bytes, walked by each slot's length field) |
| 60 + L | N | sealed: XChaCha20-Poly1305 of the padded document, the 16-byte tag last |
| 60 + L + N | 32 | SHA-256 of all before it |

The header is bytes 0 to 60 + L - 1, the document seal's associated data. Before sealing, vault appends ASCII space
bytes (`0x20`, valid JSON trailing whitespace) until the plaintext length is a non-zero multiple of 16,384 bytes
(16 KiB). Readers accept any valid JSON document inside the seal (padded or not).

Each key slot is a TLV record: `kind` (u32), `len` (u32, at most 4096), followed by `len` body bytes. Every format 4
file has one master slot (kind 1 or kind 4) and at most one recovery slot (kind 3). Unknown slot kinds are preserved
on plain saves and dropped when slots are rebuilt for a secret change.

### Slot kind 1 (master password, 116-byte body) and kind 4 (master password + keyfile, 116-byte body)

| offset in body | size | what |
| --- | --- | --- |
| 0 | 4 | m: Argon2id memory in KiB (u32) |
| 4 | 4 | t: Argon2id passes (u32) |
| 8 | 4 | p: Argon2id lanes (u32) |
| 12 | 16 | salt |
| 28 | 16 | check: BLAKE2b-128 keyed with master over `vault check` |
| 44 | 24 | nonce of the wrap, random for each wrap |
| 68 | 48 | the 32-byte data key, XChaCha20-Poly1305, the 16-byte tag last |

For kind 1, Argon2id's `secret` parameter is empty. For kind 4, Argon2id's `secret` parameter is the 32-byte digest
`BLAKE2b-256(key="vault keyfile", keyfile_bytes)` of the keyfile (created with 32 random bytes, 256 bits, mode
0600, or any non-empty file). Opening a kind 4 vault without a keyfile is refused without counting as a wrong password.
In both kinds, `wrap = BLAKE2b-256(key=master, "vault wrap")` and the wrap's associated data is the 8-byte magic
`vaultv4\n`, the 8-byte slot header `(kind, len)`, and body bytes 0 to 67 (84 bytes total).

### Slot kind 3 (post-quantum ML-KEM-1024 recovery code, 3,236-byte body)

| offset in body | size | what |
| --- | --- | --- |
| 0 | 4 | m: Argon2id memory in KiB (u32) |
| 4 | 4 | t: Argon2id passes (u32) |
| 8 | 4 | p: Argon2id lanes (u32) |
| 12 | 16 | salt |
| 28 | 1568 | `ek`: ML-KEM-1024 encapsulation (public) key (FIPS 203), validated by modulus check on read |
| 1596 | 1568 | `ct`: ML-KEM-1024 ciphertext encapsulating a 32-byte shared secret `ss` to `ek` |
| 3164 | 24 | nonce of the wrap, random for each wrap |
| 3188 | 48 | the 32-byte data key, XChaCha20-Poly1305, the 16-byte tag last |

A format 4 recovery code is 35 bytes: 32 random bytes (256 bits) plus a 3-byte check (`BLAKE2b-24` keyed with
`vault pqcode` over those 32 bytes), encoded in Crockford's base32 as 56 characters (14 groups of 4 joined by `-`). The
24-bit check catches 99.999994% of typos before running Argon2id.

- Creating a code: Argon2id over the 56 canonical uppercase ASCII characters with `(salt, m, t, p)` produces 64 bytes
  `(d, z)`. `ML-KEM-1024.KeyGen_internal(d, z)` derives `(ek, dk)`. Only the public encapsulation key `ek` is written
  into the vault; `dk` is wiped immediately.
- Wrapping the data key: `(ct, ss) = ML-KEM-1024.Encaps(ek)`, `wrap = BLAKE2b-256(key=ss, "vault pqwrap")`. The
  32-byte `data_key` is sealed under `wrap` with `nonce` and associated data `vaultv4\n` || slot header (8B) || body
  bytes 0 to 3187 (3,204 bytes total).
- Surviving master password changes: when the master password is changed, vault generates a fresh random 256-bit
  `data_key` (so an old master password plus an old backup still cannot decrypt new saves), writes the new master slot,
  and automatically re-encapsulates the new `data_key` to the existing slot's public `ek` with a fresh `ct` and `nonce`.
  The printed recovery code keeps working without needing to re-type or re-print it. Replacing the recovery
  code generates a new keypair and `data_key`, invalidating the old code for all subsequent saves.
- Opening by recovery code: Argon2id re-derives `(d, z)` -> `(ek', dk)`, verifies `ek' == ek` in constant time (a
  mismatch is reported as a wrong recovery code, not damage), decapsulates `ss = ML-KEM-1024.Decaps(dk, ct)`, derives
  `wrap`, and unseals `data_key`.

Which file starts with what: bytes 0 to 7 equal to `vaultv1\n`, `vaultv2\n`, or `vaultv4\n` select format 1, 2, or 4.
Any other `vaultv`, digits and a line feed (including `vaultv3\n`) is refused as another format, unless byte 6 is a
single digit whose checksum fits when read as `'1'`, `'2'`, or `'4'` (damage to byte 6).

## Checking a reader

`test/golden/` holds five vault files and `golden.tsv`, which gives each file's password (its UTF-8 bytes in hex, as
typed), the same password in its other normalization form where that opens the file too, its recovery code where it has
one, and its contents. `v1-typed.vault` was keyed from the decomposed bytes as typed, before NFC: it opens with them,
and with the same password typed composed through the NFD try. A reader that opens the four `v1-` files and finds those
items reads format 1; one that opens `v2-code.vault` with its password and, alone, with its code reads format 2.
