#ifndef VAULT_VAULT_H
#define VAULT_VAULT_H

/* A vault: one file, Bitwarden's export JSON inside XChaCha20-Poly1305 under a key from Argon2id of the master password.

   File (all numbers little-endian):
     0  "vaultv1\n"   8  memory KiB  12 passes  16 lanes  20 salt[16]  36 check[16]  52 generation (u64)
     60 saved, Unix seconds (i64)  68 nonce[24]  92 sealed length N (u64)  100 sealed[N]  100+N SHA-256 of all before it
   The first 100 bytes are the cipher's associated data. check = BLAKE2b-128 keyed by the Argon2id key over
   "vault check" tells a wrong password from a damaged file; the SHA-256 at the end tells a damaged file before any
   password is asked.

   Every save writes a copy into PATH.backups/ first, then PATH.new-PID, flushed and read back, renamed over PATH and
   the folder flushed: a cut at any moment leaves the old vault or the new one whole. A damaged vault opens from its
   newest good backup (never across a change of its secret), and the damaged file is kept beside it. Two programs
   saving the same vault take turns (PATH.lock), and a save that finds another file there than the one it read or
   wrote (another generation, or other bytes) merges that file's items in first. */
#include "json.h"

enum { VAULT_MEMORY_KIB = 262144, VAULT_PASSES = 3, VAULT_LANES = 4 };   /* 256 MiB: about 0.15 s parallel on an x86-64 desktop */
enum { VAULT_PAD_STEP = 16384 };   /* Format 4: sealed JSON padded with trailing spaces to multiples of 16 KiB */
enum { ITEM_LOGIN = 1, ITEM_NOTE = 2, ITEM_CARD = 3, ITEM_IDENTITY = 4 };
/* A new master password is at most this many bytes, so every app of vault takes it whole: a terminal reads at most 4095
   bytes a line, the window's field 8191 (a chosen size under both). A vault keyed with a longer one still opens
   where it fits. */
enum { VAULT_PASSWORD_MAX = 4000 };

typedef struct {
    uint8_t master[32];            /* Argon2id's output; enc and check come from it */
    uint8_t enc[32], check[16];
    uint8_t salt[16];
    uint32_t memory_kib, passes, lanes;
    uint8_t data[32];              /* format 2/4: the data key the slots wrap; enc comes from it */
    uint32_t kind;                 /* slot opened: 1 password, 2 legacy code, 3 PQ ML-KEM code, 4 password+keyfile */
    bool has_keyfile;
    uint8_t keyfile[32];           /* BLAKE2b-256("vault keyfile", file bytes) when has_keyfile */
    uint8_t *pq_dk;                /* only while opened by kind 3 (in key_arena, wiped at close or passwd) */
} VaultKeys;

typedef struct {
    uint32_t memory_kib, passes, lanes;
    uint8_t salt[16];
    uint8_t ek[1568];              /* ML-KEM-1024 public encapsulation key (FIPS 203) */
} VaultPqSlot;

typedef struct {
    char path[4096];
    VaultKeys *keys;       /* in locked memory of their own */
    Arena key_arena, arena;
    Json *doc;             /* {"encrypted": false, "folders": [...], "items": [...], "vault": {...}} */
    uint64_t generation;   /* of the file this was read from or last saved as */
    int64_t saved;
    char note[512];        /* what opening had to do (a backup used, a damaged file set aside) */
    int format;            /* 4 (unified key slots); legacy 1 and 2 still open */
    uint32_t slot_count;   /* format 2/4: number of key slots */
    uint8_t *slots_raw;    /* format 2/4: raw key slot bytes as written (nothing secret in them) */
    size_t slots_bytes;
    bool slots_changed;    /* this copy is putting a new master password or code in force: its slots win at that save */
    bool by_code;          /* opened with the recovery code: a new master password is due */
    VaultPqSlot *code_pending;   /* a new PQ recovery code shown and not yet in force (vault_code_keep), in key_arena */
    bool code_waiting;
    uint8_t trailer[32];   /* the checksum ending the file this was read from or last saved as: a save that finds another
                              there (whatever its generation) brings it in first */
    uint8_t slots_seen[32];/* a digest of that file's ways in: a code or password changed elsewhere since is seen so */
    char hold[200];        /* not empty: saving is refused, and this says why (opened from an older backup while a
                              newer one could not be read: saving would drop it) */
    const char *merged_from;   /* a copy merged in, recorded in PATH.copies by the save that holds it */
    uint64_t merged_save;
    uint8_t merged_sum[32];
} Vault;

bool vault_create(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size);
bool vault_create_with(Vault *v, const char *path, const char *password, size_t password_size, uint32_t memory_kib,
                       char *error, size_t error_size);   /* a smaller key setting: samples and tests */
bool vault_create_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                     uint32_t memory_kib, char *error, size_t error_size);
bool vault_open(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size);
bool vault_open_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                   char *error, size_t error_size);
bool vault_save(Vault *v, char *error, size_t error_size);
/* Opened to be read (another vault a merge brings in): nothing is written beside it, not even a repair; never saved. */
bool vault_open_readonly(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size);
bool vault_open_readonly_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                            char *error, size_t error_size);
/* This program's file for a whole write before it is renamed over path (PATH.new-PID). */
void vault_fresh_name(const char *path, char *out, size_t size);
bool vault_change_password(Vault *v, const char *password, size_t password_size, uint32_t memory_kib, char *error, size_t error_size);
bool vault_change_password_kf(Vault *v, const char *password, size_t password_size, const char *keyfile, uint32_t memory_kib,
                              char *error, size_t error_size);
void vault_close(Vault *v);   /* wipes the keys and every byte of the contents */
bool vault_verify(Vault *v, const char *password, size_t password_size);   /* the master password again (reuses active keyfile if any) */
bool vault_verify_kf(Vault *v, const char *password, size_t password_size, const char *keyfile);
/* Optional 256-bit keyfile: vault_keyfile_make writes 32 random bytes (0600, refuses overwrite); vault_keyfile_hash
   derives a 32-byte secret from any non-empty keyfile (up to 16 MiB) for Argon2id's secret parameter. */
bool vault_keyfile_make(const char *path, char *error, size_t error_size);
bool vault_keyfile_hash(const char *path, uint8_t out[32], char *error, size_t error_size);
bool vault_has_keyfile(const Vault *v);
/* The least a new master password must be (THREATS.md): at least VAULT_PASSWORD_LEAST characters
   (Unicode characters of its NFC, not bytes), and not mostly one character repeated or a straight run (abcd, 4321,
   qwerty). True when it is. Else false, and said holds the line to show: the refusal for a new one (opened false), or
   the suggestion once a vault opened with it (opened true; such a vault still opens). Create and every change of the
   master password ask it; session_open adds the suggestion to v->note. */
enum { VAULT_PASSWORD_LEAST = 12 };
bool vault_password_ok(const char *password, size_t password_size, bool opened, char *said, size_t said_size);
/* Offline password health flags for stored logins: checked locally against length, runs, embedded top-10k leaked list,
   and cross-login reuse. */
enum {
    VAULT_HEALTH_OK     = 0,
    VAULT_HEALTH_SHORT  = 1u << 0,
    VAULT_HEALTH_RUN    = 1u << 1,
    VAULT_HEALTH_LEAKED = 1u << 2,
    VAULT_HEALTH_REUSED = 1u << 3
};
unsigned vault_password_flags(const char *password, size_t password_size);
typedef struct {
    size_t logins;       /* active (non-trashed) logins with a non-empty password */
    size_t healthy;      /* logins with VAULT_HEALTH_OK */
    size_t leaked;       /* logins matching the embedded top-10k leaked blocklist */
    size_t weak;         /* logins with VAULT_HEALTH_SHORT or VAULT_HEALTH_RUN */
    size_t reused;       /* logins sharing an exact password with >= 1 other active login */
    size_t reuse_groups; /* distinct passwords shared by >= 2 active logins */
} VaultAuditSummary;
/* Runs an offline password health audit over active (non-trashed) logins. Never writes any plaintext password or
   substring into summary or out_json; reuse comparison uses ephemeral keyed BLAKE2b-256 wiped before return. */
bool vault_audit(Vault *v, Arena *a, VaultAuditSummary *summary, Json **out_json);
/* The vault's key, for a device to keep where only its owner reaches it (iOS: the Keychain behind Face ID), and to
   open with later without the master password or the key derivation (an AutoFill extension has too little memory for
   it). A kept key stops opening the vault once its master password changes. No key is given out while the vault was
   opened by its recovery code (it would be the code's). */
enum { VAULT_KEY_BYTES = 60 };   /* Argon2id's output, the salt, memory KiB, passes, lanes */
void vault_key(const Vault *v, uint8_t out[VAULT_KEY_BYTES]);
bool vault_open_key(Vault *v, const char *path, const uint8_t key[VAULT_KEY_BYTES], char *error, size_t error_size);

/* A recovery code: a second way in when the master password is forgotten (format 4 PQ ML-KEM-1024, 256-bit secret,
   survives master password changes; legacy format 2 32-character codes still open). Its text, as shown:
   fourteen groups of four characters joined by "-" (VAULT_CODE_TEXT = 70 bytes with the end). */
enum { VAULT_CODE_TEXT = 70 };
/* Opens with the recovery code instead of the master password (56-char PQ or legacy 32-char); then v->by_code. */
bool vault_open_code(Vault *v, const char *path, const char *code, char *error, size_t error_size);
/* A new 256-bit post-quantum recovery code from 32 random bytes (NULL: the system's): its text to show, nothing
   written yet. It takes effect only by vault_code_keep, once its owner has it written down. memory_kib 0: default. */
bool vault_code_new(Vault *v, const uint8_t *random32, uint32_t memory_kib, char text[VAULT_CODE_TEXT], char *error, size_t error_size);
/* The code from vault_code_new put in force and saved: a new data key, the master password's slot wrapped again, the
   code's slot; a code made before stops opening the vault (its backups keep it). A format 1 vault becomes format 2. On
   success error is empty, or says what went wrong after the code was in force. On failure the code still waits. */
bool vault_code_keep(Vault *v, char *error, size_t error_size);
bool vault_has_code(const Vault *v);
/* The page to print (or save to print) beside a code just made: the code, its check, what it opens (path's file name,
   from the day of now, UTC), how to use it and where to keep it. Plain text, lines under 80 characters; false (out
   empty) for text that is not a code as vault_code_new writes it, or a page that does not fit. The caller wipes out. */
enum { VAULT_SHEET_TEXT = 2048 };
bool vault_code_sheet(const char *code, const char *path, int64_t now, char *out, size_t size);

/* Without the password: is the file whole, and which backups are? A report of lines; false when the vault is damaged. */
bool vault_check(const char *path, Buf *report);
/* What a report someone sends may say of a vault, without its password: whole or damaged, its format and key setting,
   how long before now it was saved, how many backups it has and how old they are. No path, size or anything inside.
   *memory_kib: its key setting, 0 when there is no whole vault file. False when the vault file is not whole. */
bool vault_facts(const char *path, int64_t now, Buf *report, uint32_t *memory_kib);
/* The vault file, or any backup of it, is there: what "is there a vault" means (a missing file with backups opens from them). */
bool vault_present(const char *path);

/* Contents. Times are ISO 8601 UTC with milliseconds, as Bitwarden writes them. */
Json *vault_items(Vault *v);
Json *vault_folders(Vault *v);
Json *vault_new_item(Vault *v, int type, const char *name);
void vault_touch(Vault *v, Json *item);                 /* revisionDate = now */
bool vault_trash(Vault *v, Json *item, bool trashed);   /* deletedDate set or cleared */
bool vault_purge(Vault *v, Json *item);                 /* gone for good; remembered so a merge does not bring it back */
Json *vault_new_folder(Vault *v, const char *name);
const char *vault_folder_name(Vault *v, const char *id);
/* Items of another document (an import or another copy of the vault) brought in, purged ones staying gone. An item
   grown from the other side's version wins; one edited on both sides keeps both, the older as a conflict copy beside it.
   Counts what was added, updated and kept both ways. */
bool vault_merge(Vault *v, const Json *other, size_t *added, size_t *updated, size_t *conflicts);
/* An item's version as FORMAT.md defines it: its revisionDate, a space and the digest of its contents (out: 80 bytes). */
void vault_item_version(const Json *item, char out[80]);

/* Copies elsewhere (another disk, a USB stick, another computer, a synced folder): a copy of the vault file is the
   vault itself and opens with the same master password. Each one made is recorded beside the vault in PATH.copies, a
   JSON line each: when, the save it holds, how it was made and where it went (nothing secret).
   vault_save_copy: dest a file, or a folder (the copy takes the vault file's name there). Nothing is written over but an
   older copy of this vault. note: what was done, and whether the copy sits on the vault's own disk. */
bool vault_save_copy(const char *path, const char *dest, char *note, size_t note_size, char *error, size_t error_size);
bool vault_record_copy(const char *path, uint64_t generation, const char *how, const char *place);   /* one an app wrote itself */
/* The newest copy recorded; false when none. same_disk: it went to the vault's own disk (how "same disk"). */
bool vault_last_copy(const char *path, int64_t *at, uint64_t *generation, bool *same_disk);
/* Copies elsewhere in one line (out: 300 bytes is room): none yet, or when the last was and how many saves it is behind.
   True when it is time for another: none yet, or the last more than a week old with saves since. */
bool vault_copy_said(const char *path, int64_t now, char *out, size_t size);
/* A copy someone kept, read in memory with this open vault's key (nothing is written to it): whether it opens, which
   save it holds, and how its items differ from these, as lines of a report. True when it opens. */
bool vault_check_copy(Vault *v, const char *copy, Buf *report);
/* Restore from a copy: its items brought in as vault_merge does (nothing here is lost), read as vault_check_copy reads
   it. False, with why, when it does not open with this vault's key: merge it then with its own master password. */
bool vault_merge_copy(Vault *v, const char *copy, size_t *added, size_t *updated, size_t *conflicts, char *error, size_t error_size);   /* items edited apart keep both versions */

/* Where the vault is: $VAULT_FILE; else a vault-data folder beside the running program (a USB stick: portable);
   else $XDG_DATA_HOME/vault/passwords.vault (.local/share/vault/ in the home directory; on a Mac, Library/Application
   Support/vault/ there). */
void vault_default_path(char *out, size_t size);
void vault_program_folder(char *out, size_t size);
bool vault_program_path(char *out, size_t size);   /* this program's own file */
void vault_make_parent(const char *path);
/* path itself, or the file it names when it is a link (into a synced folder, say): saves replace that file, never the
   link, and its backups and records go beside it. */
void vault_real_path(const char *path, char *out, size_t size);   /* the folders above path, 0700 */
void vault_now(char out[32]);
void vault_uuid(char out[37]);

#endif
