#include "vault.h"
#include "crypto.h"
#include "crypto_pq.h"
#include "common_passwords.h"
#include "nfc.h"
#include <dirent.h>
#include <errno.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __wasi__
#include <sys/file.h>
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

static const char MAGIC[8] = {'v', 'a', 'u', 'l', 't', 'v', '1', '\n'}, MAGIC2[8] = {'v', 'a', 'u', 'l', 't', 'v', '2', '\n'},
                  MAGIC4[8] = {'v', 'a', 'u', 'l', 't', 'v', '4', '\n'};
enum { HEADER = 100, TRAILER = 32, BACKUPS_KEPT = 50, DAYS_KEPT = 100 };   /* backups kept: chosen counts */
enum { HEADER2 = 60, SLOT = 120, SLOTS_MAX = 8 };   /* format 2/4: the header before its slots, format 2's fixed slot, max slots */
enum { SLOT4_HDR = 8, SLOT4_PASS_BODY = 116, SLOT4_PQ_BODY = 3236, SLOT4_BODY_MAX = 4096 };   /* format 4 variable-length slots */

static void say(char *error, size_t size, const char *format, const char *a, const char *b)
{
    if (error && size) snprintf(error, size, format, a ? a : "", b ? b : "");
}

static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32; }
static void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> 8*i); }
static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> 8*i); }

/* ---- files ---- */

static bool read_file(const char *path, uint8_t **out, size_t *size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || st.st_size < 0 || st.st_size > (1l << 30)) { close(fd); errno = EFBIG; return false; }
    uint8_t *data = malloc((size_t)st.st_size + 1);
    size_t got = 0;
    while (data && got < (size_t)st.st_size) {
        ssize_t n = read(fd, data + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (!data || got != (size_t)st.st_size) { free(data); errno = EIO; return false; }
    *out = data;
    *size = got;
    return true;
}

/* Written data on the disk itself: Apple's fsync leaves it in the drive's cache, F_FULLFSYNC does not. */
static bool flush(int fd)
{
#ifdef __APPLE__
    if (!fcntl(fd, F_FULLFSYNC)) return true;
#endif
    return !fsync(fd);
}

static bool flush_folder(const char *path)
{
    char dir[4096];
    snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == dir) slash[1] = 0;
    else if (slash) *slash = 0;
    else snprintf(dir, sizeof dir, ".");
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = flush(fd) || errno == EINVAL || errno == ENOTSUP || errno == EOPNOTSUPP || errno == EBADF;   /* some file systems cannot flush a folder; the rename is then what they give */
    close(fd);
    return ok;
}

/* This program's file for a whole write before it is renamed over path: PATH.new-PID, its own, so two programs saving
   where no lock works never rename each other's half-written file. */
void vault_fresh_name(const char *path, char *out, size_t size)
{
#ifdef __wasi__
    snprintf(out, size, "%s.new", path);
#else
    snprintf(out, size, "%s.new-%ld", path, (long)getpid());
#endif
}

/* PATH.new-PID made new (a file or link left there is removed first, never followed), written, flushed, read back and
   compared, then renamed over PATH and the folder flushed. */
static bool write_whole(const char *path, const uint8_t *data, size_t size, char *error, size_t error_size)
{
    char fresh[4200];
    vault_fresh_name(path, fresh, sizeof fresh);
    unlink(fresh);
    int fd = open(fresh, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { say(error, error_size, "Could not write %s: %s", fresh, strerror(errno)); return false; }
    size_t done = 0;
    while (done < size) {
        ssize_t n = write(fd, data + done, size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += (size_t)n;
    }
    bool ok = done == size && flush(fd);
    int saved_errno = errno;
    if (close(fd)) ok = false;
    if (!ok) { unlink(fresh); say(error, error_size, "Could not write %s: %s", fresh, strerror(saved_errno ? saved_errno : EIO)); return false; }
    uint8_t *back = NULL;
    size_t back_size = 0;
    if (!read_file(fresh, &back, &back_size) || back_size != size || memcmp(back, data, size)) {
        free(back);
        unlink(fresh);
        say(error, error_size, "%s did not read back as written: the disk may be failing%s", fresh, NULL);
        return false;
    }
    free(back);
    if (rename(fresh, path)) { say(error, error_size, "Could not replace %s: %s", path, strerror(errno)); unlink(fresh); return false; }
    if (!flush_folder(path)) { say(error, error_size, "Could not flush the folder of %s: %s", path, strerror(errno)); return false; }
    return true;
}

/* ---- the format ---- */

/* A way in: format 1's one key, a format 2 fixed 120-byte slot, or a format 4 variable-length slot. */
typedef struct {
    uint32_t kind, memory_kib, passes, lanes;   /* 1 password, 2 legacy code, 3 PQ ML-KEM code, 4 password+keyfile */
    uint8_t salt[16], check[16];
    const uint8_t *bytes;                       /* start of the slot in the file */
    uint32_t body_len;                          /* format 4: body bytes after 8-byte (kind, len) header */
} Slot;

typedef struct {
    int format;
    uint32_t memory_kib, passes, lanes;   /* format 1's settings, or format 2/4's master password slot's */
    uint8_t salt[16], check[16], nonce[24];
    uint64_t generation, sealed_size;
    int64_t saved;
    const uint8_t *header, *sealed;
    size_t header_size;
    Slot slot[SLOTS_MAX];
    uint32_t slots;
} Parsed;

static bool settings_ok(uint32_t m, uint32_t t, uint32_t l) { return l >= 1 && l <= 16 && t >= 1 && t <= 64 && m >= 8 * l && m <= (4u << 20); }

static const Slot *slot_with(const Parsed *p, const uint8_t salt[16])   /* the way in keyed with that salt */
{
    for (uint32_t i = 0; i < p->slots; i++) {
        uint32_t k = p->slot[i].kind;
        if ((k == 1 || k == 2 || k == 3 || k == 4) && !memcmp(p->slot[i].salt, salt, 16)) return &p->slot[i];
    }
    return NULL;
}

static const Slot *slot_kind(const Parsed *p, uint32_t kind)
{
    for (uint32_t i = 0; i < p->slots; i++) if (p->slot[i].kind == kind) return &p->slot[i];
    return NULL;
}

static const Slot *slot_master(const Parsed *p)
{
    for (uint32_t i = 0; i < p->slots; i++) if (p->slot[i].kind == 1 || p->slot[i].kind == 4) return &p->slot[i];
    return NULL;
}

static const Slot *slot_recovery(const Parsed *p)
{
    return p->format == 4 ? slot_kind(p, 3) : slot_kind(p, 2);
}

static const char ANOTHER_FORMAT[] = "it is written in another format";
static bool other_format(const uint8_t *data, size_t size);

/* "vaultv" and one other digit where format 1, 2 or 4 has its number, and the checksum at the end fits with that digit
   read as 1, 2 or 4: our own file with byte 6 changed (damage), not another format. */
static bool ours_flipped(const uint8_t *data, size_t size)
{
    if (size < 8 + TRAILER || data[7] != '\n') return false;
    uint8_t *copy = malloc(size), digest[32];
    if (!copy) return false;
    memcpy(copy, data, size);
    bool fits = false;
    static const char fmts[] = {'1', '2', '4'};
    for (size_t i = 0; i < sizeof fmts && !fits; i++) {
        copy[6] = (uint8_t)fmts[i];
        sha256(copy, size - TRAILER, digest);
        fits = !memcmp(digest, data + size - TRAILER, 32);
    }
    free(copy);
    return fits;
}

static const char *parse4(const uint8_t *data, size_t size, Parsed *p)
{
    if (size < HEADER2 + SLOT4_HDR + SLOT4_PASS_BODY + 16 + TRAILER) return "it is too short to be a vault";
    p->format = 4;
    const uint32_t s = get32(data + 56);
    p->sealed_size = get64(data + 48);
    size_t off = HEADER2;
    bool walk_ok = s >= 1 && s <= SLOTS_MAX;
    for (uint32_t i = 0; walk_ok && i < s; i++) {
        if (size - TRAILER < off || size - TRAILER - off < SLOT4_HDR) { walk_ok = false; break; }
        uint32_t blen = get32(data + off + 4);
        if (blen > SLOT4_BODY_MAX || size - TRAILER - off - SLOT4_HDR < blen) { walk_ok = false; break; }
        off += SLOT4_HDR + (size_t)blen;
    }
    if (walk_ok && (p->sealed_size < 16 || size - TRAILER < off || p->sealed_size != size - TRAILER - off))
        return "it is cut short or has extra bytes";
    uint8_t digest[32];
    sha256(data, size - TRAILER, digest);
    if (memcmp(digest, data + size - TRAILER, 32)) return "its bytes have changed since it was written (checksum)";
    if (!walk_ok) return "its key settings are out of range";
    p->generation = get64(data + 8);
    p->saved = (int64_t)get64(data + 16);
    memcpy(p->nonce, data + 24, 24);
    p->slots = s;
    const Slot *password = NULL;
    off = HEADER2;
    for (uint32_t i = 0; i < s; i++) {
        const uint8_t *hdr = data + off;
        const uint8_t *b = hdr + SLOT4_HDR;
        Slot *x = &p->slot[i];
        x->kind = get32(hdr);
        x->body_len = get32(hdr + 4);
        x->bytes = hdr;
        off += SLOT4_HDR + (size_t)x->body_len;
        if (x->kind == 1 || x->kind == 4) {
            if (x->body_len != SLOT4_PASS_BODY) return "its key settings are out of range";
            x->memory_kib = get32(b); x->passes = get32(b + 4); x->lanes = get32(b + 8);
            memcpy(x->salt, b + 12, 16); memcpy(x->check, b + 28, 16);
            if (!settings_ok(x->memory_kib, x->passes, x->lanes)) return "its key settings are out of range";
            if (!password) password = x;
        } else if (x->kind == 3) {
            if (x->body_len != SLOT4_PQ_BODY) return "its key settings are out of range";
            x->memory_kib = get32(b); x->passes = get32(b + 4); x->lanes = get32(b + 8);
            memcpy(x->salt, b + 12, 16);
            if (!settings_ok(x->memory_kib, x->passes, x->lanes) || !mlkem1024_ek_check(b + 28, MLKEM1024_EK))
                return "its key settings are out of range";
            uint8_t h[32];
            sha3_256(b + 28, MLKEM1024_EK, h);
            memcpy(x->check, h, 16);
        }
    }
    if (!password) return "its key settings are out of range";
    p->memory_kib = password->memory_kib; p->passes = password->passes; p->lanes = password->lanes;
    memcpy(p->salt, password->salt, 16); memcpy(p->check, password->check, 16);
    p->header = data;
    p->header_size = off;
    p->sealed = data + off;
    return NULL;
}

static const char *parse2(const uint8_t *data, size_t size, Parsed *p)
{
    if (size < HEADER2 + SLOT + 16 + TRAILER) return "it is too short to be a vault";
    p->format = 2;
    const uint32_t s = get32(data + 56);
    p->sealed_size = get64(data + 48);
    if (s >= 1 && s <= SLOTS_MAX && (size < HEADER2 + (size_t)SLOT * s + 16 + TRAILER || p->sealed_size != size - HEADER2 - (size_t)SLOT * s - TRAILER))
        return "it is cut short or has extra bytes";   /* its slots and a tag first, so the subtraction cannot wrap */
    uint8_t digest[32];
    sha256(data, size - TRAILER, digest);
    if (memcmp(digest, data + size - TRAILER, 32)) return "its bytes have changed since it was written (checksum)";
    if (s < 1 || s > SLOTS_MAX) return "its key settings are out of range";
    p->generation = get64(data + 8);
    p->saved = (int64_t)get64(data + 16);
    memcpy(p->nonce, data + 24, 24);
    p->slots = s;
    const Slot *password = NULL;
    for (uint32_t i = 0; i < s; i++) {
        const uint8_t *b = data + HEADER2 + (size_t)SLOT * i;
        Slot *x = &p->slot[i];
        x->kind = get32(b); x->memory_kib = get32(b + 4); x->passes = get32(b + 8); x->lanes = get32(b + 12);
        memcpy(x->salt, b + 16, 16); memcpy(x->check, b + 32, 16);
        x->bytes = b;
        if ((x->kind == 1 || x->kind == 2) && !settings_ok(x->memory_kib, x->passes, x->lanes)) return "its key settings are out of range";
        if (x->kind == 1 && !password) password = x;
    }
    if (!password) return "its key settings are out of range";
    p->memory_kib = password->memory_kib; p->passes = password->passes; p->lanes = password->lanes;
    memcpy(p->salt, password->salt, 16); memcpy(p->check, password->check, 16);
    p->header = data;
    p->header_size = HEADER2 + (size_t)SLOT * s;
    p->sealed = data + p->header_size;
    return NULL;
}

/* Whole and well-formed, without the password: NULL, else what is wrong. */
static const char *parse(const uint8_t *data, size_t size, Parsed *p)
{
    *p = (Parsed){.format = 1};
    if (size >= 8 && !memcmp(data, MAGIC4, 8)) return parse4(data, size, p);
    if (size >= 8 && !memcmp(data, MAGIC2, 8)) return parse2(data, size, p);
    if (other_format(data, size))   /* at any length: refused as it is, never repaired, unless it is ours with a byte changed */
        return ours_flipped(data, size) ? "its bytes have changed since it was written (checksum)" : ANOTHER_FORMAT;
    if (size < HEADER + 16 + TRAILER) return "it is too short to be a vault";
    if (memcmp(data, MAGIC, 8)) return "it is not a vault file";
    uint8_t digest[32];
    sha256(data, size - TRAILER, digest);
    p->sealed_size = get64(data + 92);
    if (p->sealed_size != size - HEADER - TRAILER) return "it is cut short or has extra bytes";
    if (memcmp(digest, data + size - TRAILER, 32)) return "its bytes have changed since it was written (checksum)";
    p->memory_kib = get32(data + 8); p->passes = get32(data + 12); p->lanes = get32(data + 16);
    memcpy(p->salt, data + 20, 16); memcpy(p->check, data + 36, 16);
    p->generation = get64(data + 52); p->saved = (int64_t)get64(data + 60);
    memcpy(p->nonce, data + 68, 24);
    if (!settings_ok(p->memory_kib, p->passes, p->lanes)) return "its key settings are out of range";
    p->header = data;
    p->header_size = HEADER;
    p->sealed = data + HEADER;
    p->slots = 1;   /* its one key, read as a slot of the master password */
    p->slot[0] = (Slot){.kind = 1, .memory_kib = p->memory_kib, .passes = p->passes, .lanes = p->lanes};
    memcpy(p->slot[0].salt, p->salt, 16);
    memcpy(p->slot[0].check, p->check, 16);
    return NULL;
}

/* A vault file of another format: "vaultv", the format's number in ASCII digits (any number of them), a line feed, the
   digits other than exactly "1", "2" or "4" (vaultv3, vaultv10, vaultv01). Other first bytes are damage. */
static bool other_format(const uint8_t *data, size_t size)
{
    if (!data || size < 8 || memcmp(data, "vaultv", 6)) return false;
    size_t i = 6;
    while (i < size && data[i] >= '0' && data[i] <= '9') i++;
    return i > 6 && i < size && data[i] == '\n' && !(i == 7 && (data[6] == '1' || data[6] == '2' || data[6] == '4'));
}

/* What a reader refuses as it is, never repairing it from a backup or writing over it: a newer format, key settings out
   of range (a file written so), or (opened with the right key) contents that are not a vault document. NULL: anything
   else, which is damage. */
static const char *not_ours(const char *why)
{
    if (!why) return NULL;
    if (!strcmp(why, ANOTHER_FORMAT))
        return "it is written in a format this program does not read (it reads formats 1, 2 and 4; a later vault may read it)";
    if (!strcmp(why, "its key settings are out of range")) return "its key settings are out of range for this program";
    if (!strcmp(why, "its contents are not a vault document")) return "it opens with this password, but what it holds is not a vault document this program reads";
    return NULL;
}

static bool derive(VaultKeys *k, const char *password, size_t password_size)
{
    uint8_t master[32];
    const void *sec = k->has_keyfile ? k->keyfile : NULL;
    size_t sec_size = k->has_keyfile ? 32 : 0;
    if (!argon2id(password, password_size, k->salt, 16, sec, sec_size, NULL, 0, k->memory_kib, k->passes, k->lanes, master, 32))
        return false;
    memcpy(k->master, master, 32);
    blake2b(k->enc, 32, master, 32, "vault encrypt", 13);
    blake2b(k->check, 16, master, 32, "vault check", 11);
    wipe(master, sizeof master);
    return true;
}

bool vault_keyfile_make(const char *path, char *error, size_t error_size)
{
    if (!path || !*path) { say(error, error_size, "Choose a path for the keyfile%s%s", NULL, NULL); return false; }
    uint8_t raw[32];
    if (!random_bytes(raw, sizeof raw)) { say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL); return false; }
    vault_make_parent(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        wipe(raw, sizeof raw);
        say(error, error_size, errno == EEXIST ? "%s already exists: refusing to overwrite a keyfile%s" : "Could not write %s: %s",
            path, errno == EEXIST ? NULL : strerror(errno));
        return false;
    }
    size_t done = 0;
    while (done < sizeof raw) {
        ssize_t n = write(fd, raw + done, sizeof raw - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += (size_t)n;
    }
    bool ok = done == sizeof raw && flush(fd);
    int saved_errno = errno;
    if (close(fd)) ok = false;
    wipe(raw, sizeof raw);
    if (!ok) { unlink(path); say(error, error_size, "Could not write %s: %s", path, strerror(saved_errno ? saved_errno : EIO)); return false; }
    if (!flush_folder(path)) { say(error, error_size, "Could not flush the folder of %s: %s", path, strerror(errno)); return false; }
    return true;
}

bool vault_keyfile_hash(const char *path, uint8_t out[32], char *error, size_t error_size)
{
    if (!path || !*path) { say(error, error_size, "No keyfile path given%s%s", NULL, NULL); return false; }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { say(error, error_size, "Could not open keyfile %s: %s", path, strerror(errno)); return false; }
    struct stat st;
    if (fstat(fd, &st) || st.st_size <= 0 || st.st_size > (16l << 20)) {
        close(fd);
        say(error, error_size, st.st_size <= 0 ? "Keyfile %s is empty%s" : "Keyfile %s is larger than 16 MiB%s", path, NULL);
        return false;
    }
    size_t n = (size_t)st.st_size;
    uint8_t *buf = secret_alloc(n);
    if (!buf) { close(fd); say(error, error_size, "Out of memory reading keyfile%s%s", NULL, NULL); return false; }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != n) { secret_free(buf, n); say(error, error_size, "Could not read keyfile %s%s", path, NULL); return false; }
    blake2b(out, 32, "vault keyfile", 13, buf, n);
    secret_free(buf, n);
    return true;
}

/* The forms of a typed password a vault may have been keyed with, most likely first: its NFC (every vault since 0.4.0:
   the same password from any keyboard is one key), the bytes as typed (0.1.0 to 0.3.6), and its NFD (0.3.x on a
   keyboard that sends letters decomposed, typed now on one that composes them). Only distinct forms; a password that is
   not UTF-8 has one, its bytes. Each form is room bytes in locked memory, wiped and freed by forms_free. 0: OOM. */
typedef struct { char *text[3]; size_t length[3], room; int count; } Forms;
static bool add_form(Forms *f, char *text, size_t n)
{
    for (int i = 0; i < f->count; i++) if (f->length[i] == n && !memcmp(f->text[i], text, n)) return false;
    f->text[f->count] = text;
    f->length[f->count++] = n;
    return true;
}
static void forms_free(Forms *f)
{
    for (int i = 0; i < f->count; i++) secret_free(f->text[i], f->room);
    *f = (Forms){0};
}
static int password_forms(const char *password, size_t size, Forms *f)
{
    *f = (Forms){.room = 3 * size + 4};
    char *c = secret_alloc(f->room), *t = secret_alloc(f->room), *d = secret_alloc(f->room);
    size_t n;
    if (!c || !t || !d) { secret_free(c, f->room); secret_free(t, f->room); secret_free(d, f->room); return 0; }
    if (!nfc(password, size, c, &n) || !add_form(f, c, n)) secret_free(c, f->room);
    memcpy(t, password, size);
    if (!add_form(f, t, size)) secret_free(t, f->room);
    if (!nfd(password, size, d, &n) || !add_form(f, d, n)) secret_free(d, f->room);
    return f->count;
}

/* The document as it would be sealed, read back as a reader will read it: what fails to (too deep, say) is never
   written, so a save never makes a vault that does not open. NULL, else why. */
static const char *reads_back(const Buf *plain)
{
    Arena scratch = {0};
    char error[200];
    const Json *doc = json_parse(&scratch, (const char *)plain->data, plain->size, error, sizeof error);
    const bool ok = doc && doc->type == J_OBJECT;
    arena_wipe(&scratch);
    return ok ? NULL : "what it holds would not read back as a vault document (an item nested deeper than a reader goes)";
}

/* The sealed file for this document: NULL, else why it was not made. Plaintext JSON is built in locked,
   non-dumpable memory; Format 4 pads it with trailing spaces to multiples of VAULT_PAD_STEP (16 KiB). */
static const char *seal(const Vault *v, uint64_t generation, uint8_t **out, size_t *out_size)
{
    Buf plain = {.secret = true};
    json_write(v->doc, &plain, 0);
    if (plain.failed) { buf_free(&plain); return "out of memory"; }
    const char *unread = reads_back(&plain);
    if (unread) { buf_free(&plain); return unread; }
    if (v->format == 4) {
        size_t padded = ((plain.size + VAULT_PAD_STEP - 1) / VAULT_PAD_STEP) * VAULT_PAD_STEP;
        if (padded < VAULT_PAD_STEP) padded = VAULT_PAD_STEP;
        static const char spaces[257] =
            "                                                                "
            "                                                                "
            "                                                                "
            "                                                                ";
        while (!plain.failed && plain.size < padded) {
            size_t k = padded - plain.size > 256 ? 256 : padded - plain.size;
            buf_add(&plain, spaces, k);
        }
        if (plain.failed) { buf_free(&plain); return "out of memory"; }
        const size_t head = HEADER2 + v->slots_bytes, size = head + plain.size + 16 + TRAILER;
        uint8_t *data = malloc(size);
        if (!data) { buf_free(&plain); return "out of memory"; }
        memcpy(data, MAGIC4, 8);
        put64(data + 8, generation); put64(data + 16, (uint64_t)time(NULL));
        if (!random_bytes(data + 24, 24)) { free(data); buf_free(&plain); return "the system gave no random bytes"; }
        put64(data + 48, plain.size + 16);
        put32(data + 56, v->slot_count);
        if (v->slots_bytes) memcpy(data + HEADER2, v->slots_raw, v->slots_bytes);
        xchacha20poly1305_seal(v->keys->enc, data + 24, data, head, plain.data, plain.size, data + head);
        sha256(data, size - TRAILER, data + size - TRAILER);
        buf_free(&plain);
        *out = data;
        *out_size = size;
        return NULL;
    }
    if (v->format == 2) {
        const size_t head = HEADER2 + v->slots_bytes, size = head + plain.size + 16 + TRAILER;
        uint8_t *data = malloc(size);
        if (!data) { buf_free(&plain); return "out of memory"; }
        memcpy(data, MAGIC2, 8);
        put64(data + 8, generation); put64(data + 16, (uint64_t)time(NULL));
        if (!random_bytes(data + 24, 24)) { free(data); buf_free(&plain); return "the system gave no random bytes"; }
        put64(data + 48, plain.size + 16);
        put32(data + 56, v->slot_count);
        if (v->slots_bytes) memcpy(data + HEADER2, v->slots_raw, v->slots_bytes);
        xchacha20poly1305_seal(v->keys->enc, data + 24, data, head, plain.data, plain.size, data + head);
        sha256(data, size - TRAILER, data + size - TRAILER);
        buf_free(&plain);
        *out = data;
        *out_size = size;
        return NULL;
    }
    size_t size = HEADER + plain.size + 16 + TRAILER;
    uint8_t *data = malloc(size);
    if (!data) { buf_free(&plain); return "out of memory"; }
    memcpy(data, MAGIC, 8);
    put32(data + 8, v->keys->memory_kib); put32(data + 12, v->keys->passes); put32(data + 16, v->keys->lanes);
    memcpy(data + 20, v->keys->salt, 16); memcpy(data + 36, v->keys->check, 16);
    put64(data + 52, generation); put64(data + 60, (uint64_t)time(NULL));
    if (!random_bytes(data + 68, 24)) { free(data); buf_free(&plain); return "the system gave no random bytes"; }
    put64(data + 92, plain.size + 16);
    xchacha20poly1305_seal(v->keys->enc, data + 68, data, HEADER, plain.data, plain.size, data + HEADER);
    sha256(data, size - TRAILER, data + size - TRAILER);
    buf_free(&plain);
    *out = data;
    *out_size = size;
    return NULL;
}

/* A format 2 slot's data key, unwrapped with the slot's master; false when its tag does not verify. */
static bool unwrap(const uint8_t *header, const uint8_t *slot, const uint8_t master[32], uint8_t data[32])
{
    uint8_t wrap[32], ad[80];
    blake2b(wrap, 32, master, 32, "vault wrap", 10);
    memcpy(ad, header, 8);
    memcpy(ad + 8, slot, 72);
    bool ok = xchacha20poly1305_open(wrap, slot + 48, ad, sizeof ad, slot + 72, 48, data);
    wipe(wrap, sizeof wrap);
    return ok;
}

/* A format 4 master slot (kind 1 or 4): 8-byte header + 116-byte body. */
static bool unwrap4_pass(const uint8_t *header, const uint8_t *slot, const uint8_t master[32], uint8_t data[32])
{
    uint8_t wrap[32], ad[8 + SLOT4_HDR + 68];
    blake2b(wrap, 32, master, 32, "vault wrap", 10);
    memcpy(ad, header, 8);
    memcpy(ad + 8, slot, SLOT4_HDR + 68);
    bool ok = xchacha20poly1305_open(wrap, slot + SLOT4_HDR + 44, ad, sizeof ad, slot + SLOT4_HDR + 68, 48, data);
    wipe(wrap, sizeof wrap);
    return ok;
}

/* A format 4 PQ recovery slot (kind 3): decapsulates ML-KEM-1024 ciphertext with dk to unwrap data[32]. */
static bool unwrap4_pq(const uint8_t *header, const uint8_t *slot, const uint8_t dk[MLKEM1024_DK], uint8_t data[32])
{
    const uint8_t *b = slot + SLOT4_HDR;
    uint8_t ss[MLKEM1024_SS], wrap[32];
    if (!mlkem1024_decaps(dk, MLKEM1024_DK, b + 28 + MLKEM1024_EK, MLKEM1024_CT, ss)) return false;
    blake2b(wrap, 32, ss, sizeof ss, "vault pqwrap", 12);
    wipe(ss, sizeof ss);
    uint8_t ad[8 + SLOT4_HDR + 28 + MLKEM1024_EK + MLKEM1024_CT + 24];
    memcpy(ad, header, 8);
    memcpy(ad + 8, slot, SLOT4_HDR + 28 + MLKEM1024_EK + MLKEM1024_CT + 24);
    bool ok = xchacha20poly1305_open(wrap, b + 28 + MLKEM1024_EK + MLKEM1024_CT, ad, sizeof ad,
                                     b + 28 + MLKEM1024_EK + MLKEM1024_CT + 24, 48, data);
    wipe(wrap, sizeof wrap);
    return ok;
}

/* Opens one file's contents with keys derived for one of its ways in: the document, else NULL and why. k is not
   changed; data: the file's data key (format 2/4), when wanted. Plaintext JSON stays in locked memory. */
static Json *unseal(const Parsed *p, const VaultKeys *k, Arena *a, const char **why, uint8_t *data)
{
    const Slot *s = slot_with(p, k->salt);
    if (!s || !equal_secret(s->check, k->check, 16)) { *why = "wrong"; return NULL; }
    uint8_t enc[32], key[32];
    if (p->format == 4) {
        bool ok = s->kind == 3 ? (k->pq_dk && unwrap4_pq(p->header, s->bytes, k->pq_dk, key))
                               : unwrap4_pass(p->header, s->bytes, k->master, key);
        if (!ok) { *why = "its sealed contents do not open (damaged)"; return NULL; }
        blake2b(enc, 32, key, 32, "vault encrypt", 13);
        if (data) memcpy(data, key, 32);
        wipe(key, sizeof key);
    } else if (p->format == 2) {
        if (!unwrap(p->header, s->bytes, k->master, key)) { *why = "its sealed contents do not open (damaged)"; return NULL; }
        blake2b(enc, 32, key, 32, "vault encrypt", 13);
        if (data) memcpy(data, key, 32);
        wipe(key, sizeof key);
    } else blake2b(enc, 32, k->master, 32, "vault encrypt", 13);
    size_t plain_size = p->sealed_size - 16;
    char *plain = secret_alloc(plain_size + 1);
    if (!plain) { wipe(enc, sizeof enc); *why = "out of memory"; return NULL; }
    Json *doc = NULL;
    bool opened = xchacha20poly1305_open(enc, p->nonce, p->header, p->header_size, p->sealed, p->sealed_size, (uint8_t *)plain);
    wipe(enc, sizeof enc);
    if (!opened)
        *why = "its sealed contents do not open (damaged)";
    else {
        char error[200];
        doc = json_parse(a, plain, plain_size, error, sizeof error);
        if (!doc || doc->type != J_OBJECT) { doc = NULL; *why = "its contents are not a vault document"; }
    }
    secret_free(plain, plain_size + 1);
    return doc;
}

#ifdef __wasi__
/* WebAssembly in a browser extension: its one page holds the vault, so nothing saves beside it */
static bool lock_vault(const char *path, int *fd) { (void)path; *fd = -1; return true; }
static void unlock_vault(int fd) { (void)fd; }
#else
/* Two programs saving the same vault take turns. Where the file system has no locks at all (ENOLCK, ENOTSUP, ENOSYS:
   some network and FUSE mounts) the save goes on without one, each program writing its own PATH.new-PID; any other
   failure refuses the save. */
static bool lock_vault(const char *path, int *fd)
{
    char lock[4200];
    snprintf(lock, sizeof lock, "%s.lock", path);
    *fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (*fd < 0) return false;
    int r;
    while ((r = flock(*fd, LOCK_EX)) && errno == EINTR) {}
    if (r && errno != ENOLCK && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) {
        const int e = errno;
        close(*fd);
        *fd = -1;
        errno = e;
        return false;
    }
    return true;
}

static void unlock_vault(int fd) { if (fd >= 0) { flock(fd, LOCK_UN); close(fd); } }
#endif

/* ---- backups ---- */

static void backups_folder(const char *path, char *out, size_t size) { snprintf(out, size, "%s.backups", path); }

typedef struct { char name[256]; } Name;

static unsigned long long name_generation(const char *n)   /* the N of ...-gN.vault */
{
    const char *g = strrchr(n, 'g');
    return g && g > n && g[-1] == '-' ? strtoull(g + 1, NULL, 10) : 0;
}
/* newest save first: by generation, then by time (a clock behind, or ten saves in a second, must not reorder them) */
static int newest_first(const void *a, const void *b)
{
    const char *x = ((const Name *)a)->name, *y = ((const Name *)b)->name;
    const unsigned long long gx = name_generation(x), gy = name_generation(y);
    if (gx != gy) return gx < gy ? 1 : -1;
    return strcmp(y, x);
}
static int by_time_newest(const void *a, const void *b) { return strcmp(((const Name *)b)->name, ((const Name *)a)->name); }

/* Backup names: YYYYMMDDTHHMMSSZ-gGENERATION.vault, listed newest save first. */
static Name *list_backups(const char *path, size_t *count)
{
    char dir[4200];
    backups_folder(path, dir, sizeof dir);
    *count = 0;
    DIR *d = opendir(dir);
    if (!d) return NULL;
    Name *names = NULL;
    size_t room = 0;
    for (struct dirent *e; (e = readdir(d));) {
        size_t n = strlen(e->d_name);
        if (n < 8 || n >= sizeof names->name || strcmp(e->d_name + n - 6, ".vault")) continue;
        if (*count == room) {
            Name *more = realloc(names, (room = room ? 2 * room : 64) * sizeof *more);
            if (!more) break;
            names = more;
        }
        snprintf(names[(*count)++].name, sizeof names->name, "%s", e->d_name);
    }
    closedir(d);
    if (names) qsort(names, *count, sizeof *names, newest_first);
    return names;
}

static bool write_backup(const char *path, const uint8_t *data, size_t size, uint64_t generation, char file[4600], char *error, size_t error_size)
{
    char dir[4200], stamp[32];
    backups_folder(path, dir, sizeof dir);
    if (!mkdir(dir, 0700)) flush_folder(dir);   /* the new folder's name in its parent, on the disk */
    else if (errno != EEXIST) { say(error, error_size, "Could not make %s: %s", dir, strerror(errno)); return false; }
    time_t now = time(NULL);
    struct tm t;
    gmtime_r(&now, &t);
    strftime(stamp, sizeof stamp, "%Y%m%dT%H%M%SZ", &t);
    snprintf(file, 4600, "%s/%s-g%llu.vault", dir, stamp, (unsigned long long)generation);
    return write_whole(file, data, size, error, error_size);
}

/* A whole write's temporary file (NAME.new-PID) a killed save left in folder: removed once a day old. */
static void drop_stale(const char *folder, const char *prefix)
{
#ifndef __wasi__
    DIR *d = opendir(folder);
    if (!d) return;
    const size_t k = strlen(prefix);
    const time_t now = time(NULL);
    char file[4700];
    for (struct dirent *e; (e = readdir(d));) {
        if (strncmp(e->d_name, prefix, k) || !strstr(e->d_name + k, ".new-")) continue;
        struct stat st;
        snprintf(file, sizeof file, "%s/%s", folder, e->d_name);
        if (!lstat(file, &st) && S_ISREG(st.st_mode) && now - st.st_mtime > 86400) unlink(file);
    }
    closedir(d);
#else
    (void)folder; (void)prefix;
#endif
}

/* Keeps the newest BACKUPS_KEPT, and the newest of each of the last DAYS_KEPT days. */
static void prune_backups(const char *path)
{
    size_t n;
    Name *names = list_backups(path, &n);
    char dir[4200], file[4600], last_day[16] = "";
    backups_folder(path, dir, sizeof dir);
    Name *by_time = n ? malloc(n * sizeof *by_time) : NULL;
    if (!by_time) { free(names); return; }
    memcpy(by_time, names, n * sizeof *by_time);
    qsort(by_time, n, sizeof *by_time, by_time_newest);
    size_t days = 0;
    for (size_t i = 0; i < n; i++) {
        bool keep = false;
        for (size_t j = 0; j < n && j < BACKUPS_KEPT && !keep; j++) keep = !strcmp(names[j].name, by_time[i].name);
        if (strncmp(by_time[i].name, last_day, 8)) {   /* the newest of its day */
            snprintf(last_day, sizeof last_day, "%.8s", by_time[i].name);
            if (days++ < DAYS_KEPT) keep = true;
        }
        if (keep) continue;
        snprintf(file, sizeof file, "%s/%s", dir, by_time[i].name);
        unlink(file);
    }
    free(by_time);
    free(names);
    drop_stale(dir, "");
    char folder[4200], base[4200];
    const char *slash = strrchr(path, '/');
    snprintf(folder, sizeof folder, "%.*s", slash ? (int)(slash - path) : 1, slash ? path : ".");
    snprintf(base, sizeof base, "%s", slash ? slash + 1 : path);
    drop_stale(folder, base);
}

/* ---- where ---- */

bool vault_program_path(char *out, size_t size)
{
#ifdef __APPLE__
    char found[4096];
    uint32_t room = sizeof found;
    if (_NSGetExecutablePath(found, &room) || !realpath(found, out)) return false;
    (void)size;   /* realpath writes at most PATH_MAX (1024 on Apple), well inside the 4096 every caller gives */
    return true;
#elif defined(__wasi__)
    (void)out; (void)size;   /* a WebAssembly module has no program file */
    return false;
#else
    ssize_t n = readlink("/proc/self/exe", out, size - 1);
    if (n <= 0) return false;
    out[n] = 0;
    return true;
#endif
}

void vault_program_folder(char *out, size_t size)
{
    char exe[4096];
    if (!vault_program_path(exe, sizeof exe)) { snprintf(out, size, "."); return; }
    char *slash = strrchr(exe, '/');
    if (slash && slash != exe) *slash = 0;
    snprintf(out, size, "%s", exe);
}

void vault_default_path(char *out, size_t size)
{
    const char *env = getenv("VAULT_FILE");
    if (env && *env) { snprintf(out, size, "%s", env); return; }
    char folder[4096], data[4200];
    vault_program_folder(folder, sizeof folder);
    snprintf(data, sizeof data, "%.4000s/vault-data", folder);
    struct stat st;
    if (!stat(data, &st) && S_ISDIR(st.st_mode)) { snprintf(out, size, "%.4100s/passwords.vault", data); return; }
    const char *xdg = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
    if (xdg && *xdg) snprintf(out, size, "%.4000s/vault/passwords.vault", xdg);
#ifdef __APPLE__
    else snprintf(out, size, "%.4000s/Library/Application Support/vault/passwords.vault", home ? home : ".");
#else
    else snprintf(out, size, "%.4000s/.local/share/vault/passwords.vault", home ? home : ".");
#endif
}

void vault_real_path(const char *path, char *out, size_t size)
{
    char given[4600];
    snprintf(given, sizeof given, "%s", path);
#ifndef __wasi__
    struct stat st;
    char real[4096];
    if (!lstat(given, &st) && S_ISLNK(st.st_mode) && realpath(given, real)) { snprintf(out, size, "%s", real); return; }
#endif
    snprintf(out, size, "%s", given);
}

void vault_make_parent(const char *path)
{
    char p[4600];
    snprintf(p, sizeof p, "%s", path);
    for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0700); *s = '/'; }
}

/* ---- documents ---- */

void vault_now(char out[32])
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm t;
    gmtime_r(&ts.tv_sec, &t);
    char base[24];
    strftime(base, sizeof base, "%Y-%m-%dT%H:%M:%S", &t);
    snprintf(out, 32, "%.19s.%03dZ", base, (int)(ts.tv_nsec / 1000000) % 1000);
}

void vault_uuid(char out[37])
{
    uint8_t b[16];
    if (!random_bytes(b, 16)) {   /* an id need only be unique: the clock and a count when the system gives no random bytes */
        static _Atomic uint64_t count;
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        uint64_t parts[3] = {(uint64_t)t.tv_sec, (uint64_t)t.tv_nsec, atomic_fetch_add(&count, 1)};
        blake2b(b, 16, NULL, 0, parts, sizeof parts);
    }
    b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);   /* version 4 */
    b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
    snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3],
             b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static Json *array_of(Vault *v, const char *key)
{
    Json *a = json_get(v->doc, key);
    if (!a || a->type != J_ARRAY) a = json_set(&v->arena, v->doc, key, json_new(&v->arena, J_ARRAY));
    return a;
}

static Json *settings(Vault *v)
{
    Json *s = json_get(v->doc, "vault");
    if (!s || s->type != J_OBJECT) s = json_set(&v->arena, v->doc, "vault", json_new(&v->arena, J_OBJECT));
    return s;
}

Json *vault_items(Vault *v) { return array_of(v, "items"); }
Json *vault_folders(Vault *v) { return array_of(v, "folders"); }

static Json *new_document(Arena *a)
{
    Json *doc = json_new(a, J_OBJECT);
    if (!doc) return NULL;
    json_add(doc, "encrypted", json_new(a, J_FALSE), a);
    json_add(doc, "folders", json_new(a, J_ARRAY), a);
    json_add(doc, "items", json_new(a, J_ARRAY), a);
    return doc;
}

/* One step of a straight run: kind 0 the same character, 1 and 2 the next or the one before in Unicode's order, 3 and
   4 the next or the one before on a keyboard row (US layout: the digits, then the three letter rows). Case ignored. */
static bool run_step(uint32_t a, uint32_t b, int kind)
{
    static const char *const rows[] = {"1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"};
    if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
    if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
    if (kind == 0) return a == b;
    if (kind == 1) return b == a + 1;
    if (kind == 2) return a == b + 1;
    for (size_t r = 0; r < sizeof rows / sizeof *rows; r++) {
        const char *pa = a && a < 128 ? strchr(rows[r], (int)a) : NULL, *pb = b && b < 128 ? strchr(rows[r], (int)b) : NULL;
        if (pa && pb) return pb - pa == (kind == 3 ? 1 : -1);
    }
    return false;
}

static bool common_lookup(const char *s, size_t n)
{
    uint32_t lo = 0, hi = COMMON_PW_COUNT;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const char *w = common_pw_at(mid);
        int cmp = strncmp(s, w, n);
        if (cmp == 0) cmp = w[n] == 0 ? 0 : -1;
        if (cmp == 0) return true;
        if (cmp < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}

static bool is_affix(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= '!' && ch <= '/') || (ch >= ':' && ch <= '@') ||
           (ch >= '[' && ch <= '`') || (ch >= '{' && ch <= '~');
}

/* True when an ASCII password matches the embedded top-10k common-password list directly (case-folded), or is a
   common password (>= 5 chars) wrapped in at most 6 leading/trailing digits or punctuation (e.g. "password1234!"). */
static bool is_common_password(const uint32_t *c, size_t count)
{
    if (count == 0 || count > 128) return false;
    char low[129];
    for (size_t i = 0; i < count; i++) {
        if (c[i] == 0 || c[i] >= 128) { wipe(low, sizeof low); return false; }
        uint32_t ch = c[i];
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
        low[i] = (char)ch;
    }
    low[count] = 0;
    bool hit = common_lookup(low, count);
    if (!hit) {
        size_t a = 0, b = count;
        while (a < b && is_affix(low[a])) a++;
        while (b > a && is_affix(low[b - 1])) b--;
        size_t base = b - a, stripped = count - base;
        if (base >= 5 && stripped > 0 && stripped <= 6) hit = common_lookup(low + a, base);
    }
    wipe(low, sizeof low);
    return hit;
}

bool vault_password_ok(const char *password, size_t password_size, bool opened, char *said, size_t said_size)
{
    /* its characters: those of its NFC, the key's form (a password that is not UTF-8 is keyed as bytes: one each) */
    const size_t room = 3 * password_size + 4;
    char *form = secret_alloc(room);
    uint32_t *c = secret_alloc(room * sizeof *c);   /* NFC's characters are at most its bytes, at most room */
    bool *in_run = secret_alloc(room);
    size_t n = 0, count = 0, marked = 0;
    if (!form || !c || !in_run) {
        secret_free(form, room); secret_free(c, room * sizeof *c); secret_free(in_run, room);
        snprintf(said, said_size, "Out of memory");
        return false;
    }
    if (nfc(password, password_size, form, &n))
        for (size_t i = 0, k; i < n && (k = utf8_get((const unsigned char *)form, n, i, &c[count])); i += k) count++;
    else
        for (; count < password_size; count++) c[count] = (unsigned char)password[count];
    /* most of it (more than half its characters) in stretches of 3 or more of one kind of step */
    for (int kind = 0; kind < 5; kind++)
        for (size_t start = 0, j = 1; j <= count; j++)
            if (j == count || !run_step(c[j - 1], c[j], kind)) {
                if (j - start >= 3) for (size_t i = start; i < j; i++) in_run[i] = true;
                start = j;
            }
    for (size_t i = 0; i < count; i++) marked += in_run[i];
    bool common = count >= VAULT_PASSWORD_LEAST && 2 * marked <= count && is_common_password(c, count);
    secret_free(form, room);
    secret_free(c, room * sizeof *c);
    secret_free(in_run, room);
    const char *start = "4 random words or 12 random characters are a good start";
    if (count < VAULT_PASSWORD_LEAST) {
        if (opened)
            snprintf(said, said_size, "This master password has %zu characters, fewer than the %d a new one needs. It still opens "
                     "the vault; a longer one makes a copied vault file far harder to guess: %s.", count, VAULT_PASSWORD_LEAST, start);
        else
            snprintf(said, said_size, "A master password needs at least %d characters (this one has %zu): %s",
                     VAULT_PASSWORD_LEAST, count, start);
        return false;
    }
    if (2 * marked > count) {
        if (opened)
            snprintf(said, said_size, "This master password is mostly one character repeated or a straight run (aaaa, abcd, "
                     "4321, qwerty), which a new one may not be. It still opens the vault; another makes a copied vault file far "
                     "harder to guess: %s.", start);
        else
            snprintf(said, said_size, "A master password may not be mostly one character repeated or a straight run (aaaa, abcd, "
                     "4321, qwerty): %s", start);
        return false;
    }
    if (common) {
        if (opened)
            snprintf(said, said_size, "This master password is a common leaked password (or based on one), which a new one may "
                     "not be. It still opens the vault; another makes a copied vault file far harder to guess: %s.", start);
        else
            snprintf(said, said_size, "A master password may not be a common leaked password (or based on one): %s", start);
        return false;
    }
    if (said_size) said[0] = 0;
    return true;
}

unsigned vault_password_flags(const char *password, size_t password_size)
{
    if (!password || !password_size) return VAULT_HEALTH_SHORT;
    const size_t room = 3 * password_size + 4;
    char *form = secret_alloc(room);
    uint32_t *c = secret_alloc(room * sizeof *c);
    bool *in_run = secret_alloc(room);
    size_t n = 0, count = 0, marked = 0;
    if (!form || !c || !in_run) {
        secret_free(form, room); secret_free(c, room * sizeof *c); secret_free(in_run, room);
        return VAULT_HEALTH_SHORT;
    }
    if (nfc(password, password_size, form, &n))
        for (size_t i = 0, k; i < n && (k = utf8_get((const unsigned char *)form, n, i, &c[count])); i += k) count++;
    else
        for (; count < password_size; count++) c[count] = (unsigned char)password[count];
    for (int kind = 0; kind < 5; kind++)
        for (size_t start = 0, j = 1; j <= count; j++)
            if (j == count || !run_step(c[j - 1], c[j], kind)) {
                if (j - start >= 3) for (size_t i = start; i < j; i++) in_run[i] = true;
                start = j;
            }
    for (size_t i = 0; i < count; i++) marked += in_run[i];
    unsigned flags = VAULT_HEALTH_OK;
    if (count < VAULT_PASSWORD_LEAST) flags |= VAULT_HEALTH_SHORT;
    if (count > 0 && 2 * marked > count) flags |= VAULT_HEALTH_RUN;
    if (is_common_password(c, count)) flags |= VAULT_HEALTH_LEAKED;
    secret_free(form, room);
    secret_free(c, room * sizeof *c);
    secret_free(in_run, room);
    return flags;
}

typedef struct {
    const Json *item;
    unsigned flags;
    size_t group_size;
    size_t group_id;
} AuditItem;

typedef struct {
    uint8_t digest[32];
    size_t orig;
} AuditDigest;

static int cmp_audit_digest(const void *a, const void *b)
{
    const AuditDigest *x = a, *y = b;
    int d = memcmp(x->digest, y->digest, sizeof x->digest);
    if (d != 0) return d;
    return x->orig < y->orig ? -1 : (x->orig > y->orig ? 1 : 0);
}

static Json *audit_num(Arena *a, size_t v)
{
    char s[32];
    snprintf(s, sizeof s, "%zu", v);
    Json *n = json_new(a, J_NUMBER);
    if (n) { n->text = arena_strndup(a, s, strlen(s)); n->length = strlen(s); }
    return n;
}

bool vault_audit(Vault *v, Arena *a, VaultAuditSummary *summary, Json **out_json)
{
    VaultAuditSummary sum = {0};
    if (summary) *summary = sum;
    if (out_json) *out_json = NULL;
    if (!v || !v->doc) return false;
    Json *items = vault_items(v);
    size_t n = 0;
    for (const Json *it = items ? items->child : NULL; it; it = it->next) {
        if (it->type != J_OBJECT || json_int(it, "type", 0) != ITEM_LOGIN) continue;
        const char *del = json_string(it, "deletedDate");
        if (del && *del) continue;
        const Json *login = json_get(it, "login");
        const Json *pw = login ? json_get(login, "password") : NULL;
        if (!pw || pw->type != J_STRING || pw->length == 0) continue;
        n++;
    }
    uint8_t key[32];
    if (!random_bytes(key, sizeof key)) return false;
    AuditItem *list = n ? secret_alloc(n * sizeof *list) : NULL;
    AuditDigest *dig = n ? secret_alloc(n * sizeof *dig) : NULL;
    if (n && (!list || !dig)) {
        wipe(key, sizeof key);
        secret_free(list, n * sizeof *list);
        secret_free(dig, n * sizeof *dig);
        return false;
    }
    size_t idx = 0;
    for (const Json *it = items ? items->child : NULL; it && idx < n; it = it->next) {
        if (it->type != J_OBJECT || json_int(it, "type", 0) != ITEM_LOGIN) continue;
        const char *del = json_string(it, "deletedDate");
        if (del && *del) continue;
        const Json *login = json_get(it, "login");
        const Json *pw = login ? json_get(login, "password") : NULL;
        if (!pw || pw->type != J_STRING || pw->length == 0) continue;
        list[idx].item = it;
        list[idx].flags = vault_password_flags(pw->text, pw->length);
        list[idx].group_size = 1;
        list[idx].group_id = 0;
        blake2b(dig[idx].digest, 32, key, sizeof key, pw->text, pw->length);
        dig[idx].orig = idx;
        idx++;
    }
    wipe(key, sizeof key);
    if (n > 1) {
        qsort(dig, n, sizeof *dig, cmp_audit_digest);
        size_t gid = 0;
        for (size_t i = 0; i < n; ) {
            size_t j = i + 1;
            while (j < n && !memcmp(dig[i].digest, dig[j].digest, 32)) j++;
            if (j - i >= 2) {
                gid++;
                sum.reuse_groups++;
                for (size_t k = i; k < j; k++) {
                    list[dig[k].orig].flags |= VAULT_HEALTH_REUSED;
                    list[dig[k].orig].group_size = j - i;
                    list[dig[k].orig].group_id = gid;
                }
            }
            i = j;
        }
    }
    sum.logins = n;
    for (size_t i = 0; i < n; i++) {
        unsigned f = list[i].flags;
        if (!f) sum.healthy++;
        if (f & VAULT_HEALTH_LEAKED) sum.leaked++;
        if (f & (VAULT_HEALTH_SHORT | VAULT_HEALTH_RUN)) sum.weak++;
        if (f & VAULT_HEALTH_REUSED) sum.reused++;
    }
    if (summary) *summary = sum;
    bool ok = true;
    if (a && out_json) {
        Json *obj = json_new(a, J_OBJECT);
        Json *issues = json_new(a, J_ARRAY);
        if (!obj || !issues) { ok = false; goto done; }
        json_add(obj, "logins", audit_num(a, sum.logins), a);
        json_add(obj, "healthy", audit_num(a, sum.healthy), a);
        json_add(obj, "flagged", audit_num(a, sum.logins - sum.healthy), a);
        json_add(obj, "leaked", audit_num(a, sum.leaked), a);
        json_add(obj, "weak", audit_num(a, sum.weak), a);
        json_add(obj, "reused", audit_num(a, sum.reused), a);
        json_add(obj, "reuseGroups", audit_num(a, sum.reuse_groups), a);
        /* Emit highest severity first: leaked -> reused -> weak, preserving vault order within each tier */
        for (int pass = 0; pass < 3; pass++) {
            for (size_t i = 0; i < n; i++) {
                unsigned f = list[i].flags;
                if (!f) continue;
                int tier = (f & VAULT_HEALTH_LEAKED) ? 0 : (f & VAULT_HEALTH_REUSED) ? 1 : 2;
                if (tier != pass) continue;
                const Json *it = list[i].item;
                const Json *login = json_get(it, "login");
                const char *id = json_string(it, "id"), *name = json_string(it, "name"), *user = login ? json_string(login, "username") : NULL;
                Json *row = json_new(a, J_OBJECT);
                if (!row) { ok = false; goto done; }
                json_add(row, "id", json_new_string(a, id ? id : ""), a);
                json_add(row, "name", json_new_string(a, name ? name : ""), a);
                json_add(row, "username", json_new_string(a, user ? user : ""), a);
                json_add(row, "leaked", json_new(a, (f & VAULT_HEALTH_LEAKED) ? J_TRUE : J_FALSE), a);
                json_add(row, "weak", json_new(a, (f & (VAULT_HEALTH_SHORT | VAULT_HEALTH_RUN)) ? J_TRUE : J_FALSE), a);
                json_add(row, "short", json_new(a, (f & VAULT_HEALTH_SHORT) ? J_TRUE : J_FALSE), a);
                json_add(row, "run", json_new(a, (f & VAULT_HEALTH_RUN) ? J_TRUE : J_FALSE), a);
                json_add(row, "reused", json_new(a, (f & VAULT_HEALTH_REUSED) ? J_TRUE : J_FALSE), a);
                json_add(row, "reuseCount", audit_num(a, (f & VAULT_HEALTH_REUSED) ? list[i].group_size : 0), a);
                if (f & VAULT_HEALTH_REUSED) {
                    Json *peers = json_new(a, J_ARRAY);
                    size_t added = 0;
                    for (size_t k = 0; k < n && added < 8; k++) {
                        if (k == i || list[k].group_id != list[i].group_id) continue;
                        const char *pn = json_string(list[k].item, "name");
                        json_add(peers, NULL, json_new_string(a, pn && *pn ? pn : "Unnamed"), a);
                        added++;
                    }
                    json_add(row, "reusedWith", peers, a);
                }
                json_add(issues, NULL, row, a);
            }
        }
        json_add(obj, "issues", issues, a);
        *out_json = obj;
    }
done:
    if (n) {
        secret_free(list, n * sizeof *list);
        secret_free(dig, n * sizeof *dig);
    }
    return ok;
}

static bool slots_set(Vault *v, const uint8_t *src, size_t bytes, uint32_t count)
{
    uint8_t *copy = bytes ? malloc(bytes) : NULL;
    if (bytes && !copy) return false;
    if (bytes) memcpy(copy, src, bytes);
    free(v->slots_raw);
    v->slots_raw = copy;
    v->slots_bytes = bytes;
    v->slot_count = count;
    return true;
}

static bool slots_append(Vault *v, const uint8_t *bytes, size_t len)
{
    if (v->slot_count >= SLOTS_MAX) return false;
    uint8_t *more = realloc(v->slots_raw, v->slots_bytes + len);
    if (!more) return false;
    memcpy(more + v->slots_bytes, bytes, len);
    v->slots_raw = more;
    v->slots_bytes += len;
    v->slot_count++;
    return true;
}

static bool put_slot4_pass(Vault *v, const VaultKeys *k, const uint8_t data[32])
{
    uint8_t s[SLOT4_HDR + SLOT4_PASS_BODY] = {0}, wrap[32], ad[8 + SLOT4_HDR + 68];
    uint32_t kind = k->has_keyfile ? 4 : 1;
    put32(s, kind); put32(s + 4, SLOT4_PASS_BODY);
    uint8_t *b = s + SLOT4_HDR;
    put32(b, k->memory_kib); put32(b + 4, k->passes); put32(b + 8, k->lanes);
    memcpy(b + 12, k->salt, 16);
    memcpy(b + 28, k->check, 16);
    if (!random_bytes(b + 44, 24)) return false;
    blake2b(wrap, 32, k->master, 32, "vault wrap", 10);
    memcpy(ad, MAGIC4, 8);
    memcpy(ad + 8, s, SLOT4_HDR + 68);
    xchacha20poly1305_seal(wrap, b + 44, ad, sizeof ad, data, 32, b + 68);
    wipe(wrap, sizeof wrap);
    return slots_append(v, s, sizeof s);
}

static bool put_slot4_pq(Vault *v, const VaultPqSlot *pq, const uint8_t data[32])
{
    uint8_t s[SLOT4_HDR + SLOT4_PQ_BODY], ss[MLKEM1024_SS], wrap[32];
    memset(s, 0, sizeof s);
    put32(s, 3); put32(s + 4, SLOT4_PQ_BODY);
    uint8_t *b = s + SLOT4_HDR;
    put32(b, pq->memory_kib); put32(b + 4, pq->passes); put32(b + 8, pq->lanes);
    memcpy(b + 12, pq->salt, 16);
    memcpy(b + 28, pq->ek, MLKEM1024_EK);
    if (!mlkem1024_encaps(pq->ek, MLKEM1024_EK, b + 28 + MLKEM1024_EK, ss)) return false;
    if (!random_bytes(b + 28 + MLKEM1024_EK + MLKEM1024_CT, 24)) { wipe(ss, sizeof ss); return false; }
    blake2b(wrap, 32, ss, sizeof ss, "vault pqwrap", 12);
    wipe(ss, sizeof ss);
    uint8_t ad[8 + SLOT4_HDR + 28 + MLKEM1024_EK + MLKEM1024_CT + 24];
    memcpy(ad, MAGIC4, 8);
    memcpy(ad + 8, s, SLOT4_HDR + 28 + MLKEM1024_EK + MLKEM1024_CT + 24);
    xchacha20poly1305_seal(wrap, b + 28 + MLKEM1024_EK + MLKEM1024_CT, ad, sizeof ad, data, 32,
                           b + 28 + MLKEM1024_EK + MLKEM1024_CT + 24);
    wipe(wrap, sizeof wrap);
    return slots_append(v, s, sizeof s);
}

/* Extracts the existing PQ recovery slot (kind 3) from a Format 4 vault's slots_raw, if present. */
static bool find_pq_slot(const Vault *v, VaultPqSlot *out)
{
    if (v->format != 4 || !v->slots_raw) return false;
    size_t off = 0;
    for (uint32_t i = 0; i < v->slot_count && off + SLOT4_HDR <= v->slots_bytes; i++) {
        uint32_t kind = get32(v->slots_raw + off), blen = get32(v->slots_raw + off + 4);
        if (v->slots_bytes - off - SLOT4_HDR < blen) return false;
        if (kind == 3 && blen == SLOT4_PQ_BODY) {
            const uint8_t *b = v->slots_raw + off + SLOT4_HDR;
            out->memory_kib = get32(b); out->passes = get32(b + 4); out->lanes = get32(b + 8);
            memcpy(out->salt, b + 12, 16);
            memcpy(out->ek, b + 28, MLKEM1024_EK);
            return mlkem1024_ek_check(out->ek, MLKEM1024_EK);
        }
        off += SLOT4_HDR + blen;
    }
    return false;
}

static bool new_keys(Vault *v, const char *password, size_t password_size, const char *keyfile, uint32_t memory_kib,
                     char *error, size_t error_size)
{
    if (password_size > VAULT_PASSWORD_MAX) {
        char most[32];
        snprintf(most, sizeof most, "%d", VAULT_PASSWORD_MAX);
        say(error, error_size, "A master password is at most %s bytes (this one has more), so every app of vault takes it whole%s", most, NULL);
        return false;
    }
    if (!vault_password_ok(password, password_size, false, error, error_size)) return false;   /* the least one new (row 16) */
    if (!settings_ok(memory_kib, VAULT_PASSES, VAULT_LANES)) {   /* a key no reader opens would lock the vault */
        say(error, error_size, "That key memory is outside what vault opens (%s to %s): nothing was changed", "32 KiB", "4 GiB");
        return false;
    }
    if (!v->keys && !(v->keys = arena_alloc(&v->key_arena, sizeof *v->keys))) { say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
    VaultKeys k = {.memory_kib = memory_kib, .passes = VAULT_PASSES, .lanes = VAULT_LANES, .kind = keyfile ? 4 : 1};
    if (keyfile) {
        if (!vault_keyfile_hash(keyfile, k.keyfile, error, error_size)) { wipe(&k, sizeof k); return false; }
        k.has_keyfile = true;
    }
    if (!random_bytes(k.salt, 16)) { wipe(&k, sizeof k); say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL); return false; }
    Forms f;
    bool made = password_forms(password, password_size, &f) && derive(&k, f.text[0], f.length[0]);   /* NFC: the first form */
    forms_free(&f);
    if (!made) { wipe(&k, sizeof k); say(error, error_size, "Out of memory for the key (%s)%s", "Argon2id", NULL); return false; }
    *v->keys = k;
    wipe(&k, sizeof k);
    return true;
}

bool vault_create_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                     uint32_t memory_kib, char *error, size_t error_size)
{
    *v = (Vault){0};
    vault_real_path(path, v->path, sizeof v->path);
#ifndef __wasi__
    struct stat st;
    if (!strcmp(v->path, path) && !lstat(path, &st) && S_ISLNK(st.st_mode)) {   /* its target missing: the save would replace the link */
        say(error, error_size, "%s is a link whose target is missing (an unmounted disk, or a folder not synced yet): nothing was made%s", path, NULL);
        return false;
    }
#endif
    path = v->path;
    if (vault_present(path)) { say(error, error_size, "%s already exists (or its backups do): open it, or choose another name%s", path, NULL); return false; }
    if (!password_size) { say(error, error_size, "Choose a master password: an empty one would open the vault on Enter alone%s%s", NULL, NULL); return false; }
    if (!new_keys(v, password, password_size, keyfile, memory_kib ? memory_kib : VAULT_MEMORY_KIB, error, error_size)) { vault_close(v); return false; }
    if (!random_bytes(v->keys->data, 32)) { vault_close(v); say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL); return false; }
    blake2b(v->keys->enc, 32, v->keys->data, 32, "vault encrypt", 13);
    v->format = 4;
    if (!put_slot4_pass(v, v->keys, v->keys->data)) { vault_close(v); say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
    if (!(v->doc = new_document(&v->arena))) { vault_close(v); say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
    if (!vault_save(v, error, error_size)) { vault_close(v); return false; }
    return true;
}

bool vault_create(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size)
{
    return vault_create_kf(v, path, password, password_size, NULL, VAULT_MEMORY_KIB, error, error_size);
}

bool vault_create_with(Vault *v, const char *path, const char *password, size_t password_size, uint32_t memory_kib,
                       char *error, size_t error_size)
{
    return vault_create_kf(v, path, password, password_size, NULL, memory_kib, error, error_size);
}

/* Recovery codes as typed: case ignored, spaces and "-" dropped, I and L read as 1 and O as 0.
   Supports both Format 4 PQ 256-bit codes (56 Crockford chars = 32 random bytes + 3-byte check) and
   legacy Format 2 144-bit codes (32 Crockford chars = 18 random bytes + 2-byte check).
   Returns 56 for PQ code, 32 for legacy code, 0 when invalid or checksum fails. */
static const char CROCKFORD[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static int code_read_any(const char *typed, char out[57], uint8_t bytes[35])
{
    size_t n = 0;
    memset(bytes, 0, 35);
    for (const char *c = typed; c && *c; c++) {
        if (*c == ' ' || *c == '-') continue;
        char u = *c >= 'a' && *c <= 'z' ? (char)(*c - 32) : *c;
        u = u == 'I' || u == 'L' ? '1' : u == 'O' ? '0' : u;
        const char *at = u ? strchr(CROCKFORD, u) : NULL;
        if (!at || n == 56) return 0;
        const unsigned value = (unsigned)(at - CROCKFORD);
        out[n] = u;
        for (int b = 4; b >= 0; b--) {
            size_t bit = n * 5 + (size_t)(4 - b);
            if (value >> b & 1) bytes[bit / 8] |= (uint8_t)(0x80 >> (bit % 8));
        }
        n++;
    }
    out[n] = 0;
    if (n == 56) {
        uint8_t check[3];
        blake2b(check, 3, "vault pqcode", 12, bytes, 32);
        return check[0] == bytes[32] && check[1] == bytes[33] && check[2] == bytes[34] ? 56 : 0;
    }
    if (n == 32) {
        uint8_t check[2];
        blake2b(check, 2, "vault code", 10, bytes, 18);
        return check[0] == bytes[18] && check[1] == bytes[19] ? 32 : 0;
    }
    return 0;
}

/* One file tried: keys derived again only when no way into it has the salt and settings of the last ones. The way in
   is chosen by what was typed: the master password (its forms + optional keyfile) for the master slot, or a recovery
   code for the code slot (Format 4 PQ ML-KEM-1024 or legacy Format 2). */
static Json *try_file(Vault *v, const char *file, const char *password, size_t password_size, const uint8_t *kf_hash,
                      bool code, Parsed *p, const char **why, uint8_t **bytes, uint8_t data[32])
{
    size_t size;
    *bytes = NULL;
    if (!read_file(file, bytes, &size)) { *why = errno == ENOENT ? "missing" : "unreadable"; return NULL; }
    if ((*why = parse(*bytes, size, p))) return NULL;
    if (!v->keys && !(v->keys = arena_alloc(&v->key_arena, sizeof *v->keys))) { *why = "out of memory"; return NULL; }
    const Slot *known = slot_with(p, v->keys->salt);
    if (known && known->memory_kib == v->keys->memory_kib && known->passes == v->keys->passes && known->lanes == v->keys->lanes &&
        (!password || (code ? (known->kind == 2 || known->kind == 3) : (known->kind == 1 || known->kind == 4))))
        return unseal(p, v->keys, &v->arena, why, data);
    if (!password) { *why = "wrong"; return NULL; }   /* opened with a kept key: it is another file's key */
    const Slot *s = code ? slot_recovery(p) : slot_master(p);
    if (!s) { *why = "wrong"; return NULL; }
    if (!code && s->kind == 4 && !kf_hash) { *why = "keyfile_needed"; return NULL; }
    if (!code && s->kind == 1 && kf_hash) { *why = "keyfile_unused"; return NULL; }
    VaultKeys k = {.memory_kib = s->memory_kib, .passes = s->passes, .lanes = s->lanes, .kind = s->kind};
    memcpy(k.salt, s->salt, 16);
    if (!code && s->kind == 4 && kf_hash) { k.has_keyfile = true; memcpy(k.keyfile, kf_hash, 32); }
    Json *doc = NULL;
    *why = "wrong";
    if (code) {
        char text[57];
        uint8_t raw[35];
        int kind_len = code_read_any(password, text, raw);
        wipe(raw, sizeof raw);
        if (s->kind == 3 && kind_len == 56) {
            uint8_t dz[64], ek[MLKEM1024_EK];
            uint8_t *dk = secret_alloc(MLKEM1024_DK);
            if (!dk) { *why = "out of memory for the key"; }
            else if (!argon2id(text, 56, s->salt, 16, NULL, 0, NULL, 0, s->memory_kib, s->passes, s->lanes, dz, 64))
                *why = "out of memory for the key";
            else {
                mlkem1024_keypair_derand(dz, dz + 32, ek, dk);
                if (equal_secret(ek, s->bytes + SLOT4_HDR + 28, MLKEM1024_EK)) {
                    uint8_t *kept_dk = v->keys->pq_dk ? v->keys->pq_dk : arena_alloc(&v->key_arena, MLKEM1024_DK);
                    if (!kept_dk) *why = "out of memory for the key";
                    else {
                        memcpy(kept_dk, dk, MLKEM1024_DK);
                        memcpy(k.check, s->check, 16);
                        k.pq_dk = kept_dk;
                        *v->keys = k;
                        doc = unseal(p, v->keys, &v->arena, why, data);
                        if (!doc) { wipe(kept_dk, MLKEM1024_DK); v->keys->pq_dk = NULL; }
                    }
                }
            }
            wipe(dz, sizeof dz);
            wipe(ek, sizeof ek);
            secret_free(dk, MLKEM1024_DK);
        } else if (s->kind == 2 && kind_len == 32) {
            if (!derive(&k, text, 32)) *why = "out of memory for the key";
            else { *v->keys = k; doc = unseal(p, v->keys, &v->arena, why, data); }
        }
        wipe(text, sizeof text);
    } else {
        Forms f;
        if (!password_forms(password, password_size, &f)) { *why = "out of memory for the key"; return NULL; }
        for (int i = 0; i < f.count && !doc && !strcmp(*why, "wrong"); i++) {   /* each form, while the check says wrong */
            if (!derive(&k, f.text[i], f.length[i])) { *why = "out of memory for the key"; break; }
            *v->keys = k;
            doc = unseal(p, v->keys, &v->arena, why, data);
        }
        forms_free(&f);
    }
    wipe(&k, sizeof k);
    return doc;
}

/* What an open file says of the vault's shape: its format, its slots, and the key its document is sealed with. */
static void adopt(Vault *v, const Parsed *p, const uint8_t data[32])
{
    v->format = p->format;
    if (p->format == 2 || p->format == 4) {
        size_t sb = p->header_size - HEADER2;
        slots_set(v, p->header + HEADER2, sb, p->slots);
        memcpy(v->keys->data, data, 32);
        blake2b(v->keys->enc, 32, data, 32, "vault encrypt", 13);
        const Slot *s = slot_with(p, v->keys->salt);
        v->keys->kind = s ? s->kind : 1;
    } else {
        slots_set(v, NULL, 0, 0);
        blake2b(v->keys->enc, 32, v->keys->master, 32, "vault encrypt", 13);
        v->keys->kind = 1;
    }
}

/* Where a copy stands, from the file it read or wrote: the checksum ending it, and a digest of its ways in (format 2/4's
   slots as written, format 1's salt and check). */
static void ways_digest(const Parsed *p, uint8_t out[32])
{
    Blake2b s;
    blake2b_init(&s, 32, "vault ways", 10);
    const uint8_t f = (uint8_t)p->format;
    blake2b_update(&s, &f, 1);
    if (p->format == 2 || p->format == 4) blake2b_update(&s, p->header + HEADER2, p->header_size - HEADER2);
    else { blake2b_update(&s, p->salt, 16); blake2b_update(&s, p->check, 16); }
    blake2b_final(&s, out);
}
static void seen(Vault *v, const Parsed *p)
{
    memcpy(v->trailer, p->sealed + p->sealed_size, 32);
    ways_digest(p, v->slots_seen);
}

/* The file at path kept beside it as PATH.damaged-STAMP, once: not again when a copy of the same bytes is kept already.
   aside: the copy's name (the one found or made); false when the file cannot be read or the copy not written. */
static bool set_aside(const char *path, char *aside, size_t size)
{
    uint8_t *bad = NULL, *seen = NULL;
    size_t bad_size = 0, seen_size = 0;
    aside[0] = 0;
    if (!read_file(path, &bad, &bad_size)) return false;
    char dir[4200], prefix[4300];
    snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
    if (slash) *slash = 0; else snprintf(dir, sizeof dir, ".");
    snprintf(prefix, sizeof prefix, "%s.damaged-", base);
    DIR *d = opendir(dir);
    for (struct dirent *e; d && (e = readdir(d)) && !aside[0];) {
        if (strncmp(e->d_name, prefix, strlen(prefix))) continue;
        char file[4700];
        snprintf(file, sizeof file, "%s/%s", dir, e->d_name);
        if (read_file(file, &seen, &seen_size) && seen_size == bad_size && !memcmp(seen, bad, bad_size)) snprintf(aside, size, "%s", file);
        free(seen);
        seen = NULL;
    }
    if (d) closedir(d);
    bool ok = aside[0] != 0;
    if (!ok) {
        char stamp[32], ignore[600];
        time_t now = time(NULL);
        struct tm t;
        gmtime_r(&now, &t);
        strftime(stamp, sizeof stamp, "%Y%m%dT%H%M%SZ", &t);
        snprintf(aside, size, "%s.damaged-%s", path, stamp);
        for (int k = 2; !access(aside, F_OK) && k < 1000; k++) snprintf(aside, size, "%s.damaged-%s-%d", path, stamp, k);
        ok = write_whole(aside, bad, bad_size, ignore, sizeof ignore);
    }
    free(bad);
    return ok;
}

/* With the master password (+ optional keyfile), or (password NULL) with a key kept from an earlier open. */
static bool open_vault(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                       const uint8_t *kept, bool code, bool readonly, char *error, size_t error_size)
{
    *v = (Vault){0};
    vault_real_path(path, v->path, sizeof v->path);   /* a link to the vault: its saves go beside the file it names */
    path = v->path;
    uint8_t kf_buf[32];
    const uint8_t *kf_ptr = NULL;
    if (keyfile && *keyfile) {
        if (!vault_keyfile_hash(keyfile, kf_buf, error, error_size)) return false;
        kf_ptr = kf_buf;
    }
    if (kept) {
        if (!(v->keys = arena_alloc(&v->key_arena, sizeof *v->keys))) { wipe(kf_buf, sizeof kf_buf); say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
        memcpy(v->keys->master, kept, 32);
        memcpy(v->keys->salt, kept + 32, 16);
        v->keys->memory_kib = get32(kept + 48);
        v->keys->passes = get32(kept + 52);
        v->keys->lanes = get32(kept + 56);
        blake2b(v->keys->enc, 32, v->keys->master, 32, "vault encrypt", 13);   /* as derive() makes them */
        blake2b(v->keys->check, 16, v->keys->master, 32, "vault check", 11);
    }
    Parsed p;
    const char *why = NULL;
    uint8_t *bytes, data[32];
    v->doc = try_file(v, path, password, password_size, kf_ptr, code, &p, &why, &bytes, data);
    if (v->doc) { adopt(v, &p, data); seen(v, &p); }   /* before its bytes go: the slots are read from them */
    wipe(data, sizeof data);
    const char *foreign = v->doc ? NULL : not_ours(why);
    free(bytes);
    if (v->doc) { wipe(kf_buf, sizeof kf_buf); v->generation = p.generation; v->saved = p.saved; v->by_code = code; return true; }
    if (!strcmp(why, "missing") && !vault_present(path)) { wipe(kf_buf, sizeof kf_buf); vault_close(v); say(error, error_size, "There is no vault at %s%s", path, NULL); return false; }
    if (!strcmp(why, "keyfile_needed")) { wipe(kf_buf, sizeof kf_buf); vault_close(v); say(error, error_size, "This vault requires its keyfile (pass --keyfile FILE or set VAULT_KEYFILE)%s%s", NULL, NULL); return false; }
    if (!strcmp(why, "keyfile_unused")) { wipe(kf_buf, sizeof kf_buf); vault_close(v); say(error, error_size, "This vault does not use a keyfile%s%s", NULL, NULL); return false; }
    if (!strcmp(why, "wrong") && kept) { wipe(kf_buf, sizeof kf_buf); vault_close(v); say(error, error_size, "The kept key no longer opens this vault (its master password changed): unlock with the master password%s%s", NULL, NULL); return false; }
    if (!strcmp(why, "wrong")) {
        wipe(kf_buf, sizeof kf_buf); vault_close(v);
        say(error, error_size, code ? "Wrong recovery code (or this vault has none)%s%s"
            : kf_ptr ? "Wrong master password or keyfile%s%s" : "Wrong master password%s%s", NULL, NULL);
        return false;
    }
    /* only damage is repaired from a backup (cut short, bytes changed, a seal that does not open): a file this program
       cannot read for another reason is refused, and nothing is changed, so an older vault never rolls a newer file back */
    if (foreign) { wipe(kf_buf, sizeof kf_buf); vault_close(v); say(error, error_size, "Not opened: %s. Nothing was changed%s", foreign, NULL); return false; }
    if (!strncmp(why, "out of memory", 13)) {
        wipe(kf_buf, sizeof kf_buf);
        vault_close(v);
        say(error, error_size, "This device could not give the memory the vault's key setting needs. Nothing was changed%s%s", NULL, NULL);
        return false;
    }

    /* the vault itself is damaged: the newest backup that opens with this password */
    const char *damage = !strcmp(why, "missing") ? "the file is missing" : !strcmp(why, "unreadable") ? "the file could not be read" : why;
    size_t n;
    Name *names = list_backups(path, &n);
    char dir[4200], file[4600];
    backups_folder(path, dir, sizeof dir);
    bool wrong = false;
    const char *unread = NULL;   /* a newer backup that could not be read: nothing is rewritten over it, nor saved */
    /* a newer backup that opens only with another secret, or that this program does not read: an older one opened would
       bring back what was replaced (an old password, a revoked code) and drop what was saved since, so none is */
    const char *newer = NULL, *newer_why = NULL;
    for (size_t i = 0; i < n && !v->doc; i++) {
        snprintf(file, sizeof file, "%s/%s", dir, names[i].name);
        arena_wipe(&v->arena);
        v->doc = try_file(v, file, password, password_size, kf_ptr, code, &p, &why, &bytes, data);
        if (v->doc) { adopt(v, &p, data); seen(v, &p); v->by_code = code; }
        wipe(data, sizeof data);
        free(bytes);
        if (!v->doc && (!strcmp(why, "wrong") || !strcmp(why, "keyfile_needed") || !strcmp(why, "keyfile_unused"))) {
            wrong = true;
            if (!newer) { newer = names[i].name; newer_why = code ? "opens only with another recovery code or the master password"
                                                                  : "opens only with another master password (it was changed)"; }
        }
        if (!v->doc && !strcmp(why, "unreadable") && !unread) unread = names[i].name;
        if (!v->doc && !newer && (not_ours(why) || !strncmp(why, "out of memory", 13))) {
            newer = names[i].name;
            newer_why = not_ours(why) ? not_ours(why) : "needs more memory for its key than this device gives";
        }
        if (v->doc && newer) {
            char said[600];
            snprintf(said, sizeof said, "Not opened: the vault file is damaged (%.100s), and its newer backup %.80s %.150s, so "
                     "an older backup would bring back what was replaced and drop what was saved since. Nothing was changed",
                     damage, newer, newer_why);
            wipe(kf_buf, sizeof kf_buf);
            vault_close(v);
            free(names);
            say(error, error_size, "%s%s", said, NULL);
            return false;
        }
        if (v->doc) {
            v->generation = p.generation;
            v->saved = p.saved;
            char aside[4700];
            const bool moved = !readonly && set_aside(path, aside, sizeof aside);
            snprintf(v->note, sizeof v->note, "The vault file was damaged (%s). Opened its newest good backup, %.80s%s%.120s. "
                     "Anything saved after that backup is missing.", damage, names[i].name,
                     moved ? "; the damaged file is kept as " : "", moved ? strrchr(aside, '/') ? strrchr(aside, '/') + 1 : aside : "");
            char repair[256];
            if (readonly) snprintf(v->hold, sizeof v->hold, "it was opened to be read only");
            else if (unread) {
                snprintf(v->note + strlen(v->note), sizeof v->note - strlen(v->note), " The newer backup %.80s could not be read, "
                         "so nothing was rewritten, and nothing is saved until it reads.", unread);
                snprintf(v->hold, sizeof v->hold, "it was opened from an older backup while a newer one (%.80s) could not be read, "
                         "and a save would drop it", unread);
            } else if (!vault_save(v, repair, sizeof repair))
                snprintf(v->note + strlen(v->note), sizeof v->note - strlen(v->note), " It could not be rewritten: %s", repair);
        }
    }
    wipe(kf_buf, sizeof kf_buf);
    free(names);
    if (v->doc) return true;
    vault_close(v);
    if (wrong) say(error, error_size, code ? "Wrong recovery code (and the vault file is damaged: %s)%s" : "Wrong master password (and the vault file is damaged: %s)%s", damage, NULL);
    else say(error, error_size, "The vault file is damaged (%s) and no backup opens%s", damage, NULL);
    return false;
}

/* What the shape leaves open, read as FORMAT.md says: items and folders that are not arrays hold none (and are written so). */
static bool opened(Vault *v, bool ok)
{
    if (ok) { vault_items(v); vault_folders(v); }
    return ok;
}

bool vault_open_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                   char *error, size_t error_size)
{
    return opened(v, open_vault(v, path, password ? password : "", password_size, keyfile, NULL, false, false, error, error_size));
}

bool vault_open(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size)
{
    return vault_open_kf(v, path, password, password_size, NULL, error, error_size);
}

bool vault_open_code(Vault *v, const char *path, const char *code, char *error, size_t error_size)
{
    char text[57];
    uint8_t raw[35];
    const int kind_len = code_read_any(code, text, raw);   /* its own check first: a typo is said before any key is derived */
    wipe(text, sizeof text);
    wipe(raw, sizeof raw);
    if (!kind_len) {
        *v = (Vault){0};
        say(error, error_size, "That is not a recovery code as typed: a character is wrong, missing or one too many (its last "
            "characters check the others). Nothing was changed%s%s", NULL, NULL);
        return false;
    }
    return opened(v, open_vault(v, path, code, strlen(code), NULL, NULL, true, false, error, error_size));
}

bool vault_open_readonly_kf(Vault *v, const char *path, const char *password, size_t password_size, const char *keyfile,
                            char *error, size_t error_size)
{
    const bool ok = opened(v, open_vault(v, path, password ? password : "", password_size, keyfile, NULL, false, true, error, error_size));
    if (ok) snprintf(v->hold, sizeof v->hold, "it was opened to be read only");
    return ok;
}

bool vault_open_readonly(Vault *v, const char *path, const char *password, size_t password_size, char *error, size_t error_size)
{
    return vault_open_readonly_kf(v, path, password, password_size, NULL, error, error_size);
}

bool vault_open_key(Vault *v, const char *path, const uint8_t key[VAULT_KEY_BYTES], char *error, size_t error_size)
{
    return opened(v, open_vault(v, path, NULL, 0, NULL, key, false, false, error, error_size));
}

void vault_key(const Vault *v, uint8_t out[VAULT_KEY_BYTES])
{
    memset(out, 0, VAULT_KEY_BYTES);
    if (!v->keys || v->by_code) return;
    memcpy(out, v->keys->master, 32);
    memcpy(out + 32, v->keys->salt, 16);
    put32(out + 48, v->keys->memory_kib);
    put32(out + 52, v->keys->passes);
    put32(out + 56, v->keys->lanes);
}

/* Another save of this vault (the file on disk, or a backup newer than this copy) brought in before this copy is
   written over it: its items merged, and its ways in taken (a code or password made there stands), unless this copy is
   putting its own in force; then a change made there too refuses, rather than one silently undoing the other. False
   with error; *damaged: it opened as far as its seal, which this key does not open (damage), and nothing came in. */
static bool bring_in(Vault *v, const Parsed *p, uint64_t *generation, bool *damaged, char *error, size_t error_size)
{
    *damaged = false;
    const Slot *ours = slot_with(p, v->keys->salt);
    if (!ours || !equal_secret(ours->check, v->keys->check, 16)) {
        say(error, error_size, (v->keys->kind == 2 || v->keys->kind == 3) ? "The vault was saved elsewhere with a new recovery code since it was opened by "
            "the old one: close and open it again%s%s" : "The vault was saved elsewhere with another master password since it was opened: "
            "close and open it again%s%s", NULL, NULL);
        return false;
    }
    uint8_t ways[32];
    ways_digest(p, ways);
    if (v->slots_changed && memcmp(ways, v->slots_seen, 32)) {
        say(error, error_size, "Not changed: a recovery code or master password was changed elsewhere since this vault was "
            "opened. Close and open it again, then make the change. Nothing was changed%s%s", NULL, NULL);
        return false;
    }
    Arena theirs = {0};
    const char *why;
    uint8_t their_data[32];
    Json *other = unseal(p, v->keys, &theirs, &why, their_data);
    bool ok = true;
    if (other && !vault_merge(v, other, NULL, NULL, NULL)) {
        say(error, error_size, "Out of memory while bringing in what was saved elsewhere: nothing was saved%s%s", NULL, NULL);
        ok = false;
    } else if (other && (p->format == 2 || p->format == 4) && !v->slots_changed) adopt(v, p, their_data);
    wipe(their_data, sizeof their_data);
    arena_wipe(&theirs);
    if (!other && !strcmp(why, "its sealed contents do not open (damaged)")) *damaged = true;
    else if (!other) {
        say(error, error_size, "Not saved: the vault on disk changed and could not be read (%s). Nothing was changed%s", why, NULL);
        ok = false;
    }
    if (ok && p->generation > *generation) *generation = p->generation;
    return ok;
}

/* The vault file damaged on disk (kept aside already): saves made elsewhere since this copy was read may be only in
   backups. The newest backup after this copy's save that is whole comes in first; one that cannot be read, or is not
   ours to read, refuses the save rather than be dropped. */
static bool bring_in_backup(Vault *v, uint64_t *generation, char *error, size_t error_size)
{
    size_t n;
    Name *names = list_backups(v->path, &n);
    char dir[4200], file[4600];
    backups_folder(v->path, dir, sizeof dir);
    bool ok = true;
    for (size_t i = 0; i < n && name_generation(names[i].name) > v->generation; i++) {
        uint8_t *bytes = NULL;
        size_t size;
        Parsed p;
        snprintf(file, sizeof file, "%s/%s", dir, names[i].name);
        if (!read_file(file, &bytes, &size)) {
            if (errno == ENOENT) continue;
            say(error, error_size, "Not saved: the vault on disk is damaged, and its newer backup %s could not be read, so a save "
                "would drop it. Nothing was changed%s", names[i].name, NULL);
            ok = false;
            break;
        }
        const char *bad = parse(bytes, size, &p);
        bool damaged = bad != NULL;
        if (bad && not_ours(bad)) {
            say(error, error_size, "Not saved: the vault on disk is damaged, and its newer backup %s is not one this program "
                "reads (%s). Nothing was changed", names[i].name, not_ours(bad));
            ok = false;
        } else if (!bad) ok = bring_in(v, &p, generation, &damaged, error, error_size);
        free(bytes);
        if (!ok || !damaged) break;
    }
    free(names);
    return ok;
}

/* What this copy now stands on: the file just written. */
static void written(Vault *v, const uint8_t *data, size_t size)
{
    Parsed q;
    if (!parse(data, size, &q)) seen(v, &q);
    v->slots_changed = false;   /* its ways in are on disk now: a change made elsewhere later stands at the next save */
}

static bool record_copy(const char *path, uint64_t generation, const char *how, const char *place, const uint8_t *sha, uint64_t into);

/* A copy merged in is recorded once a save holds it, with that save's number: never before (a failed save would leave
   the record claiming a save that holds nothing of the copy, and save-copy would then write over its edits). */
static void merged_saved(Vault *v)
{
    if (!v->merged_from) return;
    record_copy(v->path, v->merged_save, "merged", v->merged_from, v->merged_sum, v->generation);
    v->merged_from = NULL;
}

bool vault_save(Vault *v, char *error, size_t error_size)
{
    int lock;
    if (!v->doc || !v->keys) { say(error, error_size, "Open the vault first: nothing was saved%s%s", NULL, NULL); return false; }
    if (v->hold[0]) { say(error, error_size, "Not saved: %s. Nothing was changed%s", v->hold, NULL); return false; }
    if (!lock_vault(v->path, &lock)) { say(error, error_size, "Could not lock %s: %s", v->path, strerror(errno)); return false; }
    bool ok = false;
    uint8_t *disk = NULL, *data = NULL;
    size_t disk_size, size;
    Parsed p;
    uint64_t generation = v->generation;
    const bool read = read_file(v->path, &disk, &disk_size);
    if (!read && errno != ENOENT) { say(error, error_size, "Could not read %s to bring in what was saved elsewhere: %s", v->path, strerror(errno)); goto done; }
    const char *damage = read ? parse(disk, disk_size, &p) : NULL;
    const char *foreign = not_ours(damage);
    if (foreign) { say(error, error_size, "Not saved: the vault on disk is not one this program writes over (%s). Nothing was changed%s", foreign, NULL); goto done; }
    bool damaged = damage != NULL;   /* damaged on disk since it was read (cut short, bytes changed) */
    /* saved elsewhere since this copy was read (another generation, or the same one written by another program): its
       changes come in before this copy is written over it */
    if (!damage && read && (p.generation != v->generation || memcmp(p.sealed + p.sealed_size, v->trailer, 32)) &&
        !bring_in(v, &p, &generation, &damaged, error, error_size))
        goto done;
    if (damaged) {   /* kept beside it once, then written over, after what newer backups hold */
        char aside[4700];
        if (!set_aside(v->path, aside, sizeof aside)) {
            say(error, error_size, "The vault on disk is damaged and could not be kept aside before saving over it: %s%s", strerror(errno), NULL);
            goto done;
        }
        if (!bring_in_backup(v, &generation, error, error_size)) goto done;
    }
    const Json *bad = json_unreadable(v->doc);
    if (bad) {   /* text that is not UTF-8 would make a vault that does not open again: nothing is written */
        char named[200] = "the vault";
        for (Json *it = vault_items(v)->child; it; it = it->next) {
            if (!json_unreadable(it)) continue;
            const char *name = json_string(it, "name");
            size_t w = (size_t)snprintf(named, sizeof named, "the item \"");
            for (const unsigned char *c = (const unsigned char *)(name ? name : ""); *c && w + 8 < sizeof named; c++)
                named[w++] = *c >= 0x20 && *c < 0x7f ? (char)*c : '?';
            snprintf(named + w, sizeof named - w, "\"");
            break;
        }
        say(error, error_size, "Not saved: %s holds text that is not UTF-8, and the vault would not open again. Change it, "
            "then save%s", named, NULL);
        goto done;
    }
    generation++;
    const char *unmade = seal(v, generation, &data, &size);
    if (unmade) { say(error, error_size, "Not saved: %s. Nothing was changed%s", unmade, NULL); goto done; }
    char backup[4600];
    if (!write_backup(v->path, data, size, generation, backup, error, error_size)) goto done;
    if (!write_whole(v->path, data, size, error, error_size)) {
        uint8_t *now = NULL;
        size_t now_size = 0;   /* renamed already (only the folder flush failed): the file holds this save */
        if (read_file(v->path, &now, &now_size) && now_size == size && !memcmp(now, data, size)) {
            v->generation = generation;
            merged_saved(v);
            written(v, data, size);
        } else if (v->slots_changed) unlink(backup);   /* keyed to a secret never in force: repair would refuse the one that is */
        free(now);
        goto done;
    }
    v->generation = generation;
    merged_saved(v);
    written(v, data, size);
    v->saved = (int64_t)time(NULL);
    prune_backups(v->path);
    ok = true;
done:
    free(disk);
    free(data);
    unlock_vault(lock);
    return ok;
}

static bool put_slot2(Vault *v, const VaultKeys *k, const uint8_t data[32]);

bool vault_change_password_kf(Vault *v, const char *password, size_t password_size, const char *keyfile, uint32_t memory_kib,
                              char *error, size_t error_size)
{
    /* what was saved elsewhere comes in under the old key first: after the change the file on disk no longer opens with it */
    int lock;
    if (!v->doc || !v->keys) { say(error, error_size, "Open the vault first: nothing was changed%s%s", NULL, NULL); return false; }
    if (!password_size) { say(error, error_size, "Choose a master password: an empty one would open the vault on Enter alone. Nothing was changed%s%s", NULL, NULL); return false; }
    if (!lock_vault(v->path, &lock)) { say(error, error_size, "Could not lock %s: %s", v->path, strerror(errno)); return false; }
    uint8_t *disk = NULL;
    size_t disk_size;
    Parsed p;
    const bool read = read_file(v->path, &disk, &disk_size);
    if (!read && errno != ENOENT) {
        say(error, error_size, "Could not read %s to bring in what was saved elsewhere: %s", v->path, strerror(errno));
        unlock_vault(lock);
        return false;
    }
    if (read && !parse(disk, disk_size, &p) && (p.generation != v->generation || memcmp(p.sealed + p.sealed_size, v->trailer, 32)) &&
        slot_with(&p, v->keys->salt) && equal_secret(slot_with(&p, v->keys->salt)->check, v->keys->check, 16)) {
        /* its items, and its ways in (a code made there is then known here: kept or said to be dropped) */
        Arena theirs = {0};
        const char *why;
        uint8_t their_data[32];
        Json *other = unseal(&p, v->keys, &theirs, &why, their_data);
        const bool merged = other && vault_merge(v, other, NULL, NULL, NULL);
        if (merged) {
            if (p.format == 2 || p.format == 4) adopt(v, &p, their_data);
            seen(v, &p);
            if (p.generation > v->generation) v->generation = p.generation;
        }
        wipe(their_data, sizeof their_data);
        arena_wipe(&theirs);
        if (other && !merged) {
            free(disk);
            unlock_vault(lock);
            say(error, error_size, "Out of memory while bringing in what was saved elsewhere: nothing was changed%s%s", NULL, NULL);
            return false;
        }
    }
    free(disk);
    unlock_vault(lock);
    VaultKeys old = *v->keys;
    uint8_t *old_slots = v->slots_bytes ? malloc(v->slots_bytes) : NULL;
    if (v->slots_bytes && !old_slots) { wipe(&old, sizeof old); say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
    if (v->slots_bytes) memcpy(old_slots, v->slots_raw, v->slots_bytes);
    const size_t old_bytes = v->slots_bytes;
    const uint32_t old_count = v->slot_count;
    const int old_format = v->format;
    const bool old_changed = v->slots_changed, had_code = vault_has_code(v);
    VaultPqSlot kept_pq;
    const bool keep_pq = find_pq_slot(v, &kept_pq);
    const uint64_t before = v->generation;
    if (error && error_size) error[0] = 0;   /* on success: empty, or what the change did besides */
    bool ok = new_keys(v, password, password_size, keyfile, memory_kib ? memory_kib : VAULT_MEMORY_KIB, error, error_size);
    if (ok && old_format == 2 && old.kind == 2 && !keyfile) {
        /* legacy Format 2 opened by its Format 2 recovery code: rotate data key and re-wrap legacy code slot */
        ok = random_bytes(v->keys->data, 32);
        v->keys->kind = 1;
        blake2b(v->keys->enc, 32, v->keys->data, 32, "vault encrypt", 13);
        slots_set(v, NULL, 0, 0);
        ok = ok && put_slot2(v, v->keys, v->keys->data) && put_slot2(v, &old, v->keys->data);
        if (!ok) say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL);
        v->slots_changed = true;
    } else if (ok) {
        /* Unified Format 4: always rotate to a fresh 256-bit data key, wrap for new master password (+ optional
           keyfile), and automatically re-encapsulate to the existing PQ ML-KEM-1024 recovery slot if one exists so
           the printed recovery code keeps working across password changes. */
        ok = random_bytes(v->keys->data, 32);
        blake2b(v->keys->enc, 32, v->keys->data, 32, "vault encrypt", 13);
        v->format = 4;
        slots_set(v, NULL, 0, 0);
        ok = ok && put_slot4_pass(v, v->keys, v->keys->data);
        if (ok && keep_pq) ok = put_slot4_pq(v, &kept_pq, v->keys->data);
        if (!ok) say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL);
        v->slots_changed = true;
    }
    ok = ok && vault_save(v, error, error_size);
    const bool held = !ok && v->generation != before;   /* in place, only its folder flush failed: the file holds the new key */
    if (!ok && !held) {
        *v->keys = old;
        slots_set(v, old_slots, old_bytes, old_count);
        v->format = old_format;
        v->slots_changed = old_changed;
    } else {
        if (old.pq_dk) wipe(old.pq_dk, MLKEM1024_DK);
        v->keys->pq_dk = NULL;
        v->by_code = false;
    }
    free(old_slots);
    static const char DROPPED[] = "The legacy format 2 recovery code made before no longer opens the vault: a new master password gives the "
                                  "vault a new key, and a legacy code could not be wrapped for it. Make a new post-quantum recovery code";
    const bool dropped = (ok || held) && had_code && !vault_has_code(v);
    if (held && error && error_size) {
        char why[600];
        snprintf(why, sizeof why, "%s", error);
        if (dropped) say(error, error_size, "The new master password is in force (the vault file holds it). %s. But: %s", DROPPED, why);
        else say(error, error_size, "The new master password is in force (the vault file holds it), but: %s%s", why, NULL);
    } else if (dropped) say(error, error_size, "%s%s", DROPPED, NULL);
    wipe(&old, sizeof old);
    return ok;
}

bool vault_change_password(Vault *v, const char *password, size_t password_size, uint32_t memory_kib, char *error, size_t error_size)
{
    return vault_change_password_kf(v, password, password_size, NULL, memory_kib, error, error_size);
}

/* Legacy Format 2 slot (only kept for Format 2 recovery -> new password path). */
static bool put_slot2(Vault *v, const VaultKeys *k, const uint8_t data[32])
{
    uint8_t s[SLOT] = {0}, wrap[32], ad[80];
    put32(s, k->kind); put32(s + 4, k->memory_kib); put32(s + 8, k->passes); put32(s + 12, k->lanes);
    memcpy(s + 16, k->salt, 16);
    memcpy(s + 32, k->check, 16);
    if (!random_bytes(s + 48, 24)) return false;
    blake2b(wrap, 32, k->master, 32, "vault wrap", 10);
    memcpy(ad, MAGIC2, 8);
    memcpy(ad + 8, s, 72);
    xchacha20poly1305_seal(wrap, s + 48, ad, sizeof ad, data, 32, s + 72);
    wipe(wrap, sizeof wrap);
    return slots_append(v, s, SLOT);
}

bool vault_has_code(const Vault *v)
{
    if (v->format == 4) {
        VaultPqSlot dummy;
        return find_pq_slot(v, &dummy);
    }
    if (v->format == 2 && v->slots_raw)
        for (uint32_t i = 0; i < v->slot_count && (size_t)(i + 1) * SLOT <= v->slots_bytes; i++)
            if (get32(v->slots_raw + (size_t)i * SLOT) == 2) return true;
    return false;
}

bool vault_has_keyfile(const Vault *v)
{
    if (v->keys && v->keys->has_keyfile) return true;
    if (v->format == 4 && v->slots_raw) {
        size_t off = 0;
        for (uint32_t i = 0; i < v->slot_count && off + SLOT4_HDR <= v->slots_bytes; i++) {
            uint32_t kind = get32(v->slots_raw + off), blen = get32(v->slots_raw + off + 4);
            if (v->slots_bytes - off - SLOT4_HDR < blen) break;
            if (kind == 4) return true;
            off += SLOT4_HDR + blen;
        }
    }
    return false;
}

bool vault_code_sheet(const char *code, const char *path, int64_t now, char *out, size_t size)
{
    const char *slash = path ? strrchr(path, '/') : NULL, *name = slash ? slash + 1 : path ? path : "";
    char day[16] = "";
    struct tm t;
    const time_t when = (time_t)now;
    if (gmtime_r(&when, &t)) strftime(day, sizeof day, "%Y-%m-%d", &t);
    if (!code || strlen(code) != VAULT_CODE_TEXT - 1 || !size) { if (size) out[0] = 0; return false; }
    int n = snprintf(out, size,
        "VAULT RECOVERY CODE (256-bit, post-quantum ML-KEM-1024)\n"
        "\n"
        "    %s\n"
        "\n"
        "What it opens: the vault file \"%.200s\" and its copies, made or saved\n"
        "from %s (UTC) on, on any device, without the master password. Whoever\n"
        "holds this page holds every password in that vault.\n"
        "\n"
        "Its check: the code's last characters check the others, so a mistyped\n"
        "code is told at once. Case does not matter; I and L read as 1, O as 0;\n"
        "the dashes may be left out.\n"
        "\n"
        "How to use it: on vault's lock screen choose \"Open with the recovery\n"
        "code\" (in a terminal: vault recover), type this code, then choose a\n"
        "new master password.\n"
        "\n"
        "Where to keep it: on paper, away from this device and its copies: a\n"
        "locked drawer, a safe, with your will. Not in a photo, a note, an email\n"
        "or a cloud folder. If a file of this page was saved to print it, delete\n"
        "that file once it is printed.\n"
        "\n"
        "Changing your master password keeps this recovery code working.\n"
        "A new code replaces this one: then this page opens only copies and\n"
        "backups saved before the new code.\n",
        code, name, day[0] ? day : "today");
    if (n < 0 || (size_t)n >= size) { wipe(out, size); out[0] = 0; return false; }
    return true;
}

bool vault_code_new(Vault *v, const uint8_t *random32, uint32_t memory_kib, char text[VAULT_CODE_TEXT], char *error, size_t error_size)
{
    if (!v->keys || !v->doc) { say(error, error_size, "Open the vault first%s%s", NULL, NULL); return false; }
    if (v->by_code || v->keys->kind == 2 || v->keys->kind == 3) {   /* the master password's key is needed to wrap the new data key for it */
        say(error, error_size, "Set a new master password first: the vault was opened by its recovery code%s%s", NULL, NULL);
        return false;
    }
    const uint32_t memory = memory_kib ? memory_kib : VAULT_MEMORY_KIB;
    if (!settings_ok(memory, VAULT_PASSES, VAULT_LANES)) {   /* a slot no reader opens would lock the vault */
        say(error, error_size, "That key memory is outside what vault opens (%s to %s): no code was made", "32 KiB", "4 GiB");
        return false;
    }
    if (!v->code_pending && !(v->code_pending = arena_alloc(&v->key_arena, sizeof *v->code_pending))) {
        say(error, error_size, "Out of memory%s%s", NULL, NULL);
        return false;
    }
    uint8_t raw[35], dz[64];
    char canon[57];
    if (random32) memcpy(raw, random32, 32);
    else if (!random_bytes(raw, 32)) { say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL); return false; }
    blake2b(raw + 32, 3, "vault pqcode", 12, raw, 32);
    for (size_t i = 0; i < 56; i++) {   /* Crockford's base32, 5 bits a character, the first byte's top bit first */
        unsigned value = 0;
        for (size_t b = 0; b < 5; b++) {
            const size_t bit = i * 5 + b;
            value = value << 1 | (unsigned)(raw[bit / 8] >> (7 - bit % 8) & 1);
        }
        canon[i] = CROCKFORD[value];
    }
    canon[56] = 0;
    VaultPqSlot pq = {.memory_kib = memory, .passes = VAULT_PASSES, .lanes = VAULT_LANES};
    uint8_t *dk = secret_alloc(MLKEM1024_DK);
    const bool ok = dk && random_bytes(pq.salt, 16) &&
                    argon2id(canon, 56, pq.salt, 16, NULL, 0, NULL, 0, pq.memory_kib, pq.passes, pq.lanes, dz, 64);
    if (ok) {
        mlkem1024_keypair_derand(dz, dz + 32, pq.ek, dk);
        *v->code_pending = pq;
        v->code_waiting = true;
        size_t w = 0;
        for (size_t i = 0; i < 56; i++) { if (i && i % 4 == 0) text[w++] = '-'; text[w++] = canon[i]; }
        text[w] = 0;
    } else say(error, error_size, "No key for the code (random bytes or memory)%s%s", NULL, NULL);
    secret_free(dk, MLKEM1024_DK);
    wipe(dz, sizeof dz);
    wipe(&pq, sizeof pq);
    wipe(raw, sizeof raw);
    wipe(canon, sizeof canon);
    return ok;
}

bool vault_code_keep(Vault *v, char *error, size_t error_size)
{
    if (!v->keys || !v->doc) { say(error, error_size, "Open the vault first%s%s", NULL, NULL); return false; }
    if (!v->code_waiting || !v->code_pending) { say(error, error_size, "No new recovery code is waiting: make one first%s%s", NULL, NULL); return false; }
    if (v->by_code || v->keys->kind == 2 || v->keys->kind == 3) {
        say(error, error_size, "Set a new master password first: the vault was opened by its recovery code%s%s", NULL, NULL);
        return false;
    }
    if (error && error_size) error[0] = 0;   /* on success: empty, or what went wrong after the code was in force */
    VaultPqSlot pq = *v->code_pending;
    VaultKeys old = *v->keys;
    uint8_t *old_slots = v->slots_bytes ? malloc(v->slots_bytes) : NULL;
    if (v->slots_bytes && !old_slots) { wipe(&old, sizeof old); say(error, error_size, "Out of memory%s%s", NULL, NULL); return false; }
    if (v->slots_bytes) memcpy(old_slots, v->slots_raw, v->slots_bytes);
    const size_t old_bytes = v->slots_bytes;
    const uint32_t old_count = v->slot_count;
    const int old_format = v->format;
    const bool old_changed = v->slots_changed;
    /* a new data key every time, wrapped for the master password (its slot's salt, check, settings and keyfile flag
       stay) and encapsulated to the new PQ code's ML-KEM-1024 ek: the old code opens nothing saved after */
    bool ok = random_bytes(v->keys->data, 32);
    slots_set(v, NULL, 0, 0);
    v->keys->kind = v->keys->has_keyfile ? 4 : 1;
    v->format = 4;
    blake2b(v->keys->enc, 32, v->keys->data, 32, "vault encrypt", 13);
    ok = ok && put_slot4_pass(v, v->keys, v->keys->data) && put_slot4_pq(v, &pq, v->keys->data);
    v->slots_changed = true;
    if (!ok) say(error, error_size, "The system gave no random bytes%s%s", NULL, NULL);
    const uint64_t before = v->generation;
    ok = ok && vault_save(v, error, error_size);
    const bool held = !ok && v->generation != before;   /* in place, only its folder flush failed: the file holds the code */
    if (held && error && error_size) {
        char why[600];
        snprintf(why, sizeof why, "%s", error);
        say(error, error_size, "The recovery code is in force (the vault file holds it), but: %s%s", why, NULL);
    }
    ok = ok || held;
    if (!ok) {   /* nothing in force: the code made still waits, and the one before still opens the vault */
        *v->keys = old;
        slots_set(v, old_slots, old_bytes, old_count);
        v->format = old_format;
        v->slots_changed = old_changed;
    } else {
        wipe(v->code_pending, sizeof *v->code_pending);
        v->code_waiting = false;
    }
    free(old_slots);
    wipe(&old, sizeof old);
    wipe(&pq, sizeof pq);
    return ok;
}

bool vault_verify_kf(Vault *v, const char *password, size_t password_size, const char *keyfile)
{
    if (!v->keys) return false;
    VaultKeys k = {.memory_kib = v->keys->memory_kib, .passes = v->keys->passes, .lanes = v->keys->lanes};
    memcpy(k.salt, v->keys->salt, 16);
    uint8_t want[16];
    memcpy(want, v->keys->check, 16);
    bool need_kf = v->keys->has_keyfile;
    if (v->format == 4 && v->slots_raw) {
        size_t off = 0;
        for (uint32_t i = 0; i < v->slot_count && off + SLOT4_HDR <= v->slots_bytes; i++) {
            uint32_t kind = get32(v->slots_raw + off), blen = get32(v->slots_raw + off + 4);
            if (v->slots_bytes - off - SLOT4_HDR < blen) break;
            if ((kind == 1 || kind == 4) && blen == SLOT4_PASS_BODY) {
                const uint8_t *b = v->slots_raw + off + SLOT4_HDR;
                k.memory_kib = get32(b); k.passes = get32(b + 4); k.lanes = get32(b + 8);
                memcpy(k.salt, b + 12, 16);
                memcpy(want, b + 28, 16);
                need_kf = kind == 4;
                break;
            }
            off += SLOT4_HDR + blen;
        }
    } else if (v->format == 2 && v->slots_raw) {
        for (uint32_t i = 0; i < v->slot_count && (size_t)(i + 1) * SLOT <= v->slots_bytes; i++)
            if (get32(v->slots_raw + (size_t)i * SLOT) == 1) {
                const uint8_t *s = v->slots_raw + (size_t)i * SLOT;
                k.memory_kib = get32(s + 4); k.passes = get32(s + 8); k.lanes = get32(s + 12);
                memcpy(k.salt, s + 16, 16);
                memcpy(want, s + 32, 16);
                need_kf = false;
                break;
            }
    }
    if (need_kf) {
        if (keyfile && *keyfile) {
            char ignore[200];
            if (!vault_keyfile_hash(keyfile, k.keyfile, ignore, sizeof ignore)) { wipe(&k, sizeof k); return false; }
            k.has_keyfile = true;
        } else if (v->keys->has_keyfile) {
            memcpy(k.keyfile, v->keys->keyfile, 32);
            k.has_keyfile = true;
        } else { wipe(&k, sizeof k); return false; }
    }
    Forms f;
    bool ok = false;
    int n = password_forms(password, password_size, &f);
    for (int i = 0; i < n && !ok; i++) ok = derive(&k, f.text[i], f.length[i]) && equal_secret(k.check, want, 16);
    forms_free(&f);
    wipe(&k, sizeof k);
    return ok;
}

bool vault_verify(Vault *v, const char *password, size_t password_size)
{
    return vault_verify_kf(v, password, password_size, NULL);
}

void vault_close(Vault *v)
{
    free(v->slots_raw);
    arena_wipe(&v->arena);
    arena_wipe(&v->key_arena);
    *v = (Vault){0};
}

bool vault_present(const char *path)
{
    if (!access(path, F_OK)) return true;
    size_t n;
    free(list_backups(path, &n));
    return n > 0;
}

bool vault_check(const char *path, Buf *report)
{
    char line[5000];
    uint8_t *data;
    size_t size;
    Parsed p;
    bool whole = false;
    if (!read_file(path, &data, &size)) snprintf(line, sizeof line, "vault    %s: %s\n", path, strerror(errno));
    else {
        const char *why = parse(data, size, &p);
        whole = !why;
        if (why && not_ours(why)) snprintf(line, sizeof line, "vault    %s: not read, %s\n", path, not_ours(why));
        else if (why) snprintf(line, sizeof line, "vault    %s: DAMAGED, %s\n", path, why);
        else {
            const bool mib = p.memory_kib % 1024 == 0;
            snprintf(line, sizeof line, "vault    %s: whole, format %d, save %llu, %zu bytes, key Argon2id %u %s x %u passes x %u lanes\n",
                     path, p.format, (unsigned long long)p.generation, size, mib ? p.memory_kib / 1024 : p.memory_kib, mib ? "MiB" : "KiB",
                     p.passes, p.lanes);
            if (p.memory_kib < VAULT_MEMORY_KIB || p.passes < VAULT_PASSES) {
                size_t n = strlen(line);
                snprintf(line + n, sizeof line - n, "key      WEAKER than vault's own (256 MiB x 3 passes); a new master password, or the "
                         "same one set again (vault passwd), raises it\n");
            }
            size_t n = strlen(line);
            if (slot_kind(&p, 4)) {
                snprintf(line + n, sizeof line - n, "keyfile  required (256-bit secret mixed into Argon2id)\n");
                n = strlen(line);
            }
            snprintf(line + n, sizeof line - n, slot_kind(&p, 3) ? "recovery a code is set (post-quantum ML-KEM-1024, 256-bit): it opens the vault without the master password and survives password changes\n"
                     : slot_kind(&p, 2) ? "recovery a code is set (legacy format 2): it opens the vault without the master password\n"
                     : "recovery none: a forgotten master password cannot be got round (vault recovery makes a code)\n");
        }
        free(data);
    }
    buf_str(report, line);
    size_t n, good = 0;
    Name *names = list_backups(path, &n);
    char dir[4200], file[4600];
    backups_folder(path, dir, sizeof dir);
    for (size_t i = 0; i < n; i++) {
        snprintf(file, sizeof file, "%s/%s", dir, names[i].name);
        data = NULL;
        bool fine = read_file(file, &data, &size) && !parse(data, size, &p);
        if (fine) { free(data); good++; }
        else { if (data) free(data); snprintf(line, sizeof line, "backup   %s: DAMAGED\n", names[i].name); buf_str(report, line); }
    }
    snprintf(line, sizeof line, "backups  %zu whole of %zu, newest %s\n", good, n, n ? names[0].name : "none");
    buf_str(report, line);
    free(names);
    char copies[400];
    vault_copy_said(path, (int64_t)time(NULL), copies, sizeof copies);
    snprintf(line, sizeof line, "copies   %s\n", copies);
    buf_str(report, line);
    return whole;
}

/* A backup's save time from its name (YYYYMMDDTHHMMSSZ-g...), Unix seconds; 0 when not so named. The civil-date
   arithmetic is Howard Hinnant's days_from_civil, so no time zone or timegm is needed. */
static int64_t civil_seconds(int y, int mo, int d, int h, int mi, int s)
{
    y -= mo <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400;
    int64_t doy = (153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s;
}

static int64_t name_time(const char *n)
{
    int y, mo, d, h, mi, s;
    if (sscanf(n, "%4d%2d%2dT%2d%2d%2dZ", &y, &mo, &d, &h, &mi, &s) != 6) return 0;
    return civil_seconds(y, mo, d, h, mi, s);
}

static void ago(int64_t then, int64_t now, char *out, size_t size)
{
    if (then <= 0) snprintf(out, size, "at a time not recorded");
    else if (then > now + 300) snprintf(out, size, "later than this device's clock says it is now");
    else if (now - then < 86400) snprintf(out, size, "under a day ago");
    else snprintf(out, size, "%lld days ago", (long long)((now - then) / 86400));
}

bool vault_facts(const char *path, int64_t now, Buf *report, uint32_t *memory_kib)
{
    char line[700], when[80], newest[80], oldest[80];
    uint8_t *data = NULL;
    size_t size;
    Parsed p;
    bool whole = false;
    *memory_kib = 0;
    if (!read_file(path, &data, &size))
        snprintf(line, sizeof line, "vault: %s\n", errno == ENOENT ? "no vault file here" : "the vault file could not be read");
    else {
        const char *why = parse(data, size, &p);
        if (why && not_ours(why)) snprintf(line, sizeof line, "vault: not read, %s\n", not_ours(why));
        else if (why) snprintf(line, sizeof line, "vault: DAMAGED, %s\n", why);
        else {
            whole = true;
            *memory_kib = p.memory_kib;
            ago(p.saved, now, when, sizeof when);
            bool mib = p.memory_kib % 1024 == 0;
            snprintf(line, sizeof line, "vault: whole, format %c, key Argon2id %u %s x %u passes x %u lanes, saved %s\n", data[6],
                     mib ? p.memory_kib / 1024 : p.memory_kib, mib ? "MiB" : "KiB", p.passes, p.lanes, when);
            if (p.memory_kib < VAULT_MEMORY_KIB || p.passes < VAULT_PASSES) {   /* a setting a save keeps: say it */
                size_t n = strlen(line);
                snprintf(line + n, sizeof line - n, "key setting: WEAKER than vault's own (256 MiB x 3 passes); a new master password, or "
                         "the same one set again (vault passwd), raises it\n");
            }
            size_t n = strlen(line);
            snprintf(line + n, sizeof line - n, "recovery code: %s\n",
                     slot_kind(&p, 3) ? "set (post-quantum ML-KEM-1024, 256-bit)" : slot_kind(&p, 2) ? "set (legacy)" : "none (a forgotten master password loses the vault)");
        }
    }
    free(data);
    buf_str(report, line);
    size_t n, good = 0;
    Name *names = list_backups(path, &n);
    char dir[4200], file[4600];
    backups_folder(path, dir, sizeof dir);
    int64_t first = 0, last = 0;
    for (size_t i = 0; i < n; i++) {
        snprintf(file, sizeof file, "%s/%s", dir, names[i].name);
        data = NULL;
        if (read_file(file, &data, &size) && !parse(data, size, &p)) good++;
        free(data);
        int64_t t = name_time(names[i].name);
        if (t && (!first || t < first)) first = t;
        if (t > last) last = t;
    }
    free(names);
    ago(last, now, newest, sizeof newest);
    ago(first, now, oldest, sizeof oldest);
    if (!n) snprintf(line, sizeof line, "backups on this device: none\n");
    else snprintf(line, sizeof line, "backups on this device: %zu, %s; newest %s, oldest %s\n", n,
                  good == n ? "all whole" : "SOME DAMAGED", newest, oldest);
    if (n && good != n) {
        size_t at = strlen(line) - 1;
        snprintf(line + at, sizeof line - at, " (%zu whole)\n", good);
    }
    buf_str(report, line);
    char copies[400];
    vault_copy_said(path, now, copies, sizeof copies);
    snprintf(line, sizeof line, "copies: %s\n", copies);
    buf_str(report, line);
    return whole;
}

/* ---- items ---- */

Json *vault_new_item(Vault *v, int type, const char *name)
{
    Arena *a = &v->arena;
    Json *item = json_new(a, J_OBJECT);
    char id[37], now[32];
    vault_uuid(id);
    vault_now(now);
    json_add(item, "id", json_new_string(a, id), a);
    json_add(item, "organizationId", json_new(a, J_NULL), a);
    json_add(item, "folderId", json_new(a, J_NULL), a);
    Json *t = json_new(a, J_NUMBER);
    char digits[4];
    snprintf(digits, sizeof digits, "%d", type);
    t->text = arena_strndup(a, digits, strlen(digits));
    t->length = strlen(digits);
    json_add(item, "type", t, a);
    Json *zero = json_new(a, J_NUMBER);
    zero->text = arena_strndup(a, "0", 1);
    zero->length = 1;
    json_add(item, "reprompt", zero, a);
    json_add(item, "name", json_new_string(a, name ? name : ""), a);
    json_add(item, "notes", json_new(a, J_NULL), a);
    json_add(item, "favorite", json_new(a, J_FALSE), a);
    json_add(item, "fields", json_new(a, J_ARRAY), a);
    if (type == ITEM_LOGIN) {
        Json *login = json_new(a, J_OBJECT);
        json_add(login, "uris", json_new(a, J_ARRAY), a);
        json_add(login, "username", json_new(a, J_NULL), a);
        json_add(login, "password", json_new(a, J_NULL), a);
        json_add(login, "totp", json_new(a, J_NULL), a);
        json_add(item, "login", login, a);
    } else if (type == ITEM_NOTE) {
        Json *note = json_new(a, J_OBJECT);
        Json *z = json_copy(a, zero);
        json_add(note, "type", z, a);
        json_add(item, "secureNote", note, a);
    } else if (type == ITEM_CARD) {
        Json *card = json_new(a, J_OBJECT);
        const char *keys[] = {"cardholderName", "brand", "number", "expMonth", "expYear", "code"};
        for (int i = 0; i < 6; i++) json_add(card, keys[i], json_new(a, J_NULL), a);
        json_add(item, "card", card, a);
    } else if (type == ITEM_IDENTITY) {
        Json *who = json_new(a, J_OBJECT);
        const char *keys[] = {"title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city",
                              "state", "postalCode", "country", "company", "email", "phone", "ssn", "username",
                              "passportNumber", "licenseNumber"};
        for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) json_add(who, keys[i], json_new(a, J_NULL), a);
        json_add(item, "identity", who, a);
    }
    json_add(item, "collectionIds", json_new(a, J_NULL), a);
    json_add(item, "revisionDate", json_new_string(a, now), a);
    json_add(item, "creationDate", json_new_string(a, now), a);
    json_add(item, "deletedDate", json_new(a, J_NULL), a);
    return json_add(vault_items(v), NULL, item, a);
}

/* An item's earlier revisions (its revisionDate before each edit, newest first, at most LINEAGE): what a merge reads to
   tell a version grown from another from one edited apart. */
enum { LINEAGE = 64 };   /* edits remembered per item: a chosen count, not derived */

/* A version of an item: its revisionDate, a space, and 32 hex digits of a BLAKE2b-128 (keyed "vault version") of what
   it holds without its stamps (FORMAT.md spells the encoding out). Two versions stamped the same millisecond (a coarse
   clock, two devices) differ by what they hold, so neither is taken for the other. */
static void digest_value(Blake2b *s, const Json *j, const char *const *skip);
static bool skipped(const char *key, const char *const *skip)
{
    for (; skip && *skip; skip++) if (key && !strcmp(key, *skip)) return true;
    return false;
}
static void digest_tag(Blake2b *s, char tag, uint32_t n)
{
    uint8_t b[5] = {(uint8_t)tag};
    put32(b + 1, n);
    blake2b_update(s, b, 5);
}
static void digest_value(Blake2b *s, const Json *j, const char *const *skip)
{
    static const char *const login_stamps[] = {"passwordRevisionDate", NULL}, *const used[] = {"lastUsedDate", NULL};
    uint32_t n = 0;
    switch (j->type) {
    case J_NULL: blake2b_update(s, "n", 1); return;
    case J_FALSE: blake2b_update(s, "f", 1); return;
    case J_TRUE: blake2b_update(s, "t", 1); return;
    case J_NUMBER: digest_tag(s, 'd', (uint32_t)strlen(j->text)); blake2b_update(s, j->text, strlen(j->text)); return;
    case J_STRING: digest_tag(s, 's', (uint32_t)j->length); blake2b_update(s, j->text, j->length); return;
    case J_ARRAY:
        for (const Json *c = j->child; c; c = c->next) n++;
        digest_tag(s, 'a', n);
        for (const Json *c = j->child; c; c = c->next) digest_value(s, c, skip == used ? used : NULL);
        return;
    case J_OBJECT:
        for (const Json *c = j->child; c; c = c->next) n += !skipped(c->key, skip);
        digest_tag(s, 'o', n);
        for (const Json *c = j->child; c; c = c->next) {
            if (skipped(c->key, skip)) continue;
            size_t k = c->key ? strlen(c->key) : 0;
            digest_tag(s, 'k', (uint32_t)k);
            blake2b_update(s, c->key ? c->key : "", k);
            /* inside an item: the login's password date and each history entry's date are stamps too */
            bool item = skip && skipped("vaultVersion", skip);
            digest_value(s, c, item && !strcmp(c->key, "login") ? login_stamps : item && !strcmp(c->key, "passwordHistory") ? used : NULL);
        }
        return;
    }
}

/* s, cut to fit a buffer, ends on a whole UTF-8 character: no lineage entry holds part of one */
static void whole_chars(char *s)
{
    size_t n = strlen(s), k = n;
    while (k && ((unsigned char)s[k - 1] & 0xc0) == 0x80 && n - k < 3) k--;
    if (k && (unsigned char)s[k - 1] >= 0xc0) {
        unsigned c = (unsigned char)s[k - 1];
        if (n - k + 1 < (c >= 0xf0 ? 4u : c >= 0xe0 ? 3u : 2u)) s[k - 1] = 0;
    }
}

/* The date part of a version: vault's own dates are 24 bytes; a longer one (an export's) is cut to 32, so a version
   always ends in its digest. */
static void date_part(const char *rev, char out[33])
{
    snprintf(out, 33, "%s", rev ? rev : "");
    whole_chars(out);
}

static void version_of(const Json *item, char out[80])
{
    static const char *const stamps[] = {"revisionDate", "vaultRevisions", "vaultVersion", NULL};
    uint8_t h[16];
    Blake2b s;
    blake2b_init(&s, sizeof h, "vault version", 13);
    digest_value(&s, item, stamps);
    blake2b_final(&s, h);
    char date[33];
    date_part(json_string(item, "revisionDate"), date);
    int w = snprintf(out, 80, "%s ", date);
    for (int i = 0; i < 16 && w > 0 && w + 2 < 80; i++) w += snprintf(out + w, 80 - (size_t)w, "%02x", h[i]);
}

void vault_item_version(const Json *item, char out[80]) { version_of(item, out); }

/* item grew from version: its lineage holds that version, or the date alone (recorded for a version that had no digest:
   an item not edited since it was made or brought in) */
static bool same_instant(const char *a, const char *b);

static bool grew_from(const Json *item, const char *version)
{
    const Json *l = json_get(item, "vaultRevisions");
    if (!version || !l || l->type != J_ARRAY) return false;
    const char *space = strchr(version, ' ');
    size_t date = space ? (size_t)(space - version) : strlen(version);
    char when[80];
    snprintf(when, sizeof when, "%.*s", (int)(date < sizeof when ? date : sizeof when - 1), version);
    for (const Json *c = l->child; c; c = c->next) {
        if (c->type != J_STRING) continue;
        if (!strcmp(c->text, version)) return true;
        if (!strchr(c->text, ' ') && (!strcmp(c->text, when) || same_instant(c->text, when))) return true;   /* a time alone */
    }
    return false;
}

static bool holds_entry(const Json *item, const char *entry)
{
    const Json *l = json_get(item, "vaultRevisions");
    if (!l || l->type != J_ARRAY) return false;
    for (const Json *c = l->child; c; c = c->next) if (c->type == J_STRING && !strcmp(c->text, entry)) return true;
    return false;
}

static void remember_revision(Arena *a, Json *item, const char *revision)
{
    if (!revision || !*revision || holds_entry(item, revision)) return;
    Json *l = json_get(item, "vaultRevisions");
    if (!l || l->type != J_ARRAY) l = json_set(a, item, "vaultRevisions", json_new(a, J_ARRAY));
    Json *s = json_new_string(a, revision);
    if (!l || !s) return;
    s->next = l->child;
    l->child = s;
    if (!l->last) l->last = s;
    size_t n = 1;
    for (Json *c = l->child; c->next; c = c->next)
        if (++n > LINEAGE) { c->next = NULL; l->last = c; break; }
}

/* Everything `from` grew from, and `from` itself, recorded as grown from by `into`. */
static void absorb(Arena *a, Json *into, const Json *from)
{
    const Json *l = json_get(from, "vaultRevisions");
    if (l && l->type == J_ARRAY)
        for (const Json *c = l->child; c; c = c->next) if (c->type == J_STRING) remember_revision(a, into, c->text);
    char version[80];
    version_of(from, version);
    remember_revision(a, into, version);
}

/* t + 1 ms for t in vault's form (YYYY-MM-DDTHH:MM:SS.mmmZ); false when t is in another form */
/* An RFC 3339 time (2001-02-03T04:05:06.123Z, any number of fraction digits, Z or an offset such as +02:00) as
   milliseconds since 1970 UTC; false when it is not one. */
/* An RFC 3339 time as whole seconds since 1970 UTC and its fraction's digits (up to 31, trailing zeros dropped). */
/* n ASCII digits at p as a number, else -1: no sign, no space (it stops at the string's end) */
static int digits_at(const char *p, int n)
{
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return -1;
        v = v * 10 + (p[i] - '0');
    }
    return v;
}

static bool instant(const char *t, int64_t *seconds, char frac[32])
{
    frac[0] = 0;
    if (!t || strlen(t) < 20 || t[4] != '-' || t[7] != '-' || (t[10] != 'T' && t[10] != 't') || t[13] != ':' || t[16] != ':')
        return false;
    const int y = digits_at(t, 4), mo = digits_at(t + 5, 2), d = digits_at(t + 8, 2), h = digits_at(t + 11, 2),
              mi = digits_at(t + 14, 2), s = digits_at(t + 17, 2);
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (y < 0 || mo < 1 || mo > 12 || d < 1 || d > days[mo - 1] + (mo == 2 && leap) || h < 0 || h > 23 || mi < 0 || mi > 59 ||
        s < 0 || s > 60)
        return false;
    const char *p = t + 19;
    size_t k = 0, digits = 0;
    if (*p == '.') {
        for (p++; *p >= '0' && *p <= '9'; p++, digits++) if (k < 31) frac[k++] = *p;
        if (!digits) return false;
        while (k && frac[k - 1] == '0') k--;
        frac[k] = 0;
    }
    int64_t offset = 0;
    if (*p == 'Z' || *p == 'z') p++;
    else if (*p == '+' || *p == '-') {
        const int oh = digits_at(p + 1, 2), om = oh < 0 || p[3] != ':' ? -1 : digits_at(p + 4, 2);
        if (oh < 0 || om < 0 || oh > 23 || om > 59) return false;
        offset = (int64_t)(oh * 60 + om) * 60 * (*p == '-' ? -1 : 1);
        p += 6;
    } else return false;
    if (*p) return false;
    *seconds = civil_seconds(y, mo, d, h, mi, s) - offset;
    return true;
}

static bool instant_ms(const char *t, int64_t *ms)   /* to the millisecond below it */
{
    int64_t s;
    char f[32];
    if (!instant(t, &s, f)) return false;
    int frac = 0;
    for (int i = 0; i < 3; i++) frac = frac * 10 + (f[0] && (size_t)i < strlen(f) ? f[i] - '0' : 0);
    *ms = s * 1000 + frac;
    return true;
}

/* Which of two times is later, compared as instants: >0 a, <0 b, 0 the same instant. A time that does not read is older
   than any that does; two that do not read are the same. */
static int time_order(const char *a, const char *b)
{
    int64_t x = 0, y = 0;
    char fx[32], fy[32];
    bool ax = instant(a, &x, fx), by = instant(b, &y, fy);
    if (!ax || !by) return (int)ax - (int)by;
    if (x != y) return x < y ? -1 : 1;
    size_t lx = strlen(fx), ly = strlen(fy);
    for (size_t i = 0; i < lx || i < ly; i++) {   /* the fractions digit by digit, the shorter one ending in zeros */
        char cx = i < lx ? fx[i] : '0', cy = i < ly ? fy[i] : '0';
        if (cx != cy) return cx < cy ? -1 : 1;
    }
    return 0;
}

static bool same_instant(const char *a, const char *b)   /* both read, and the same instant */
{
    int64_t x;
    char f[32];
    return instant(a, &x, f) && instant(b, &x, f) && !time_order(a, b);
}

static bool one_ms_after(const char *t, char out[32])
{
    int64_t total;
    if (!instant_ms(t, &total) || total < 0) return false;
    total += 1;
    time_t secs = (time_t)(total / 1000);
    struct tm g;
    char made[80];
    if (!gmtime_r(&secs, &g) ||
        snprintf(made, sizeof made, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour,
                 g.tm_min, g.tm_sec, (int)(total % 1000)) != 24)
        return false;
    memcpy(out, made, 25);
    return true;
}

/* The item's version before this edit goes into its lineage; its new revisionDate is now, and always after the one it
   replaces (two edits in one millisecond, a clock set back); its new version is recorded as it stands. */
void vault_touch(Vault *v, Json *item)
{
    char now[32], was[80];
    vault_now(now);
    const char *before = json_string(item, "revisionDate"), *version = json_string(item, "vaultVersion");
    if (version) { snprintf(was, sizeof was, "%s", version); whole_chars(was); }
    else date_part(before, was);
    remember_revision(&v->arena, item, was);
    if (before && time_order(now, before) <= 0 && !one_ms_after(before, now)) vault_now(now);
    json_set_string(&v->arena, item, "revisionDate", now);
    char mine[80];
    version_of(item, mine);
    json_set_string(&v->arena, item, "vaultVersion", mine);
}

bool vault_trash(Vault *v, Json *item, bool trashed)
{
    char now[32];
    vault_now(now);
    json_set_string(&v->arena, item, "deletedDate", trashed ? now : NULL);
    vault_touch(v, item);
    return true;
}

static void remember_purge(Vault *v, const char *id)
{
    if (!id) return;
    Json *s = settings(v), *purged = json_get(s, "purged");
    if (!purged || purged->type != J_ARRAY) purged = json_set(&v->arena, s, "purged", json_new(&v->arena, J_ARRAY));
    Json *entry = json_new(&v->arena, J_OBJECT);
    char now[32];
    vault_now(now);
    json_add(entry, "id", json_new_string(&v->arena, id), &v->arena);
    json_add(entry, "date", json_new_string(&v->arena, now), &v->arena);
    json_add(purged, NULL, entry, &v->arena);
}

bool vault_purge(Vault *v, Json *item)
{
    remember_purge(v, json_string(item, "id"));
    return json_remove(vault_items(v), item);
}

Json *vault_new_folder(Vault *v, const char *name)
{
    Json *f = json_new(&v->arena, J_OBJECT);
    char id[37];
    vault_uuid(id);
    json_add(f, "id", json_new_string(&v->arena, id), &v->arena);
    json_add(f, "name", json_new_string(&v->arena, name), &v->arena);
    return json_add(vault_folders(v), NULL, f, &v->arena);
}

const char *vault_folder_name(Vault *v, const char *id)
{
    if (!id) return NULL;
    for (Json *f = vault_folders(v)->child; f; f = f->next) {
        const char *fid = json_string(f, "id");
        if (fid && !strcmp(fid, id)) return json_string(f, "name");
    }
    return NULL;
}

static Json *by_id(Json *array, const char *id)
{
    if (!id) return NULL;
    for (Json *c = array->child; c; c = c->next) {
        const char *cid = json_string(c, "id");
        if (cid && !strcmp(cid, id)) return c;
    }
    return NULL;
}

static const char *purged_on(const Json *doc, const char *id)
{
    Json *purged = json_get(json_get(doc, "vault"), "purged");
    if (!id || !purged) return NULL;
    for (Json *c = purged->child; c; c = c->next) {
        const char *pid = json_string(c, "id");
        if (pid && !strcmp(pid, id)) return json_string(c, "date");
    }
    return NULL;
}

static void replace(Json *array, Json *old, Json *with)
{
    Json *prev = NULL;
    for (Json *c = array->child; c; prev = c, c = c->next)
        if (c == old) {
            with->next = c->next;
            if (prev) prev->next = with; else array->child = with;
            if (array->last == c) array->last = with;
            return;
        }
}

/* How their version of an item stands to mine: the same or older (mine holds), grown from mine, or edited apart. */
enum { MINE_HOLDS, THEIRS_GREW, APART };
static const char *const STAMPS[] = {"revisionDate", "vaultRevisions", "vaultVersion", "passwordHistory", "login", NULL};
static const char *const LOGIN_STAMPS[] = {"passwordRevisionDate", NULL};

/* The same login and the same earlier passwords in the same order. When a password was replaced is a stamp: the same
   change made on two devices is stamped twice, a few milliseconds or days apart. */
static bool same_history(const Json *a, const Json *b)
{
    const Json *la = json_get(a, "login"), *lb = json_get(b, "login");
    if (!la != !lb || (la && !json_equal(la, lb, LOGIN_STAMPS))) return false;
    const Json *x = json_get(a, "passwordHistory"), *y = json_get(b, "passwordHistory");
    const Json *p = x && x->type == J_ARRAY ? x->child : NULL, *q = y && y->type == J_ARRAY ? y->child : NULL;
    for (; p && q; p = p->next, q = q->next) {
        const Json *s = json_get(p, "password"), *t = json_get(q, "password");
        if (!s != !t || (s && !json_equal(s, t, NULL))) return false;
    }
    return !p && !q;
}

static int relation(const Json *mine, const Json *theirs)
{
    const char *m = json_string(mine, "revisionDate"), *t = json_string(theirs, "revisionDate");
    char vm[80], vt[80];
    version_of(mine, vm);
    version_of(theirs, vt);
    if (!strcmp(vm, vt)) return MINE_HOLDS;
    if (grew_from(mine, vt)) return MINE_HOLDS;
    if (grew_from(theirs, vm)) return THEIRS_GREW;
    if (json_equal(mine, theirs, STAMPS) && same_history(mine, theirs)) {
        int o = time_order(t, m);
        return o > 0 || (o == 0 && strcmp(vt, vm) > 0) ? THEIRS_GREW : MINE_HOLDS;
    }
    return APART;
}

/* The older side of a conflict kept beside the newer: named "... (conflict copy)", its id taken from the item's id and
   the older revision, so merging the same two versions again (anywhere) adds it once. */
static Json *conflict_copy(Arena *a, const Json *older, const char *of)
{
    Json *c = json_copy(a, older);
    if (!c) return NULL;
    const char *name = json_string(older, "name");
    char rev[80];
    version_of(older, rev);
    uint8_t h[16];
    Blake2b s;
    blake2b_init(&s, sizeof h, "vault conflict", 14);
    blake2b_update(&s, of ? of : "", of ? strlen(of) : 0);
    blake2b_update(&s, "\n", 1);
    blake2b_update(&s, rev, strlen(rev));
    blake2b_final(&s, h);
    h[6] = (uint8_t)((h[6] & 0x0f) | 0x80);   /* RFC 9562 version 8: made from a name, not random */
    h[8] = (uint8_t)((h[8] & 0x3f) | 0x80);
    char id[37];
    snprintf(id, sizeof id, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3],
             h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
    size_t n = (name ? strlen(name) : 0) + 20;
    char *named = arena_alloc(a, n);
    if (!named) return NULL;
    snprintf(named, n, "%s%s(conflict copy)", name ? name : "", name && *name ? " " : "");
    if (!json_set_string(a, c, "id", id) || !json_set_string(a, c, "name", named) || !json_set_string(a, c, "vaultConflictOf", of))
        return NULL;
    char own[80];
    version_of(c, own);   /* its name changed: its version is its own, not its source's */
    return json_set_string(a, c, "vaultVersion", own) ? c : NULL;
}

bool vault_merge(Vault *v, const Json *other, size_t *added, size_t *updated, size_t *conflicts)
{
    if (!v->doc || !other) return false;
    size_t add = 0, update = 0, apart = 0;
    Arena *a = &v->arena;
    /* purges first: theirs remove ours that are no newer than the purge */
    Json *their_purged = json_get(json_get(other, "vault"), "purged");
    if (their_purged)
        for (Json *c = their_purged->child; c; c = c->next) {
            const char *id = json_string(c, "id"), *date = json_string(c, "date");
            int64_t when, now = (int64_t)time(NULL);
            char frac[32];
            /* a purge with no time it was made, or one dated more than a day ahead, is not one: it would remove an
               item whatever was done to it, or keep it out for ever */
            if (!date || !instant(date, &when, frac) || when > now + 86400) continue;
            if (!id || purged_on(v->doc, id)) continue;
            Json *mine = by_id(vault_items(v), id);
            const char *rev = mine ? json_string(mine, "revisionDate") : NULL;
            if (mine && rev && date && time_order(rev, date) > 0) continue;   /* edited here after it was purged there */
            if (mine) json_remove(vault_items(v), mine);
            Json *folder = by_id(vault_folders(v), id);
            if (folder) json_remove(vault_folders(v), folder);
            remember_purge(v, id);
            Json *entry = json_get(json_get(v->doc, "vault"), "purged")->last;
            if (date) json_set_string(a, entry, "date", date);
        }
    Json *folders = json_get(other, "folders");
    if (folders)
        for (Json *f = folders->child; f; f = f->next) {
            const char *id = json_string(f, "id");
            if (!id || by_id(vault_folders(v), id) || purged_on(v->doc, id)) continue;
            json_add(vault_folders(v), NULL, json_copy(a, f), a);
            add++;
        }
    Json *items = json_get(other, "items");
    if (items)
        for (Json *it = items->child; it; it = it->next) {
            if (it->type != J_OBJECT) continue;
            const char *id = json_string(it, "id"), *rev = json_string(it, "revisionDate");
            const char *purged = purged_on(v->doc, id);
            if (purged && time_order(rev, purged) <= 0) continue;
            Json *mine = by_id(vault_items(v), id);
            if (!mine) {
                Json *copy = json_copy(a, it);
                if (!copy) return false;
                if (!id) { char fresh[37]; vault_uuid(fresh); json_set_string(a, copy, "id", fresh); }
                json_add(vault_items(v), NULL, copy, a);
                add++;
                continue;
            }
            int how = relation(mine, it);
            if (how == MINE_HOLDS) continue;
            if (how == THEIRS_GREW) {
                Json *copy = json_copy(a, it);
                if (!copy) return false;
                absorb(a, copy, mine);
                replace(vault_items(v), mine, copy);
                update++;
                continue;
            }
            /* edited apart: neither is lost, the newer stays under the id and the older is kept beside it */
            /* the later instant, and of two the same instant the greater version: both sides choose alike */
            char vm[80], vt[80];
            version_of(mine, vm);
            version_of(it, vt);
            int o = time_order(rev, json_string(mine, "revisionDate"));
            bool theirs_newer = o > 0 || (o == 0 && strcmp(vt, vm) > 0);
            const Json *newer = theirs_newer ? it : mine, *older = theirs_newer ? mine : it;
            Json *kept = json_copy(a, newer), *copy = conflict_copy(a, older, id);
            if (!kept || !copy) return false;
            absorb(a, kept, older);
            const char *copy_id = json_string(copy, "id");
            replace(vault_items(v), mine, kept);
            if (!by_id(vault_items(v), copy_id) && !purged_on(v->doc, copy_id)) json_add(vault_items(v), NULL, copy, a);
            apart++;
        }
    if (added) *added = add;
    if (updated) *updated = update;
    if (conflicts) *conflicts = apart;
    return true;
}

/* ---- copies elsewhere ---- */

static void copies_file(const char *path, char *out, size_t size) { snprintf(out, size, "%s.copies", path); }

static Json *count_of(Arena *a, long long n)
{
    char s[32];
    snprintf(s, sizeof s, "%lld", n);
    Json *j = json_new(a, J_NUMBER);
    if (j) { j->text = arena_strndup(a, s, strlen(s)); j->length = strlen(s); }
    return j;
}

static long long whole_number(const Json *o, const char *key)   /* a number's text read whole (64 bits on every device) */
{
    const Json *n = json_get(o, key);
    if (!n || n->type != J_NUMBER || !n->text) return -1;
    char *end;
    long long x = strtoll(n->text, &end, 10);
    return *end ? -1 : x;
}

/* The checksum ending a file (its last 32 bytes): which save it is, without reading the rest. */
static bool tail_of(const char *file, uint8_t out[32])
{
    int fd = open(file, O_RDONLY | O_CLOEXEC);
    struct stat st;
    bool ok = fd >= 0 && !fstat(fd, &st) && st.st_size >= 32 && pread(fd, out, 32, st.st_size - 32) == 32;
    if (fd >= 0) close(fd);
    return ok;
}

static void hex32(const uint8_t b[32], char out[65])
{
    for (int i = 0; i < 32; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
}

/* One record in PATH.copies. sha: the checksum ending the file the copy holds (NULL: the vault file's own, which an app
   copied); into: for a merged copy, the save of this vault that holds it (0 none). */
static bool record_copy(const char *path, uint64_t generation, const char *how, const char *place, const uint8_t *sha, uint64_t into)
{
    Arena a = {0};
    Buf line = {0};
    Json *o = json_new(&a, J_OBJECT);
    uint8_t own[32];
    char hex[65] = "";
    if (sha) hex32(sha, hex);
    else if (tail_of(path, own)) hex32(own, hex);
    if (o) {
        json_add(o, "at", count_of(&a, (long long)time(NULL)), &a);
        json_add(o, "save", count_of(&a, (long long)generation), &a);
        json_add(o, "how", json_new_string(&a, how ? how : ""), &a);
        Json *where = json_add(o, "place", json_new_string(&a, place ? place : ""), &a);
        if (json_unreadable(o) && where) json_set_string(&a, o, "place", "");   /* a place that is not UTF-8: left out */
        if (hex[0]) json_add(o, "sha", json_new_string(&a, hex), &a);
        if (into) json_add(o, "into", count_of(&a, (long long)into), &a);
        json_write(o, &line, 0);
        buf_add(&line, "\n", 1);
    }
    char file[4200];
    copies_file(path, file, sizeof file);
    int fd = o && !line.failed ? open(file, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
    bool ok = fd >= 0 && write(fd, line.data, line.size) == (ssize_t)line.size && flush(fd);
    if (fd >= 0 && close(fd)) ok = false;
    buf_free(&line);
    arena_wipe(&a);
    return ok;
}

bool vault_record_copy(const char *path, uint64_t generation, const char *how, const char *place)
{
    return record_copy(path, generation, how, place, NULL, 0);
}

/* A file ending with this checksum is a save of this vault that this vault holds: one of its own saves (a backup of
   it), a copy it wrote, or a copy brought in by a merge that a save up to `current` holds. A copy edited elsewhere is
   none of these. */
static bool known_save(const char *path, const uint8_t sha[32], uint64_t current)
{
    size_t n;
    Name *names = list_backups(path, &n);
    char dir[4200], file[4600];
    backups_folder(path, dir, sizeof dir);
    bool known = false;
    for (size_t i = 0; i < n && !known; i++) {
        uint8_t t[32];
        snprintf(file, sizeof file, "%s/%s", dir, names[i].name);
        known = tail_of(file, t) && !memcmp(t, sha, 32);
    }
    free(names);
    char hex[65];
    hex32(sha, hex);
    uint8_t *data;
    size_t size;
    copies_file(path, file, sizeof file);
    if (known || !read_file(file, &data, &size)) return known;
    for (size_t i = 0, end; i < size && !known; i = end + 1) {
        for (end = i; end < size && data[end] != '\n'; end++) {}
        Arena a = {0};
        char error[100];
        Json *o = end > i ? json_parse(&a, (const char *)data + i, end - i, error, sizeof error) : NULL;
        const char *s = json_string(o, "sha"), *how = json_string(o, "how");
        const long long into = whole_number(o, "into");
        known = s && !strcmp(s, hex) && (!how || strcmp(how, "merged") || (into > 0 && (uint64_t)into <= current));
        arena_wipe(&a);
    }
    free(data);
    return known;
}

bool vault_last_copy(const char *path, int64_t *at, uint64_t *generation, bool *same_disk)
{
    char file[4200];
    copies_file(path, file, sizeof file);
    uint8_t *data;
    size_t size;
    *at = 0;
    *generation = 0;
    *same_disk = false;
    if (!read_file(file, &data, &size)) return false;
    bool any = false;
    for (size_t i = 0, end; i < size; i = end + 1) {   /* one record a line; a line that does not read is skipped */
        for (end = i; end < size && data[end] != '\n'; end++) {}
        Arena a = {0};
        char error[100];
        Json *o = end > i ? json_parse(&a, (const char *)data + i, end - i, error, sizeof error) : NULL;
        long long t = whole_number(o, "at"), g = whole_number(o, "save");
        const char *how = json_string(o, "how");
        if (how && !strcmp(how, "merged")) t = 0;   /* a copy brought in here, not one made elsewhere */
        if (t > 0 && g >= 0 && t >= *at) {
            *at = t;
            *generation = (uint64_t)g;
            *same_disk = json_string(o, "how") && !strcmp(json_string(o, "how"), "same disk");
            any = true;
        }
        arena_wipe(&a);
    }
    free(data);
    return any;
}

bool vault_copy_said(const char *path, int64_t now, char *out, size_t size)
{
    int64_t at;
    uint64_t copied, current = 0;
    uint8_t *data = NULL;
    size_t n;
    Parsed p;
    bool known = read_file(path, &data, &n) && !parse(data, n, &p);
    if (known) current = p.generation;
    free(data);
    bool near;
    if (!vault_last_copy(path, &at, &copied, &near)) {
        snprintf(out, size, "no copy elsewhere yet: save one to another disk, a USB stick or another computer (it opens with the same "
                 "master password)");
        return true;
    }
    char when[80];
    ago(at, now, when, sizeof when);
    const uint64_t behind = known && current > copied ? current - copied : 0;
    const char *what = near ? "last copy (on the vault's own disk: a synced folder counts once it has synced)" : "last copy elsewhere";
    if (!known) snprintf(out, size, "%s: %s (save %llu)", what, when, (unsigned long long)copied);
    else if (!behind) snprintf(out, size, "%s: %s, holding the latest save", what, when);
    else snprintf(out, size, "%s: %s, %llu save%s behind", what, when, (unsigned long long)behind, behind == 1 ? "" : "s");
    return behind > 0 && now - at > 7 * 86400;   /* a week: a chosen interval, not derived */
}

bool vault_save_copy(const char *path, const char *dest, char *note, size_t note_size, char *error, size_t error_size)
{
    uint8_t *data = NULL, *there = NULL;
    size_t size, there_size;
    Parsed p, q;
    note[0] = 0;
    if (!read_file(path, &data, &size)) { say(error, error_size, "Could not read %s: %s", path, strerror(errno)); return false; }
    const char *why = parse(data, size, &p);
    if (why) {
        free(data);
        say(error, error_size, "The vault file is not whole (%s): open the vault first (it opens from its newest good backup), then "
            "save a copy%s", why, NULL);
        return false;
    }
    char target[4600];
    struct stat st, mine;
    const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
    if (!stat(dest, &st) && S_ISDIR(st.st_mode)) snprintf(target, sizeof target, "%s/%s", dest, base);
    else snprintf(target, sizeof target, "%s", dest);
    bool ok = false;
    char into[4600], backups[4200];
    snprintf(into, sizeof into, "%s", target);
    if (strrchr(into, '/')) *strrchr(into, '/') = 0; else snprintf(into, sizeof into, ".");
    backups_folder(path, backups, sizeof backups);
    if (!stat(into, &st) && !stat(backups, &mine) && st.st_dev == mine.st_dev && st.st_ino == mine.st_ino)
        say(error, error_size, "%s is the vault's own backups folder: a copy there takes the place of a backup; choose another "
            "place (best on another disk)%s", into, NULL);
    else if (!stat(target, &st) && !stat(path, &mine) && st.st_dev == mine.st_dev && st.st_ino == mine.st_ino)
        say(error, error_size, "%s is the vault itself: choose another place%s", target, NULL);
    else if (read_file(target, &there, &there_size)) {   /* never written over: anything but an older copy of this vault */
        const char *other = parse(there, there_size, &q);
        if (other) say(error, error_size, "%s is there already and is not a copy of this vault (%s): nothing was written", target, other);
        else if (memcmp(q.salt, p.salt, 16) || memcmp(q.check, p.check, 16))
            say(error, error_size, "%s holds a vault with another key (another vault, or this one before a master password change): "
                "nothing was written; choose another name, or move that file first%s", target, NULL);
        else if (q.generation > p.generation)
            say(error, error_size, "%s holds a later save of this vault than this one: merge it first (it brings that save in), then "
                "save a copy%s", target, NULL);
        else if (there_size == size && !memcmp(there, data, size)) ok = true;   /* this very save */
        else if (!known_save(path, there + there_size - TRAILER, p.generation))
            say(error, error_size, "%s holds a save of this vault made elsewhere that this vault has not brought in (edited there): "
                "merge it first, save, then save a copy%s", target, NULL);
        else ok = true;
    } else if (errno == ENOENT) ok = true;
    else say(error, error_size, "Could not read %s to see what it holds: %s", target, strerror(errno));
    free(there);
    ok = ok && write_whole(target, data, size, error, error_size);
    uint8_t sum[32];
    memcpy(sum, data + size - TRAILER, 32);
    free(data);
    if (!ok) return false;
    char folder[4600];
    snprintf(folder, sizeof folder, "%s", target);
    char *slash = strrchr(folder, '/');
    if (slash) *slash = 0; else snprintf(folder, sizeof folder, ".");
    const bool same_disk = !stat(folder, &st) && !stat(path, &mine) && st.st_dev == mine.st_dev;
    const bool recorded = record_copy(path, p.generation, same_disk ? "same disk" : "copy", target, sum, 0);
    snprintf(note, note_size, same_disk ? "A copy of save %llu is written to %s. It is on the same disk as the vault, so a disk that "
             "fails takes both: keep one on another disk or computer too (a synced folder counts once it has synced).%s"
             : "A copy of save %llu is written to %s. It opens with the same master password, with vault on any computer.%s",
             (unsigned long long)p.generation, target, recorded ? "" : " It could not be recorded beside the vault.");
    return true;
}

/* A copy read in memory with the open vault's key (nothing is written to it): its document in a, or NULL with why and
   whether that is damage. p keeps the copy's save and time only. */
static Json *copy_document(Vault *v, const char *copy, Arena *a, Parsed *p, const char **why, bool *damage, uint8_t *sum)
{
    uint8_t *data = NULL;
    size_t size;
    Json *doc = NULL;
    *damage = false;
    if (!v->doc || !v->keys) { *why = "this vault is not open"; return NULL; }
    if (!read_file(copy, &data, &size)) { *why = "it could not be read"; return NULL; }
    const char *bad = parse(data, size, p);
    if (bad) { *why = not_ours(bad) ? not_ours(bad) : bad; *damage = !not_ours(bad); }
    else if (!slot_with(p, v->keys->salt) || !equal_secret(slot_with(p, v->keys->salt)->check, v->keys->check, 16))
        *why = "not with this vault's key: another vault, or this one from before a master password change (it opens with the "
               "master password it had then)";
    else if (!(doc = unseal(p, v->keys, a, why, NULL))) *damage = !not_ours(*why);
    if (doc && sum) memcpy(sum, data + size - TRAILER, 32);
    free(data);
    p->header = p->sealed = NULL;
    return doc;
}

bool vault_merge_copy(Vault *v, const char *copy, size_t *added, size_t *updated, size_t *conflicts, char *error, size_t error_size)
{
    Arena theirs = {0};
    Parsed p;
    const char *why = NULL;
    bool damage;
    uint8_t sum[32];
    Json *doc = copy_document(v, copy, &theirs, &p, &why, &damage, sum);
    bool ok = doc && vault_merge(v, doc, added, updated, conflicts);
    if (!doc) say(error, error_size, "%s is not merged: %s", copy, why);
    else if (!ok) say(error, error_size, "Out of memory while merging %s%s", copy, NULL);
    arena_wipe(&theirs);
    /* recorded by the save that holds it (merged_saved); a later merge before that save replaces it, and the earlier
       copy stays unrecorded, so save-copy refuses to write over it rather than lose its edits */
    if (ok) {
        v->merged_from = arena_strndup(&v->arena, copy, strlen(copy));
        v->merged_save = p.generation;
        memcpy(v->merged_sum, sum, 32);
    }
    return ok;
}

bool vault_check_copy(Vault *v, const char *copy, Buf *report)
{
    char line[1200];
    Parsed p;
    bool opened = false;
    {
        Arena theirs = {0};
        const char *w = NULL;
        bool damage;
        Json *doc = copy_document(v, copy, &theirs, &p, &w, &damage, NULL);
        if (!doc) snprintf(line, sizeof line, "copy: %s, %s\n", damage ? "DAMAGED" : "not read", w);
        else {
            opened = true;
            char when[80];
            ago(p.saved, (int64_t)time(NULL), when, sizeof when);
            snprintf(line, sizeof line, "copy: opens with this vault's key; save %llu, saved %s; this vault is at save %llu\n",
                     (unsigned long long)p.generation, when, (unsigned long long)v->generation);
            buf_str(report, line);
            size_t in_copy = 0, here = 0, same = 0, changed_here = 0, changed_there = 0, both = 0, only_here = 0, only_there = 0, gone = 0;
            Json *items = json_get(doc, "items");
            if (items && items->type != J_ARRAY) items = NULL;
            for (Json *it = items ? items->child : NULL; it; it = it->next) {
                if (it->type != J_OBJECT) continue;
                in_copy++;
                const char *id = json_string(it, "id");
                Json *mine = id ? by_id(vault_items(v), id) : NULL;
                if (!mine) { if (id && purged_on(v->doc, id)) gone++; else only_there++; continue; }
                char vm[80], vt[80];
                version_of(mine, vm);
                version_of(it, vt);
                int r = strcmp(vm, vt) ? relation(mine, it) : -1;
                if (r == -1) same++;
                else if (r == MINE_HOLDS) changed_here++;
                else if (r == THEIRS_GREW) changed_there++;
                else both++;
            }
            for (Json *it = vault_items(v)->child; it; it = it->next) {
                if (it->type != J_OBJECT) continue;
                here++;
                const char *id = json_string(it, "id");
                if (!id || !items || !by_id(items, id)) only_here++;
            }
            int w2 = snprintf(line, sizeof line, "items: %zu in the copy, %zu here; %zu the same", in_copy, here, same);
            const struct { size_t n; const char *what; } parts[] = {
                {changed_here, "changed here since"}, {only_here, "only here"}, {gone, "deleted here for good"},
                {changed_there, "changed in the copy"}, {both, "changed in both"}, {only_there, "only in the copy"}};
            for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
                if (parts[i].n && w2 > 0 && (size_t)w2 < sizeof line)
                    w2 += snprintf(line + w2, sizeof line - (size_t)w2, ", %zu %s", parts[i].n, parts[i].what);
            if (w2 > 0 && (size_t)w2 < sizeof line) snprintf(line + w2, sizeof line - (size_t)w2, "\n");
            buf_str(report, line);
            snprintf(line, sizeof line, "restore: merging it brings in what only it has; anything changed in both keeps both\n");
        }
        arena_wipe(&theirs);
    }
    buf_str(report, line);
    return opened;
}
