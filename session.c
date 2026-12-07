/* The request side of vault: one open vault answering JSON requests (session.h). */
#include "session.h"
#include "tools.h"
#include "crypto.h"
#include "selftest.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static Vault v;
static bool unlocked;
static char path[4600], keyfile_path[4600];
static const char *program_version = "";
static int64_t last;
enum { IDLE_MINUTES = 15 };

/* Seconds that only go forward, the device's sleep counted: a clock set back never keeps a vault open. */
static int64_t boot_now(void)
{
    struct timespec t;
#ifdef CLOCK_BOOTTIME
    if (!clock_gettime(CLOCK_BOOTTIME, &t)) return (int64_t)t.tv_sec;
#endif
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec;
}
static int64_t wall_now(void) { return (int64_t)time(NULL); }
static int64_t (*boot_clock)(void) = boot_now, (*wall_clock)(void) = wall_now;
static int64_t now_s(void) { return boot_clock(); }

void session_clocks(int64_t (*wall)(void), int64_t (*boot)(void))
{
    wall_clock = wall ? wall : wall_now;
    boot_clock = boot ? boot : boot_now;
}

/* ---- growing waits after wrong secrets ----
   After FREE_TRIES wrong master passwords or recovery codes in a row, each further try waits first: FIRST_WAIT
   seconds, doubling, at most LONGEST_WAIT. The count and the clocks at the last wrong try are kept in PATH.wait, beside
   the vault and outside it: the file only says how long to wait, so a changed one can lengthen the wait, or (deleted,
   unreadable, back-dated) end it, never open the vault. The wait is over when both clocks say so: the wall clock
   (survives a restart; gives the end time shown) and the boot clock (counts sleep, not moved by setting the date; gone
   back means the device restarted, and then the wall clock alone counts). Never longer than one whole wait from now. */
enum { FREE_TRIES = 5, FIRST_WAIT = 30, LONGEST_WAIT = 3600 };
typedef struct { long wrong; int64_t wall, boot; } Tries;
static bool zone_given;   /* a request's own UTC offset (WebAssembly's C library knows only UTC), else the local clock */
static long zone;

static void tries_file(const char *vault_path, char *out, size_t size)
{
    char real[4600];
    vault_real_path(vault_path, real, sizeof real);
    snprintf(out, size, "%s.wait", real);
}

static Tries tries_read(const char *file)
{
    Tries t = {0};
    char text[160];
    int fd = open(file, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    long wrong;
    long long wall, boot;
    int used = -1;
    if (n <= 0) return t;
    text[n] = 0;
    if (sscanf(text, "vault wait 1 wrong %ld wall %lld boot %lld\n%n", &wrong, &wall, &boot, &used) == 3 && used == (int)n &&
        wrong > 0 && wrong < 1000000 && wall >= 0 && wall < 100000000000LL && boot >= 0 && boot < 100000000000LL)
        t = (Tries){wrong, wall, boot};   /* anything else: as if none (the same as a deleted file) */
    return t;
}

static bool tries_write(const char *file, const Tries *t)
{
    if (!t->wrong) return !unlink(file) || errno == ENOENT;
    char text[160], fresh[4800];
    int n = snprintf(text, sizeof text, "vault wait 1 wrong %ld wall %lld boot %lld\n", t->wrong, (long long)t->wall, (long long)t->boot);
    snprintf(fresh, sizeof fresh, "%s.new", file);
    int fd = open(fresh, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && write(fd, text, (size_t)n) == n && !fsync(fd);
    if (fd >= 0 && close(fd)) ok = false;
    ok = ok && !rename(fresh, file);
    if (!ok) unlink(fresh);
    return ok;
}

static int64_t whole_wait(long wrong)
{
    int64_t w = FIRST_WAIT;
    if (wrong < FREE_TRIES) return 0;
    for (long i = FREE_TRIES; i < wrong && w < LONGEST_WAIT; i++) w *= 2;
    return w < LONGEST_WAIT ? w : LONGEST_WAIT;
}

static int64_t wait_left(const Tries *t)
{
    int64_t whole = whole_wait(t->wrong), boot = boot_clock();
    if (!whole) return 0;
    int64_t by_wall = t->wall + whole - wall_clock(), by_boot = boot >= t->boot ? t->boot + whole - boot : 0;
    int64_t left = by_wall > by_boot ? by_wall : by_boot;
    return left < 0 ? 0 : left > whole ? whole : left;
}

static void wait_said(const Tries *t, int64_t left, char *out, size_t size)
{
    time_t end = (time_t)(wall_clock() + left + (zone_given ? zone : 0));
    struct tm tm;
    if (!(zone_given ? gmtime_r(&end, &tm) : localtime_r(&end, &tm))) memset(&tm, 0, sizeof tm);
    snprintf(out, size, "Wrong %ld times. Next try at %02d:%02d:%02d", t->wrong, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

bool session_open_kf(Vault *v, const char *vault_path, const char *password, size_t password_size, const char *keyfile,
                     const char *code, char *error, size_t error_size)
{
    char file[4800];
    tries_file(vault_path, file, sizeof file);
    if (session_waiting(vault_path, error, error_size)) return false;   /* not tried: no key derived */
    Tries t = tries_read(file);
    int64_t left;
    bool ok = code ? vault_open_code(v, vault_path, code, error, error_size)
                   : vault_open_kf(v, vault_path, password, password_size, keyfile, error, error_size);
    if (ok) {
        if (t.wrong) tries_write(file, &(Tries){0});
        char said[400];   /* opened with a master password a new one could not be: suggested at each unlock (row 16) */
        if (!code && !vault_password_ok(password, password_size, true, said, sizeof said)) {
            size_t n = strlen(v->note);
            snprintf(v->note + n, sizeof v->note - n, "%s%s", n ? " " : "", said);
        }
        return true;
    }
    if (strncmp(error, "Wrong ", 6)) return false;   /* no vault, a damaged one, no memory, missing keyfile: not a wrong secret */
    t = tries_read(file);   /* another program's tries meanwhile count too */
    t = (Tries){t.wrong + 1, wall_clock(), boot_clock()};
    tries_write(file, &t);
    if ((left = wait_left(&t)) > 0) {
        size_t n = strlen(error);
        snprintf(error + n, error_size - n, ". ");
        n = strlen(error);
        wait_said(&t, left, error + n, error_size - n);
    }
    return false;
}

bool session_open(Vault *v, const char *vault_path, const char *password, size_t password_size, const char *code, char *error, size_t error_size)
{
    return session_open_kf(v, vault_path, password, password_size, NULL, code, error, error_size);
}

bool session_waiting(const char *vault_path, char *said, size_t size)
{
    char file[4800];
    tries_file(vault_path, file, sizeof file);
    Tries t = tries_read(file);
    int64_t left = wait_left(&t);
    if (left > 0) wait_said(&t, left, said, size);
    return left > 0;
}

void session_right(const char *vault_path)
{
    char file[4800];
    tries_file(vault_path, file, sizeof file);
    if (tries_read(file).wrong) tries_write(file, &(Tries){0});
}

void session_start(const char *vault_path, const char *version)
{
    vault_real_path(vault_path, path, sizeof path);
    program_version = version;
    last = now_s();
}

void session_set_keyfile(const char *kf)
{
    if (kf && *kf) snprintf(keyfile_path, sizeof keyfile_path, "%s", kf);
    else keyfile_path[0] = 0;
}

void session_lock(void)
{
    if (unlocked) vault_close(&v);
    unlocked = false;
}

bool session_unlocked(void) { return unlocked; }

void session_tick(void)
{
    if (unlocked && now_s() - last > IDLE_MINUTES * 60) session_lock();
}

static Json *text(Arena *a, const char *s) { return json_new_string(a, s ? s : ""); }
static Json *truth(Arena *a, bool b) { return json_new(a, b ? J_TRUE : J_FALSE); }
static Json *number(Arena *a, long n)
{
    char s[32];
    snprintf(s, sizeof s, "%ld", n);
    Json *j = json_new(a, J_NUMBER);
    j->text = arena_strndup(a, s, strlen(s));
    j->length = strlen(s);
    return j;
}

static Json *by_id(const char *id)
{
    for (Json *it = id ? vault_items(&v)->child : NULL; it; it = it->next) {
        const char *x = json_string(it, "id");
        if (x && !strcmp(x, id)) return it;
    }
    return NULL;
}

static Json *summary(Arena *a, Json *it)
{
    Json *s = json_new(a, J_OBJECT);
    json_add(s, "id", text(a, json_string(it, "id")), a);
    json_add(s, "name", text(a, json_string(it, "name")), a);
    json_add(s, "username", text(a, item_username(it)), a);
    json_add(s, "uri", text(a, item_first_uri(it)), a);
    json_add(s, "totp", truth(a, item_totp(it) != NULL), a);
    json_add(s, "reprompt", truth(a, item_reprompt(it)), a);
    json_add(s, "type", number(a, item_type(it)), a);
    json_add(s, "favorite", truth(a, json_bool(it, "favorite")), a);
    json_add(s, "folder", text(a, vault_folder_name(&v, json_string(it, "folderId"))), a);
    json_add(s, "trashed", truth(a, item_trashed(it)), a);
    return s;
}

static void hex(const uint8_t *in, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = digits[in[i] >> 4]; out[2 * i + 1] = digits[in[i] & 15]; }
    out[2 * n] = 0;
}

static bool unhex(const char *in, uint8_t *out, size_t n)
{
    if (strlen(in) != 2 * n) return false;
    for (size_t i = 0; i < 2 * n; i++) {
        int d = in[i] >= '0' && in[i] <= '9' ? in[i] - '0' : in[i] >= 'a' && in[i] <= 'f' ? in[i] - 'a' + 10 : -1;
        if (d < 0) return false;
        out[i / 2] = (uint8_t)(i % 2 ? out[i / 2] | d : d << 4);
    }
    return true;
}

/* An item with Bitwarden's re-prompt: the request carries the master password as "master", checked again, or (the
   iPhone's AutoFill extension, which has no memory for the key derivation) the vault's kept key as "key", which the
   device gives only after Face ID: asking again in the device's own way. */
static const char *reprompt_problem(const Json *it, const Json *msg)
{
    if (!item_reprompt(it)) return NULL;
    const Json *m = json_get(msg, "master"), *k = json_get(msg, "key");
    if (k && k->type == J_STRING) {
        uint8_t given[VAULT_KEY_BYTES], now[VAULT_KEY_BYTES];
        vault_key(&v, now);
        bool same = unhex(k->text, given, sizeof given) && equal_secret(given, now, sizeof now);
        wipe(given, sizeof given);
        wipe(now, sizeof now);
        return same ? NULL : "reprompt: wrong key";
    }
    if (!m || m->type != J_STRING) return "reprompt";
    return vault_verify(&v, m->text, m->length) ? NULL : "reprompt: wrong master password";
}

/* A re-prompt item shown before the master password: everything but its secrets. */
static void close_item(Arena *a, Json *it)
{
    static const char *const item[] = {"notes", "fields", "passwordHistory", NULL}, *const login[] = {"password", "totp", "fido2Credentials", NULL},
                             *const card[] = {"number", "code", NULL}, *const identity[] = {"ssn", "passportNumber", "licenseNumber", NULL},
                             *const ssh[] = {"privateKey", NULL};
    struct { Json *object; const char *const *keys; } parts[] = {
        {it, item}, {json_get(it, "login"), login}, {json_get(it, "card"), card}, {json_get(it, "identity"), identity}, {json_get(it, "sshKey"), ssh}};
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
        for (const char *const *k = parts[i].keys; parts[i].object && *k; k++) json_set(a, parts[i].object, *k, NULL);
}

static const char *folder_id(const char *name)
{
    if (!name || !*name) return NULL;
    for (Json *f = vault_folders(&v)->child; f; f = f->next) {
        const char *n = json_string(f, "name");
        if (n && !strcmp(n, name)) return json_string(f, "id");
    }
    Json *f = vault_new_folder(&v, name);
    return f ? json_string(f, "id") : NULL;
}

/* A string holding U+0000: as a password, the apps' paths would cut it there, so it is refused rather than stored or
   filled short. */
static bool has_nul(const Json *s) { return s && s->type == J_STRING && s->text && memchr(s->text, 0, s->length); }
static const char NUL_SECRET[] = "a password holding U+0000 is not stored or filled by the apps (they would cut it there): nothing was changed";

/* An item from the Android editor: a new one, or an existing one changed (a changed password goes through the history). */
static Json *put_item(const Json *in, const Json *msg, const char **problem)
{
    static const char *const kept[] = {"id", "revisionDate", "creationDate", "deletedDate", "passwordHistory", "organizationId", "collectionIds",
                                       "folderId", "vaultRevisions", "vaultVersion", "vaultConflictOf", NULL};   /* the vault's own: never from a request */
    Arena *a = &v.arena;
    const char *id = json_string(in, "id");
    Json *it = id && *id ? by_id(id) : NULL;
    if (id && *id && !it) { *problem = "no such item"; return NULL; }
    if (it && (*problem = reprompt_problem(it, msg))) return NULL;
    if (has_nul(json_get(json_get(in, "login"), "password"))) { *problem = NUL_SECRET; return NULL; }
    if (!it && !(it = vault_new_item(&v, (int)json_int(in, "type", ITEM_LOGIN), json_string(in, "name")))) { *problem = "out of memory"; return NULL; }
    for (const Json *m = in->child; m; m = m->next) {
        bool keep = !m->key;
        for (const char *const *k = kept; *k && !keep; k++) keep = !strcmp(m->key, *k);
        if (keep) continue;
        Json *copy = json_copy(a, m);
        if (!strcmp(m->key, "login") && copy && copy->type == J_OBJECT) {
            const char *wanted = json_string(copy, "password");
            char *fresh = wanted ? arena_strndup(a, wanted, strlen(wanted)) : NULL;
            Json *old = json_get(it, "login");
            json_set_string(a, copy, "password", old ? json_string(old, "password") : NULL);
            if (old && json_get(old, "passwordRevisionDate")) json_set(a, copy, "passwordRevisionDate", json_copy(a, json_get(old, "passwordRevisionDate")));
            json_set(a, it, "login", copy);
            item_set_password(&v, it, fresh);
        } else json_set(a, it, m->key, copy);
    }
    const Json *folder = json_get(msg, "folder");
    if (folder && folder->type == J_STRING) {
        const char *f = folder_id(folder->text);
        json_set(a, it, "folderId", f ? json_new_string(a, f) : json_new(a, J_NULL));
    }
    vault_touch(&v, it);
    return it;
}

static bool wanted(const Json *it, const char *filter, const char *query)
{
    bool trash = filter && !strcmp(filter, "trash");
    if (item_trashed(it) != trash) return false;
    int type = item_type(it);
    if (filter) {
        if (!strcmp(filter, "favorites") && !json_bool(it, "favorite")) return false;
        if (!strcmp(filter, "logins") && type != ITEM_LOGIN) return false;
        if (!strcmp(filter, "notes") && type != ITEM_NOTE) return false;
        if (!strcmp(filter, "cards") && type != ITEM_CARD) return false;
        if (!strcmp(filter, "identities") && type != ITEM_IDENTITY) return false;
    }
    return !query || !*query || item_matches(&v, it, query);
}

static void add_code(Arena *a, Json *reply, const Json *it)
{
    char code[16];
    int left, period;
    if (item_totp(it) && totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, &left, &period)) {
        json_add(reply, "code", json_new_string(a, code), a);
        json_add(reply, "seconds", number(a, left), a);
        json_add(reply, "period", number(a, period), a);
        wipe(code, sizeof code);
    }
}

static bool save(char *error, size_t size) { return vault_save(&v, error, size); }



void session_request(const char *request, size_t length, int set, Buf *out)
{
    const bool full = set == SESSION_FULL, own = full || set == SESSION_OWN;   /* own: the vault itself, made and kept here */
    Arena a = {0};
    char error[600] = "";
    Json *msg = json_parse(&a, request, length, error, sizeof error);
    Json *reply = json_new(&a, J_OBJECT);
    const char *cmd = msg ? json_string(msg, "cmd") : NULL, *problem = NULL;
    Json *rid = msg ? json_get(msg, "rid") : NULL;
    if (rid) json_add(reply, "rid", json_copy(&a, rid), &a);
    session_tick();
    last = now_s();
    Json *pw = msg ? json_get(msg, "password") : NULL;
    const char *password = pw && pw->type == J_STRING ? pw->text : NULL;
    size_t password_size = password ? pw->length : 0;
    if (!cmd) problem = msg ? "no cmd" : error;
    else if (!strcmp(cmd, "status")) {
        json_add(reply, "unlocked", truth(&a, unlocked), &a);
        json_add(reply, "vault", text(&a, path), &a);
        json_add(reply, "exists", truth(&a, vault_present(path)), &a);
        json_add(reply, "version", text(&a, program_version), &a);
        if (unlocked) {
            json_add(reply, "format", number(&a, v.format), &a);
            json_add(reply, "hasCode", truth(&a, vault_has_code(&v)), &a);
            json_add(reply, "hasKeyfile", truth(&a, vault_has_keyfile(&v)), &a);
        }
    } else if (!strcmp(cmd, "selftest")) {   /* locked or not: of the vault only its header and backups are looked at */
        Json *result = NULL;   /* a folder of its own choosing: only the apps, never the browser extension */
        if (selftest_run(full ? json_string(msg, "dir") : NULL, path, (uint32_t)json_int(msg, "memory", 0), program_version,
                         json_string(msg, "platform"), json_get(msg, "extra"), &a, &result))
            json_add(reply, "selftest", result, &a);
        else problem = "the self-test found no folder to write its samples in";
    } else if (!strcmp(cmd, "unlock")) {
        session_lock();
        const char *kept = full ? json_string(msg, "key") : NULL;   /* a key kept by the app (iOS: the Keychain) */
        Json *cj = own ? json_get(msg, "code") : NULL;              /* the recovery code: the master password forgotten */
        const char *code = cj && cj->type == J_STRING ? cj->text : NULL;
        uint8_t key[VAULT_KEY_BYTES];
        const Json *z = json_get(msg, "zone");   /* seconds east of UTC, for the end of a wait */
        zone_given = z && z->type == J_NUMBER && labs(json_int(msg, "zone", 0)) <= 18 * 3600;
        zone = zone_given ? (long)json_int(msg, "zone", 0) : 0;
        const char *req_kf = full && json_string(msg, "keyfile") && json_string(msg, "keyfile")[0] ? json_string(msg, "keyfile")
                                                                                                   : keyfile_path[0] ? keyfile_path : NULL;
        if (kept && !unhex(kept, key, sizeof key)) problem = "not a vault key";
        else if (!kept && !code && !password) problem = "no password";
        else if (kept ? vault_open_key(&v, path, key, error, sizeof error)   /* fingerprint, Face ID: the platform's own lockouts */
                 : session_open_kf(&v, path, password, password_size, req_kf, code, error, sizeof error)) {
            unlocked = true;
            if (kept) session_right(path);
            if (v.note[0]) json_add(reply, "note", text(&a, v.note), &a);
            if (v.by_code) json_add(reply, "byCode", truth(&a, true), &a);   /* a new master password is due */
            json_add(reply, "format", number(&a, v.format), &a);
            json_add(reply, "hasCode", truth(&a, vault_has_code(&v)), &a);
            json_add(reply, "hasKeyfile", truth(&a, vault_has_keyfile(&v)), &a);
        } else problem = error;
        if (code) wipe(cj->text, cj->length);
        wipe(key, sizeof key);
    } else if (!strcmp(cmd, "lock")) session_lock();
    else if (!strcmp(cmd, "generate")) {
        GenOptions o = GEN_DEFAULT;
        o.length = (int)json_int(msg, "length", o.length);
        o.words = (int)json_int(msg, "words", 0);
        o.min_numbers = (int)json_int(msg, "min_numbers", o.min_numbers);
        o.min_special = (int)json_int(msg, "min_special", o.min_special);
        static const char *const flags[] = {"upper", "lower", "digits", "special", "avoid_ambiguous", "capitalize", "number"};
        bool *fields[] = {&o.upper, &o.lower, &o.digits, &o.special, &o.avoid_ambiguous, &o.capitalize, &o.number};
        for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) if (json_get(msg, flags[i])) *fields[i] = json_bool(msg, flags[i]);
        const char *sep = json_string(msg, "separator");
        if (sep) o.separator = *sep;
        char made[300];
        double bits;
        if (generate(&o, made, sizeof made, &bits)) {
            json_add(reply, "password", json_new_string(&a, made), &a);
            json_add(reply, "bits", number(&a, (long)bits), &a);
        } else problem = "no password could be made from these choices";
        wipe(made, sizeof made);
    } else if (own && !strcmp(cmd, "suggest")) {   /* first setup's "Make one for me" (row 17): shown, never kept here */
        char made[200], said[300];
        double bits;
        if (master_generate(json_bool(msg, "characters"), made, sizeof made, &bits, said, sizeof said)) {
            json_add(reply, "password", json_new_string(&a, made), &a);
            json_add(reply, "bits", number(&a, (long)bits), &a);
            json_add(reply, "said", text(&a, said), &a);
        } else problem = "no password could be made: the system gave no random bytes";
        wipe(made, sizeof made);
    } else if (own && !strcmp(cmd, "create")) {
        session_lock();
        const char *req_kf = full && json_string(msg, "keyfile") && json_string(msg, "keyfile")[0] ? json_string(msg, "keyfile")
                                                                                                   : keyfile_path[0] ? keyfile_path : NULL;
        if (!password || !password_size) problem = "no password";
        else if (vault_create_kf(&v, path, password, password_size, req_kf, 0, error, sizeof error)) unlocked = true;
        else problem = error;
    } else if (own && !strcmp(cmd, "copies")) {   /* locked or not: the record beside the vault, nothing inside it */
        char said[400];
        json_add(reply, "due", truth(&a, vault_copy_said(path, (int64_t)time(NULL), said, sizeof said)), &a);
        json_add(reply, "said", text(&a, said), &a);
    } else if (full && !strcmp(cmd, "savecopy")) {   /* the file as saved, to a place the app was given */
        const char *to = json_string(msg, "dest");
        char note[1200];
        if (!to) problem = "no dest";
        else if (vault_save_copy(path, to, note, sizeof note, error, sizeof error)) json_add(reply, "note", text(&a, note), &a);
        else problem = error;
    } else if (full && !strcmp(cmd, "makekeyfile")) {
        const char *to = json_string(msg, "path");
        if (!to || !*to) problem = "no path";
        else if (!vault_keyfile_make(to, error, sizeof error)) problem = error;
    } else if (full && !strcmp(cmd, "check")) {
        Buf report = {0};
        json_add(reply, "whole", truth(&a, vault_check(path, &report)), &a);
        json_add(reply, "report", text(&a, report.data), &a);
        buf_free(&report);
    } else if (!unlocked) problem = "locked";
    else if (!strcmp(cmd, "match") || !strcmp(cmd, "search") || (full && !strcmp(cmd, "list"))) {
        Json *items = json_new(&a, J_ARRAY);
        if (!strcmp(cmd, "match")) {
            Json *found[50];
            size_t n = matching_logins(&v, json_string(msg, "url") ? json_string(msg, "url") : "", found, 50);
            for (size_t i = 0; i < n && i < 50; i++) json_add(items, NULL, summary(&a, found[i]), &a);
        } else {
            const char *q = json_string(msg, "query"), *filter = !strcmp(cmd, "list") ? json_string(msg, "filter") : "logins";
            size_t n = 0, most = !strcmp(cmd, "list") ? (size_t)-1 : 100;
            for (Json *it = vault_items(&v)->child; it && n < most; it = it->next)
                if (it->type == J_OBJECT && wanted(it, filter, q)) { json_add(items, NULL, summary(&a, it), &a); n++; }   /* a non-object: no item */
        }
        json_add(reply, "items", items, &a);
    } else if (!strcmp(cmd, "fill") || !strcmp(cmd, "totp")) {
        Json *it = by_id(json_string(msg, "id"));
        if (!it) problem = "no such item";
        else if (!(problem = reprompt_problem(it, msg))) {
            if (!strcmp(cmd, "fill") && has_nul(json_get(json_get(it, "login"), "password"))) problem = NUL_SECRET;
            else if (!strcmp(cmd, "fill")) {
                json_add(reply, "username", text(&a, item_username(it)), &a);
                json_add(reply, "password", text(&a, item_password(it)), &a);
            }
            add_code(&a, reply, it);
        }
    } else if (!strcmp(cmd, "known")) {   /* after a sign-in: is this login saved as it is? (no secret goes back) */
        const char *url = json_string(msg, "url"), *user = json_string(msg, "username");
        Json *found[50];
        size_t n = url && password ? matching_logins(&v, url, found, 50) : 0;
        bool known = false;
        for (size_t i = 0; i < n && i < 50 && !known; i++)
        {
            const Json *kept = json_get(json_get(found[i], "login"), "password");   /* compared whole, U+0000 and all */
            known = !strcmp(item_username(found[i]) ? item_username(found[i]) : "", user ? user : "") && kept &&
                    kept->type == J_STRING && kept->length == password_size && !memcmp(kept->text, password, password_size);
        }
        json_add(reply, "known", truth(&a, known), &a);
    } else if (!strcmp(cmd, "save")) {
        const char *url = json_string(msg, "url"), *user = json_string(msg, "username");
        if (!password || !*password) problem = "no password to save";
        else if (memchr(password, 0, password_size)) problem = NUL_SECRET;
        else {
            Json *same = NULL, *found[50];
            size_t n = url ? matching_logins(&v, url, found, 50) : 0;
            for (size_t i = 0; i < n && i < 50 && !same; i++)
                if (!strcmp(item_username(found[i]) ? item_username(found[i]) : "", user ? user : "")) same = found[i];
            if (same && (problem = reprompt_problem(same, msg))) json_add(reply, "name", text(&a, json_string(same, "name")), &a);
            else if (same) {
                item_set_password(&v, same, password);
                vault_touch(&v, same);
                json_add(reply, "updated", text(&a, json_string(same, "name")), &a);
            } else {
                char host[256] = "";
                if (url) uri_host(url, host, sizeof host);
                const char *name = json_string(msg, "name");
                Json *it = vault_new_item(&v, ITEM_LOGIN, name && *name ? name : host[0] ? host : "Saved login");
                Json *login = json_get(it, "login");
                json_set_string(&v.arena, login, "username", user);
                json_set_string(&v.arena, login, "password", password);
                if (url) {
                    Json *u = json_new(&v.arena, J_OBJECT);
                    json_add(u, "match", json_new(&v.arena, J_NULL), &v.arena);
                    json_add(u, "uri", json_new_string(&v.arena, url), &v.arena);
                    json_add(json_get(login, "uris"), NULL, u, &v.arena);
                }
                json_add(reply, "added", text(&a, json_string(it, "name")), &a);
            }
            if (!problem && !save(error, sizeof error)) problem = error;
        }
    } else if (!strcmp(cmd, "audit")) {
        Json *aud = NULL;
        if (vault_audit(&v, &a, NULL, &aud) && aud) json_add(reply, "audit", aud, &a);
        else problem = "audit failed";
    } else if (!own || (!full && strcmp(cmd, "passwd") && strcmp(cmd, "makecode") && strcmp(cmd, "keepcode") && strcmp(cmd, "copied") &&
                        strcmp(cmd, "checkcopy") && strcmp(cmd, "merge"))) problem = "unknown cmd";
    else if (!strcmp(cmd, "key") && v.by_code) problem = "set a new master password first: a key kept now would be the recovery code's";
    else if (!strcmp(cmd, "key")) {   /* the open vault's key, for the app to keep behind the device's own lock */
        uint8_t key[VAULT_KEY_BYTES];
        char out_hex[2 * VAULT_KEY_BYTES + 1];
        vault_key(&v, key);
        hex(key, sizeof key, out_hex);
        json_add(reply, "key", text(&a, out_hex), &a);
        wipe(key, sizeof key);
        wipe(out_hex, sizeof out_hex);
    } else if (!strcmp(cmd, "item")) {
        Json *it = by_id(json_string(msg, "id"));
        const char *again = it ? reprompt_problem(it, msg) : NULL;
        if (!it) problem = "no such item";
        else if (again && json_get(msg, "master")) problem = again;   /* a wrong master password */
        else {
            Json *copy = json_copy(&a, it);
            bool closed = again != NULL;
            if (closed) close_item(&a, copy);
            else add_code(&a, reply, it);
            json_add(reply, "item", copy, &a);
            json_add(reply, "closed", truth(&a, closed), &a);
            json_add(reply, "folder", text(&a, vault_folder_name(&v, json_string(it, "folderId"))), &a);
            const char *warning = item_address_warning(it);   /* a rule offered on any site, or one offered nowhere */
            if (warning) json_add(reply, "addressWarning", text(&a, warning), &a);
        }
    } else if (!strcmp(cmd, "put")) {
        const Json *in = json_get(msg, "item");
        Json *it = in && in->type == J_OBJECT ? put_item(in, msg, &problem) : NULL;
        if (!in || in->type != J_OBJECT) problem = "no item";
        else if (it && !save(error, sizeof error)) problem = error;
        if (it && !problem) json_add(reply, "id", text(&a, json_string(it, "id")), &a);
    } else if (!strcmp(cmd, "trash") || !strcmp(cmd, "restore") || !strcmp(cmd, "purge")) {
        Json *it = by_id(json_string(msg, "id"));
        if (!it) problem = "no such item";
        else if (!strcmp(cmd, "purge") ? !vault_purge(&v, it) : !vault_trash(&v, it, !strcmp(cmd, "trash"))) problem = "not changed";
        else if (!save(error, sizeof error)) problem = error;
    } else if (!strcmp(cmd, "folders")) {
        Json *list = json_new(&a, J_ARRAY);
        for (Json *f = vault_folders(&v)->child; f; f = f->next) json_add(list, NULL, text(&a, json_string(f, "name")), &a);
        json_add(reply, "folders", list, &a);
    } else if (!strcmp(cmd, "verify")) {
        const Json *m = json_get(msg, "master");
        json_add(reply, "right", truth(&a, m && m->type == J_STRING && vault_verify(&v, m->text, m->length)), &a);
    } else if (!strcmp(cmd, "passwd")) {
        const Json *m = json_get(msg, "master");   /* opened with the recovery code: that was the proof */
        const Json *kfj = full ? json_get(msg, "keyfile") : NULL;
        const char *new_kf = kfj ? (kfj->type == J_STRING && kfj->text[0] ? kfj->text : NULL) : (keyfile_path[0] ? keyfile_path : NULL);
        if (!v.by_code && (!m || m->type != J_STRING || !vault_verify(&v, m->text, m->length))) problem = "wrong master password";
        else if (!password || !password_size) problem = "no new password";
        else if (!vault_change_password_kf(&v, password, password_size, new_kf, 0, error, sizeof error)) problem = error;
        else if (error[0]) json_add(reply, "note", text(&a, error), &a);   /* legacy format 2 recovery code dropped, said */
    } else if (!strcmp(cmd, "makecode")) {   /* a new recovery code for the app to show: in force only at "keepcode" */
        char made[VAULT_CODE_TEXT], sheet[VAULT_SHEET_TEXT];
        const Json *m = json_get(msg, "master");   /* the master password again: an unlocked vault left alone makes no code */
        if (!v.by_code && (!m || m->type != J_STRING || !vault_verify(&v, m->text, m->length))) problem = "wrong master password";
        else if (!vault_code_new(&v, NULL, (uint32_t)json_int(msg, "memory", 0), made, error, sizeof error)) problem = error;
        else {
            json_add(reply, "code", text(&a, made), &a);
            if (vault_code_sheet(made, path, (int64_t)time(NULL), sheet, sizeof sheet)) json_add(reply, "sheet", text(&a, sheet), &a);
            wipe(sheet, sizeof sheet);
        }
        wipe(made, sizeof made);
    } else if (!strcmp(cmd, "keepcode")) {   /* its owner has it written down: the code shown takes effect */
        if (!vault_code_keep(&v, error, sizeof error)) problem = error;
        else if (error[0]) json_add(reply, "note", text(&a, error), &a);   /* in force, but something after it went wrong */
    } else if (!strcmp(cmd, "export")) {
        const char *to = json_string(msg, "path");
        const Json *m = json_get(msg, "master");   /* every secret in plain text: the master password again */
        if (!m || m->type != J_STRING || !vault_verify(&v, m->text, m->length)) problem = "wrong master password";
        else if (!to || !export_json(&v, to, error, sizeof error)) problem = to ? error : "no path";
    } else if (!strcmp(cmd, "copied")) {   /* a copy the app wrote itself, through the system's file picker */
        const char *how = json_string(msg, "how");
        if (!vault_record_copy(path, v.generation, how ? how : "app", json_string(msg, "place"))) problem = "the copy could not be recorded";
    } else if (!strcmp(cmd, "checkcopy")) {   /* read in memory with this vault's key: nothing is written to the copy */
        const char *from = json_string(msg, "path");
        Buf report = {0};
        if (!from) problem = "no path";
        else {
            json_add(reply, "opens", truth(&a, vault_check_copy(&v, from, &report)), &a);
            json_add(reply, "report", text(&a, report.data), &a);
        }
        buf_free(&report);
    } else if (!strcmp(cmd, "merge")) {   /* without a password: a copy of this vault, read with its key */
        const char *from = json_string(msg, "path");
        Vault other;
        size_t added = 0, updated = 0, conflicts = 0;
        bool merged = false;
        if (!from) problem = "no file";
        else if (!password) {
            if (vault_merge_copy(&v, from, &added, &updated, &conflicts, error, sizeof error)) merged = true;
            else problem = error;
        } else if (!vault_open_readonly(&other, from, password, password_size, error, sizeof error)) problem = error;   /* nothing written beside it */
        else {
            merged = vault_merge(&v, other.doc, &added, &updated, &conflicts);
            vault_close(&other);
            if (!merged) problem = "out of memory while merging: nothing was saved";
        }
        if (merged) {
            if (!save(error, sizeof error)) problem = error;
            json_add(reply, "added", number(&a, (long)added), &a);
            json_add(reply, "updated", number(&a, (long)updated), &a);
            json_add(reply, "conflicts", number(&a, (long)conflicts), &a);
        }
    } else problem = "unknown cmd";
    if (password) wipe(pw->text, pw->length);
    json_add(reply, "ok", truth(&a, problem == NULL), &a);
    if (problem) json_add(reply, "error", text(&a, problem), &a);
    json_write(reply, out, 0);
    arena_wipe(&a);
}

bool session_import(const char *data, size_t length, const char *password, bool *ask, char *report, size_t size)
{
    char error[600];
    if (ask) *ask = false;
    session_tick();   /* idle past the lock: locked, as every request finds it */
    last = now_s();
    if (!unlocked) { snprintf(report, size, "locked"); return false; }
    if (!import_text_password(&v, data, length, password, ask, report, size)) return false;
    if (vault_save(&v, error, sizeof error)) return true;
    snprintf(report, size, "NOT SAVED: %s", error);
    return false;
}
