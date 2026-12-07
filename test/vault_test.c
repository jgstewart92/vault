/* The vault's promises, each tried: JSON kept exactly; a wrong password told from a damaged file; every kind of damage
   recovered from the newest good backup; a save killed at any moment leaves a vault that opens; two programs saving at
   once both keep their items; password changes; authenticator codes (RFC 6238); passwords; address matching; import
   and export. Runs in the top folder, the current one or VAULT_TEST_ROOT: reads test/match_cases.tsv there and makes
   fresh folders under its build/. Plain C with no shell, so it also runs inside the iOS Simulator. */
#include "tools.h"
#include "session.h"
#include "crypto.h"
#include "crypto_pq.h"
#include "selftest.h"
#include "wordlist_eff.h"
#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <fcntl.h>
#ifndef __wasi__   /* WebAssembly has no processes: the kill and race cases need them */
#include <signal.h>
#include <sys/wait.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static char dir[256], path[512];
static const char *PW = "correct horse battery staple";

/* A recovery code made and put in force at once, as an app does once its owner has it written down */
static bool make_code(Vault *v, const uint8_t *r, uint32_t memory_kib, char text[VAULT_CODE_TEXT], char *error, size_t size)
{
    return vault_code_new(v, r, memory_kib, text, error, size) && vault_code_keep(v, error, size);
}
enum { TEST_KIB = 64 };   /* tests open many times: a small key memory, through the API's own setting */

static size_t file_size(const char *p) { struct stat st; return stat(p, &st) ? 0 : (size_t)st.st_size; }

static void flip(const char *p, size_t at)
{
    FILE *f = fopen(p, "r+b");
    if (!f) return;
    fseek(f, (long)at, SEEK_SET);
    int c = fgetc(f);
    fseek(f, (long)at, SEEK_SET);
    fputc(c ^ 0x5a, f);
    fclose(f);
}

static size_t count_files(const char *folder, const char *ending)
{
    DIR *d = opendir(folder);
    size_t n = 0;
    if (!d) return 0;
    for (struct dirent *e; (e = readdir(d));) {
        size_t l = strlen(e->d_name), k = strlen(ending);
        if (l >= k && !strcmp(e->d_name + l - k, ending)) n++;
    }
    closedir(d);
    return n;
}

static size_t count_containing(const char *folder, const char *part)
{
    DIR *d = opendir(folder);
    size_t n = 0;
    if (!d) return 0;
    for (struct dirent *e; (e = readdir(d));) if (strstr(e->d_name, part)) n++;
    closedir(d);
    return n;
}

static int remove_one(const char *p, const struct stat *st, int kind, struct FTW *at)
{
    (void)st; (void)kind; (void)at;
    return remove(p);
}

static void fresh_folder(const char *name)
{
    /* a folder that will not go (a file still open on NFS leaves a .nfs name in it): a new name beside it */
    static unsigned spare;
    snprintf(dir, sizeof dir, "build/test-%s", name);
    if ((nftw(dir, remove_one, 16, FTW_DEPTH | FTW_PHYS) && errno != ENOENT) || mkdir(dir, 0700)) {
        snprintf(dir, sizeof dir, "build/test-%s-%lld-%u", name, (long long)time(NULL), ++spare);
        if (mkdir(dir, 0700)) { printf("FAIL test folder %s: %s\n", dir, strerror(errno)); exit(2); }
    }
    snprintf(path, sizeof path, "%s/test.vault", dir);
}

static Json *add_login(Vault *v, const char *name, const char *user, const char *pass, const char *uri)
{
    Json *it = vault_new_item(v, ITEM_LOGIN, name);
    Json *login = json_get(it, "login");
    json_set_string(&v->arena, login, "username", user);
    json_set_string(&v->arena, login, "password", pass);
    if (uri) {
        Json *u = json_new(&v->arena, J_OBJECT);
        json_add(u, "match", json_new(&v->arena, J_NULL), &v->arena);
        json_add(u, "uri", json_new_string(&v->arena, uri), &v->arena);
        json_add(json_get(login, "uris"), NULL, u, &v->arena);
    }
    return it;
}

static bool make_vault(Vault *v)
{
    char error[300];
    bool ok = vault_create_with(v, path, PW, strlen(PW), TEST_KIB, error, sizeof error) &&
              vault_change_password(v, PW, strlen(PW), TEST_KIB, error, sizeof error);
    CHECK(ok, "create: %s", error);
    return ok;
}

/* The clock's next millisecond (it may move in steps: a browser's clock can be coarse). */
static void tick(void)
{
    char first[32], later[32];
    vault_now(first);
    do vault_now(later); while (!strcmp(first, later));
}

/* The clock past a stamp, which may run ahead of it: an edit is stamped a millisecond after the one it replaces when
   the clock has not moved on, so the next edit elsewhere can land on the same millisecond. */
static void tick_past(const char *stamp)
{
    char now[32];
    do vault_now(now); while (stamp && strcmp(now, stamp) <= 0);
}

static void json_cases(void)
{
    Arena a = {0};
    char error[200];
    const char *text = "{\"encrypted\":false,\"n\":1.50e+3,\"s\":\"tab\\tq\\\"\\u00e9\\ud83d\\ude00\\u0000x\",\"a\":[true,null,{}],\"e\":[]}";
    Json *j = json_parse(&a, text, strlen(text), error, sizeof error);
    CHECK(j && json_get(j, "n") && !strcmp(json_get(j, "n")->text, "1.50e+3"), "json: a number keeps its text");
    Json *s = json_get(j, "s");
    CHECK(s && s->length == 14 && !memcmp(s->text, "tab\tq\"\xc3\xa9\xf0\x9f\x98\x80\0x", 14), "json: escapes, surrogate pair, NUL");
    Buf b = {0};
    json_write(j, &b, 0);
    Json *again = json_parse(&a, b.data, b.size, error, sizeof error);
    Buf c = {0};
    json_write(again, &c, 0);
    CHECK(again && b.size == c.size && !memcmp(b.data, c.data, b.size), "json: written and read again is the same");
    buf_free(&b); buf_free(&c);
    const char *bad[] = {"{\"a\":1,}", "[1 2]", "\"\xff\"", "\"\\ud800\"", "{\"a\" 1}", "01", "\"\x01\"", "[1]x", "\"\xed\xa0\x80\"",
                         "\"\xc0\xaf\"", "\"\xf8\x80\x80\"", "\"\xf5\x80\x80\"", "{\"a\\u0000b\":1}"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!json_parse(&a, bad[i], strlen(bad[i]), error, sizeof error) && error[0], "json: refuses %s", bad[i]);
    char deep[400];
    memset(deep, '[', 200); memset(deep + 200, ']', 200);
    CHECK(!json_parse(&a, deep, 400, error, sizeof error) && strstr(error, "deeper"), "json: nesting past 128 refused");
    arena_wipe(&a);
    CHECK(a.head == NULL && a.total == 0, "arena: wiped and returned");
}

static void open_cases(void)
{
    fresh_folder("open");
    Vault v;
    if (!make_vault(&v)) return;
    add_login(&v, "Example", "me@example.com", "s3cret!", "https://login.example.com/");
    char error[300];
    CHECK(vault_save(&v, error, sizeof error), "save: %s", error);
    uint64_t generation = v.generation;
    vault_close(&v);
    CHECK(!vault_open(&v, path, "wrong", 5, error, sizeof error) && !strcmp(error, "Wrong master password"), "wrong password: %s", error);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "reopen: %s", error);
    Json *it = find_item(&v, "example", NULL);
    CHECK(it && !strcmp(item_password(it), "s3cret!") && v.generation == generation && !v.note[0], "reopened item and save count");
    vault_close(&v);
    Buf report = {0};
    CHECK(vault_check(path, &report) && strstr(report.data, "whole"), "check: %s", report.data);
    buf_free(&report);

    /* damage anywhere: header, sealed contents, checksum, a cut, gone wholesale; the newest backup opens instead */
    size_t size = file_size(path);
    size_t spots[] = {0, 10, 30, 60, 80, 99, 100, 101, size / 2, size - 40, size - 33, size - 1};
    for (size_t i = 0; i < sizeof spots / sizeof *spots; i++) {
        flip(path, spots[i]);
        Buf r = {0};
        CHECK(!vault_check(path, &r), "check finds a flip at %zu", spots[i]);
        buf_free(&r);
        bool ok = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(ok && strstr(v.note, "damaged") && find_item(&v, "example", NULL), "flip at %zu recovered: %s / %s", spots[i], error, v.note);
        if (ok) vault_close(&v);
        Buf after = {0};
        CHECK(vault_check(path, &after), "rewritten whole after recovery from %zu", spots[i]);
        buf_free(&after);
    }
    CHECK(count_files(dir, ".vault") == 1 && count_containing(dir, ".damaged-") >= 12, "damaged files kept beside the vault");
    for (size_t cut = 0; cut < size; cut += size / 7 + 1) {
        CHECK(!truncate(path, (off_t)cut), "truncate");
        bool ok = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(ok && find_item(&v, "example", NULL), "cut to %zu bytes recovered: %s", cut, error);
        if (ok) vault_close(&v);
    }
    flip(path, 120);
    CHECK(!vault_open(&v, path, "wrong", 5, error, sizeof error) && strstr(error, "Wrong master password"), "damaged and wrong: %s", error);
    unlink(path);
    const bool reopened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(reopened && find_item(&v, "example", NULL) && !access(path, F_OK), "missing, with backups: opened from the newest and written again: %s", error);
    if (reopened) vault_close(&v);
    char none[4200];
    snprintf(none, sizeof none, "%s.none", path);
    CHECK(!vault_open(&v, none, PW, strlen(PW), error, sizeof error) && strstr(error, "no vault"), "missing, no backups: %s", error);
}

#ifndef __wasi__
/* A child saves over and over; it is killed at random moments; every time the vault opens and holds a whole save. */
static void kill_cases(void)
{
    fresh_folder("kill");
    Vault v;
    if (!make_vault(&v)) return;
    vault_close(&v);
    srand(12345);
    int opened = 0, recovered = 0;
    for (int round = 0; round < 40; round++) {
        pid_t child = fork();
        if (child == 0) {
            Vault w;
            char error[300];
            if (!vault_open(&w, path, PW, strlen(PW), error, sizeof error)) _exit(3);
            for (int i = 0; ; i++) {
                char name[32];
                snprintf(name, sizeof name, "item %d-%d", round, i);
                add_login(&w, name, "u", "p", NULL);
                if (!vault_save(&w, error, sizeof error)) _exit(4);
            }
        }
        struct timespec wait = {0, 20000000 + (rand() % 60) * 1000000};
        nanosleep(&wait, NULL);
        kill(child, SIGKILL);
        int status;
        waitpid(child, &status, 0);
        char error[300];
        bool ok = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(ok, "round %d: killed mid-save, the vault opens: %s", round, error);
        if (ok) { opened++; if (v.note[0]) recovered++; vault_close(&v); }
    }
    printf("kill: 40 saves killed at random, %d opened (%d from a backup)\n", opened, recovered);
}

/* Two programs add to the same vault at the same time: every item of both is kept. */
static void race_cases(void)
{
    fresh_folder("race");
    Vault v;
    if (!make_vault(&v)) return;
    vault_close(&v);
    pid_t kids[2];
    for (int k = 0; k < 2; k++) {
        if ((kids[k] = fork()) == 0) {
            Vault w;
            char error[300];
            if (!vault_open(&w, path, PW, strlen(PW), error, sizeof error)) _exit(3);
            for (int i = 0; i < 15; i++) {
                char name[32];
                snprintf(name, sizeof name, "writer%d-%d", k, i);
                add_login(&w, name, "u", "p", NULL);
                if (!vault_save(&w, error, sizeof error)) _exit(4);
            }
            vault_close(&w);
            _exit(0);
        }
    }
    int statuses[2];
    for (int k = 0; k < 2; k++) waitpid(kids[k], &statuses[k], 0);
    char error[300];
    CHECK(WIFEXITED(statuses[0]) && !WEXITSTATUS(statuses[0]) && WIFEXITED(statuses[1]) && !WEXITSTATUS(statuses[1]), "both writers finished");
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "open after the race: %s", error);
    CHECK(json_count(vault_items(&v)) == 30, "both writers' 30 items kept: %zu", json_count(vault_items(&v)));
    vault_close(&v);
}
#endif

static void password_cases(void)
{
    fresh_folder("password");
    Vault v;
    if (!make_vault(&v)) return;
    add_login(&v, "Bank", "me", "1234", "https://bank.test");
    char error[300];
    CHECK(vault_save(&v, error, sizeof error), "save");
    CHECK(vault_change_password(&v, "new master made up", 18, TEST_KIB, error, sizeof error), "change: %s", error);
    vault_close(&v);
    CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error), "the old password does not open it");
    CHECK(vault_open(&v, path, "new master made up", 18, error, sizeof error) && find_item(&v, "Bank", NULL), "the new one does: %s", error);
    vault_close(&v);
#ifndef __wasi__
    if (geteuid() != 0) {   /* a folder its owner cannot read: renames into it work, flushing it does not */
        CHECK(vault_open(&v, path, "new master made up", 18, error, sizeof error), "open: %s", error);
        chmod(dir, 0300);
        bool said = vault_change_password(&v, "third master", 12, TEST_KIB, error, sizeof error);
        chmod(dir, 0700);
        CHECK(!said && strstr(error, "in force"), "a change whose folder flush fails says the new password is in force: %s", error);
        add_login(&v, "After", "me", "pw", NULL);
        CHECK(vault_save(&v, error, sizeof error), "the program's next save works: %s", error);
        vault_close(&v);
        CHECK(vault_open(&v, path, "third master", 12, error, sizeof error) && find_item(&v, "After", NULL), "the new password opens it, with the later item: %s", error);
        vault_close(&v);
        CHECK(vault_open(&v, path, "third master", 12, error, sizeof error) && vault_change_password(&v, "new master made up", 18, TEST_KIB, error, sizeof error), "back: %s", error);
        vault_close(&v);
    }
#endif
    /* a damaged vault whose newest backup has the new password and older ones the old: still opens with the new */
    flip(path, 140);
    CHECK(vault_open(&v, path, "new master made up", 18, error, sizeof error) && find_item(&v, "Bank", NULL), "recovered after a change: %s", error);
    vault_close(&v);
}

static void merge_and_trash_cases(void)
{
    fresh_folder("merge");
    Vault v;
    if (!make_vault(&v)) return;
    Json *a = add_login(&v, "Alpha", "a", "1", NULL);
    add_login(&v, "Beta", "b", "2", NULL);
    char error[300];
    vault_save(&v, error, sizeof error);
    Vault w;
    vault_open(&w, path, PW, strlen(PW), error, sizeof error);
    /* this copy trashes Alpha and purges Beta; the other edits Alpha afterwards and adds Gamma */
    Json *w_alpha = find_item(&w, "Alpha", NULL);
    vault_trash(&w, w_alpha, true);
    vault_purge(&w, find_item(&w, "Beta", NULL));
    CHECK(vault_save(&w, error, sizeof error), "w saves");
    tick_past(json_string(w_alpha, "revisionDate"));   /* find_item skips trashed items: the stamp from the item itself */
    json_set_string(&v.arena, json_get(a, "login"), "password", "changed");
    vault_touch(&v, a);
    add_login(&v, "Gamma", "g", "3", NULL);
    CHECK(vault_save(&v, error, sizeof error), "v saves after w: %s", error);
    vault_close(&w);
    vault_close(&v);
    vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    Json *alpha = find_item(&v, "Alpha", NULL), *trashed = NULL;
    for (Json *it = vault_items(&v)->child; it; it = it->next)
        if (json_string(it, "name") && !strcmp(json_string(it, "name"), "Alpha (conflict copy)")) trashed = it;
    size_t n = 0;
    for (Json *it = vault_items(&v)->child; it; it = it->next) n++;
    /* the trash there and the change here were made apart: the newer (the change) stays, the trashed one is kept too */
    CHECK(n == 3 && alpha && !strcmp(item_password(alpha), "changed") && !item_trashed(alpha) && trashed && item_trashed(trashed) &&
          find_item(&v, "Gamma", NULL) && !find_item(&v, "Beta", NULL),
          "merge: a trash and a change made apart keep both, the purge holds, the new item stays (%zu items; Alpha %s%s, copy %s, "
          "Gamma %s, Beta %s)", n, alpha && item_password(alpha) ? item_password(alpha) : "none", alpha && item_trashed(alpha) ? " trashed" : "",
          trashed ? (item_trashed(trashed) ? "trashed" : "not trashed") : "none", find_item(&v, "Gamma", NULL) ? "there" : "gone",
          find_item(&v, "Beta", NULL) ? "there" : "gone");
    vault_close(&v);
}

static size_t count_items(Vault *v)
{
    size_t n = 0;
    for (Json *it = vault_items(v)->child; it; it = it->next) n++;
    return n;
}

/* Two copies of one vault: a login edited on one side only is taken as an update; edited on both, both versions stay. */
static void conflict_cases(void)
{
    fresh_folder("conflict");
    Vault a, b;
    if (!make_vault(&a)) return;
    add_login(&a, "Mail", "me", "p0", "https://mail.example");
    char error[300], other[4200];
    vault_save(&a, error, sizeof error);
    vault_close(&a);
    snprintf(other, sizeof other, "%s/other.vault", dir);
    uint8_t *bytes = NULL;
    size_t size = 0;
    FILE *f = fopen(path, "rb");
    if (f) { fseek(f, 0, SEEK_END); size = (size_t)ftell(f); rewind(f); bytes = malloc(size); size = bytes ? fread(bytes, 1, size, f) : 0; fclose(f); }
    f = fopen(other, "wb");
    if (f && bytes) { fwrite(bytes, 1, size, f); fclose(f); } else if (f) fclose(f);
    free(bytes);
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && vault_open(&b, other, PW, strlen(PW), error, sizeof error),
          "both copies open: %s", error);
    Json *la = find_item(&a, "Mail", NULL), *lb = find_item(&b, "Mail", NULL);
    item_set_password(&a, la, "pA");
    vault_touch(&a, la);
    tick_past(json_string(la, "revisionDate"));
    item_set_password(&b, lb, "pB");
    vault_touch(&b, lb);
    size_t added = 9, updated = 9, conflicts = 9;
    vault_merge(&a, b.doc, &added, &updated, &conflicts);
    Json *kept = find_item(&a, "Mail", NULL), *copy = find_item(&a, "Mail (conflict copy)", NULL);
    CHECK(conflicts == 1 && added == 0 && updated == 0 && kept && !strcmp(item_password(kept), "pB") && copy &&
          !strcmp(item_password(copy), "pA") && count_items(&a) == 2,
          "conflict: both kept, the newer under its id (%zu conflicts, %zu items)", conflicts, count_items(&a));
    vault_merge(&a, b.doc, &added, &updated, &conflicts);
    CHECK(conflicts == 0 && added == 0 && updated == 0 && count_items(&a) == 2, "conflict: merging the same copy again adds nothing");
    vault_merge(&b, a.doc, &added, &updated, &conflicts);
    CHECK(conflicts == 0 && added == 1 && updated == 0 && count_items(&b) == 2 && find_item(&b, "Mail (conflict copy)", NULL),
          "conflict: the other copy takes the kept pair as they are (%zu new, %zu conflicts)", added, conflicts);
    tick();
    kept = find_item(&a, "Mail", NULL);
    item_set_password(&a, kept, "pC");
    vault_touch(&a, kept);
    vault_merge(&b, a.doc, &added, &updated, &conflicts);
    lb = find_item(&b, "Mail", NULL);
    CHECK(conflicts == 0 && updated == 1 && lb && !strcmp(item_password(lb), "pC") && count_items(&b) == 2,
          "conflict: an edit on one side only is an update (%zu updated, %zu conflicts)", updated, conflicts);
    tick();
    item_set_password(&a, find_item(&a, "Mail", NULL), "same");
    vault_touch(&a, find_item(&a, "Mail", NULL));
    char first[32], later[32];   /* the same change a clock tick later on the other side: its history entry is stamped apart */
    vault_now(first);
    do vault_now(later); while (!strcmp(first, later));
    item_set_password(&b, find_item(&b, "Mail", NULL), "same");
    vault_touch(&b, find_item(&b, "Mail", NULL));
    vault_merge(&a, b.doc, &added, &updated, &conflicts);
    CHECK(conflicts == 0 && count_items(&a) == 2, "conflict: the same edit on both sides is no conflict (%zu)", conflicts);
    vault_close(&a);
    vault_close(&b);
}

static void totp_cases(void)
{
    struct { const char *secret; long long t; const char *code; } cases[] = {
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", 59, "94287082"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", 1111111109, "07081804"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", 1234567890, "89005924"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", 20000000000, "65353130"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8", 59, "46119246"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&algorithm=SHA512&digits=8", 59, "90693936"},
        {"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&algorithm=SHA512&digits=8", 20000000000, "47863826"},
        {"gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59, "287082"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        char code[16];
        int left;
        bool ok = totp_code(cases[i].secret, cases[i].t, code, sizeof code, &left, NULL);
        CHECK(ok && !strcmp(code, cases[i].code), "totp rfc6238 case %zu: %s", i, ok ? code : "none");
    }
    char code[16];
    int left;
    CHECK(totp_code("GEZDGNBVGY3TQOJQ", 59, code, sizeof code, &left, NULL) && left == 1, "seconds left: %d", left);
    CHECK(totp_code("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, code, sizeof code, NULL, NULL) && strlen(code) == 5 &&
          strspn(code, "23456789BCDFGHJKMNPQRTVWXY") == 5, "steam code %s", code);
    CHECK(!totp_code("not base32 !", 59, code, sizeof code, NULL, NULL), "a bad secret gives no code");
}

static void generator_cases(void)
{
    char out[200];
    double bits;
    bool classes = true, ambiguous = false;
    for (int i = 0; i < 2000; i++) {
        GenOptions o = GEN_DEFAULT;
        o.avoid_ambiguous = true;
        generate(&o, out, sizeof out, &bits);
        classes = classes && strlen(out) == 20 && strpbrk(out, "ABCDEFGHJKLMNPQRSTUVWXYZ") && strpbrk(out, "abcdefghijkmnopqrstuvwxyz") &&
                  strpbrk(out, "23456789") && strpbrk(out, "!@#$%^&*");
        ambiguous = ambiguous || strpbrk(out, "IlO01");
    }
    CHECK(classes && !ambiguous && bits > 110, "2000 passwords: length 20, every class, nothing ambiguous, %.0f bits", bits);
    GenOptions o = GEN_DEFAULT;
    o.length = 4; o.special = false; o.min_numbers = 9;
    generate(&o, out, sizeof out, NULL);
    CHECK(strlen(out) == 11 && strspn(out, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") == 11, "min numbers grow a short length: %s", out);
    o = GEN_DEFAULT; o.words = 5;
    generate(&o, out, sizeof out, &bits);
    int digits = 0, dashes = 0;
    for (char *p = out; *p; p++) { digits += *p >= '0' && *p <= '9'; dashes += *p == '-'; }
    CHECK(dashes == 4 && digits == 1 && strlen(out) >= 18 && bits > 70 && bits < 72, "passphrase %s (%.1f bits)", out, bits);
    o = GEN_DEFAULT; o.upper = o.lower = o.digits = o.special = false;
    CHECK(!generate(&o, out, sizeof out, NULL), "no class, no password");
}

/* The cases in test/match_cases.tsv: login, rule, page, Bitwarden's answer,
   why, ours. Ours differs from Bitwarden's in three, on purpose: no Public Suffix List (a license). */
static void match_cases(void)
{
    FILE *f = fopen("test/match_cases.tsv", "r");
    CHECK(f != NULL, "test/match_cases.tsv");
    if (!f) return;
    char line[2048];
    int rows = 0, same_as_bitwarden = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#') continue;
        line[strcspn(line, "\n")] = 0;
        char *col[6] = {0};
        int n = 0;
        for (char *p = line, *t; n < 6 && (t = strsep(&p, "\t")); ) col[n++] = t;
        if (n < 6) continue;
        long match = strcmp(col[1], "-") ? atol(col[1]) : -1;
        bool want = !strncmp(col[5], "yes", 3), got = uri_matches(col[0], match, col[2]);
        CHECK(got == want, "match %s (%s) on %s: %s, wanted %s", col[0], col[1], col[2], got ? "yes" : "no", col[5]);
        rows++;
        same_as_bitwarden += got == !strcmp(col[3], "yes");
    }
    fclose(f);
    CHECK(rows == 39 && same_as_bitwarden == 32, "39 cases, 32 as Bitwarden answers: %d, %d", rows, same_as_bitwarden);
    struct { const char *login; long match; const char *page; bool want; } more[] = {
        {"^https://[\\w.-]+\\.example\\.com/[\\d]+$", 4, "https://a.b.example.com/123", true},   /* \w and \d inside a bracket */
        {"^https://x\\.test/.*?$", 4, "https://x.test/anything", true},                       /* a lazy quantifier */
        {"^https://x\\.test/(?=a)", 4, "https://x.test/a", false},                            /* lookahead: no ERE form */
        {"https://alice.github.io/", -1, "https://alice.github.io/blog/", true},
        {"https://www.example.com/", -1, "https://login.example.com/", true},                  /* www. is the site itself */
        {"https://accounts.google.com/", -1, "https://mail.google.com/", true},                /* one company's group */
        {"https://accounts.google.com/", -1, "https://sites.google.com/view/x", false},
        {"https://evil-google.com/", -1, "https://google.com/", false},
        {"example.com/login?next=https://other.test", -1, "https://other.test/", false},
        {"example.com/login?next=https://other.test", -1, "https://www.example.com/", true},
        {"example.com/login?next=https://other.test", 1, "https://example.com/", true},
        {"androidapp://com.bank.app", -1, "androidapp://com.bank.app", true},                    /* an app: the same app only */
        {"https://bank.test/", -1, "androidapp://www.bank.test", false},                        /* an app named like a site */
        {"androidapp://com.bank.app", -1, "https://com.bank.app/", false},
        {"androidapp://com.bank.app", 1, "androidapp://com.bank.app.evil", false},
        {"androidapp://com.bank.app", 5, "androidapp://com.bank.app", false},
        {"^https://\\w+\\.example\\.com/\\S*$", 4, "https://abc.example.com/x", true},             /* \w, \S outside a bracket */
        {"^https://\\bexample\\.com/", 4, "https://example.com/", true},                          /* \b, as JavaScript reads it */
        {"https://bank.test/", -1, "http://bank.test/", false},     /* an https login never on the plain-http page */
        {"https://bank.test/", 1, "http://bank.test/", false},
        {"http://router.test/", -1, "http://router.test/", true},   /* an http login on its http page */
        {"https://bank.test/", -1, "https://login.bank.test/", true},
        {"(.*)(.*)(.*)(.*)\\4\\3\\2\\1z", 4, "https://bank.test/login/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
    };
    for (size_t i = 0; i < sizeof more / sizeof *more; i++)
        CHECK(uri_matches(more[i].login, more[i].match, more[i].page) == more[i].want, "match %s (%ld) on %s", more[i].login,
              more[i].match, more[i].page);
    struct { const char *re; long match; bool every; } every[] = {
        {".*", 4, true}, {"a*", 4, true}, {"^", 4, true}, {"^$", 4, false}, {"^https?://bank\\.test/", 4, false}, {".*", 2, false},
        {"https://bank.test/", -1, false}, {"", 4, false}};
    for (size_t i = 0; i < sizeof every / sizeof *every; i++)
        CHECK(uri_matches_every_page(every[i].re, every[i].match) == every[i].every, "every page: %s (%ld) %s", every[i].re,
              every[i].match, every[i].every ? "matches every page" : "does not");
    Arena wa = {0};
    char werr[200];
    const char *wdoc = "{\"login\": {\"uris\": [{\"match\": 4, \"uri\": \"((a{100}){100}){100}\"}]}}";
    Json *witem = json_parse(&wa, wdoc, strlen(wdoc), werr, sizeof werr);
    const char *warn = witem ? item_address_warning(witem) : NULL;
    CHECK(warn && strstr(warn, "does not read"), "a rule too large to read is said: %s", warn ? warn : "nothing said");
    arena_wipe(&wa);
    char stacked[40] = "a";
    memset(stacked + 1, '+', 20);
    clock_t t0 = clock();
    bool hit = uri_matches(stacked, 4, "https://bank.test/");
    double spent = (double)(clock() - t0) / CLOCKS_PER_SEC;
    CHECK(!hit && spent < 0.1, "match: a and 20 '+' refused at once (%.2f s)", spent);
    /* patterns a backtracking matcher takes seconds or minutes on: each answered at once, as JavaScript
       answers (a quantifier on a quantifier is its syntax error; a* matches every page) */
    struct { const char *re; bool want; } costly[] = {
        {"a*++++++++++++", false}, {"((((((((((((a*)+)+)+)+)+)+)+)+)+)+)+)+", true}, {"a+++*+++++++++++", false},
        {"^(a+)+$", false}, {"(x+x+)+y", false}, {"^(a|aa)*c$", false}, {"(.*a){20}", true}, {"(.*a){60}", false},
        {"[a-z]{1,30000}", true}, {"((a*){300}){300}", true}, {"a*{1,30000}", false}, {"a{,30000}", false}};
    const char *page = "https://bank.test/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx!";
    for (size_t i = 0; i < sizeof costly / sizeof *costly; i++) {
        t0 = clock();
        hit = uri_matches(costly[i].re, 4, page);
        spent = (double)(clock() - t0) / CLOCKS_PER_SEC;
        CHECK(hit == costly[i].want && spent < 0.1, "match: %s answered %s in %.3f s", costly[i].re, hit ? "yes" : "no", spent);
    }
}

/* A CSV with near copies: rows that differ in notes or TOTP are different items, every one kept; an exact copy is left out by name. */
static void duplicate_cases(void)
{
    fresh_folder("dup");
    Vault v;
    if (!make_vault(&v)) return;
    const char *dup =
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        ",,note,Wi-Fi,home network: tiger tiger,,0,,,,\n"
        ",,note,Wi-Fi,office network: lion lion,,0,,,,\n"
        ",,login,Bank,first account notes,,0,https://bank.example.com,saver,b4nk!,\n"
        ",,login,Bank,second account notes with different TOTP,,0,https://bank.example.com,saver,b4nk!,JBSWY3DPEHPK3PXP\n"
        ",,login,Multi,,\"PIN: 1234\nAccount no: 998877\",0,\"https://a.example.com,https://b.example.org\",u,p,\n";
    char report[400];
    CHECK(import_text(&v, dup, strlen(dup), report, sizeof report) && json_count(vault_items(&v)) == 5 && !strstr(report, "left out"),
          "every distinct row kept: %zu items, %s", json_count(vault_items(&v)), report);
    CHECK(import_text(&v, dup, strlen(dup), report, sizeof report) && json_count(vault_items(&v)) == 5 &&
          strstr(report, "5 exact copies") && strstr(report, "Wi-Fi") && strstr(report, "Bank"), "again: the copies named: %s", report);
    vault_close(&v);
}

/* A key kept by a device (iOS: the Keychain) opens the vault without the master password: the same items, saves go on;
   a wrong key or one from before a password change does not open it. */
static void kept_key_cases(void)
{
    fresh_folder("kept");
    Vault v, w, x;
    char error[600];
    if (!make_vault(&v)) return;
    add_login(&v, "Kept", "me", "pw1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "kept: saved: %s", error);
    uint8_t key[VAULT_KEY_BYTES], other[VAULT_KEY_BYTES];
    vault_key(&v, key);
    vault_close(&v);
    bool opened = vault_open_key(&w, path, key, error, sizeof error);
    CHECK(opened && find_item(&w, "Kept", NULL), "kept key: opens, the same items: %s", opened ? "" : error);
    if (!opened) return;
    add_login(&w, "After", "me", "pw2", NULL);
    CHECK(vault_save(&w, error, sizeof error) && vault_verify(&w, PW, strlen(PW)), "kept key: saves, and the master password still checks: %s", error);
    vault_key(&w, other);
    CHECK(!memcmp(key, other, sizeof key), "kept key: the same key after a save");
    memcpy(other, key, sizeof other);
    other[5] ^= 1;
    CHECK(!vault_open_key(&x, path, other, error, sizeof error) && strstr(error, "no longer opens"), "kept key: a changed key is refused: %s", error);
    CHECK(vault_change_password(&w, "another one made up", 19, TEST_KIB, error, sizeof error), "kept: new master password: %s", error);
    vault_close(&w);
    CHECK(!vault_open_key(&x, path, key, error, sizeof error) && strstr(error, "no longer opens"), "kept key: refused after a password change: %s", error);
    CHECK(vault_open(&x, path, "another one made up", 19, error, sizeof error) && find_item(&x, "After", NULL), "kept: the new password opens it: %s", error);
    vault_close(&x);
}

/* session.c as the iPhone app uses it: unlock with the kept key, and the kept key standing in for the master password
   on a login that asks again (Face ID in the AutoFill extension); the Firefox set has no "key" command. */
static Json *ask_session(Arena *a, const char *request, int set)
{
    Buf out = {0};
    char error[200];
    session_request(request, strlen(request), set, &out);
    Json *reply = out.data ? json_parse(a, out.data, out.size, error, sizeof error) : NULL;
    buf_free(&out);
    return reply;
}

static void session_cases(void)
{
    fresh_folder("session");
    Vault v;
    char error[600], report[300], request[600];
    if (!make_vault(&v)) return;
    const char *bw = "{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":\"g1\",\"type\":1,\"reprompt\":1,\"name\":\"Guarded\","
                     "\"login\":{\"uris\":[],\"username\":\"me\",\"password\":\"s3cret\"},\"revisionDate\":\"2026-01-01T00:00:00.000Z\"}]}";
    CHECK(import_text(&v, bw, strlen(bw), report, sizeof report) && vault_save(&v, error, sizeof error), "session: a re-prompt login: %s", report);
    vault_close(&v);
    Arena a = {0};
    session_start(path, "test");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session: unlock with the password");
    r = ask_session(&a, "{\"cmd\":\"key\"}", true);
    const char *key = r ? json_string(r, "key") : NULL;
    CHECK(key && strlen(key) == 2 * VAULT_KEY_BYTES, "session: the key, as hex");
    if (!key) { arena_wipe(&a); return; }
    char kept[2 * VAULT_KEY_BYTES + 1];
    snprintf(kept, sizeof kept, "%s", key);
    r = ask_session(&a, "{\"cmd\":\"key\"}", false);
    CHECK(r && !json_bool(r, "ok"), "session: the Firefox set gives no key");
    /* the extension holding its own vault (core.wasm, Firefox for Android): its own vault's commands,
       never the key, an export or items whole, and a code only behind the master password */
    static const char *const not_own[] = {"{\"cmd\":\"key\"}", "{\"cmd\":\"export\",\"path\":\"x.json\",\"master\":\"x\"}",
        "{\"cmd\":\"list\"}", "{\"cmd\":\"item\",\"id\":\"g1\"}", "{\"cmd\":\"purge\",\"id\":\"g1\"}", "{\"cmd\":\"verify\",\"master\":\"x\"}",
        "{\"cmd\":\"put\",\"item\":{}}", "{\"cmd\":\"folders\"}", "{\"cmd\":\"savecopy\",\"dest\":\"x\"}"};
    int refused = 0;
    for (size_t i = 0; i < sizeof not_own / sizeof *not_own; i++) {
        r = ask_session(&a, not_own[i], SESSION_OWN);
        refused += r && !json_bool(r, "ok") && !strcmp(json_string(r, "error") ? json_string(r, "error") : "", "unknown cmd");
    }
    CHECK(refused == (int)(sizeof not_own / sizeof *not_own), "session: the extension's own set gives no key, export or whole items (%d of %zu refused)",
          refused, sizeof not_own / sizeof *not_own);
    r = ask_session(&a, "{\"cmd\":\"makecode\"}", SESSION_OWN);
    CHECK(r && !json_bool(r, "ok") && strstr(json_string(r, "error") ? json_string(r, "error") : "", "master"), "session: the extension's own set: no code without the master password");
    r = ask_session(&a, "{\"cmd\":\"copies\"}", SESSION_OWN);
    CHECK(r && json_bool(r, "ok"), "session: the extension's own set keeps its copies' record");
    r = ask_session(&a, "{\"cmd\":\"unlock\",\"key\":\"zz\"}", SESSION_OWN);
    CHECK(r && !json_bool(r, "ok") && !strstr(json_string(r, "error") ? json_string(r, "error") : "", "vault key"), "session: the extension's own set opens by no kept key");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    ask_session(&a, request, true);
    ask_session(&a, "{\"cmd\":\"lock\"}", true);
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"key\":\"%s\"}", kept);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session: unlock with the kept key");
    r = ask_session(&a, "{\"cmd\":\"fill\",\"id\":\"g1\"}", true);
    CHECK(r && !json_bool(r, "ok") && !strcmp(json_string(r, "error") ? json_string(r, "error") : "", "reprompt"), "session: a re-prompt login asks");
    snprintf(request, sizeof request, "{\"cmd\":\"fill\",\"id\":\"g1\",\"key\":\"%s\"}", kept);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_string(r, "password") && !strcmp(json_string(r, "password"), "s3cret"), "session: the kept key answers it");
    kept[10] = kept[10] == '0' ? '1' : '0';
    snprintf(request, sizeof request, "{\"cmd\":\"fill\",\"id\":\"g1\",\"key\":\"%s\"}", kept);
    r = ask_session(&a, request, true);
    CHECK(r && !json_bool(r, "ok") && strstr(json_string(r, "error") ? json_string(r, "error") : "", "wrong key"), "session: another key does not");
    r = ask_session(&a, "{\"cmd\":\"unlock\",\"key\":\"zz\"}", true);
    CHECK(r && !json_bool(r, "ok") && strstr(json_string(r, "error") ? json_string(r, "error") : "", "not a vault key"), "session: a malformed key is refused");
    session_lock();
    wipe(kept, sizeof kept);
    arena_wipe(&a);
}

static void history_and_reprompt_cases(void)
{
    fresh_folder("history");
    Vault v;
    if (!make_vault(&v)) return;
    Json *it = add_login(&v, "Mail", "me", "one", NULL);
    const char *next[] = {"two", "three", "four", "five", "six", "seven", "seven"};
    for (int i = 0; i < 7; i++) item_set_password(&v, it, next[i]);
    Json *h = json_get(it, "passwordHistory");
    CHECK(json_count(h) == 5 && !strcmp(json_string(h->child, "password"), "six") && !strcmp(json_string(h->last, "password"), "two") &&
          !strcmp(item_password(it), "seven") && json_string(json_get(it, "login"), "passwordRevisionDate"),
          "history: the 5 newest old passwords, newest first, an unchanged one not added (%zu)", json_count(h));
    CHECK(vault_verify(&v, PW, strlen(PW)) && !vault_verify(&v, "not it", 6), "the master password again: right yes, wrong no");
    const char *bw = "{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":\"r1\",\"type\":1,\"reprompt\":1,\"name\":\"Card login\","
                     "\"login\":{\"uris\":[],\"username\":\"u\",\"password\":\"p\"},\"revisionDate\":\"2026-01-01T00:00:00.000Z\"}]}";
    char report[300];
    import_text(&v, bw, strlen(bw), report, sizeof report);
    CHECK(item_reprompt(find_item(&v, "r1", NULL)) && !item_reprompt(it), "a re-prompt item keeps its mark");
    vault_close(&v);
}

static void import_cases(void)
{
    fresh_folder("import");
    Vault v;
    if (!make_vault(&v)) return;
    char report[300];
    const char *bitwarden_csv =
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        "Work,1,login,Mail,\"two\nlines\",\"pin: 1234\",0,https://mail.test,me,\"pa,ss\"\"word\",GEZDGNBVGY3TQOJQ\n"
        ",,note,Wifi,ssid home pass x,,0,,,,\n";
    CHECK(import_text(&v, bitwarden_csv, strlen(bitwarden_csv), report, sizeof report) && strstr(report, "Imported 2"), "bitwarden csv: %s", report);
    Json *mail = find_item(&v, "Mail", NULL);
    CHECK(mail && !strcmp(item_password(mail), "pa,ss\"word") && !strcmp(json_string(mail, "notes"), "two\nlines") &&
          !strcmp(vault_folder_name(&v, json_string(mail, "folderId")), "Work") && json_bool(mail, "favorite") &&
          !strcmp(json_string(json_get(mail, "fields")->child, "value"), "1234") && !strcmp(item_totp(mail), "GEZDGNBVGY3TQOJQ"),
          "bitwarden csv fields kept");
    Json *wifi = find_item(&v, "Wifi", NULL);
    CHECK(wifi && item_type(wifi) == ITEM_NOTE, "a note row is a secure note");
    CHECK(import_text(&v, bitwarden_csv, strlen(bitwarden_csv), report, sizeof report) && strstr(report, "Imported 0"), "again: nothing new: %s", report);
    const char *firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n"
                          "\"https://shop.test\",\"buyer\",\"x1\",,\"https://shop.test\",\"{abc}\",\"1\",\"2\",\"3\"\r\n";
    CHECK(import_text(&v, firefox, strlen(firefox), report, sizeof report) && find_item(&v, "shop.test", NULL), "firefox csv named by its host: %s", report);
    const char *chrome = "name,url,username,password,note\nForum,https://forum.test/,poster,hunter2,\n";
    CHECK(import_text(&v, chrome, strlen(chrome), report, sizeof report) && find_item(&v, "Forum", NULL), "chrome csv: %s", report);
    const char *keepass = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n"
                          "\"Root/Home\",\"Router\",\"admin\",\"r0uter\",\"http://10.0.0.1\",\"\",\"\",\"0\",\"\",\"\"\n";
    CHECK(import_text(&v, keepass, strlen(keepass), report, sizeof report) && find_item(&v, "Router", NULL), "keepassxc csv: %s", report);
    const char *encrypted = "{\"encrypted\": true, \"passwordProtected\": true, \"data\": \"x\"}";
    CHECK(!import_text(&v, encrypted, strlen(encrypted), report, sizeof report) && strstr(report, "encrypted"), "an encrypted export is explained: %s", report);
    const char *several = "name,url,username,password\nShop,\"https://shop2.test,https://store2.test\",me,pw\n,\"https://three.test,https://b.test\",me,pw\n";
    CHECK(import_text(&v, several, strlen(several), report, sizeof report) && strstr(report, "Imported 2"), "several addresses: %s", report);
    Json *three = find_item(&v, "three.test", NULL);
    CHECK(three && !strcmp(json_string(three, "name"), "three.test"), "several addresses: named by the first: %s", three ? json_string(three, "name") : "none");
    CHECK(import_text(&v, several, strlen(several), report, sizeof report) && strstr(report, "Imported 0"), "several addresses again: nothing new: %s", report);
    const char *junk = "this,is,not\nan,export,1\n";
    CHECK(!import_text(&v, junk, strlen(junk), report, sizeof report), "an unknown CSV refused: %s", report);
    const char *bw = "{\"encrypted\":false,\"folders\":[{\"id\":\"f1\",\"name\":\"Bank\"}],\"items\":[{\"id\":\"i1\",\"organizationId\":null,"
                     "\"folderId\":\"f1\",\"type\":1,\"reprompt\":0,\"name\":\"Bank\",\"notes\":null,\"favorite\":false,\"login\":{\"uris\":"
                     "[{\"match\":null,\"uri\":\"https://bank.test\"}],\"username\":\"me\",\"password\":\"pw\",\"totp\":null,"
                     "\"fido2Credentials\":[{\"credentialId\":\"keep me\"}]},\"collectionIds\":null,\"revisionDate\":\"2026-01-01T00:00:00.000Z\","
                     "\"creationDate\":\"2026-01-01T00:00:00.000Z\",\"deletedDate\":null}]}";
    CHECK(import_text(&v, bw, strlen(bw), report, sizeof report) && find_item(&v, "i1", NULL), "bitwarden json: %s", report);
    Json *bank = find_item(&v, "i1", NULL);
    CHECK(bank && json_get(json_get(bank, "login"), "fido2Credentials"), "fields this does not use are kept (passkeys)");
    char error[300], out[600];
    snprintf(out, sizeof out, "%s/export.json", dir);
    CHECK(export_json(&v, out, error, sizeof error), "export: %s", error);
    size_t before = json_count(vault_items(&v));
    char second[600];
    snprintf(second, sizeof second, "%s/second.vault", dir);
    Vault w;
    CHECK(vault_create(&w, second, PW, strlen(PW), error, sizeof error), "second vault");
    CHECK(import_file(&w, out, report, sizeof report) && json_count(vault_items(&w)) == before, "export imports whole into a new vault: %s", report);
    struct stat st;
    CHECK(!stat(out, &st) && (st.st_mode & 077) == 0, "the export is readable by its owner only");
    Json *one = NULL;
    CHECK(matching_logins(&w, "https://www.bank.test/login", &one, 1) == 1 && one && !strcmp(json_string(one, "name"), "Bank"), "a page finds its login");
    vault_close(&w);
    vault_close(&v);
}

/* Imports in other encodings arrive as the text they hold, and a save never writes a vault that would not open again. */
static void encoding_cases(void)
{
    fresh_folder("encoding");
    Vault v;
    if (!make_vault(&v)) return;
    char report[600], error[400];
    const char cp1252[] = "name,url,username,password\nCaf\xe9 du coin,https://cafe.test/,jos\xe9,cr\xe8me-br\xfbl\xe9" "e \x80\n";
    CHECK(import_text(&v, cp1252, strlen(cp1252), report, sizeof report) && strstr(report, "Windows-1252"),
          "encoding: a Windows-1252 CSV imports: %s", report);
    CHECK(vault_save(&v, error, sizeof error), "encoding: saved: %s", error);
    vault_close(&v);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && !v.note[0], "encoding: opens from its own file: %s%s", error, v.note);
    Json *it = find_item(&v, "Caf\xc3\xa9 du coin", NULL);
    CHECK(it && !strcmp(item_username(it), "jos\xc3\xa9") && !strcmp(item_password(it), "cr\xc3\xa8me-br\xc3\xbbl\xc3\xa9" "e \xe2\x82\xac"),
          "encoding: the text as Windows-1252 wrote it");
    static const char u16[] = {'\xff', '\xfe', 'n', 0, 'a', 0, 'm', 0, 'e', 0, ',', 0, 'p', 0, 'a', 0, 's', 0, 's', 0, 'w', 0, 'o', 0,
                               'r', 0, 'd', 0, '\n', 0, 'U', 0, 'n', 0, 'i', 0, ',', 0, 'p', 0, '\xe9', 0, '\n', 0};
    CHECK(import_text(&v, u16, sizeof u16, report, sizeof report) && strstr(report, "UTF-16"), "encoding: a UTF-16 CSV imports: %s", report);
    it = find_item(&v, "Uni", NULL);
    CHECK(it && !strcmp(item_password(it), "p\xc3\xa9"), "encoding: UTF-16 text as written");
    const char *bw = "{\"encrypted\": false, \"folders\": [], \"items\": [{\"id\": \"e1a1c0de-0000-4000-8000-000000000001\", "
                     "\"type\": 1, \"name\": \"Everywhere\", \"login\": {\"uris\": [{\"match\": 4, \"uri\": \".*\"}], "
                     "\"username\": \"u\", \"password\": \"p\"}, \"revisionDate\": \"2026-01-01T00:00:00.000Z\"}]}";
    CHECK(import_text(&v, bw, strlen(bw), report, sizeof report) && strstr(report, "1 login has an address rule that matches every page"),
          "every page: the import says so: %s", report);
    static const char lone[] = {'\xff', '\xfe', 'a', 0, '\x3d', '\xd8', '\n', 0};   /* a high surrogate alone */
    CHECK(!import_text(&v, lone, sizeof lone, report, sizeof report), "encoding: UTF-16 that does not decode is refused: %s", report);
    json_set_string(&v.arena, it ? it : find_item(&v, "Caf\xc3\xa9 du coin", NULL), "notes", "bad \xff byte");
    CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "not UTF-8"), "encoding: a save with text that is not UTF-8 is refused: %s", error);
    vault_close(&v);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && !v.note[0] && find_item(&v, "Caf\xc3\xa9 du coin", NULL),
          "encoding: the file on disk still opens as it was: %s%s", error, v.note);
    vault_close(&v);
    Arena a = {0};
    const char *js = "{\"n\": 1.5e3, \"m\": -0, \"s\": \"ok\"}";
    Json *doc = json_parse(&a, js, strlen(js), error, sizeof error);
    CHECK(doc && !json_unreadable(doc), "encoding: a document as parsed is readable: %s", error);
    Json *n = json_get(doc, "n");
    if (n) { n->text = arena_strndup(&a, "01", 2); n->length = 2; }
    CHECK(doc && json_unreadable(doc) == n, "encoding: a number not in JSON's form is found");
    arena_wipe(&a);
    fresh_folder("long");
    static char pw[5000];
    for (size_t i = 0; i < sizeof pw - 1; i++) pw[i] = "xq7z"[i % 4];   /* no run: the minimum passes it (row 16) */
    CHECK(!vault_create_with(&v, path, pw, VAULT_PASSWORD_MAX + 1, TEST_KIB, error, sizeof error) && strstr(error, "at most"),
          "encoding: a master password over %d bytes is refused when made: %s", VAULT_PASSWORD_MAX, error);
    CHECK(vault_create_with(&v, path, pw, VAULT_PASSWORD_MAX, TEST_KIB, error, sizeof error), "encoding: one of %d bytes is taken: %s",
          VAULT_PASSWORD_MAX, error);
    vault_close(&v);
    CHECK(vault_open(&v, path, pw, VAULT_PASSWORD_MAX, error, sizeof error), "encoding: and opens: %s", error);
    vault_close(&v);
}

/* An item's versions: two edits in one millisecond still make two, and a copy stamped as an earlier version but holding
   something else is never taken for it (a coarse clock, an older client, two devices). */
static void version_cases(void)
{
    fresh_folder("versions");
    Vault a, b;
    if (!make_vault(&a)) return;
    Json *x = add_login(&a, "Mail", "me", "p0", "https://mail.example");
    vault_touch(&a, x);
    char first[32], base[32], error[300], other[4200];
    snprintf(first, sizeof first, "%s", json_string(x, "revisionDate"));
    vault_touch(&a, x);
    CHECK(strcmp(json_string(x, "revisionDate"), first) > 0, "versions: a second edit at once is stamped later (%s then %s)",
          first, json_string(x, "revisionDate"));
    CHECK(vault_save(&a, error, sizeof error), "versions: save: %s", error);
    vault_close(&a);
    snprintf(other, sizeof other, "%s/other.vault", dir);
    FILE *in = fopen(path, "rb"), *out = fopen(other, "wb");
    for (int c; in && out && (c = fgetc(in)) != EOF;) fputc(c, out);
    if (in) fclose(in);
    if (out) fclose(out);
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && vault_open(&b, other, PW, strlen(PW), error, sizeof error),
          "versions: both copies open: %s", error);
    Json *xa = find_item(&a, "Mail", NULL), *xb = find_item(&b, "Mail", NULL);
    snprintf(base, sizeof base, "%s", json_string(xb, "revisionDate"));
    item_set_password(&a, xa, "pA");
    vault_touch(&a, xa);
    item_set_password(&b, xb, "pB");   /* changed, but stamped as the version before it, with no version recorded */
    json_set_string(&b.arena, xb, "revisionDate", base);
    json_set(&b.arena, xb, "vaultVersion", NULL);
    size_t added = 9, updated = 9, conflicts = 9;
    vault_merge(&a, b.doc, &added, &updated, &conflicts);
    Json *kept = find_item(&a, "Mail", NULL), *copy = find_item(&a, "Mail (conflict copy)", NULL);
    CHECK(conflicts == 1 && kept && copy && ((!strcmp(item_password(kept), "pA") && !strcmp(item_password(copy), "pB")) ||
          (!strcmp(item_password(kept), "pB") && !strcmp(item_password(copy), "pA"))),
          "versions: an edit stamped as the version before it is kept beside the other (%zu conflicts)", conflicts);
    vault_close(&a);
    vault_close(&b);
}

/* Passwords are keyed in Unicode's NFC: typed composed on one keyboard and decomposed on another, one vault; a password
   that is not UTF-8 is keyed as its bytes. A vault keyed as typed, before passwords were keyed in NFC, still opens (the
   self-test's G4). */
static void unicode_cases(void)
{
    fresh_folder("unicode");
    const char composed[] = "caf\xc3\xa9 cr\xc3\xa8me au lait", decomposed[] = "cafe\xcc\x81 cre\xcc\x80me au lait",
               bytes[] = "\xff\xfe not text at all";
    char error[300];
    Vault v;
    CHECK(vault_create_with(&v, path, decomposed, strlen(decomposed), TEST_KIB, error, sizeof error), "create decomposed: %s", error);
    vault_close(&v);
    CHECK(vault_open(&v, path, composed, strlen(composed), error, sizeof error), "keyed in NFC: decomposed opens composed: %s", error);
    CHECK(vault_verify(&v, decomposed, strlen(decomposed)), "keyed in NFC: verify takes either form");
    vault_close(&v);
    CHECK(vault_open(&v, path, decomposed, strlen(decomposed), error, sizeof error), "keyed in NFC: and decomposed: %s", error);
    vault_close(&v);
    CHECK(!vault_open(&v, path, "cafe creme au lait", 18, error, sizeof error) && strstr(error, "Wrong"), "keyed in NFC: other letters refused");
    fresh_folder("unicode-bytes");
    CHECK(vault_create_with(&v, path, bytes, strlen(bytes), TEST_KIB, error, sizeof error), "create from bytes: %s", error);
    vault_close(&v);
    CHECK(vault_open(&v, path, bytes, strlen(bytes), error, sizeof error), "not UTF-8: opens with its bytes: %s", error);
    vault_close(&v);
    CHECK(!vault_open(&v, path, "\xff\xfd not text", strlen("\xff\xfd not text"), error, sizeof error), "not UTF-8: another byte refused");
}

/* ---- what a reader refuses and repairs, tried on files written from FORMAT.md alone (vault never writes them) ---- */
static void put32(uint8_t *p, uint32_t x) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(x >> 8 * i); }
static void put64(uint8_t *p, uint64_t x) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(x >> 8 * i); }
static uint32_t get32le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static bool slurp(const char *p, uint8_t **data, size_t *size)
{
    *data = NULL;
    *size = 0;
    FILE *f = fopen(p, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    rewind(f);
    *data = malloc(n > 0 ? (size_t)n : 1);
    *size = n > 0 ? (size_t)n : 0;
    bool ok = *data && fread(*data, 1, *size, f) == *size;
    fclose(f);
    return ok;
}

static bool spill(const char *p, const uint8_t *data, size_t size)
{
    FILE *f = fopen(p, "wb");
    bool ok = f && fwrite(data, 1, size, f) == size;
    if (f) ok = !fclose(f) && ok;
    return ok;
}

/* doc sealed under the password as FORMAT.md says (TEST_KIB, 3 passes, 4 lanes), written at p */
static bool spec_file(const char *p, const char *password, uint64_t generation, const char *doc, size_t n)
{
    const size_t size = 148 + n;
    uint8_t *f = calloc(1, size), master[32], enc[32];
    if (!f) return false;
    memcpy(f, "vaultv1\n", 8);
    put32(f + 8, TEST_KIB);
    put32(f + 12, 3);
    put32(f + 16, 4);
    bool ok = random_bytes(f + 20, 16) && random_bytes(f + 68, 24) &&
              argon2id(password, strlen(password), f + 20, 16, NULL, 0, NULL, 0, TEST_KIB, 3, 4, master, 32);
    if (ok) {
        blake2b(enc, 32, master, 32, "vault encrypt", 13);
        blake2b(f + 36, 16, master, 32, "vault check", 11);
        put64(f + 52, generation);
        put64(f + 60, (uint64_t)time(NULL));
        put64(f + 92, n + 16);
        xchacha20poly1305_seal(enc, f + 68, f, 100, doc, n, f + 100);
        sha256(f, size - 32, f + size - 32);
        ok = spill(p, f, size);
    }
    free(f);
    return ok;
}

/* bytes of the file at p changed; refit: its SHA-256 made to fit again, as a writer (not damage) would leave it */
static void rewrite_at(const char *p, size_t at, const uint8_t *bytes, size_t count, bool refit)
{
    uint8_t *f;
    size_t size;
    if (slurp(p, &f, &size) && at + count <= size) {
        memcpy(f + at, bytes, count);
        if (refit) sha256(f, size - 32, f + size - 32);
        spill(p, f, size);
    }
    free(f);
}

/* nothing changed: the vault file's bytes as before, nothing set aside beside it, as many backups as before */
static bool unchanged(const uint8_t *before, size_t before_size, size_t backups)
{
    uint8_t *now;
    size_t size;
    char folder[600];
    snprintf(folder, sizeof folder, "%s.backups", path);
    bool same = slurp(path, &now, &size) && size == before_size && !memcmp(now, before, size);
    free(now);
    return same && !count_containing(dir, ".damaged-") && count_files(folder, ".vault") == backups;
}

static size_t backups_now(void)
{
    char folder[600];
    snprintf(folder, sizeof folder, "%s.backups", path);
    return count_files(folder, ".vault");
}

/* A vault with one login and a backup of it, closed. */
static bool kept_vault(void)
{
    Vault v;
    char error[300];
    if (!make_vault(&v)) return false;
    add_login(&v, "Kept", "kept", "kept-1", NULL);
    bool ok = vault_save(&v, error, sizeof error);
    CHECK(ok, "saved: %s", error);
    vault_close(&v);
    return ok;
}

static void refusal_cases(void)
{
    char error[600];
    Vault v;
    uint8_t *before = NULL;
    size_t before_size = 0;

    /* the control: a file written from the spec alone opens, with what the spec leaves to the reader read as vault reads it */
    fresh_folder("spec");
    const char good[] = "\xef\xbb\xbf{\"encrypted\": true, \"folders\": [], \"items\": [5, {\"id\": \"s1\", \"type\": 1.0, \"name\": \"Spec\", "
                        "\"login\": {\"username\": \"spec\", \"password\": \"spec-1\", \"uris\": []}, \"revisionDate\": \"2026-11-28T10:00:00.000Z\"}]}";
    CHECK(spec_file(path, PW, 1, good, strlen(good)), "spec: written");
    bool opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(opened, "spec: a file written from FORMAT.md opens (a byte order mark first, \"encrypted\": true read as plain): %s", error);
    if (opened) {
        Json *items = vault_items(&v), *it = items->child ? items->child->next : NULL;
        CHECK(json_count(items) == 2, "spec: an item that is not an object is kept: %zu items", json_count(items));
        CHECK(it && item_type(it) == ITEM_LOGIN && item_password(it) && !strcmp(item_password(it), "spec-1"), "spec: \"type\": 1.0 is a login");
        CHECK(vault_save(&v, error, sizeof error), "spec: saved: %s", error);
        vault_close(&v);
        opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(opened && json_count(vault_items(&v)) == 2, "spec: kept through a save: %s", error);
        if (opened) vault_close(&v);
    }
    /* keyed (0.1.0 to 0.3.6) from bytes that are neither their NFC nor their NFD: opens by the bytes as typed */
    const char angstrom[] = "\xe2\x84\xab ring";   /* U+212B, which NFC and NFD both replace */
    CHECK(spec_file(path, angstrom, 1, "{}", 2), "typed: written");
    opened = vault_open(&v, path, angstrom, strlen(angstrom), error, sizeof error);
    CHECK(opened, "typed: a vault keyed from the bytes as typed opens by them: %s", error);
    if (opened) vault_close(&v);
    const char five[] = "{\"items\": 5, \"folders\": 5}";
    CHECK(spec_file(path, PW, 1, five, strlen(five)), "spec: written");
    opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(opened && json_get(v.doc, "items")->type == J_ARRAY && !vault_items(&v)->child && json_get(v.doc, "folders")->type == J_ARRAY,
          "spec: \"items\": 5 and \"folders\": 5 open as empty arrays (so any save writes them so): %s", error);
    if (opened) vault_close(&v);
    /* an element of items that is not an object is kept, and is no item: not listed */
    const char kept_odd[] = "{\"items\": [5, {\"id\": \"s2\", \"type\": 1, \"name\": \"Listed\", \"login\": {\"uris\": []}}]}";
    CHECK(spec_file(path, PW, 1, kept_odd, strlen(kept_odd)), "spec: written");
    Arena sa = {0};
    char sreq[300];
    session_start(path, "test");
    snprintf(sreq, sizeof sreq, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *sr = ask_session(&sa, sreq, true);
    sr = sr && json_bool(sr, "ok") ? ask_session(&sa, "{\"cmd\":\"list\"}", true) : NULL;
    CHECK(sr && json_count(json_get(sr, "items")) == 1, "spec: a non-object in items is not listed (%zu listed)", sr ? json_count(json_get(sr, "items")) : 0);
    session_lock();
    arena_wipe(&sa);

    /* Not damage: a newer format, key settings out of range (the checksum fitting them), contents that are not a vault
       document under the right key. Each refused as it is, and nothing changes: no backup opened, nothing set aside. */
    struct { const char *name, *said; size_t at; uint8_t to[4]; size_t count; bool refit; } kinds[] = {
        /* a newer program writes its file whole, its checksum fitting its own number: one that fits only as format 1 or
           2 is this program's own file with a byte changed (damage, repaired: fault_magic_cases) */
        {"refuse-newer", "format this program does not read", 6, {'3'}, 1, true},
        {"refuse-v10", "format this program does not read", 6, {'1', '0', '\n'}, 3, false},   /* "vaultv10": its number read whole */
        {"refuse-v0", "format this program does not read", 6, {'0'}, 1, true},
        {"refuse-lanes", "out of range", 76, {0, 0, 0, 0}, 4, true},
        {"refuse-memory", "out of range", 68, {0, 0, 0, 0x7f}, 4, true},
    };
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        fresh_folder(kinds[k].name);
        if (!kept_vault()) return;
        rewrite_at(path, kinds[k].at, kinds[k].to, kinds[k].count, kinds[k].refit);
        size_t backups = backups_now();
        free(before);
        slurp(path, &before, &before_size);
        opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(!opened && strstr(error, kinds[k].said), "%s: refused as it is, not opened from a backup: %s", kinds[k].name, opened ? "opened" : error);
        if (opened) vault_close(&v);
        CHECK(unchanged(before, before_size, backups), "%s: nothing changed", kinds[k].name);
        Buf report = {0};
        bool whole = vault_check(path, &report);
        CHECK(!whole && report.data && strstr(report.data, "not read") && !strstr(report.data, "DAMAGED"), "%s: check says it is not read, not damaged: %s",
              kinds[k].name, report.data ? report.data : "");
        buf_free(&report);
    }
    /* a format number of any length is another format: "vaultv" and 19 digits, then a line feed */
    fresh_folder("refuse-long-number");
    if (!kept_vault()) return;
    rewrite_at(path, 6, (const uint8_t *)"1234567890123456789\n", 20, false);
    {
        size_t backups = backups_now();
        free(before);
        slurp(path, &before, &before_size);
        opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(!opened && strstr(error, "format this program does not read"), "refuse-long-number: refused as it is: %s", opened ? "opened" : error);
        if (opened) vault_close(&v);
        CHECK(unchanged(before, before_size, backups), "refuse-long-number: nothing changed");
    }
    const char *not_documents[] = {"[1, 2, 3]", "{\"items\": [{\"name\": \"\\ud800\"}]}"};
    for (size_t k = 0; k < 2; k++) {
        fresh_folder("refuse-document");
        if (!kept_vault()) return;
        CHECK(spec_file(path, PW, 99, not_documents[k], strlen(not_documents[k])), "not a document: written");
        size_t backups = backups_now();
        free(before);
        slurp(path, &before, &before_size);
        opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(!opened && strstr(error, "not a vault document"), "not a document (%s): refused as it is: %s", not_documents[k], opened ? "opened" : error);
        if (opened) vault_close(&v);
        CHECK(unchanged(before, before_size, backups), "not a document (%s): nothing changed", not_documents[k]);
    }
    for (int depth = 127; depth <= 128; depth++) {   /* the document's object is the first level: 128 levels read, 129 do not */
        fresh_folder("nesting");
        if (!kept_vault()) return;
        char deep[400];
        int w = snprintf(deep, sizeof deep, "{\"a\": ");
        for (int i = 0; i < depth; i++) deep[w++] = '[';
        for (int i = 0; i < depth; i++) deep[w++] = ']';
        deep[w++] = '}';
        deep[w] = 0;
        CHECK(spec_file(path, PW, 99, deep, (size_t)w), "nesting: written");
        size_t backups = backups_now();
        free(before);
        slurp(path, &before, &before_size);
        opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
        CHECK(opened == (depth == 127) && (opened ? !v.note[0] : strstr(error, "not a vault document") && unchanged(before, before_size, backups)),
              "nesting: %d levels %s: %s", depth + 1, depth == 127 ? "read as they are" : "refused as not a vault document, nothing changed",
              opened ? v.note : error);
        if (opened) vault_close(&v);
    }
    /* a save from a copy open while a newer vault wrote the file: refused, and nothing written */
    fresh_folder("refuse-save");
    if (!make_vault(&v)) return;
    add_login(&v, "Kept", "kept", "kept-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "refuse save: saved: %s", error);
    rewrite_at(path, 6, (const uint8_t[]){'3'}, 1, true);
    size_t backups = backups_now();
    free(before);
    slurp(path, &before, &before_size);
    add_login(&v, "Later", "later", "later-1", NULL);
    CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "format this program does not read"), "refuse save: a save does not write over another format: %s", error);
    CHECK(unchanged(before, before_size, backups), "refuse save: nothing changed");
    vault_close(&v);
    free(before);

    /* damage with this key (the checksum fits, the seal does not) and a generation ahead of every backup: opened from
       the newest backup and written over once, the damaged file kept beside it once */
    fresh_folder("save-over");
    if (!make_vault(&v)) return;
    add_login(&v, "Kept", "kept", "kept-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "save over: saved: %s", error);
    uint64_t g = v.generation;
    vault_close(&v);
    uint8_t *f;
    size_t size;
    if (slurp(path, &f, &size)) {
        f[200] ^= 1;
        put64(f + 8, g + 10);
        sha256(f, size - 32, f + size - 32);
        spill(path, f, size);
    }
    free(f);
    opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(opened && !strstr(v.note, "could not"), "save over: opens from its backup and is rewritten: %s", opened ? v.note : error);
    CHECK(count_containing(dir, ".damaged-") == 1, "save over: the damaged file kept once");
    CHECK(!opened || v.generation > g + 10, "save over: generations only grow: %llu after %llu", (unsigned long long)v.generation,
          (unsigned long long)(g + 10));
    if (opened) vault_close(&v);
    opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(opened && !v.note[0] && json_count(vault_items(&v)) == 1, "save over: then opens as it is: %s", opened ? v.note : error);
    if (opened) vault_close(&v);
    CHECK(count_containing(dir, ".damaged-") == 1, "save over: one copy aside after opening again");

    /* damaged on disk under an open copy (its checksum does not fit): the save keeps it aside once and writes over it */
    fresh_folder("damaged-under");
    if (!make_vault(&v)) return;
    add_login(&v, "Mine", "mine", "mine-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "damaged under: saved: %s", error);
    flip(path, 120);
    add_login(&v, "Later", "later", "later-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "damaged under: saved over: %s", error);
    CHECK(count_containing(dir, ".damaged-") == 1, "damaged under: kept beside it once");
    vault_close(&v);
    opened = vault_open(&v, path, PW, strlen(PW), error, sizeof error);
    CHECK(opened && !v.note[0] && json_count(vault_items(&v)) == 2, "damaged under: opens with both logins: %s", opened ? v.note : error);
    if (opened) vault_close(&v);

    /* a key setting under vault's own is said where the vault's facts are, and only then */
    fresh_folder("weak");
    Vault w;
    CHECK(vault_create(&w, path, PW, strlen(PW), error, sizeof error), "weak: made: %s", error);
    Buf own = {0}, weak = {0}, facts = {0};
    uint32_t kib;
    vault_check(path, &own);
    CHECK(vault_change_password(&w, PW, strlen(PW), TEST_KIB, error, sizeof error), "weak: changed: %s", error);
    vault_check(path, &weak);
    vault_facts(path, (int64_t)time(NULL), &facts, &kib);
    CHECK(own.data && !strstr(own.data, "WEAKER") && weak.data && strstr(weak.data, "WEAKER") && facts.data && strstr(facts.data, "WEAKER"),
          "weak: said in check and the facts (%s), not at vault's own (%s)", weak.data ? weak.data : "", own.data ? own.data : "");
    buf_free(&own);
    buf_free(&weak);
    buf_free(&facts);
    vault_close(&w);
}

/* Copies elsewhere: written whole and recorded, said with their age and how far behind, never written over anything
   but an older copy of this vault, and checked in memory with the open vault's key. */
static void copy_cases(void)
{
    char error[5000], note[5000], said[400], copy[700], other[700];
    Vault v, w;
    fresh_folder("copies");
    if (!make_vault(&v)) return;
    Json *kept = add_login(&v, "Kept", "kept", "kept-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copies: saved: %s", error);
    CHECK(vault_copy_said(path, (int64_t)time(NULL), said, sizeof said) && strstr(said, "no copy elsewhere yet"), "copies: none yet, said: %s", said);
    snprintf(copy, sizeof copy, "%s.backups", path);
    CHECK(!vault_save_copy(path, copy, note, sizeof note, error, sizeof error) && strstr(error, "own backups folder"),
          "copies: never into the vault's own backups folder: %s", error);
    snprintf(copy, sizeof copy, "%s.backups/old.vault", path);
    CHECK(!vault_save_copy(path, copy, note, sizeof note, error, sizeof error) && strstr(error, "own backups folder"),
          "copies: nor over a file in it: %s", error);
    snprintf(copy, sizeof copy, "%s/stick", dir);
    mkdir(copy, 0700);
    CHECK(vault_save_copy(path, copy, note, sizeof note, error, sizeof error), "copies: a copy into a folder: %s", error);
    snprintf(copy, sizeof copy, "%s/stick/test.vault", dir);
    uint8_t *a = NULL, *b = NULL;
    size_t an = 0, bn = 0;
    CHECK(slurp(path, &a, &an) && slurp(copy, &b, &bn) && an == bn && !memcmp(a, b, an), "copies: the copy is the vault file, byte for byte");
    free(a);
    free(b);
    int64_t at;
    uint64_t g;
    bool near;
    CHECK(vault_last_copy(path, &at, &g, &near) && g == v.generation && near && strstr(note, "same disk"),
          "copies: recorded with its save (%llu of %llu) and its disk said: %s", (unsigned long long)g, (unsigned long long)v.generation, note);
    CHECK(!vault_copy_said(path, (int64_t)time(NULL), said, sizeof said) && strstr(said, "holding the latest save"), "copies: up to date: %s", said);
    add_login(&v, "Later", "later", "later-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copies: saved: %s", error);
    add_login(&v, "Last", "last", "last-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copies: saved: %s", error);
    CHECK(!vault_copy_said(path, (int64_t)time(NULL), said, sizeof said) && strstr(said, "2 saves behind"), "copies: two saves behind, not yet due: %s", said);
    CHECK(vault_copy_said(path, (int64_t)time(NULL) + 8 * 86400, said, sizeof said) && strstr(said, "8 days ago"), "copies: due after a week with saves since: %s", said);
    char record[700];
    snprintf(record, sizeof record, "%s.copies", path);
    FILE *f = fopen(record, "a");
    if (f) { fputs("not a record\n", f); fclose(f); }
    CHECK(vault_last_copy(path, &at, &g, &near) && g + 2 == v.generation, "copies: a line that does not read is skipped");

    /* checked in memory with this vault's key: what differs, and nothing written to the copy */
    json_set_string(&v.arena, json_get(kept, "login"), "password", "kept-2");
    vault_touch(&v, kept);
    CHECK(vault_save(&v, error, sizeof error), "copies: saved: %s", error);
    slurp(copy, &a, &an);
    Buf report = {0};
    CHECK(vault_check_copy(&v, copy, &report) && report.data && strstr(report.data, "opens with this vault's key") &&
          strstr(report.data, "1 changed here since") && strstr(report.data, "2 only here"), "copies: check: %s", report.data ? report.data : "");
    buf_free(&report);
    CHECK(slurp(copy, &b, &bn) && an == bn && !memcmp(a, b, an), "copies: checking a copy writes nothing to it");
    free(a);
    free(b);
    flip(copy, 120);
    CHECK(!vault_check_copy(&v, copy, &report) && report.data && strstr(report.data, "DAMAGED"), "copies: a damaged copy is said: %s",
          report.data ? report.data : "");
    buf_free(&report);

    /* never written over: the vault itself, a file that is not a copy of it, another vault, a later save of it */
    snprintf(other, sizeof other, "%s/plain.txt", dir);
    f = fopen(other, "w");
    if (f) { fputs("my notes", f); fclose(f); }
    CHECK(!vault_save_copy(path, path, note, sizeof note, error, sizeof error) && strstr(error, "the vault itself"), "copies: not over the vault itself: %s", error);
    CHECK(!vault_save_copy(path, other, note, sizeof note, error, sizeof error) && strstr(error, "not a copy of this vault") && file_size(other) == 8,
          "copies: not over another file: %s", error);
    char elsewhere[700];
    snprintf(elsewhere, sizeof elsewhere, "%s/another.vault", dir);
    CHECK(vault_create_with(&w, elsewhere, PW, strlen(PW), TEST_KIB, error, sizeof error), "copies: another vault: %s", error);
    vault_close(&w);
    size_t before = file_size(elsewhere);
    CHECK(!vault_save_copy(path, elsewhere, note, sizeof note, error, sizeof error) && strstr(error, "another key") && file_size(elsewhere) == before,
          "copies: not over another vault: %s", error);
    report = (Buf){0};
    CHECK(!vault_check_copy(&v, elsewhere, &report) && report.data && strstr(report.data, "not with this vault's key"), "copies: another vault's file is said: %s",
          report.data ? report.data : "");
    buf_free(&report);
    /* a later save of this vault where the copy would go: kept (merge it first) */
    uint8_t *then = NULL, *now = NULL;
    size_t then_size = 0, now_size = 0;
    slurp(path, &then, &then_size);
    add_login(&v, "Newest", "newest", "newest-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copies: saved: %s", error);
    slurp(path, &now, &now_size);
    vault_close(&v);
    char later[700];
    snprintf(later, sizeof later, "%s/later.vault", dir);
    spill(later, now, now_size);
    spill(path, then, then_size);   /* the vault file one save back, the later save where the copy would go */
    CHECK(!vault_save_copy(path, later, note, sizeof note, error, sizeof error) && strstr(error, "later save") && file_size(later) == now_size,
          "copies: not over a later save of it: %s", error);
    free(then);
    free(now);

    /* a vault file that is not whole: no copy (open it first, from its backup) */
    flip(path, 120);
    CHECK(!vault_save_copy(path, copy, note, sizeof note, error, sizeof error) && strstr(error, "not whole"), "copies: not from a damaged file: %s", error);
}

/* The same through the session every app talks to: copies said while locked, one saved, one checked and recorded, and a
   merge without a password reading a copy of this vault with its key. */
static void session_copy_cases(void)
{
    fresh_folder("session-copies");
    Vault v;
    char error[600], request[1600], dest[700];
    if (!make_vault(&v)) return;
    add_login(&v, "Kept", "kept", "kept-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "session copies: saved: %s", error);
    vault_close(&v);
    Arena a = {0};
    session_start(path, "test");
    Json *r = ask_session(&a, "{\"cmd\":\"copies\"}", true);
    CHECK(r && json_bool(r, "ok") && json_bool(r, "due") && strstr(json_string(r, "said") ? json_string(r, "said") : "", "no copy"),
          "session: copies said while locked");
    snprintf(dest, sizeof dest, "%s/copy.vault", dir);
    snprintf(request, sizeof request, "{\"cmd\":\"savecopy\",\"dest\":\"%s\"}", dest);
    r = ask_session(&a, request, false);
    CHECK(r && !json_bool(r, "ok") && !file_size(dest), "session: the Firefox set saves no copy");
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_string(r, "note") && file_size(dest), "session: savecopy writes one");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session copies: unlocked");
    snprintf(request, sizeof request, "{\"cmd\":\"checkcopy\",\"path\":\"%s\"}", dest);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "opens") && strstr(json_string(r, "report") ? json_string(r, "report") : "", "1 the same"), "session: checkcopy reads it");
    r = ask_session(&a, "{\"cmd\":\"copied\",\"how\":\"android\",\"place\":\"Drive\"}", true);
    int64_t at;
    uint64_t g;
    bool near = true;
    CHECK(r && json_bool(r, "ok") && vault_last_copy(path, &at, &g, &near) && !near, "session: copied records one the app wrote");
    snprintf(request, sizeof request, "{\"cmd\":\"merge\",\"path\":\"%s\"}", dest);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_int(r, "added", -1) == 0, "session: merge without a password reads a copy with this vault's key: %s",
          r && json_string(r, "error") ? json_string(r, "error") : "");
    session_lock();
    arena_wipe(&a);
}

/* ---- format 2: a recovery code beside the master password ---- */

/* A recovery code from 18 bytes, as FORMAT.md writes it (its check, then Crockford's base32), into text (groups of four)
   and canon (32 characters): made here apart from vault.c's own. */
static void code_from(const uint8_t r18[18], char text[40], char canon[33])
{
    static const char abc[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint8_t raw[20];
    memcpy(raw, r18, 18);
    blake2b(raw + 18, 2, "vault code", 10, raw, 18);
    size_t w = 0;
    for (size_t i = 0; i < 32; i++) {
        unsigned value = 0;
        for (size_t b = 0; b < 5; b++) value = value << 1 | (unsigned)(raw[(i * 5 + b) / 8] >> (7 - (i * 5 + b) % 8) & 1);
        canon[i] = abc[value];
        if (i && i % 4 == 0) text[w++] = '-';
        text[w++] = abc[value];
    }
    canon[32] = 0;
    text[w] = 0;
}

/* A format 2 file written from FORMAT.md alone: the master password's slot, and a code's when code32 is given. */
static bool spec_file2(const char *p, const char *password, const char *code32, uint32_t code_kind, uint64_t generation,
                       const char *doc, size_t n)
{
    const uint32_t slots = code32 ? 2 : 1;
    const size_t head = 60 + 120 * (size_t)slots, size = head + n + 16 + 32;
    uint8_t *f = calloc(1, size), key[32], master[32], wrap[32], enc[32], ad[80];
    if (!f || !random_bytes(key, 32) || !random_bytes(f + 24, 24)) { free(f); return false; }
    memcpy(f, "vaultv2\n", 8);
    put64(f + 8, generation);
    put64(f + 16, (uint64_t)time(NULL));
    put64(f + 48, n + 16);
    put32(f + 56, slots);
    bool ok = true;
    for (uint32_t i = 0; i < slots && ok; i++) {
        uint8_t *s = f + 60 + 120 * i;
        const char *secret = i ? code32 : password;
        put32(s, i ? code_kind : 1); put32(s + 4, TEST_KIB); put32(s + 8, 3); put32(s + 12, 4);
        ok = random_bytes(s + 16, 16) && random_bytes(s + 48, 24) &&
             argon2id(secret, strlen(secret), s + 16, 16, NULL, 0, NULL, 0, TEST_KIB, 3, 4, master, 32);
        blake2b(s + 32, 16, master, 32, "vault check", 11);
        blake2b(wrap, 32, master, 32, "vault wrap", 10);
        memcpy(ad, f, 8);
        memcpy(ad + 8, s, 72);
        xchacha20poly1305_seal(wrap, s + 48, ad, 80, key, 32, s + 72);
    }
    blake2b(enc, 32, key, 32, "vault encrypt", 13);
    xchacha20poly1305_seal(enc, f + 24, f, head, doc, n, f + head);
    sha256(f, size - 32, f + size - 32);
    ok = ok && spill(p, f, size);
    free(f);
    return ok;
}

/* Format 2 files whose length field matches only through a wrapped subtraction: refused as cut short, never read past
   their end. */
static bool opens_password(const char *pw, char *error, size_t size);

static void crafted2_cases(void)
{
    char error[600];
    Vault v;
    fresh_folder("crafted2");
    uint8_t f[908];   /* eight slots named in 908 bytes, N the wrapped length, the checksum made to fit */
    CHECK(random_bytes(f, sizeof f), "crafted: random bytes");
    memcpy(f, "vaultv2\n", 8);
    put32(f + 56, 8);
    put64(f + 48, (uint64_t)sizeof f - 60 - 960 - 32);
    sha256(f, sizeof f - 32, f + sizeof f - 32);
    spill(path, f, sizeof f);
    CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(error, "cut short"), "crafted: eight slots past the end: %s", error);
    Buf report = {0};
    vault_check(path, &report);
    CHECK(report.data && strstr(report.data, "cut short"), "crafted: check says cut short: %s", report.data ? report.data : "");
    buf_free(&report);
    /* two slots, then 8 sealed bytes: fewer than a tag */
    uint8_t *g = NULL;
    size_t n = 0;
    const char *doc = "{\"items\":[]}";
    CHECK(spec_file2(path, PW, "ANOTHERSLOTNEVEROPENEDHERE000000", 3, 2, doc, strlen(doc)) && slurp(path, &g, &n) && n > 340,
          "crafted: a two-slot file");
    if (g && n > 340) {
        put64(g + 48, 8);
        sha256(g, 340 - 32, g + 340 - 32);
        spill(path, g, 340);
        CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(error, "cut short"), "crafted: sealed shorter than a tag: %s", error);
    }
    free(g);

    /* another format at any length: a short vaultv3 file beside a good backup is refused as it is, never repaired (a
       repair would roll the newer file back) */
    fresh_folder("short-other");
    if (make_vault(&v)) {
        add_login(&v, "Kept", "k", "k-1", NULL);
        CHECK(vault_save(&v, error, sizeof error), "short other: saved: %s", error);
        vault_close(&v);
    }
    uint8_t short3[100] = "vaultv3\n";
    spill(path, short3, sizeof short3);
    const size_t backups = backups_now();
    CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(error, "format this program does not read"),
          "short other: a 100-byte vaultv3 file is another format: %s", error);
    CHECK(unchanged(short3, sizeof short3, backups), "short other: nothing changed, nothing repaired");

    /* no empty master password is set: it would open the vault on Enter alone */
    fresh_folder("empty-password");
    CHECK(!vault_create_with(&v, path, "", 0, TEST_KIB, error, sizeof error) && strstr(error, "empty one"), "empty: not made: %s", error);
    if (make_vault(&v)) {
        CHECK(!vault_change_password(&v, "", 0, TEST_KIB, error, sizeof error) && strstr(error, "empty one"), "empty: not set: %s", error);
        vault_close(&v);
        CHECK(opens_password(PW, error, sizeof error), "empty: the password as it was: %s", error);
    }

    /* a copy opened by its code meets a new code made elsewhere: nothing is written, and the message names that cause */
    fresh_folder("code-elsewhere-new");
    char first[VAULT_CODE_TEXT], second[VAULT_CODE_TEXT];
    Vault by_code, by_password;
    if (make_vault(&v)) {
        CHECK(make_code(&v, NULL, TEST_KIB, first, error, sizeof error), "new code elsewhere: a code: %s", error);
        vault_close(&v);
        CHECK(vault_open_code(&by_code, path, first, error, sizeof error), "new code elsewhere: opened by it: %s", error);
        CHECK(vault_open(&by_password, path, PW, strlen(PW), error, sizeof error) &&
              make_code(&by_password, NULL, TEST_KIB, second, error, sizeof error), "new code elsewhere: a new one there: %s", error);
        if (by_password.doc) vault_close(&by_password);
        if (by_code.doc) {
            add_login(&by_code, "From the old code", "o", "o-1", NULL);
            CHECK(!vault_save(&by_code, error, sizeof error) && strstr(error, "new recovery code"), "new code elsewhere: refused, said so: %s", error);
            vault_close(&by_code);
        }
    }
}

static bool opens_code(const char *code, char *error, size_t size)
{
    Vault v;
    bool ok = vault_open_code(&v, path, code, error, size);
    if (ok) { ok = v.by_code; vault_close(&v); }
    return ok;
}

static bool opens_password(const char *pw, char *error, size_t size)
{
    Vault v;
    bool ok = vault_open(&v, path, pw, strlen(pw), error, size);
    if (ok) vault_close(&v);
    return ok;
}

static void code_cases(void)
{
    char error[600], text[VAULT_CODE_TEXT], other[VAULT_CODE_TEXT], canon[33], typed[80];
    Vault v;
    uint8_t *before = NULL;
    size_t before_size = 0;

    /* made on a format 1 vault: it becomes format 2, and the password and the code each open it */
    fresh_folder("code");
    if (!make_vault(&v)) return;
    add_login(&v, "Kept", "kept", "kept-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "code: saved: %s", error);
    char format1_backup[600];
    snprintf(format1_backup, sizeof format1_backup, "%s.backups", path);
    const size_t format1_backups = count_files(format1_backup, ".vault");
    CHECK(make_code(&v, NULL, TEST_KIB, text, error, sizeof error) && vault_has_code(&v), "code: made: %s", error);
    CHECK(strlen(text) == 69 && text[4] == '-' && text[64] == '-', "code: fourteen groups of four (256-bit PQ): %s", text);
    vault_close(&v);
    uint8_t *f = NULL;
    size_t size = 0;
    CHECK(slurp(path, &f, &size) && size > 8 && !memcmp(f, "vaultv4\n", 8), "code: the file is format 4");
    free(f);
    CHECK(opens_password(PW, error, sizeof error), "code: the master password opens it: %s", error);
    CHECK(opens_code(text, error, sizeof error), "code: the code alone opens it: %s", error);
    /* as typed: lower case, spaces for dashes, O for 0 and l for 1 */
    size_t w = 0;
    for (const char *c = text; *c && w + 1 < sizeof typed; c++)
        typed[w++] = *c == '-' ? ' ' : *c == '0' ? 'O' : *c == '1' ? 'l' : *c >= 'A' && *c <= 'Z' ? (char)(*c + 32) : *c;
    typed[w] = 0;
    CHECK(opens_code(typed, error, sizeof error), "code: read as typed (%s): %s", typed, error);
    /* one character changed, two swapped: refused by the code's check, nothing changed */
    snprintf(typed, sizeof typed, "%s", text);
    typed[2] = typed[2] == 'X' ? 'Y' : 'X';
    free(before);
    slurp(path, &before, &before_size);
    CHECK(!opens_code(typed, error, sizeof error) && strstr(error, "not a recovery code as typed"), "code: a changed character is said to be a typo: %s", error);
    snprintf(typed, sizeof typed, "%s", text);
    for (size_t i = 0; i + 1 < strlen(typed); i++)
        if (typed[i] != '-' && typed[i + 1] != '-' && typed[i] != typed[i + 1]) { char c = typed[i]; typed[i] = typed[i + 1]; typed[i + 1] = c; break; }
    CHECK(!opens_code(typed, error, sizeof error), "code: two characters swapped are refused");
    CHECK(!opens_password("wrong one", error, sizeof error) && strstr(error, "Wrong master password"), "code: a wrong password is still wrong: %s", error);
    CHECK(unchanged(before, before_size, backups_now()), "code: nothing changed by the wrong ones");
    CHECK(!opens_code(PW, error, sizeof error), "code: the master password is not a code");

    /* a new code shown and not kept (its owner never said it was written down, or the program died first): nothing
       written, the code held still opens the vault and the one shown does not */
    char shown_only[VAULT_CODE_TEXT];
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "code: open: %s", error);
    free(before);
    slurp(path, &before, &before_size);
    const size_t backups_before = backups_now();
    CHECK(vault_code_new(&v, NULL, TEST_KIB, shown_only, error, sizeof error), "code: a new one shown: %s", error);
    vault_close(&v);
    CHECK(unchanged(before, before_size, backups_before), "code: shown and not kept: nothing written");
    CHECK(opens_code(text, error, sizeof error) && !opens_code(shown_only, error, sizeof error),
          "code: shown and not kept: the code held still opens it, the one shown does not");
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && !vault_code_keep(&v, error, sizeof error) &&
          strstr(error, "No new recovery code is waiting"), "code: a code shown before a close is not kept after it: %s", error);
    if (v.doc) vault_close(&v);

    /* opened by the code, a new master password: a new data key; it opens, the old one does not, the code still does */
    uint8_t key_before[32], key_after[32];
    CHECK(vault_open_code(&v, path, text, error, sizeof error) && v.by_code, "code: opened by it: %s", error);
    if (v.keys) memcpy(key_before, v.keys->data, 32);
    CHECK(vault_change_password(&v, "new master made up", 18, TEST_KIB, error, sizeof error) && !v.by_code && !error[0],
          "code: a new master password, the code kept: %s", error);
    if (v.keys) memcpy(key_after, v.keys->data, 32);
    CHECK(memcmp(key_before, key_after, 32) && memcmp(key_after, (uint8_t[32]){0}, 32), "code: a new master password gives the vault a new data key");
    CHECK(vault_verify(&v, "new master made up", 18) && !vault_verify(&v, PW, strlen(PW)), "code: verify takes the new password");
    vault_close(&v);
    CHECK(opens_password("new master made up", error, sizeof error) && !opens_password(PW, error, sizeof error), "code: the new password opens it, the old does not");
    CHECK(opens_code(text, error, sizeof error), "code: and the code still does: %s", error);

    /* a new code: a new data key; the old code stops, the new one and the password open it */
    CHECK(vault_open(&v, path, "new master made up", 18, error, sizeof error), "code: open: %s", error);
    if (v.keys) memcpy(key_before, v.keys->data, 32);
    CHECK(make_code(&v, NULL, TEST_KIB, other, error, sizeof error) && strcmp(other, text), "code: a new one: %s", error);
    if (v.keys) memcpy(key_after, v.keys->data, 32);
    CHECK(memcmp(key_before, key_after, 32) && memcmp(key_after, (uint8_t[32]){0}, 32), "code: a new code gives the vault a new data key");
    uint8_t key[VAULT_KEY_BYTES];
    vault_key(&v, key);
    vault_close(&v);
    CHECK(!opens_code(text, error, sizeof error) && opens_code(other, error, sizeof error) && opens_password("new master made up", error, sizeof error),
          "code: the old code stops, the new one and the password open it");
    CHECK(vault_open_key(&v, path, key, error, sizeof error), "code: a kept key opens format 2 after a new code: %s", error);
    if (v.doc) vault_close(&v);

    /* opened by a code, a new code waits for a new master password; after it, a third code, and a save over a save
       made elsewhere meanwhile brings that in */
    char third[VAULT_CODE_TEXT];
    CHECK(vault_open_code(&v, path, other, error, sizeof error), "code: opened by the second code: %s", error);
    CHECK(!make_code(&v, NULL, TEST_KIB, third, error, sizeof error) && strstr(error, "new master password first"),
          "code: opened by a code, a new code waits for a new master password: %s", error);
    CHECK(vault_change_password(&v, "after recovery", 14, TEST_KIB, error, sizeof error), "code: a new master password by the code: %s", error);
    CHECK(make_code(&v, NULL, TEST_KIB, third, error, sizeof error), "code: then a third code: %s", error);
    add_login(&v, "After the third", "t", "t-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "code: saved after the third code: %s", error);
    Vault elsewhere;
    CHECK(vault_open(&elsewhere, path, "after recovery", 14, error, sizeof error), "code: open elsewhere too: %s", error);
    add_login(&elsewhere, "Saved elsewhere", "e", "e-1", NULL);
    CHECK(vault_save(&elsewhere, error, sizeof error), "code: saved elsewhere: %s", error);
    if (elsewhere.doc) vault_close(&elsewhere);
    add_login(&v, "After the third, again", "t2", "t-2", NULL);
    CHECK(vault_save(&v, error, sizeof error) && find_item(&v, "Saved elsewhere", NULL),
          "code: and saved again over that save, bringing it in: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "Open the vault first"), "save: a closed vault is refused, not a crash");
    CHECK(opens_code(third, error, sizeof error) && !opens_code(other, error, sizeof error), "code: the third opens it, the second does not");

    /* format 4: a new master password made with the password rotates the data key AND re-encapsulates to the PQ
       recovery slot so the printed recovery code survives password changes */
    uint8_t *again = NULL;
    size_t again_size = 0;
    CHECK(vault_open(&v, path, "after recovery", 14, error, sizeof error), "code: open by the password: %s", error);
    if (v.keys) memcpy(key_before, v.keys->data, 32);
    CHECK(vault_change_password(&v, "plain again made up", 19, TEST_KIB, error, sizeof error) && !error[0] &&
          vault_has_code(&v) && v.format == 4, "code: format 4 passwd keeps PQ recovery code: %s", error);
    if (v.keys) memcpy(key_after, v.keys->data, 32);
    CHECK(memcmp(key_before, key_after, 32) && memcmp(key_after, (uint8_t[32]){0}, 32), "code: passwd rotates data key while keeping PQ code");
    if (v.doc) vault_close(&v);
    CHECK(slurp(path, &again, &again_size) && again_size > 8 && !memcmp(again, "vaultv4\n", 8), "code: the file stays format 4");
    free(again);
    CHECK(opens_code(third, error, sizeof error), "code: the PQ recovery code survives a password change: %s", error);
    CHECK(opens_password("plain again made up", error, sizeof error), "code: the new password does: %s", error);
    CHECK(!opens_password("after recovery", error, sizeof error), "code: the old password no longer opens it");
    snprintf(format1_backup, sizeof format1_backup, "%s.backups", path);
    CHECK(count_files(format1_backup, ".vault") > format1_backups, "code: its saves are backed up");

#ifndef __wasi__
    if (geteuid() != 0) {   /* the folder flush failing as the code is saved: it is in force, so it is shown and said */
        char flushed[VAULT_CODE_TEXT];
        CHECK(vault_open(&v, path, "plain again made up", 19, error, sizeof error), "code flush: open: %s", error);
        chmod(dir, 0300);
        bool made = make_code(&v, NULL, TEST_KIB, flushed, error, sizeof error);
        chmod(dir, 0700);
        CHECK(made && strlen(flushed) == 69 && strstr(error, "in force"), "code flush: a code whose folder flush fails is shown, in force: %s", error);
        add_login(&v, "After the flush", "f", "f-1", NULL);
        CHECK(vault_save(&v, error, sizeof error), "code flush: the next save works: %s", error);
        vault_close(&v);
        CHECK(made && opens_code(flushed, error, sizeof error), "code flush: that code opens it: %s", error);
        /* a new master password whose folder flush fails, on a legacy format 2 vault: in force, and the legacy code it drops is said */
        fresh_folder("code-flush-v2");
        uint8_t lr18[18];
        random_bytes(lr18, 18);
        char ltext[VAULT_CODE_TEXT], lcanon[33];
        code_from(lr18, ltext, lcanon);
        const char ldoc[] = "{\"items\": [{\"id\": \"l1\", \"type\": 2, \"name\": \"Legacy\", \"revisionDate\": \"2026-11-28T10:00:00.000Z\"}]}";
        CHECK(spec_file2(path, "plain again made up", lcanon, 2, 3, ldoc, strlen(ldoc)), "passwd flush: legacy v2 written");
        Vault a;
        CHECK(vault_open(&a, path, "plain again made up", 19, error, sizeof error), "passwd flush: legacy v2 open: %s", error);
        chmod(dir, 0300);
        const bool changed = vault_change_password(&a, "flushed pw made up", 18, TEST_KIB, error, sizeof error);
        chmod(dir, 0700);
        CHECK(!changed && strstr(error, "in force") && strstr(error, "no longer opens"),
              "passwd flush: in force, and the legacy code said dropped: %s", error);
        if (a.doc) vault_close(&a);
        CHECK(opens_password("flushed pw made up", error, sizeof error), "passwd flush: the new password opens it: %s", error);
        CHECK(!opens_code(ltext, error, sizeof error), "passwd flush: the dropped legacy code opens nothing");
    }
#endif

    /* a code made in one copy while another was open: the other's save keeps the code (it takes the file's slots) */
    fresh_folder("code-elsewhere");
    Vault a, b;
    if (!make_vault(&a)) return;
    CHECK(vault_save(&a, error, sizeof error), "elsewhere: saved: %s", error);
    CHECK(vault_open(&b, path, PW, strlen(PW), error, sizeof error), "elsewhere: a second copy open: %s", error);
    CHECK(make_code(&b, NULL, TEST_KIB, text, error, sizeof error), "elsewhere: a code made in it: %s", error);
    add_login(&a, "From A", "a", "a-1", NULL);
    CHECK(vault_save(&a, error, sizeof error) && a.format == 4, "elsewhere: the first copy saves over it, as format 4: %s", error);
    vault_close(&a);
    vault_close(&b);
    CHECK(opens_code(text, error, sizeof error), "elsewhere: the code still opens it: %s", error);
    CHECK(vault_open_code(&v, path, text, error, sizeof error) && find_item(&v, "From A", NULL), "elsewhere: with the first copy's login: %s", error);
    if (v.doc) vault_close(&v);

    /* a file written from FORMAT.md alone opens with the password and with the code */
    fresh_folder("code-spec");
    uint8_t r18[18];
    random_bytes(r18, 18);
    code_from(r18, text, canon);
    const char doc[] = "{\"items\": [{\"id\": \"c1\", \"type\": 2, \"name\": \"Spec two\", \"revisionDate\": \"2026-11-28T10:00:00.000Z\"}]}";
    CHECK(spec_file2(path, PW, canon, 2, 3, doc, strlen(doc)), "spec 2: written");
    CHECK(opens_password(PW, error, sizeof error), "spec 2: a file written from FORMAT.md opens with the password: %s", error);
    CHECK(opens_code(text, error, sizeof error), "spec 2: and with the code: %s", error);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && find_item(&v, "Spec two", NULL) && vault_has_code(&v) &&
          vault_save(&v, error, sizeof error), "spec 2: read and saved again: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(opens_code(text, error, sizeof error), "spec 2: the code opens it after the save: %s", error);

    /* refused as written: no slot, nine slots, no master password slot; a slot of another kind is kept and not opened */
    struct { const char *name; uint32_t at; uint32_t value; } bad[] = {{"no slot", 56, 0}, {"nine slots", 56, 9}, {"no password slot", 60, 3}};
    for (size_t i = 0; i < 3; i++) {
        fresh_folder("code-refuse");
        CHECK(spec_file2(path, PW, canon, 2, 3, doc, strlen(doc)), "refuse 2: written");
        uint8_t word[4];
        put32(word, bad[i].value);
        rewrite_at(path, bad[i].at, word, 4, true);
        free(before);
        slurp(path, &before, &before_size);
        CHECK(!opens_password(PW, error, sizeof error) && strstr(error, "out of range"), "refuse 2: %s: refused as it is: %s", bad[i].name, error);
        CHECK(unchanged(before, before_size, 0), "refuse 2: %s: nothing changed", bad[i].name);
    }
    fresh_folder("code-kind");
    CHECK(spec_file2(path, PW, canon, 3, 3, doc, strlen(doc)), "kind 3: written, its second slot of a later kind");
    CHECK(opens_password(PW, error, sizeof error) && !opens_code(text, error, sizeof error), "kind 3: the password opens it, the later kind is not opened");
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && vault_save(&v, error, sizeof error) && v.slot_count == 2 &&
          v.slots_raw && get32le(v.slots_raw + 120) == 3, "kind 3: kept as it is through a save: %s", error);
    if (v.doc) vault_close(&v);

    /* the code's wrap damaged: the code opens the newest good backup instead */
    fresh_folder("code-damage");
    if (!make_vault(&v)) return;
    CHECK(make_code(&v, NULL, TEST_KIB, text, error, sizeof error), "damage 4: made: %s", error);
    add_login(&v, "Later", "later", "later-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "damage 4: saved: %s", error);
    vault_close(&v);
    flip(path, 60 + 124 + 8 + 3196);   /* inside the PQ recovery slot's wrapped key */
    CHECK(vault_open_code(&v, path, text, error, sizeof error) && strstr(v.note, "damaged") && find_item(&v, "Later", NULL),
          "damage 4: opens from the newest good backup: %s", v.doc ? v.note : error);
    if (v.doc) vault_close(&v);
    free(before);
}

/* The same through the session: a code made and shown, the vault opened with it, a new master password without the
   old one; the Firefox set cannot use a code. */
#ifndef __wasi__
/* The PQ code's text for its 32 random bytes, written here from FORMAT.md (not with vault's own encoder). */
static void code_for(const uint8_t r[32], char out[VAULT_CODE_TEXT])
{
    static const char alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint8_t raw[35];
    memcpy(raw, r, 32);
    blake2b(raw + 32, 3, "vault pqcode", 12, r, 32);
    size_t w = 0;
    for (size_t i = 0; i < 56; i++) {
        unsigned value = 0;
        for (size_t b = 0; b < 5; b++) value = value << 1 | (raw[(i * 5 + b) / 8] >> (7 - (i * 5 + b) % 8) & 1u);
        if (i && i % 4 == 0) out[w++] = '-';
        out[w++] = alphabet[value];
    }
    out[w] = 0;
}

/* Opened with the password, and whole: not repaired from a backup. */
static bool opens_whole(char *error, size_t size)
{
    Vault v;
    if (!vault_open(&v, path, PW, strlen(PW), error, size)) return false;
    const bool whole = !v.note[0];
    if (!whole) snprintf(error, size, "repaired: %s", v.note);
    vault_close(&v);
    return whole;
}

/* Codes made over and over while the program is killed at random: each time the vault opens whole with its password,
   and with the newest code whose making finished (the last one started, or the one before it). */
static void code_kill_cases(void)
{
    fresh_folder("code-kill");
    Vault v;
    char error[600], progress[600], now[VAULT_CODE_TEXT], before[VAULT_CODE_TEXT], held[VAULT_CODE_TEXT] = "";
    if (!make_vault(&v)) return;
    vault_close(&v);
    snprintf(progress, sizeof progress, "%s.progress", path);
    srand(4242);
    int whole = 0, by_code = 0;
    for (int round = 0; round < 20; round++) {
        unlink(progress);
        pid_t child = fork();
        if (child == 0) {
            Vault w;
            char e[600], text[VAULT_CODE_TEXT];
            if (!vault_open(&w, path, PW, strlen(PW), e, sizeof e)) _exit(3);
            for (int i = 0; ; i++) {
                const uint8_t r[32] = {(uint8_t)round, (uint8_t)i, (uint8_t)(i >> 8), 7};
                /* the marker renamed into place whole: a kill while it is written leaves the one before */
                char step[620];
                snprintf(step, sizeof step, "%s.tmp", progress);
                FILE *f = fopen(step, "w");
                if (!f || fprintf(f, "%d\n", i) < 0 || fflush(f) || fsync(fileno(f)) || fclose(f) || rename(step, progress)) _exit(5);
                if (!make_code(&w, r, TEST_KIB, text, e, sizeof e)) _exit(4);
            }
        }
        struct timespec wait = {0, 10000000 + (rand() % 50) * 1000000};
        nanosleep(&wait, NULL);
        kill(child, SIGKILL);
        int status, last = -1;
        waitpid(child, &status, 0);
        FILE *f = fopen(progress, "r");
        if (f) { if (fscanf(f, "%d", &last) != 1) last = -1; fclose(f); }
        const bool ok = opens_whole(error, sizeof error);
        CHECK(ok, "code kill round %d: the vault opens whole with its password: %s", round, error);
        whole += ok;
        const uint8_t r1[32] = {(uint8_t)round, (uint8_t)last, (uint8_t)(last >> 8), 7}, r0[32] = {(uint8_t)round, (uint8_t)(last - 1), (uint8_t)((last - 1) >> 8), 7};
        code_for(r1, now);
        code_for(r0, before);
        const char *opened = last >= 0 && opens_code(now, error, sizeof error) ? now
                           : last >= 1 && opens_code(before, error, sizeof error) ? before
                           : held[0] && opens_code(held, error, sizeof error) ? held : NULL;
        CHECK(opened || (!held[0] && last <= 0), "code kill round %d: the newest finished code opens it (%d started)", round, last);
        if (opened) { by_code++; snprintf(held, sizeof held, "%s", opened); }
    }
    printf("code kill: 20 rounds killed while making codes, %d opened whole, %d by the newest code\n", whole, by_code);
}

/* A full disk at every size while a code is made (each file limited to N bytes): each time the vault opens whole with
   its password, and with the code made last that finished; a code that could not be saved changes nothing. */
static void code_full_cases(void)
{
    fresh_folder("code-full");
    Vault v;
    char error[600], held[VAULT_CODE_TEXT] = "";
    if (!make_vault(&v)) return;
    add_login(&v, "Full disk", "f", "f-1", NULL);
    CHECK(vault_save(&v, error, sizeof error), "code full: saved: %s", error);
    vault_close(&v);
    struct stat st;
    const long long size = stat(path, &st) ? 17000 : (long long)st.st_size;
    const long long step = size > 4000 ? 503 : 61;
    int made = 0, refused = 0;
    for (long long limit = 0; limit < size * 2; limit += step) {
        int fds[2];
        if (pipe(fds)) { CHECK(false, "code full: a pipe"); return; }
        pid_t child = fork();
        if (child == 0) {
            close(fds[0]);
            signal(SIGXFSZ, SIG_IGN);   /* a write past the limit fails with EFBIG, as one past a full disk fails */
            Vault w;
            char e[600], text[VAULT_CODE_TEXT];
            if (!vault_open(&w, path, PW, strlen(PW), e, sizeof e)) _exit(3);
            const struct rlimit l = {(rlim_t)limit, (rlim_t)limit};
            if (setrlimit(RLIMIT_FSIZE, &l)) _exit(5);
            const bool ok = make_code(&w, NULL, TEST_KIB, text, e, sizeof e);
            if (ok && write(fds[1], text, strlen(text)) != (ssize_t)strlen(text)) _exit(6);
            _exit(ok ? 0 : 1);
        }
        close(fds[1]);
        char text[VAULT_CODE_TEXT] = "";
        const ssize_t got = read(fds[0], text, sizeof text - 1);
        close(fds[0]);
        int status;
        waitpid(child, &status, 0);
        const bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0 && got == VAULT_CODE_TEXT - 1;
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) <= 1, "code full at %lld bytes: the program ended by itself (%d)", limit, status);
        CHECK(opens_whole(error, sizeof error), "code full at %lld bytes: the vault opens whole with its password: %s", limit, error);
        if (ok) { made++; snprintf(held, sizeof held, "%s", text); } else refused++;
        CHECK(!held[0] || opens_code(held, error, sizeof error), "code full at %lld bytes: the code made last that finished opens it: %s", limit, error);
    }
    CHECK(made && refused, "code full: some limits refused the code and some let it be made (%d, %d)", refused, made);
    printf("code full: %d sizes, %d refused the code, %d made it\n", made + refused, refused, made);
}

/* A key memory outside what a reader opens (FORMAT.md: 32 KiB to 4 GiB) is refused before any key is made, for a code,
   a new master password and a new vault, and the vault still opens whole with its password. The 4 GiB + 1 KiB rows
   run only when the low side is refused, so a missing check never asks Argon2id for 4 GiB here. */
static void key_range_cases(void)
{
    char error[600], text[VAULT_CODE_TEXT];
    Vault v;
    const uint8_t r[32] = {4};
    fresh_folder("key-range-code");
    if (!make_vault(&v)) return;
    const bool low_code = !vault_code_new(&v, r, 16, text, error, sizeof error) && strstr(error, "outside what vault opens");
    CHECK(low_code, "key range: a code with 16 KiB is refused: %s", error);
    if (low_code) CHECK(!vault_code_new(&v, r, (4u << 20) + 1, text, error, sizeof error), "key range: a code with 4 GiB + 1 KiB is refused");
    vault_close(&v);
    CHECK(opens_whole(error, sizeof error), "key range: after the codes, the vault opens whole with its password: %s", error);
    fresh_folder("key-range-password");
    if (!make_vault(&v)) return;
    const bool low_password = !vault_change_password(&v, "another password", 16, 16, error, sizeof error) && strstr(error, "outside what vault opens");
    CHECK(low_password, "key range: a new master password with 16 KiB is refused: %s", error);
    if (low_password)
        CHECK(!vault_change_password(&v, "another password", 16, (4u << 20) + 1, error, sizeof error), "key range: a new master password with 4 GiB + 1 KiB is refused");
    vault_close(&v);
    CHECK(opens_whole(error, sizeof error), "key range: after the passwords, the vault opens whole with its password: %s", error);
    fresh_folder("key-range-new");
    CHECK(!vault_create_with(&v, path, PW, strlen(PW), 16, error, sizeof error) && strstr(error, "outside what vault opens") &&
          !vault_present(path), "key range: a new vault with 16 KiB is not made: %s", error);
}
#endif

static void session_code_cases(void)
{
    fresh_folder("session-code");
    Vault v;
    char error[600], request[1200], code[VAULT_CODE_TEXT];
    if (!make_vault(&v)) return;
    vault_close(&v);
    Arena a = {0};
    session_start(path, "test");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && !json_bool(r, "hasCode"), "session code: unlocked, no code yet");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"password\":\"no master given\"}", true);
    CHECK(r && !json_bool(r, "ok"), "session code: opened by the password, a new one needs the old");
    r = ask_session(&a, "{\"cmd\":\"makecode\",\"memory\":64}", true);
    CHECK(r && !json_bool(r, "ok") && !json_get(r, "code") && json_string(r, "error") && strstr(json_string(r, "error"), "wrong master password"),
          "session code: no code without the master password again (V19)");
    r = ask_session(&a, "{\"cmd\":\"makecode\",\"memory\":64,\"master\":\"not it\"}", true);
    CHECK(r && !json_bool(r, "ok") && !json_get(r, "code"), "session code: no code with a wrong master password");
    snprintf(request, sizeof request, "{\"cmd\":\"makecode\",\"memory\":64,\"master\":\"%s\"}", PW);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_string(r, "code") && strlen(json_string(r, "code")) == VAULT_CODE_TEXT - 1, "session code: made and shown");
    snprintf(code, sizeof code, "%s", r && json_string(r, "code") ? json_string(r, "code") : "");
    const char *sheet = r ? json_string(r, "sheet") : NULL;
    CHECK(sheet && strstr(sheet, code) && strstr(sheet, "\"test.vault\"") && strstr(sheet, "Where to keep it") && strstr(sheet, "check"),
          "session code: the page to print holds the code, the file it opens, its check and where to keep it");
    size_t longest = 0;
    for (const char *l = sheet ? sheet : ""; *l;) { const char *e = strchr(l, '\n'); size_t n = e ? (size_t)(e - l) : strlen(l); if (n > longest) longest = n; l += n + (e != NULL); }
    CHECK(sheet && longest < 80, "session code: the page's lines fit a printed line (%zu)", longest);
    char page[VAULT_SHEET_TEXT];
    CHECK(!vault_code_sheet("ABCD", path, 0, page, sizeof page) && !page[0] && !vault_code_sheet(code, path, 0, page, 100) && !page[0],
          "session code: no page for text that is not a code, nor one cut short");
    CHECK(vault_code_sheet(code, path, 0, page, sizeof page) && strstr(page, "1970-01-01"), "session code: the page says from which day");
    snprintf(request, sizeof request, "{\"cmd\":\"export\",\"path\":\"%s.json\"}", path);
    r = ask_session(&a, request, true);
    snprintf(error, sizeof error, "%s.json", path);
    CHECK(r && !json_bool(r, "ok") && access(error, F_OK), "session code: no export without the master password again (V19)");
    snprintf(request, sizeof request, "{\"cmd\":\"export\",\"path\":\"%s.json\",\"master\":\"%s\"}", path, PW);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && !access(error, F_OK), "session code: export with it: %s", r && json_string(r, "error") ? json_string(r, "error") : "");
    unlink(error);
    r = ask_session(&a, "{\"cmd\":\"status\"}", true);
    CHECK(r && json_get(r, "hasCode") && !json_bool(r, "hasCode"), "session code: shown, not yet in force");
    r = ask_session(&a, "{\"cmd\":\"keepcode\"}", true);
    CHECK(r && json_bool(r, "ok"), "session code: written down, kept: %s", r && json_string(r, "error") ? json_string(r, "error") : "");
    r = ask_session(&a, "{\"cmd\":\"keepcode\"}", true);
    CHECK(r && !json_bool(r, "ok"), "session code: kept once; nothing waits after");
    r = ask_session(&a, "{\"cmd\":\"status\"}", true);
    CHECK(r && json_bool(r, "hasCode"), "session code: status says a code is set");
    ask_session(&a, "{\"cmd\":\"lock\"}", true);
    r = ask_session(&a, "{\"cmd\":\"status\"}", true);
    CHECK(r && !json_get(r, "hasCode"), "session code: locked, status says nothing of a code");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"code\":\"%s\"}", code);
    r = ask_session(&a, request, false);
    CHECK(r && !json_bool(r, "ok"), "session code: the Firefox set cannot open with a code");
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_bool(r, "byCode") && json_bool(r, "hasCode"), "session code: opened with the code");
    r = ask_session(&a, "{\"cmd\":\"makecode\",\"memory\":64}", true);
    CHECK(r && !json_bool(r, "ok") && json_string(r, "error") && strstr(json_string(r, "error"), "new master password first"),
          "session code: opened by the code, a new code waits for a new master password");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"password\":\"after the code\"}", true);
    CHECK(r && json_bool(r, "ok"), "session code: a new master password without the old one: %s", r && json_string(r, "error") ? json_string(r, "error") : "");
    session_lock();
    CHECK(vault_open(&v, path, "after the code", 14, error, sizeof error) && vault_has_code(&v), "session code: the new password opens it: %s", error);
    if (v.doc) vault_close(&v);
    /* format 4: opened by the password, a new master password keeps the PQ recovery code active */
    r = ask_session(&a, "{\"cmd\":\"unlock\",\"password\":\"after the code\"}", true);
    CHECK(r && json_bool(r, "ok"), "session code: unlocked by the new password");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"master\":\"after the code\",\"password\":\"later still made up\"}", true);
    CHECK(r && json_bool(r, "ok") && !json_string(r, "note"),
          "session code: a new password by the password keeps the PQ recovery code");
    r = ask_session(&a, "{\"cmd\":\"status\"}", true);
    CHECK(r && json_get(r, "hasCode") && json_bool(r, "hasCode"), "session code: status still says a PQ code is set");
    session_lock();
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"code\":\"%s\"}", code);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_bool(r, "byCode"), "session code: the PQ recovery code still unlocks after passwd");
    session_lock();
    arena_wipe(&a);
}

/* The name under id m1 after merging two documents into a fresh vault in that order; copies: conflict copies made;
   own: each copy's vaultVersion is its own (FORMAT.md's version of its contents). */
static void merged_name(const char *first, const char *second, char out[64], size_t *copies, bool *own)
{
    Vault v;
    char error[300];
    Arena a = {0};
    out[0] = 0;
    *copies = 0;
    *own = true;
    fresh_folder("merge-order");
    if (!make_vault(&v)) return;
    Json *d1 = json_parse(&a, first, strlen(first), error, sizeof error), *d2 = json_parse(&a, second, strlen(second), error, sizeof error);
    if (d1 && d2 && vault_merge(&v, d1, NULL, NULL, NULL) && vault_merge(&v, d2, NULL, NULL, NULL))
        for (Json *it = vault_items(&v)->child; it; it = it->next) {
            if (json_string(it, "vaultConflictOf")) {
                char mine[80];
                vault_item_version(it, mine);
                (*copies)++;
                *own = *own && json_string(it, "vaultVersion") && !strcmp(mine, json_string(it, "vaultVersion"));
            } else if (json_string(it, "id") && !strcmp(json_string(it, "id"), "m1") && json_string(it, "name"))
                snprintf(out, 64, "%s", json_string(it, "name"));
        }
    arena_wipe(&a);
    vault_close(&v);
}

#define M_ITEM(rev, name) "{\"items\": [{\"id\": \"m1\", \"type\": 2, \"name\": \"" name "\", \"notes\": \"" name "\", \"revisionDate\": \"" rev "\"}]}"
static void time_cases(void)
{
    char a[64], b[64];
    size_t ca, cb;
    bool oa, ob;
    /* two edits stamped the same millisecond: both kept, and the same one under the id whichever way they merge */
    const char *x = M_ITEM("2026-11-28T10:00:00.000Z", "x side"), *y = M_ITEM("2026-11-28T10:00:00.000Z", "y side");
    merged_name(x, y, a, &ca, &oa);
    merged_name(y, x, b, &cb, &ob);
    CHECK(a[0] && !strcmp(a, b) && ca == 1 && cb == 1, "same millisecond: both ways keep one under the id (%s, %s), one copy each (%zu, %zu)",
          a, b, ca, cb);
    CHECK(oa && ob, "a conflict copy's version is its own");
    /* times compared as instants */
    struct { const char *older, *newer, *what; } t[] = {
        {M_ITEM("2026-11-28T11:00:00Z", "older"), M_ITEM("2026-11-28T11:00:00.500Z", "newer"), "a time without milliseconds"},
        {M_ITEM("2026-11-28T12:30:00+02:00", "older"), M_ITEM("2026-11-28T11:00:00.000Z", "newer"), "an offset"},
        {M_ITEM("Nov 1 2026", "older"), M_ITEM("2026-01-01T00:00:00.000Z", "newer"), "a time that does not read"},
        {M_ITEM("2026-11-28T11:00:00Z", "older"), M_ITEM("2026-11-28T11:00:00.0001Z", "newer"), "a tenth of a millisecond"},
        {M_ITEM("2026-11-28T11:00:00.001Z", "older"), M_ITEM("2026-11-28T11:00:00.0015Z", "newer"), "past the millisecond"},
        {M_ITEM("2026-02-30T00:00:00.000Z", "older"), M_ITEM("2026-01-01T00:00:00.000Z", "newer"), "a day the month lacks"},
        {M_ITEM("2026- 2-01T00:00:00.000Z", "older"), M_ITEM("2026-01-01T00:00:00.000Z", "newer"), "a space in a number"},
        {M_ITEM("2026-+2-01T00:00:00.000Z", "older"), M_ITEM("2026-01-01T00:00:00.000Z", "newer"), "a sign in a number"},
        {M_ITEM("2026-02-01T00:00:00+ 1:00", "older"), M_ITEM("2026-01-01T00:00:00.000Z", "newer"), "a space in the offset"},
        {M_ITEM("not a time at all", "older"), M_ITEM("0000-01-01T00:00:00Z", "newer"), "the year 0000"},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        merged_name(t[i].older, t[i].newer, a, &ca, &oa);
        merged_name(t[i].newer, t[i].older, b, &cb, &ob);
        CHECK(!strcmp(a, "newer") && !strcmp(b, "newer") && ca == 1 && cb == 1, "times: %s: the later instant under the id both ways (%s, %s)",
              t[i].what, a, b);
    }
    /* a time alone in the lineage holds a version of that instant, however it is written: no conflict copy */
    const char *before = "{\"items\": [{\"id\": \"m1\", \"type\": 2, \"name\": \"older\", \"revisionDate\": \"2026-11-28T10:00:00.000Z\"}]}",
               *grown = "{\"items\": [{\"id\": \"m1\", \"type\": 2, \"name\": \"newer\", \"revisionDate\": \"2026-11-28T11:00:00.000Z\", "
                        "\"vaultRevisions\": [\"2026-11-28T12:00:00+02:00\"]}]}";
    merged_name(before, grown, a, &ca, &oa);
    CHECK(!strcmp(a, "newer") && ca == 0, "lineage: a time alone (12:00+02:00) holds the 10:00Z version: %s, %zu copies", a, ca);
    /* a name twice in an object: the last value, where the first stood (as JavaScript, so Bitwarden, reads it) */
    Arena ja = {0};
    char err[200];
    const char dup[] = "{\"a\": 1, \"b\": 2, \"a\": 3}";
    Json *d = json_parse(&ja, dup, strlen(dup), err, sizeof err);
    Buf out = {0};
    if (d) json_write(d, &out, 0);
    CHECK(d && json_int(d, "a", 0) == 3 && json_count(d) == 2 && out.data && out.size == 13 && !memcmp(out.data, "{\"a\":3,\"b\":2}", 13),
          "a name twice: the last value at the first's place: %.*s", (int)out.size, out.data ? out.data : "");
    buf_free(&out);
    arena_wipe(&ja);
}
#undef M_ITEM

/* An export's revisionDate longer than vault's own and not ASCII: the item imports, takes edits, and the vault saves. */
static void long_date_cases(void)
{
    fresh_folder("long-date");
    Vault v;
    if (!make_vault(&v)) return;
    char date[200] = "2026-11-28T10:00:00.000Z", doc[1200], report[600], error[300];
    for (int i = 0; i < 45; i++) strcat(date, "\xc3\xa9");
    snprintf(doc, sizeof doc, "{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":\"0b6f2f5e-0000-4000-8000-000000000001\",\"type\":1,"
             "\"name\":\"Long date\",\"revisionDate\":\"%s\",\"login\":{\"username\":\"me\",\"password\":\"first\",\"uris\":[]}}]}", date);
    CHECK(import_text(&v, doc, strlen(doc), report, sizeof report), "a long revisionDate imports: %s", report);
    Json *it = find_item(&v, "Long date", NULL);
    CHECK(it, "the item is there");
    if (it) { item_set_password(&v, it, "second"); vault_touch(&v, it); }
    CHECK(vault_save(&v, error, sizeof error), "edited once, it saves: %s", error);
    vault_close(&v);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && find_item(&v, "Long date", NULL), "and opens again: %s", error);
    vault_close(&v);
}

/* The self-test as every app runs it: every test passes here, its folder is removed, and its report carries no sample
   secret (it reports what was checked, never an item's contents). */
#ifdef __linux__
/* a forked child (the terminal's clipboard clearer) gets none of the open vault: its keys and contents read as zeros */
static void fork_cases(void)
{
    fresh_folder("fork");
    Vault v;
    if (!make_vault(&v)) return;
    Json *it = vault_new_item(&v, ITEM_LOGIN, "Forked");
    item_set_password(&v, it, "kept from the child");
    const char *pw = item_password(it);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        bool zero = true;
        for (size_t i = 0; i < sizeof v.keys->master; i++) zero = zero && !v.keys->master[i];
        for (size_t i = 0; i < 19; i++) zero = zero && !pw[i];
        _exit(zero ? 0 : 1);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "a forked child reads zeros for the vault's keys and contents");
    vault_close(&v);
}
#endif

static void selftest_cases(void)
{
    fresh_folder("selftest");
    Arena a = {0};
    Json *out = NULL;
    Vault v;
    if (!make_vault(&v)) return;
    add_login(&v, "Secret bank", "me", "hunter2-not-said", "https://secret-bank.test");
    char error[300];
    CHECK(vault_save(&v, error, sizeof error), "self-test: save: %s", error);
    vault_close(&v);
    const char *app_test = "[{\"id\": \"P1\", \"what\": \"an app's own test\", \"expected\": \"held\", "
                           "\"actual\": \"held\", \"pass\": true, \"ms\": 3}]";
    Json *extra = json_parse(&a, app_test, strlen(app_test), error, sizeof error);
    CHECK(extra, "self-test: the app's test parses: %s", error);
    bool ran = selftest_run(dir, path, TEST_KIB, "test", "test", extra, &a, &out);
    CHECK(ran && out, "self-test: it runs");
    if (ran && out) {
        long passed = json_int(out, "passed", -1), failed = json_int(out, "failed", -1);
        const char *report = json_string(out, "report");
        CHECK(report && strstr(report, "PASS P1 an app's own test: held (3 ms)"), "self-test: the app's own test is reported");
        CHECK(failed == 0 && passed >= 32 && (size_t)passed == json_count(json_get(out, "tests")) &&
              report && strstr(report, "PASS K10 ") && strstr(report, "PASS F1 ") && strstr(report, "PASS F2 ") && strstr(report, "PASS F3 "),
              "self-test: %ld passed, %ld failed:\n%s", passed, failed, report ? report : "");
        const char *secrets[] = {"golden one", "golden-alpha-1", "golden-only", "pass-09999", "changed here", "first-1",
                                 "Secret bank", "hunter2", "secret-bank", "PQ sample", "p-sample-4", "golden two sample", PW, dir};
        for (size_t i = 0; report && i < sizeof secrets / sizeof *secrets; i++)
            CHECK(!strstr(report, secrets[i]), "self-test: the report names no sample secret (%s)", secrets[i]);
        char folder[600];
        snprintf(folder, sizeof folder, "%s/vault-self-test", dir);
        struct stat st;
        CHECK(stat(folder, &st) != 0, "self-test: its folder is removed");
        const char *facts = json_string(out, "vault");
        CHECK(facts && strstr(facts, "vault: whole, format 4, key Argon2id 64 KiB x 3 passes x 4 lanes") &&
              strstr(facts, "backups on this device: 3, all whole"),
              "self-test: the vault's facts: %s", facts ? facts : "none");
    }
    arena_wipe(&a);
}

/* ---- faults in saving, backups, codes, imports and the session, each tried ---- */

static Json *item_named(Vault *v, const char *name)
{
    for (Json *it = vault_items(v)->child; it; it = it->next)
        if (json_string(it, "name") && !strcmp(json_string(it, "name"), name)) return it;
    return NULL;
}

static bool file_is(const char *p, const uint8_t *data, size_t size)
{
    uint8_t *now = NULL;
    size_t n = 0;
    bool same = slurp(p, &now, &n) && n == size && !memcmp(now, data, size);
    free(now);
    return same;
}

static void flip_bit(const char *p, size_t at, int bit)
{
    FILE *f = fopen(p, "r+b");
    if (!f) return;
    fseek(f, (long)at, SEEK_SET);
    int c = fgetc(f);
    fseek(f, (long)at, SEEK_SET);
    fputc(c ^ (1 << bit), f);
    fclose(f);
}

#ifndef __wasi__
/* the backup of the highest generation, its path in out */
static bool newest_backup(char *out, size_t size)
{
    char folder[600];
    snprintf(folder, sizeof folder, "%s.backups", path);
    DIR *d = opendir(folder);
    unsigned long long best = 0;
    out[0] = 0;
    for (struct dirent *e; d && (e = readdir(d));) {
        const char *g = strrchr(e->d_name, 'g');
        unsigned long long n = g && g > e->d_name && g[-1] == '-' ? strtoull(g + 1, NULL, 10) : 0;
        if (n > best) { best = n; snprintf(out, size, "%s/%s", folder, e->d_name); }
    }
    if (d) closedir(d);
    return out[0] != 0;
}
#endif

static void fault_slot_cases(void)
{
    /* a code made by another program after this one kept its own stays in force at this one's next
       save; the code it replaced opens nothing saved after */
    fresh_folder("fault-slots");
    Vault a, b;
    char error[600], c1[VAULT_CODE_TEXT], c2[VAULT_CODE_TEXT];
    if (!make_vault(&a)) return;
    CHECK(make_code(&a, NULL, TEST_KIB, c1, error, sizeof error), "slots: a code: %s", error);
    CHECK(vault_open(&b, path, PW, strlen(PW), error, sizeof error), "slots: a second program opens: %s", error);
    CHECK(make_code(&b, NULL, TEST_KIB, c2, error, sizeof error), "slots: the second makes a new code: %s", error);
    if (b.doc) vault_close(&b);
    add_login(&a, "After both codes", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "slots: the first saves an edit: %s", error);
    vault_close(&a);
    CHECK(opens_code(c2, error, sizeof error), "slots: the code made last opens the vault after the other's save: %s", error);
    CHECK(!opens_code(c1, error, sizeof error), "slots: the code it replaced opens nothing saved after");
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && item_named(&a, "After both codes"), "slots: the edit is there: %s", error);
    if (a.doc) vault_close(&a);
    /* both change a code at once: the second refuses, rather than undo the first */
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && vault_open(&b, path, PW, strlen(PW), error, sizeof error),
          "slots: both open again: %s", error);
    CHECK(make_code(&b, NULL, TEST_KIB, c2, error, sizeof error), "slots: one makes a code: %s", error);
    CHECK(vault_code_new(&a, NULL, TEST_KIB, c1, error, sizeof error) && !vault_code_keep(&a, error, sizeof error) &&
          strstr(error, "changed elsewhere"), "slots: the other's own new code refuses, naming why: %s", error);
    if (a.doc) vault_close(&a);
    if (b.doc) vault_close(&b);
    CHECK(opens_code(c2, error, sizeof error), "slots: and the first one's code stands: %s", error);
}

static void fault_rollback_cases(void)
{
    /* damage never opens an older backup across a change of secret */
    fresh_folder("fault-rollback");
    Vault v;
    char error[600], c1[VAULT_CODE_TEXT], c2[VAULT_CODE_TEXT];
    if (!make_vault(&v)) return;
    add_login(&v, "Before", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "rollback: saved: %s", error);
    CHECK(vault_change_password(&v, "new secret made up", 18, TEST_KIB, error, sizeof error), "rollback: the password changed: %s", error);
    add_login(&v, "After 1", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "rollback: saved after: %s", error);
    add_login(&v, "After 2", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "rollback: saved again: %s", error);
    vault_close(&v);
    flip(path, file_size(path) - 40);
    uint8_t *damaged = NULL;
    size_t damaged_size = 0;
    slurp(path, &damaged, &damaged_size);
    CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(error, "newer backup"),
          "rollback: the old password does not open an older backup over the newer: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(file_is(path, damaged, damaged_size), "rollback: and nothing was rewritten");
    CHECK(vault_open(&v, path, "new secret made up", 18, error, sizeof error) && item_named(&v, "After 2"),
          "rollback: the new password opens it, every save there: %s", error);
    free(damaged);
    /* the same with a replaced recovery code */
    CHECK(make_code(&v, NULL, TEST_KIB, c1, error, sizeof error) && make_code(&v, NULL, TEST_KIB, c2, error, sizeof error),
          "rollback: a code, then another: %s", error);
    add_login(&v, "After codes", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "rollback: saved after the codes: %s", error);
    vault_close(&v);
    flip(path, file_size(path) - 40);
    CHECK(!opens_code(c1, error, sizeof error) && strstr(error, "newer backup"), "rollback: the replaced code opens no older backup: %s", error);
    CHECK(opens_code(c2, error, sizeof error), "rollback: the code in force does: %s", error);
#ifndef __wasi__
    /* a newer backup that cannot be read: the vault opens from the older, and nothing is saved over it */
    fresh_folder("fault-unread");
    char newest[900];
    if (!make_vault(&v)) return;
    add_login(&v, "One", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "unread: saved: %s", error);
    add_login(&v, "Two", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "unread: saved again: %s", error);
    vault_close(&v);
    CHECK(newest_backup(newest, sizeof newest) && !chmod(newest, 0), "unread: the newest backup made unreadable");
    flip(path, file_size(path) - 40);
    slurp(path, &damaged, &damaged_size);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(v.note, "nothing is saved until it reads"),
          "unread: opens from the older backup, and says saves wait: %s / %s", error, v.note);
    if (v.doc) {
        add_login(&v, "Three", "u", "p", NULL);
        CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "Not saved"), "unread: a save is refused: %s", error);
        vault_close(&v);
    }
    CHECK(file_is(path, damaged, damaged_size), "unread: nothing written over the vault");
    free(damaged);
    /* the vault file missing: only the hold keeps a save from writing the older backup as the vault */
    unlink(path);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && strstr(v.note, "nothing is saved until it reads"),
          "unread missing: opens from the older backup, and says saves wait: %s / %s", error, v.note);
    if (v.doc) {
        add_login(&v, "Four", "u", "p", NULL);
        CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "Not saved"), "unread missing: a save is refused: %s", error);
        vault_close(&v);
    }
    CHECK(access(path, F_OK) != 0, "unread missing: no vault written from the older backup");
    chmod(newest, 0600);
#endif
}

static void fault_magic_cases(void)
{
    /* every bit of the first 8 bytes changed is damage, repaired from a backup, across format 1 and format 4 (with & without PQ code) */
    static const int fmts[] = {1, 4, 42};
    for (size_t fi = 0; fi < 3; fi++) {
        int format = fmts[fi];
        fresh_folder(format == 1 ? "fault-magic1" : format == 4 ? "fault-magic4" : "fault-magic4pq");
        Vault v;
        char error[600], code[VAULT_CODE_TEXT], first[600] = "";
        if (format == 1) {
            const char *doc = "{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":\"m1\",\"type\":1,\"name\":\"Kept\",\"login\":{\"uris\":[],\"username\":\"u\",\"password\":\"p\"},\"revisionDate\":\"2026-01-01T00:00:00.000Z\"}]}";
            CHECK(spec_file(path, PW, 1, doc, strlen(doc)), "magic: v1 written");
            CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && vault_save(&v, error, sizeof error), "magic: v1 backed up: %s", error);
            if (v.doc) vault_close(&v);
        } else {
            if (!make_vault(&v)) return;
            if (format == 42) CHECK(make_code(&v, NULL, TEST_KIB, code, error, sizeof error), "magic: a code: %s", error);
            add_login(&v, "Kept", "u", "p", NULL);
            CHECK(vault_save(&v, error, sizeof error), "magic: saved: %s", error);
            vault_close(&v);
        }
        int refused = 0;
        for (size_t at = 0; at < 8; at++)
            for (int bit = 0; bit < 8; bit++) {
                flip_bit(path, at, bit);
                if (vault_open(&v, path, PW, strlen(PW), error, sizeof error) && item_named(&v, "Kept")) vault_close(&v);
                else {
                    if (!refused++) snprintf(first, sizeof first, "byte %zu bit %d: %.500s", at, bit, error);
                    if (v.doc) vault_close(&v);
                    flip_bit(path, at, bit);
                }
            }
        CHECK(!refused, "magic: format %d, all 64 changes of bytes 0 to 7 open from a backup (%d refused; first %s)", format, refused, first);
    }
}

static void fault_samegen_cases(void)
{
    /* another file of the same generation under an open vault is merged, not written over */
    fresh_folder("fault-samegen");
    Vault a, b;
    char error[600], other[600];
    if (!make_vault(&a)) return;
    add_login(&a, "Base", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "same generation: saved: %s", error);
    vault_close(&a);
    snprintf(other, sizeof other, "%s/other.vault", dir);
    uint8_t *bytes = NULL;
    size_t n = 0;
    CHECK(slurp(path, &bytes, &n) && spill(other, bytes, n), "same generation: a copy elsewhere");
    free(bytes);
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && vault_open(&b, other, PW, strlen(PW), error, sizeof error),
          "same generation: both open: %s", error);
    add_login(&b, "From B", "u", "p", NULL);
    CHECK(vault_save(&b, error, sizeof error), "same generation: B saves its copy: %s", error);
    add_login(&a, "From A", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "same generation: A saves: %s", error);
    CHECK(a.generation == b.generation, "same generation: both at %llu", (unsigned long long)a.generation);
    bytes = NULL;
    CHECK(slurp(other, &bytes, &n) && spill(path, bytes, n), "same generation: a sync puts B's file under A");
    free(bytes);
    add_login(&a, "A again", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "same generation: A saves again: %s", error);
    vault_close(&a);
    vault_close(&b);
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && item_named(&a, "From A") && item_named(&a, "From B") &&
          item_named(&a, "A again"), "same generation: every edit is there: %s", error);
    if (a.doc) vault_close(&a);
}

static void fault_copy_cases(void)
{
    /* a copy elsewhere edited there is not written over by save-copy; merged and saved, it is */
    fresh_folder("fault-copyover");
    Vault v, s;
    char error[1200], note[1200], stick[600], copy[700], backups[800];
    if (!make_vault(&v)) return;
    add_login(&v, "Base", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copy over: saved: %s", error);
    vault_close(&v);
    snprintf(stick, sizeof stick, "%s/stick", dir);
    mkdir(stick, 0700);
    snprintf(copy, sizeof copy, "%s/test.vault", stick);
    CHECK(vault_save_copy(path, stick, note, sizeof note, error, sizeof error), "copy over: a copy on the stick: %s", error);
    CHECK(vault_open(&s, copy, PW, strlen(PW), error, sizeof error), "copy over: the copy opens: %s", error);
    add_login(&s, "On the stick", "u", "p", NULL);
    CHECK(vault_save(&s, error, sizeof error), "copy over: edited there: %s", error);
    vault_close(&s);
    snprintf(backups, sizeof backups, "%s.backups", copy);
    nftw(backups, remove_one, 16, FTW_DEPTH | FTW_PHYS);   /* brought back without its backups */
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "copy over: open: %s", error);
    add_login(&v, "Here 1", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copy over: saved here: %s", error);
    add_login(&v, "Here 2", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copy over: saved here again: %s", error);
    vault_close(&v);
    CHECK(!vault_save_copy(path, stick, note, sizeof note, error, sizeof error) && strstr(error, "made elsewhere"),
          "copy over: a copy edited elsewhere is not written over: %s", error);
    CHECK(vault_open(&s, copy, PW, strlen(PW), error, sizeof error) && item_named(&s, "On the stick"), "copy over: its edit is still there");
    if (s.doc) vault_close(&s);
    size_t added, updated, conflicts;
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && vault_merge_copy(&v, copy, &added, &updated, &conflicts, error, sizeof error) &&
          vault_save(&v, error, sizeof error), "copy over: merged here and saved: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(vault_save_copy(path, stick, note, sizeof note, error, sizeof error), "copy over: then it is written: %s", error);
    CHECK(vault_open(&s, copy, PW, strlen(PW), error, sizeof error) && item_named(&s, "On the stick") && item_named(&s, "Here 2"),
          "copy over: the copy holds both sides");
    if (s.doc) vault_close(&s);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "copy over: open: %s", error);
    add_login(&v, "Here 3", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "copy over: saved here: %s", error);
    const uint64_t saved = v.generation;
    vault_close(&v);
    CHECK(vault_save_copy(path, stick, note, sizeof note, error, sizeof error), "copy over: a copy written here goes on being written over: %s", error);
    int64_t at;
    uint64_t generation;
    bool same_disk;
    CHECK(vault_last_copy(path, &at, &generation, &same_disk) && generation == saved,
          "copy over: the last copy recorded is the one written, not the merge (%llu)", (unsigned long long)generation);
}

static void fault_save_cases(void)
{
    /* a save never makes a vault that does not open (an item nested past what a reader reads) */
    fresh_folder("fault-deep");
    Vault v, a, b;
    char error[600];
    if (!make_vault(&v)) return;
    CHECK(vault_save(&v, error, sizeof error), "deep: saved: %s", error);
    Json *it = vault_new_item(&v, ITEM_NOTE, "Deep");
    Json *node = json_set(&v.arena, it, "a", json_new(&v.arena, J_ARRAY));
    for (int i = 0; i < 130 && node; i++) { Json *inner = json_new(&v.arena, J_ARRAY); json_add(node, NULL, inner, &v.arena); node = inner; }
    uint8_t *before = NULL;
    size_t before_size = 0;
    slurp(path, &before, &before_size);
    CHECK(!vault_save(&v, error, sizeof error) && strstr(error, "read back"), "deep: not saved, and said why: %s", error);
    CHECK(file_is(path, before, before_size), "deep: the vault on disk is as it was");
    free(before);
    vault_close(&v);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "deep: it opens: %s", error);
    if (v.doc) vault_close(&v);
    /* the vault damaged while open elsewhere: the other side's newer saves, only in backups now, come in */
    fresh_folder("fault-damage-save");
    if (!make_vault(&a)) return;
    add_login(&a, "Base", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "damaged save: saved: %s", error);
    CHECK(vault_open(&b, path, PW, strlen(PW), error, sizeof error), "damaged save: a second program opens: %s", error);
    add_login(&b, "B one", "u", "p", NULL);
    CHECK(vault_save(&b, error, sizeof error), "damaged save: it saves: %s", error);
    add_login(&b, "B two", "u", "p", NULL);
    CHECK(vault_save(&b, error, sizeof error), "damaged save: and again: %s", error);
    vault_close(&b);
    flip(path, file_size(path) - 40);
    add_login(&a, "A one", "u", "p", NULL);
    CHECK(vault_save(&a, error, sizeof error), "damaged save: the first saves over the damage: %s", error);
    vault_close(&a);
    CHECK(vault_open(&a, path, PW, strlen(PW), error, sizeof error) && item_named(&a, "B two") && item_named(&a, "A one"),
          "damaged save: both sides' items are there: %s", error);
    if (a.doc) vault_close(&a);
    /* a new master password, a PQ code made elsewhere since: adopted and preserved across the password change */
    fresh_folder("fault-passwd-code");
    char code[VAULT_CODE_TEXT];
    if (!make_vault(&a)) return;
    CHECK(vault_open(&b, path, PW, strlen(PW), error, sizeof error) && make_code(&b, NULL, TEST_KIB, code, error, sizeof error),
          "passwd: a code made by another program: %s", error);
    if (b.doc) vault_close(&b);
    CHECK(vault_change_password(&a, "newer one made up", 17, TEST_KIB, error, sizeof error) && vault_has_code(&a),
          "passwd: the PQ code made there since is adopted and kept: %s", error);
    vault_close(&a);
    CHECK(opens_code(code, error, sizeof error), "passwd: the adopted PQ code still opens after passwd: %s", error);
    /* an item remembers its 64 newest revisions */
    fresh_folder("fault-lineage");
    if (!make_vault(&v)) return;
    it = add_login(&v, "Edited", "u", "p", NULL);
    for (int i = 0; i < 70; i++) { tick(); vault_touch(&v, it); }
    CHECK(json_count(json_get(it, "vaultRevisions")) == 64, "lineage: 64 kept: %zu", json_count(json_get(it, "vaultRevisions")));
    vault_close(&v);
#ifndef __wasi__
    /* a vault reached through a link stays a link: its saves replace the file it names */
    fresh_folder("fault-link");
    char link[600];
    if (!make_vault(&v)) return;
    vault_close(&v);
    snprintf(link, sizeof link, "%s/link.vault", dir);
    CHECK(!symlink("test.vault", link), "link: made");
    CHECK(vault_open(&v, link, PW, strlen(PW), error, sizeof error), "link: opens through it: %s", error);
    if (v.doc) {
        add_login(&v, "Through the link", "u", "p", NULL);
        CHECK(vault_save(&v, error, sizeof error), "link: saves: %s", error);
        vault_close(&v);
    }
    struct stat st;
    CHECK(!lstat(link, &st) && S_ISLNK(st.st_mode), "link: still a link after the save");
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && item_named(&v, "Through the link"), "link: the file it names holds the save");
    if (v.doc) vault_close(&v);
#endif
}

static void fault_import_cases(void)
{
    /* an import's own "vault" record never removes an item; a purge with no time, or one far ahead, is none */
    fresh_folder("fault-import-purge");
    Vault v;
    char error[600], report[600], doc[400];
    if (!make_vault(&v)) return;
    Json *keep = add_login(&v, "Keep me", "u", "p", NULL);
    const char *id = json_string(keep, "id");
    CHECK(vault_save(&v, error, sizeof error), "import purge: saved: %s", error);
    char later[32];
    tick();
    vault_now(later);   /* a purge dated after the item's last edit: a merge would take it */
    snprintf(doc, sizeof doc, "{\"items\":[],\"vault\":{\"purged\":[{\"id\":\"%s\",\"date\":\"%s\"}]}}", id, later);
    import_text(&v, doc, strlen(doc), report, sizeof report);
    CHECK(item_named(&v, "Keep me"), "import purge: an import's purges are not taken: %s", report);
    Arena t = {0};
    snprintf(doc, sizeof doc, "{\"items\":[],\"vault\":{\"purged\":[{\"id\":\"%s\"},{\"id\":\"%s\",\"date\":\"2099-01-01T00:00:00.000Z\"}]}}", id, id);
    Json *other = json_parse(&t, doc, strlen(doc), error, sizeof error);
    CHECK(other && vault_merge(&v, other, NULL, NULL, NULL) && item_named(&v, "Keep me"), "import purge: a purge with no time, or dated 2099, is none");
    arena_wipe(&t);
#ifndef __wasi__
    /* an export never writes through a file or link left where it writes first */
    char out[600], victim[600], left[700];
    snprintf(out, sizeof out, "%s/export.json", dir);
    snprintf(victim, sizeof victim, "%s/victim", dir);
    spill(victim, (const uint8_t *)"untouched", 9);
    snprintf(left, sizeof left, "%s.new", out);
    CHECK(!symlink("victim", left), "export: a link left at its old temporary name");
    vault_fresh_name(out, left, sizeof left);
    CHECK(!symlink("victim", left), "export: and at its own");
    CHECK(export_json(&v, out, error, sizeof error), "export: written: %s", error);
    CHECK(file_is(victim, (const uint8_t *)"untouched", 9), "export: nothing written through a link left there");
    struct stat st;
    CHECK(!lstat(out, &st) && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600, "export: a file of its own, for its owner alone");
#endif
    vault_close(&v);
}

#ifndef __wasi__
static void fault_regex_case(void)
{
    /* a rule whose repeats write nothing (empty bodies) answers in time */
    pid_t child = fork();
    if (child == 0) {
        bool hit = uri_matches("(?:(?:(?:){60000}){60000}){60000}", 4, "https://example.test/");
        _exit(hit ? 3 : 0);
    }
    int status = 0;
    bool ended = false;
    for (int i = 0; i < 200 && !ended; i++) {   /* up to 10 s */
        ended = waitpid(child, &status, WNOHANG) == child;
        if (!ended) { struct timespec t = {0, 50000000}; nanosleep(&t, NULL); }
    }
    if (!ended) { kill(child, SIGKILL); waitpid(child, &status, 0); }
    CHECK(ended && WIFEXITED(status) && WEXITSTATUS(status) == 0, "regex: empty counted repeats answer \"no match\" within 10 s");
}
#endif

static void fault_session_cases(void)
{
    fresh_folder("fault-session");
    Vault v;
    char error[600], request[1200], code[VAULT_CODE_TEXT], id[64];
    if (!make_vault(&v)) return;
    Json *it = add_login(&v, "Nul inside", "u", "x", "https://nul.test/");
    Json *pw = json_new(&v.arena, J_STRING);   /* "ab\u0000cd": an import may hold one */
    char *bytes = arena_alloc(&v.arena, 6);
    memcpy(bytes, "ab\0cd", 6);
    pw->text = bytes;
    pw->length = 5;
    json_set(&v.arena, json_get(it, "login"), "password", pw);
    Json *plain = add_login(&v, "Plain", "u", "p", NULL);
    snprintf(id, sizeof id, "%s", json_string(plain, "id"));
    char nul_id[64];
    snprintf(nul_id, sizeof nul_id, "%s", json_string(it, "id"));
    CHECK(make_code(&v, NULL, TEST_KIB, code, error, sizeof error), "session: a code: %s", error);
    vault_close(&v);
    Arena a = {0};
    session_start(path, "test");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session: unlocked");
    /* U+0000 in a password is refused, never cut */
    snprintf(request, sizeof request, "{\"cmd\":\"put\",\"item\":{\"type\":1,\"name\":\"Cut\",\"login\":{\"username\":\"u\",\"password\":\"ab\\u0000cd\"}}}");
    r = ask_session(&a, request, true);
    CHECK(r && !json_bool(r, "ok") && json_string(r, "error") && strstr(json_string(r, "error"), "U+0000"), "session: a put with U+0000 refused");
    snprintf(request, sizeof request, "{\"cmd\":\"fill\",\"id\":\"%s\"}", nul_id);
    r = ask_session(&a, request, true);
    CHECK(r && !json_bool(r, "ok"), "session: a stored password with U+0000 is not filled short");
    r = ask_session(&a, "{\"cmd\":\"known\",\"url\":\"https://nul.test/\",\"username\":\"u\",\"password\":\"ab\"}", true);
    CHECK(r && json_bool(r, "ok") && !json_bool(r, "known"), "session: \"ab\" is not the stored \"ab\\u0000cd\"");
    /* a put never brings the item's lineage from the request */
    snprintf(request, sizeof request, "{\"cmd\":\"put\",\"item\":{\"id\":\"%s\",\"type\":1,\"name\":\"Plain\",\"vaultRevisions\":[\"forged\"],"
             "\"vaultVersion\":\"forged\",\"login\":{\"username\":\"u2\",\"password\":\"p\"}}}", id);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session: a put: %s", r && json_string(r, "error") ? json_string(r, "error") : "");
    session_lock();
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "session: open: %s", error);
    Json *put = item_named(&v, "Plain");
    bool forged = false;
    const Json *l = put ? json_get(put, "vaultRevisions") : NULL;
    for (const Json *c = l ? l->child : NULL; c; c = c->next) forged = forged || (c->text && !strcmp(c->text, "forged"));
    CHECK(put && !forged && strcmp(json_string(put, "vaultVersion") ? json_string(put, "vaultVersion") : "forged", "forged"),
          "session: the lineage is the vault's own");
    if (v.doc) vault_close(&v);
    /* a key kept while opened by the recovery code would be the code's: refused */
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"code\":\"%s\"}", code);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok") && json_bool(r, "byCode"), "session: opened by the code");
    r = ask_session(&a, "{\"cmd\":\"key\"}", true);
    CHECK(r && !json_bool(r, "ok"), "session: no key kept while opened by the code");
    session_lock();
    /* the extension's self-test never chooses a folder (DIR/vault-self-test would be removed) */
    char mine[600], marker[700];
    snprintf(mine, sizeof mine, "%s/mine/vault-self-test", dir);
    vault_make_parent(mine);
    mkdir(mine, 0700);
    snprintf(marker, sizeof marker, "%s/keep", mine);
    spill(marker, (const uint8_t *)"x", 1);
    snprintf(request, sizeof request, "{\"cmd\":\"selftest\",\"dir\":\"%s/mine\",\"memory\":64}", dir);
    ask_session(&a, request, false);
    CHECK(!access(marker, F_OK), "session: the extension's self-test left the folder it named alone");
    /* a merge with another vault's password writes nothing beside that vault */
    char other[600], other_backups[700];
    snprintf(other, sizeof other, "%s/other.vault", dir);
    CHECK(vault_create_with(&v, other, "other pw made up", 16, TEST_KIB, error, sizeof error), "session: another vault: %s", error);
    add_login(&v, "From the other", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "session: it saves: %s", error);
    vault_close(&v);
    flip(other, file_size(other) - 40);
    uint8_t *before = NULL;
    size_t before_size = 0;
    slurp(other, &before, &before_size);
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    ask_session(&a, request, true);
    snprintf(request, sizeof request, "{\"cmd\":\"merge\",\"path\":\"%s\",\"password\":\"other pw made up\"}", other);
    r = ask_session(&a, request, true);
    CHECK(r && json_bool(r, "ok"), "session: merged from its newest good backup: %s", r && json_string(r, "error") ? json_string(r, "error") : "");
    snprintf(other_backups, sizeof other_backups, "%s", dir);
    CHECK(file_is(other, before, before_size) && !count_containing(dir, "other.vault.damaged"),
          "session: the other vault is as it was, nothing set aside beside it");
    free(before);
    session_lock();
    arena_wipe(&a);
}


/* More faults, each tried */
static void fault2_cases(void)
{
    Vault v;
    char error[1200], c1[VAULT_CODE_TEXT];
    [[maybe_unused]] char c2[VAULT_CODE_TEXT];   /* native rows only */
#ifndef __wasi__
    if (geteuid() != 0) {
        Vault s;
        char note[1200];
        /* a merge whose save fails is not recorded as saved, so save-copy does not write over the copy */
        char stick[600], copy[700], backups[800];
        size_t added, updated, conflicts;
        fresh_folder("rv-merge");
        if (!make_vault(&v)) return;
        add_login(&v, "Base", "u", "p", NULL);
        CHECK(vault_save(&v, error, sizeof error), "merge record: saved: %s", error);
        vault_close(&v);
        snprintf(stick, sizeof stick, "%s/stick", dir);
        mkdir(stick, 0700);
        snprintf(copy, sizeof copy, "%s/test.vault", stick);
        CHECK(vault_save_copy(path, stick, note, sizeof note, error, sizeof error), "merge record: a copy: %s", error);
        CHECK(vault_open(&s, copy, PW, strlen(PW), error, sizeof error), "merge record: the copy opens: %s", error);
        add_login(&s, "On the stick", "u", "p", NULL);
        CHECK(vault_save(&s, error, sizeof error), "merge record: edited there: %s", error);
        vault_close(&s);
        snprintf(backups, sizeof backups, "%s.backups", copy);
        nftw(backups, remove_one, 16, FTW_DEPTH | FTW_PHYS);
        CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && vault_merge_copy(&v, copy, &added, &updated, &conflicts, error, sizeof error),
              "merge record: merged: %s", error);
        chmod(dir, 0500);
        const bool saved = vault_save(&v, error, sizeof error);
        chmod(dir, 0700);
        CHECK(!saved, "merge record: the save after it fails");
        if (v.doc) vault_close(&v);
        CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "merge record: open again: %s", error);
        add_login(&v, "Here", "u", "p", NULL);
        CHECK(vault_save(&v, error, sizeof error), "merge record: saved here: %s", error);
        vault_close(&v);
        vault_save_copy(path, stick, note, sizeof note, error, sizeof error);
        CHECK(vault_open(&s, copy, PW, strlen(PW), error, sizeof error) && item_named(&s, "On the stick"),
              "merge record: the copy's edit is not written over");
        if (s.doc) vault_close(&s);

        /* a new code whose vault write fails leaves no newer backup keyed to it; the code in force repairs */
        fresh_folder("rv-orphan");
        if (!make_vault(&v)) return;
        CHECK(make_code(&v, NULL, TEST_KIB, c1, error, sizeof error), "failed code: a code: %s", error);
        add_login(&v, "Kept", "u", "p", NULL);
        CHECK(vault_save(&v, error, sizeof error), "failed code: saved: %s", error);
        CHECK(vault_code_new(&v, NULL, TEST_KIB, c2, error, sizeof error), "failed code: a new code shown: %s", error);
        chmod(dir, 0500);
        const bool kept = vault_code_keep(&v, error, sizeof error);
        chmod(dir, 0700);
        CHECK(!kept, "failed code: keeping it fails");
        vault_close(&v);
        flip(path, file_size(path) - 40);
        CHECK(opens_code(c1, error, sizeof error), "failed code: the code in force opens the damaged vault from a backup: %s", error);

        /* a vault path that is a link to a missing file is refused, and stays a link */
        fresh_folder("rv-link");
        char target[700];
        snprintf(target, sizeof target, "%s/gone/real.vault", dir);
        CHECK(!symlink(target, path), "missing link: made");
        CHECK(!vault_create_with(&v, path, PW, strlen(PW), TEST_KIB, error, sizeof error) && strstr(error, "missing"),
              "missing link: a link to a missing file is refused: %s", error);
        struct stat st;
        CHECK(!lstat(path, &st) && S_ISLNK(st.st_mode), "missing link: it stays a link");

        /* a temporary file a killed save left is removed a day later */
        fresh_folder("rv-stale");
        if (!make_vault(&v)) return;
        char stale[900], fresh[900], bstale[900];
        snprintf(stale, sizeof stale, "%s.new-999999", path);
        snprintf(fresh, sizeof fresh, "%s.new-999998", path);
        snprintf(bstale, sizeof bstale, "%s.backups/20200101T000000Z-g1.vault.new-999999", path);
        FILE *f;
        if ((f = fopen(stale, "w"))) fclose(f);
        if ((f = fopen(fresh, "w"))) fclose(f);
        if ((f = fopen(bstale, "w"))) fclose(f);
        const struct timespec old[2] = {{time(NULL) - 3 * 86400, 0}, {time(NULL) - 3 * 86400, 0}};
        utimensat(AT_FDCWD, stale, old, 0);
        utimensat(AT_FDCWD, bstale, old, 0);
        add_login(&v, "Again", "u", "p", NULL);
        CHECK(vault_save(&v, error, sizeof error), "stale files: saved: %s", error);
        vault_close(&v);
        CHECK(access(stale, F_OK) && access(bstale, F_OK), "stale files: a temporary file days old is removed");
        CHECK(!access(fresh, F_OK), "stale files: a new one is left");
    }
#endif

    /* no key is given out while the vault was opened by its recovery code */
    fresh_folder("rv-key");
    if (!make_vault(&v)) return;
    CHECK(make_code(&v, NULL, TEST_KIB, c1, error, sizeof error), "code key: a code: %s", error);
    vault_close(&v);
    uint8_t key[VAULT_KEY_BYTES], zero[VAULT_KEY_BYTES] = {0};
    CHECK(vault_open_code(&v, path, c1, error, sizeof error), "code key: opened by the code: %s", error);
    vault_key(&v, key);
    CHECK(!memcmp(key, zero, sizeof key), "code key: no key while opened by the code");
    if (v.doc) vault_close(&v);

#ifndef __wasi__
    /* a damaged vault opened with a wrong recovery code says so */
    flip(path, file_size(path) - 40);
    uint8_t other[32] = {9, 9, 9};
    code_for(other, c2);
    CHECK(!vault_open_code(&v, path, c2, error, sizeof error) && strstr(error, "recovery code"),
          "wrong code: a wrong code on a damaged vault names the code: %s", error);
#endif

    /* an export never goes over the vault, its backups or its records */
    fresh_folder("rv-export");
    if (!make_vault(&v)) return;
    add_login(&v, "Plain", "u", "p", NULL);
    CHECK(vault_save(&v, error, sizeof error), "export guard: saved: %s", error);
    uint8_t *before = NULL;
    size_t before_size = 0;
    slurp(path, &before, &before_size);
    char where[900];
    CHECK(!export_json(&v, path, error, sizeof error) && file_is(path, before, before_size), "export guard: not over the vault: %s", error);
    snprintf(where, sizeof where, "%s.backups/x.json", path);
    CHECK(!export_json(&v, where, error, sizeof error), "export guard: not into its backups");
    snprintf(where, sizeof where, "%s.copies", path);
    CHECK(!export_json(&v, where, error, sizeof error), "export guard: not over its record of copies");
    snprintf(where, sizeof where, "%s/export.json", dir);
    CHECK(export_json(&v, where, error, sizeof error), "export guard: elsewhere it writes: %s", error);
    free(before);

    /* a CSV row of more than 64 fields is refused, not cut */
    Buf csv = {0};
    buf_str(&csv, "name,notes");
    for (int i = 2; i < 64; i++) buf_str(&csv, ",x");
    buf_str(&csv, ",login_password\nWide,note");
    for (int i = 2; i < 64; i++) buf_str(&csv, ",");
    buf_str(&csv, ",secret65\n");
    char report[600];
    const size_t items_before = json_count(vault_items(&v));
    CHECK(!import_text(&v, csv.data, csv.size, report, sizeof report) && json_count(vault_items(&v)) == items_before,
          "wide csv: 65 fields refused, nothing imported: %s", report);
    buf_free(&csv);
    vault_close(&v);

    /* a passphrase that does not fit leaves nothing of itself */
    GenOptions o = GEN_DEFAULT;
    o.words = 4;
    o.separator = '-';
    char small[12] = {0};   /* fits the first EFF word (<= 9 chars), fails on a later word -> must wipe */
    CHECK(!generate(&o, small, sizeof small, NULL), "short passphrase: too small refused");
    bool blank = true;
    for (size_t i = 0; i < sizeof small; i++) blank = blank && !small[i];
    CHECK(blank, "short passphrase: the words written are wiped");

    /* a whole number long cannot hold reads as missing, never as the largest long */
    Arena a = {0};
    char e[100];
    Json *big = json_parse(&a, "{\"n\": 3000000000}", 17, e, sizeof e);
    CHECK(big && json_int(big, "n", -1) == (sizeof(long) > 4 ? 3000000000L : -1L), "json_int range: %ld", big ? json_int(big, "n", -1) : 0L);
    arena_wipe(&a);
}
static void fault_cases(void)
{
    fault_slot_cases();
    fault_rollback_cases();
    fault_magic_cases();
    fault_samegen_cases();
    fault_copy_cases();
    fault_save_cases();
    fault_import_cases();
#ifndef __wasi__
    fault_regex_case();
#endif
    fault_session_cases();
}

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Bitwarden's export protected by a file password. test/bitwarden/protected-*.json were sealed from plain.json by
   test/bw_encrypt.sh (the openssl command alone, no code of vault's); bitwarden-password-protected.json is one a Bitwarden
   client made (its repository's test data, test/bitwarden/SOURCE.txt). Each opened export brings in what the plain one
   does, field for field, and every item exactly as the source holds it; every refusal says why and changes nothing. */
static const char BW_PLAIN[] = {
#embed "bitwarden/plain.json"
    , 0};
static const char BW_PBKDF2[] = {
#embed "bitwarden/protected-pbkdf2.json"
    , 0};
static const char BW_ARGON2[] = {
#embed "bitwarden/protected-argon2id.json"
    , 0};
static const char BW_NFD[] = {
#embed "bitwarden/protected-nfd.json"
    , 0};
#if __has_embed("bitwarden/bitwarden-password-protected.json")
static const char BW_OWN[] = {
#embed "bitwarden/bitwarden-password-protected.json"
    , 0};
#else
static const char BW_OWN[] = "";   /* not in every copy of the tree: the checks that use it skip */
#endif
static const char BW_ACCOUNT[] = {
#embed "bitwarden/account-restricted.json"
    , 0};
static const char *const BW_PASSWORD = "correct horse battery";

/* a vault of its own in the case's folder, the export imported with the password; *ask and the report as it left them */
static bool import_into(Vault *v, const char *name, const char *text, size_t n, const char *password, bool *ask, char *report, size_t size)
{
    snprintf(path, sizeof path, "%s/%s.vault", dir, name);
    return make_vault(v) && import_text_password(v, text, n, password, ask, report, size);
}

/* the export with one setting's value replaced (the text after "name": up to the next comma or newline) */
static char *with_setting(const char *doc, const char *name, const char *value)
{
    char key[64];
    snprintf(key, sizeof key, "\"%s\":", name);
    const char *at = strstr(doc, key);
    size_t n = strlen(doc);
    char *out = malloc(n + strlen(key) + strlen(value) + 8);
    if (!out) return NULL;
    if (!at) {   /* not there: added after the opening brace */
        snprintf(out, n + strlen(key) + strlen(value) + 8, "{%s %s,%s", key, value, doc + 1);
        return out;
    }
    const char *end = at + strlen(key);
    while (*end && *end != ',' && *end != '\n') end++;
    snprintf(out, n + strlen(key) + strlen(value) + 8, "%.*s %s%s", (int)(at - doc + strlen(key)), doc, value, end);
    return out;
}

/* the export with the character at offset `from` (counted from the start of the named sealed string's last part) changed */
static char *with_changed(const char *doc, const char *name, int part, int at)
{
    char *out = strdup(doc), key[64];
    snprintf(key, sizeof key, "\"%s\": \"2.", name);
    char *p = out ? strstr(out, key) : NULL;
    if (!p) { free(out); return NULL; }
    p += strlen(key);
    for (int i = 0; i < part; i++) p = strchr(p, '|') + 1;
    p[at] = p[at] == 'A' ? 'B' : 'A';
    return out;
}

static void protected_import_cases(void)
{
    fresh_folder("protected");
    char report[1200], error[300];
    bool ask = true;
    Vault plain, pb, ar;
    CHECK(import_into(&plain, "plain", BW_PLAIN, strlen(BW_PLAIN), NULL, &ask, report, sizeof report) && !ask &&
          strstr(report, "Imported 8 new") && strstr(report, "attachments, Sends, Bitwarden's trash, and items an organization owns"),
          "protected: the plain export imports, and says what a Bitwarden export leaves out: %s", report);
    CHECK(import_into(&pb, "pbkdf2", BW_PBKDF2, strlen(BW_PBKDF2), BW_PASSWORD, &ask, report, sizeof report) && !ask &&
          strstr(report, "Imported 8 new") && strstr(report, "password-protected Bitwarden export"),
          "protected: PBKDF2-SHA256 600,000 (sealed by openssl) opens with its password: %s", report);
    CHECK(import_into(&ar, "argon2", BW_ARGON2, strlen(BW_ARGON2), BW_PASSWORD, &ask, report, sizeof report) && !ask &&
          strstr(report, "Imported 8 new"), "protected: Argon2id 3 passes, 64 MiB, 4 lanes (sealed by openssl) opens: %s", report);
    Buf a = {0}, b = {0}, c = {0};
    json_write(plain.doc, &a, 0); json_write(pb.doc, &b, 0); json_write(ar.doc, &c, 0);
    CHECK(json_count(vault_items(&plain)) == 6 && json_count(vault_folders(&plain)) == 2 && a.size > 5000 &&
          a.size == b.size && !memcmp(a.data, b.data, a.size) && a.size == c.size && !memcmp(a.data, c.data, a.size),
          "protected: both opened exports give the plain export's vault byte for byte (%zu, %zu, %zu bytes)", a.size, b.size, c.size);
    buf_free(&a); buf_free(&b); buf_free(&c);
    Arena t = {0};
    Json *src = json_parse(&t, BW_PLAIN, strlen(BW_PLAIN), error, sizeof error);
    size_t same = 0, items = 0;
    for (Json *it = src ? json_get(src, "items")->child : NULL; it; it = it->next, items++) {
        Json *mine = find_item(&pb, json_string(it, "id"), NULL);
        same += mine && json_equal(it, mine, NULL);
    }
    for (Json *f = src ? json_get(src, "folders")->child : NULL; f; f = f->next, items++)
        for (Json *g = vault_folders(&pb)->child; g; g = g->next) same += json_equal(f, g, NULL);
    CHECK(items == 8 && same == 8, "protected: every item and folder exactly as the source holds it, every member kept (%zu of %zu)", same, items);
    Json *bank = find_item(&pb, "Example Bank", NULL), *key = find_item(&pb, "Build server key (made up)", NULL);
    const Json *login = json_get(bank, "login");
    CHECK(bank && item_reprompt(bank) && json_bool(bank, "favorite") && json_count(json_get(bank, "passwordHistory")) == 2 &&
          json_count(json_get(bank, "fields")) == 4 && json_count(json_get(login, "uris")) == 8 &&
          json_count(json_get(login, "fido2Credentials")) == 1 && !strcmp(item_password(bank), "p@ss w0rd! \xc3\xa9\xc3\xa8 \xf0\x9f\x94\x91") &&
          strstr(item_totp(bank), "digits=8") && key && item_type(key) == 5 && json_get(key, "sshKey") && json_string(key, "archivedDate"),
          "protected: the passkey, history, fields, eight address rules, reprompt, favorite, an SSH key item and its archive date");
    char code[16];
    int left = 0;
    CHECK(totp_code(item_totp(bank), 59, code, sizeof code, &left, NULL) && strlen(code) == 8, "protected: the imported authenticator key gives codes");
    arena_wipe(&t);
    CHECK(vault_save(&pb, error, sizeof error), "protected: saved: %s", error);
    vault_close(&plain); vault_close(&pb); vault_close(&ar);

    /* the one a Bitwarden client made */
    Vault v;
    ask = false;
    if (BW_OWN[0]) {
        CHECK(!import_into(&v, "own", BW_OWN, strlen(BW_OWN), NULL, &ask, report, sizeof report) && ask && strstr(report, "file password") &&
              json_count(vault_items(&v)) == 0, "protected: without its password: asked for, nothing imported: %s", report);
        CHECK(!import_text_password(&v, BW_OWN, strlen(BW_OWN), "wrong", &ask, report, sizeof report) && ask &&
              strstr(report, "Wrong file password") && json_count(vault_items(&v)) == 0, "protected: a wrong file password: asked again: %s", report);
        CHECK(!import_text(&v, BW_OWN, strlen(BW_OWN), report, sizeof report) && strstr(report, "file password"),
              "protected: import_text (no password) says a file password is needed: %s", report);
        CHECK(import_text_password(&v, BW_OWN, strlen(BW_OWN), "pass", &ask, report, sizeof report) && !ask && strstr(report, "Imported 2 new"),
              "protected: Bitwarden's own export opens with its password: %s", report);
        Json *one = find_item(&v, "69b0dede-a7e2-48ed-be9b-ae28012eb9f0", NULL), *two = find_item(&v, "second cipher", NULL);
        CHECK(one && !strcmp(json_string(one, "name"), "Item name") && !strcmp(item_username(one), "jdoe") &&
              !strcmp(item_password(one), "myp@ssword123") && !strcmp(item_totp(one), "JBSWY3DPEHPK3PXP") &&
              !strcmp(json_string(one, "notes"), "Some notes about this item.") && two && !strcmp(item_username(two), "asdf") &&
              !item_password(two), "protected: Bitwarden's own export: both logins, every field");
        vault_close(&v);   /* only here: skipped, v was never made */
    } else printf("SKIP protected: Bitwarden's own export: test/bitwarden/bitwarden-password-protected.json is not here (GPL-3.0 test data: test/bitwarden/SOURCE.txt)\n");

    /* the password typed composed opens an export keyed with it decomposed (and the bytes as typed come first) */
    CHECK(import_into(&v, "nfd", BW_NFD, strlen(BW_NFD), "caf\xc3\xa9 au lait", &ask, report, sizeof report) && strstr(report, "Imported 8"),
          "protected: a file password typed in another Unicode form opens it: %s", report);
    size_t held = json_count(vault_items(&v));

    /* refusals: nothing changes, and each says why */
    char *bad = with_changed(BW_NFD, "data", 2, 5);
    CHECK(bad && !import_text_password(&v, bad, strlen(bad), "cafe\xcc\x81 au lait", &ask, report, sizeof report) && !ask &&
          strstr(report, "do not match their check") && json_count(vault_items(&v)) == held, "protected: a changed MAC is refused: %s", report);
    free(bad);
    bad = with_changed(BW_NFD, "data", 1, 40);
    CHECK(bad && !import_text_password(&v, bad, strlen(bad), "cafe\xcc\x81 au lait", &ask, report, sizeof report) && !ask &&
          strstr(report, "do not match their check"), "protected: a changed byte of the contents is refused: %s", report);
    free(bad);
    bad = with_changed(BW_NFD, "encKeyValidation_DO_NOT_EDIT", 2, 3);
    CHECK(bad && !import_text_password(&v, bad, strlen(bad), "cafe\xcc\x81 au lait", &ask, report, sizeof report) && ask &&
          strstr(report, "Wrong file password"), "protected: a changed password check reads as a wrong password: %s", report);
    free(bad);
    CHECK(!import_text_password(&v, BW_NFD, strlen(BW_NFD) / 2, "cafe\xcc\x81 au lait", &ask, report, sizeof report) && !ask &&
          strstr(report, "Not JSON"), "protected: a file cut short is refused: %s", report);
    bad = strdup(BW_NFD);
    char *cut = bad ? strstr(bad, "\"data\": \"2.") : NULL;
    if (cut) memmove(cut + 40, cut + 45, strlen(cut + 45) + 1);   /* five base64 characters out of the IV and data */
    CHECK(cut && !import_text_password(&v, bad, strlen(bad), "cafe\xcc\x81 au lait", &ask, report, sizeof report) && !ask &&
          strstr(report, "do not read"), "protected: a sealed part cut short is refused before any key is made: %s", report);
    free(bad);
    CHECK(!import_text_password(&v, BW_ACCOUNT, strlen(BW_ACCOUNT), "anything", &ask, report, sizeof report) && !ask &&
          strstr(report, "Account restricted") && strstr(report, "Password protected"),
          "protected: an account-restricted export is refused with how to export again: %s", report);
    static const struct { const char *name, *value; bool asks; } bounds[] = {
        {"kdfIterations", "4999", false}, {"kdfIterations", "5000", true}, {"kdfIterations", "2000000", true},
        {"kdfIterations", "2000001", false}, {"kdfIterations", "999999999999999999999", false}, {"kdfIterations", "6e5", true},
        {"kdfIterations", "600000.5", false}, {"kdfIterations", "\"600000\"", false}, {"kdfIterations", "null", false},
        {"kdfType", "2", false}, {"kdfType", "\"0\"", false}, {"kdfType", "-1", false}, {"salt", "\"\"", false}};
    for (size_t i = 0; i < sizeof bounds / sizeof *bounds; i++) {
        char *doc = with_setting(BW_NFD, bounds[i].name, bounds[i].value);
        const int64_t started = now_ms();
        bool ok = doc && !import_text_password(&v, doc, strlen(doc), NULL, &ask, report, sizeof report) && ask == bounds[i].asks;
        CHECK(ok && now_ms() - started < 500, "protected: %s %s: %s (%s)", bounds[i].name, bounds[i].value,
              bounds[i].asks ? "taken" : "refused before any key is made", report);
        free(doc);
    }
    static const char *const argon[][3] = {{"3", "64", "4"}, {"2", "16", "1"}, {"10", "1024", "16"}, {"1", "64", "4"}, {"11", "64", "4"},
                                           {"3", "15", "4"}, {"3", "1025", "4"}, {"3", "999999", "4"}, {"3", "64", "0"}, {"3", "64", "17"},
                                           {"3", "null", "4"}};
    for (size_t i = 0; i < sizeof argon / sizeof *argon; i++) {
        char *x = with_setting(BW_ARGON2, "kdfIterations", argon[i][0]), *y = x ? with_setting(x, "kdfMemory", argon[i][1]) : NULL;
        char *doc = y ? with_setting(y, "kdfParallelism", argon[i][2]) : NULL;
        const bool takes = i < 3;
        const int64_t started = now_ms();
        CHECK(doc && !import_text_password(&v, doc, strlen(doc), NULL, &ask, report, sizeof report) && ask == takes && now_ms() - started < 500,
              "protected: Argon2id %s passes, %s MiB, %s lanes: %s (%s)", argon[i][0], argon[i][1], argon[i][2],
              takes ? "taken" : "refused before any key is made", report);
        free(x); free(y); free(doc);
    }
    CHECK(json_count(vault_items(&v)) == held, "protected: the refusals changed nothing");
    vault_close(&v);

    /* the apps' and the extension's way in: session_import asks, then takes the password */
    snprintf(path, sizeof path, "%s/session.vault", dir);
    if (!make_vault(&v)) return;
    vault_close(&v);
    Arena s = {0};
    session_start(path, "test");
    char request[300];
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&s, request, true);
    CHECK(r && json_bool(r, "ok"), "protected: session unlocked");
    if (BW_OWN[0]) {
        CHECK(!session_import(BW_OWN, strlen(BW_OWN), NULL, &ask, report, sizeof report) && ask, "protected: session_import asks: %s", report);
        CHECK(!session_import(BW_OWN, strlen(BW_OWN), "nope", &ask, report, sizeof report) && ask && strstr(report, "Wrong file password"),
              "protected: session_import asks again after a wrong one: %s", report);
        CHECK(session_import(BW_OWN, strlen(BW_OWN), "pass", &ask, report, sizeof report) && !ask && strstr(report, "Imported 2"),
              "protected: session_import takes it and saves: %s", report);
    } else printf("SKIP protected: session_import of Bitwarden's own export: test/bitwarden/bitwarden-password-protected.json is not here (GPL-3.0 test data: test/bitwarden/SOURCE.txt)\n");
    session_lock();
    arena_wipe(&s);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && json_count(vault_items(&v)) == (BW_OWN[0] ? 2u : 0u), "protected: saved by the session: %s", error);
    vault_close(&v);
}

/* Growing waits after wrong secrets, on a clock this test moves. After 5 wrong in a row each try waits
   30 s, doubling, at most 1 hour; the count lives in PATH.wait (a restart keeps it, a deleted or damaged one starts
   again); a right secret ends it; a kept key (fingerprint, Face ID) is not held back. */
static int64_t fake_wall, fake_boot;
static int64_t test_wall(void) { return fake_wall; }
static int64_t test_boot(void) { return fake_boot; }
static void pass_time(int64_t s) { fake_wall += s; fake_boot += s; }

static bool wrong_try(const char *secret, bool code, char *error, size_t size)   /* a wrong one, tried (not held back) */
{
    Vault v;
    bool opened = session_open(&v, path, code ? NULL : secret, strlen(secret), code ? secret : NULL, error, size);
    if (opened) vault_close(&v);
    return !opened && !strncmp(error, code ? "Wrong recovery code" : "Wrong master password", code ? 19 : 21);
}

static bool held(char *error, size_t size)   /* the right password, refused without a try */
{
    Vault v;
    bool opened = session_open(&v, path, PW, strlen(PW), NULL, error, size);
    if (opened) vault_close(&v);
    return !opened && !strncmp(error, "Wrong ", 6) && strstr(error, "Next try at ") && !strstr(error, "password");
}

/* The least a new master password must be, counted in characters of its NFC; an old vault with a
   shorter one still opens, and the unlock says once that a longer one is due (the old vault: old/short8.h). */
#include "old/short8.h"

static bool file_holds(const char *file, const char *text)
{
    FILE *f = fopen(file, "rb");
    if (!f) return false;
    static char data[1 << 20];
    size_t n = fread(data, 1, sizeof data, f), k = strlen(text);
    fclose(f);
    for (size_t i = 0; i + k <= n; i++) if (!memcmp(data + i, text, k)) return true;
    return false;
}

/* Any file under folder holding text (the folder's own files and those of its subfolders one level down). */
static bool folder_holds(const char *folder, const char *text)
{
    DIR *d = opendir(folder);
    if (!d) return false;
    bool found = false;
    for (struct dirent *e; !found && (e = readdir(d));) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
        char p[1200];
        snprintf(p, sizeof p, "%s/%s", folder, e->d_name);
        struct stat st;
        if (stat(p, &st)) continue;
        found = S_ISDIR(st.st_mode) ? folder_holds(p, text) : file_holds(p, text);
    }
    closedir(d);
    return found;
}

static void minimum_cases(void)
{
    char said[400] = "", error[600] = "";
    /* counted in characters of the NFC, not bytes */
    CHECK(!vault_password_ok("Tr9-mk4!qZp", 11, false, said, sizeof said) && strstr(said, "at least 12 characters (this one has 11)") &&
          strstr(said, "4 random words or 12 random characters"), "minimum: 11 characters refused: %s", said);
    CHECK(vault_password_ok("Tr9-mk4!qZpx", 12, false, said, sizeof said) && !said[0], "minimum: 12 characters taken: %s", said);
    const char *nfd10 = "cafe\xcc\x81 cre\xcc\x80me", *nfc10 = "caf\xc3\xa9 cr\xc3\xa8me", *nfd12 = "cafe\xcc\x81 cre\xcc\x80me x";
    CHECK(!vault_password_ok(nfd10, strlen(nfd10), false, said, sizeof said) && strstr(said, "has 10"),
          "minimum: 14 bytes decomposed are 10 characters, refused: %s", said);
    CHECK(!vault_password_ok(nfc10, strlen(nfc10), false, said, sizeof said) && strstr(said, "has 10"),
          "minimum: 12 bytes composed are 10 characters, refused: %s", said);
    CHECK(vault_password_ok(nfd12, strlen(nfd12), false, said, sizeof said), "minimum: 12 characters with accents taken: %s", said);
    CHECK(vault_password_ok("\xff\xfe not text at", 15, false, said, sizeof said) && !vault_password_ok("\xff\xfe not tex", 11, false, said, sizeof said),
          "minimum: not UTF-8, a byte is a character: %s", said);
    static const char *const patterned[] = {"aaaaaaaaaaaa", "zzzzzzzzzzzzzzz1", "abcdefghijkl", "123456789012", "qwertyuiopas",
                                            "lkjhgfdsa123", "ZYXWVUTSRQPO", "aaaabbbbcccc", "abcdef123456", "11111111passw"};
    for (size_t i = 0; i < sizeof patterned / sizeof *patterned; i++)
        CHECK(!vault_password_ok(patterned[i], strlen(patterned[i]), false, said, sizeof said) && strstr(said, "straight run"),
              "minimum: %s refused: %s", patterned[i], said);
    static const char *const common[] = {"password1234", "Password2026!", "iloveyou2026", "sunshine2026",
                                         "football9999", "dragon2025!!", "letmein12345", "1234password"};
    for (size_t i = 0; i < sizeof common / sizeof *common; i++)
        CHECK(!vault_password_ok(common[i], strlen(common[i]), false, said, sizeof said) && strstr(said, "common leaked password"),
              "minimum: common leaked password %s refused: %s", common[i], said);
    static const char *const fine[] = {"correct horse battery staple", "Kabot-Lemuz7-Rifap", "1qaz2wsx3edc4rfv",
                                       "abc-xq7z-k9pt-mmr", "Tr9-mk4!qZpx", "my-unique-phrase-2026"};
    for (size_t i = 0; i < sizeof fine / sizeof *fine; i++)
        CHECK(vault_password_ok(fine[i], strlen(fine[i]), false, said, sizeof said), "minimum: %s taken: %s", fine[i], said);

    /* made and changed through the core: refused with nothing made or changed; 12 taken */
    fresh_folder("minimum");
    Vault v;
    CHECK(!vault_create_with(&v, path, "Tr9-mk4!qZp", 11, TEST_KIB, error, sizeof error) && strstr(error, "at least 12") && !vault_present(path),
          "minimum: create refuses 11, nothing made: %s", error);
    CHECK(!vault_create_with(&v, path, nfd10, strlen(nfd10), TEST_KIB, error, sizeof error) && strstr(error, "has 10"),
          "minimum: create counts characters: %s", error);
    CHECK(vault_create_with(&v, path, "Tr9-mk4!qZpx", 12, TEST_KIB, error, sizeof error), "minimum: create takes 12: %s", error);
    if (v.doc) {
        CHECK(!vault_change_password(&v, "Tr9-mk4!qZp", 11, TEST_KIB, error, sizeof error) && strstr(error, "at least 12"),
              "minimum: a change to 11 refused: %s", error);
        CHECK(!vault_change_password(&v, "abcdefghijklmn", 14, TEST_KIB, error, sizeof error) && strstr(error, "straight run"),
              "minimum: a change to a run refused: %s", error);
        vault_close(&v);
        CHECK(vault_open(&v, path, "Tr9-mk4!qZpx", 12, error, sizeof error), "minimum: the refused changes left the password: %s", error);
        if (v.doc) vault_close(&v);
    }

    /* every front end's way through the session: create and passwd (Android, iPhone, the extension) */
    Arena a = {0};
    snprintf(path, sizeof path, "%s/session.vault", dir);
    session_start(path, "test");
    Json *r = ask_session(&a, "{\"cmd\":\"create\",\"password\":\"Tr9-mk4!qZp\"}", SESSION_OWN);
    CHECK(r && !json_bool(r, "ok") && json_string(r, "error") && strstr(json_string(r, "error"), "at least 12") && !vault_present(path),
          "minimum: session create refuses 11");
    r = ask_session(&a, "{\"cmd\":\"create\",\"password\":\"Tr9-mk4!qZpx\"}", SESSION_OWN);
    CHECK(r && json_bool(r, "ok"), "minimum: session create takes 12");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"master\":\"Tr9-mk4!qZpx\",\"password\":\"qwertyuiopasdf\"}", SESSION_FULL);
    CHECK(r && !json_bool(r, "ok") && json_string(r, "error") && strstr(json_string(r, "error"), "straight run"), "minimum: session passwd refuses a run");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"master\":\"Tr9-mk4!qZpx\",\"password\":\"short one\"}", SESSION_OWN);
    CHECK(r && !json_bool(r, "ok") && json_string(r, "error") && strstr(json_string(r, "error"), "has 9"), "minimum: session passwd refuses 9");
    session_lock();

    /* an old vault with 8 characters: opens, and the unlock suggests a longer one; the suggestion is not an error */
    snprintf(path, sizeof path, "%s/old.vault", dir);
    FILE *f = fopen(path, "wb");
    bool wrote = f && fwrite(OLD_SHORT8, 1, sizeof OLD_SHORT8, f) == sizeof OLD_SHORT8;
    if (f) fclose(f);
    CHECK(wrote, "minimum: the old vault written");
    CHECK(vault_open(&v, path, "eight ch", 8, error, sizeof error), "minimum: an old 8-character vault opens: %s", error);
    if (v.doc) vault_close(&v);
    session_start(path, "test");
    r = ask_session(&a, "{\"cmd\":\"unlock\",\"password\":\"eight ch\"}", SESSION_FULL);
    CHECK(r && json_bool(r, "ok") && json_string(r, "note") && strstr(json_string(r, "note"), "has 8 characters, fewer than the 12"),
          "minimum: its unlock says a longer one is due: %s", r && json_string(r, "note") ? json_string(r, "note") : "(no note)");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"master\":\"eight ch\",\"password\":\"eight ch\"}", SESSION_FULL);
    CHECK(r && !json_bool(r, "ok"), "minimum: the old one is not set again");
    r = ask_session(&a, "{\"cmd\":\"passwd\",\"master\":\"eight ch\",\"password\":\"eight ch no more\"}", SESSION_FULL);
    CHECK(r && json_bool(r, "ok"), "minimum: a longer one is set");
    session_lock();
    r = ask_session(&a, "{\"cmd\":\"unlock\",\"password\":\"eight ch no more\"}", SESSION_FULL);
    CHECK(r && json_bool(r, "ok") && !json_string(r, "note"), "minimum: then no suggestion");
    session_lock();
    arena_wipe(&a);
}

/* "Make one for me" at the first setup, one generator in the core for every front end */
static void suggest_cases(void)
{
    enum { DRAWS = 1000 };
    static char seen[2][DRAWS][200];
    char said[400], made[200];
    int weak = 0, same = 0, short_bits = 0, bad_length = 0;
    double bits = 0, least_bits[2] = {1e9, 1e9};
    for (int kind = 0; kind < 2; kind++)
        for (int i = 0; i < DRAWS; i++) {
            if (!master_generate(kind, made, sizeof made, &bits, said, sizeof said)) { weak++; continue; }
            weak += !vault_password_ok(made, strlen(made), false, said, sizeof said);
            if (bits < least_bits[kind]) least_bits[kind] = bits;
            short_bits += bits < (kind ? 120 : 109);
            if (kind) bad_length += strlen(made) != 20u;
            else {
                int dashes = 0;
                for (const char *p = made; *p; p++) dashes += *p == '-';
                bad_length += dashes < 7 || strlen(made) < 24u;
            }
            for (int j = 0; j < i; j++) same += !strcmp(seen[kind][j], made);
            snprintf(seen[kind][i], sizeof seen[kind][i], "%s", made);
        }
    CHECK(!weak, "suggest: %d of %d generated (8 EFF words; 20 characters) fail the minimum", weak, 2 * DRAWS);
    CHECK(!short_bits && !bad_length, "suggest: %d below their bits (least %.1f words, %.1f characters), %d of the wrong shape", short_bits,
          least_bits[0], least_bits[1], bad_length);
    CHECK(!same, "suggest: %d repeats in %d draws", same, 2 * DRAWS);
    CHECK(master_generate(false, made, sizeof made, &bits, said, sizeof said) && strstr(said, "about 109 bits") &&
          strstr(said, "years on average") && !strpbrk(said, "^") && !strstr(said, "e+"), "suggest: said in words: %s", said);
    /* through the session, before any vault: shown, never written; a vault made with it holds no copy of it */
    fresh_folder("suggest");
    Arena a = {0};
    session_start(path, "test");
    Json *r = ask_session(&a, "{\"cmd\":\"suggest\"}", SESSION_OWN);
    const char *pw = r ? json_string(r, "password") : NULL;
    CHECK(pw && strlen(pw) >= 24 && json_int(r, "bits", 0) == 109 && strstr(json_string(r, "said"), "4070-class"), "suggest: 8 EFF words by the session");
    char kept[200] = "";
    if (pw) snprintf(kept, sizeof kept, "%s", pw);
    r = ask_session(&a, "{\"cmd\":\"suggest\",\"characters\":true}", SESSION_OWN);
    CHECK(r && json_string(r, "password") && strlen(json_string(r, "password")) == 20 && json_int(r, "bits", 0) >= 120,
          "suggest: 20 characters by the session");
    char request[400];
    snprintf(request, sizeof request, "{\"cmd\":\"create\",\"password\":\"%s\"}", kept);
    r = ask_session(&a, request, SESSION_OWN);
    CHECK(kept[0] && r && json_bool(r, "ok"), "suggest: a vault made with it");
    session_lock();
    CHECK(kept[0] && !folder_holds(dir, kept), "suggest: no file in the vault's folder holds it");
    arena_wipe(&a);
}

static void wait_cases(void)
{
    fresh_folder("wait");
    Vault v;
    char error[600], file[600], want[700], request[400], code[VAULT_CODE_TEXT];
    if (!make_vault(&v)) return;
    bool coded = make_code(&v, NULL, TEST_KIB, code, error, sizeof error);
    CHECK(coded, "wait: a recovery code: %s", error);
    vault_close(&v);
    snprintf(file, sizeof file, "%s.wait", path);
    const char *tz = getenv("TZ");
    char tz_was[64];
    snprintf(tz_was, sizeof tz_was, "%s", tz ? tz : "");
    setenv("TZ", "UTC0", 1);
#ifndef __wasi__   /* WebAssembly's C library: UTC only, no tzset */
    tzset();
#endif
    fake_wall = 1764000000;   /* 2025-11-24 16:00:00 UTC */
    fake_boot = 5000;
    session_clocks(test_wall, test_boot);

    bool free_tries = true;
    for (int i = 1; i <= 4; i++) free_tries = free_tries && wrong_try("not it", false, error, sizeof error) && !strstr(error, "Next try");
    CHECK(free_tries, "wait: 4 wrong master passwords, no wait: %s", error);
    CHECK(wrong_try("0410-6105-0R3G-G28A-1C60-T3GF-208H-4VM8", true, error, sizeof error) &&
          strstr(error, ". Wrong 5 times. Next try at 16:00:30"), "wait: the 5th wrong (a recovery code) starts 30 s, its end shown: %s", error);
    pass_time(29);
    CHECK(held(error, sizeof error) && !strcmp(error, "Wrong 5 times. Next try at 16:00:30"), "wait: 29 s on, even the right password waits: %s", error);
    /* a restart: nothing kept in memory, the file says it */
    session_lock();
    session_start(path, "test");
    CHECK(held(error, sizeof error), "wait: kept across a restart: %s", error);
    pass_time(1);
    /* each further wrong one doubles it, to 1 hour */
    static const int64_t waits[] = {60, 120, 240, 480, 960, 1920, 3600, 3600};
    int doubled = 0;
    for (size_t i = 0; i < sizeof waits / sizeof *waits; i++) {
        bool tried = wrong_try("not it", false, error, sizeof error);
        int64_t end = fake_wall + waits[i];
        snprintf(want, sizeof want, "Wrong %zu times. Next try at %02d:%02d:%02d", i + 6, (int)(end / 3600 % 24), (int)(end / 60 % 60), (int)(end % 60));
        bool said = tried && strstr(error, want);
        pass_time(waits[i] - 1);
        bool waits_whole = held(error, sizeof error) && !strcmp(error, want);
        pass_time(1);
        doubled += said && waits_whole;
        if (!(said && waits_whole)) printf("wait: after %zu wrong, wanted %s for %lld s: %s\n", i + 6, want, (long long)waits[i], error);
    }
    CHECK(doubled == (int)(sizeof waits / sizeof *waits), "wait: 60 s to 1920 s doubling, then 1 hour, twice (%d of %zu)", doubled, sizeof waits / sizeof *waits);
    /* the clocks: the date set forward does not end it (the boot clock still counts); a restarted device (its boot
       clock gone back) counts by the date; the date set back waits no more than one whole wait */
    CHECK(wrong_try("not it", false, error, sizeof error) && strstr(error, "Wrong 14 times"), "wait: a 14th wrong: %s", error);
    fake_wall += 7200;
    CHECK(held(error, sizeof error), "wait: the date set 2 hours forward: still waits (boot clock): %s", error);
    fake_boot = 10;
    Vault w;
    CHECK(session_open(&w, path, PW, strlen(PW), NULL, error, sizeof error), "wait: restarted, the date past the end: the right password opens: %s", error);
    vault_close(&w);
    struct stat st;
    CHECK(stat(file, &st) && errno == ENOENT, "wait: a right password ends the count (no %s)", file);
    CHECK(wrong_try("not it", false, error, sizeof error) && !strcmp(error, "Wrong master password"), "wait: counted from 0 again: %s", error);
    for (int i = 0; i < 4; i++) wrong_try("not it", false, error, sizeof error);
    int64_t end = fake_wall + 30;
    snprintf(want, sizeof want, "Wrong 5 times. Next try at %02d:%02d:%02d", (int)(end / 3600 % 24), (int)(end / 60 % 60), (int)(end % 60));
    fake_wall -= 86400;
    CHECK(held(error, sizeof error) && !strcmp(error, want), "wait: the date set back a day: one whole wait, no more (%s): %s", want, error);
    fake_wall += 86400;
    /* the file: damaged or deleted is a fresh start (no worse than deleting it); one raised waits longer */
    FILE *f = fopen(file, "w");
    if (f) { fputs("vault wait 1 wrong 5 wall x boot 0\n", f); fclose(f); }
    CHECK(wrong_try("not it", false, error, sizeof error) && !strcmp(error, "Wrong master password"), "wait: a damaged counter file counts from 0: %s", error);
    CHECK(!stat(file, &st) && st.st_size > 0, "wait: and is written again");
    unlink(file);
    CHECK(wrong_try("not it", false, error, sizeof error) && !strcmp(error, "Wrong master password"), "wait: a missing counter file counts from 0: %s", error);
    f = fopen(file, "w");
    if (f) { fprintf(f, "vault wait 1 wrong 999999 wall %lld boot %lld\n", (long long)fake_wall, (long long)fake_boot); fclose(f); }
    pass_time(3599);
    CHECK(held(error, sizeof error) && strstr(error, "Wrong 999999 times"), "wait: a raised count waits, 1 hour at most: %s", error);
    pass_time(1);
    /* not counted: no vault there, another vault's failure */
    char gone[600];
    snprintf(gone, sizeof gone, "%s/none.vault", dir);
    snprintf(want, sizeof want, "%s.wait", gone);
    CHECK(!session_open(&w, gone, "x", 1, NULL, error, sizeof error) && !strncmp(error, "There is no vault", 17) && stat(want, &st),
          "wait: no vault at the path: not a wrong secret: %s", error);
    /* the apps and the extension, through a session: the same rule, the end in the zone they send; a kept key is not
       held back and ends the count */
    session_start(path, "test");
    Arena a = {0};
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&a, request, SESSION_FULL);
    r = ask_session(&a, "{\"cmd\":\"key\"}", SESSION_FULL);
    char kept[2 * VAULT_KEY_BYTES + 1] = "";
    if (r && json_string(r, "key")) snprintf(kept, sizeof kept, "%s", json_string(r, "key"));
    session_lock();
    for (int i = 0; i < 5; i++) r = ask_session(&a, "{\"cmd\":\"unlock\",\"password\":\"not it\",\"zone\":-18000}", SESSION_OWN);
    const char *said = r ? json_string(r, "error") : NULL;
    snprintf(want, sizeof want, "Wrong master password. Wrong 5 times. Next try at %02d:%02d:%02d",
             (int)((fake_wall + 30 - 18000) / 3600 % 24), (int)((fake_wall + 30) / 60 % 60), (int)((fake_wall + 30) % 60));
    CHECK(r && !json_bool(r, "ok") && said && !strcmp(said, want), "wait: the session says it in the zone sent (%s): %s", want, said ? said : "no reply");
    r = ask_session(&a, request, SESSION_OWN);
    said = r ? json_string(r, "error") : NULL;
    CHECK(r && !json_bool(r, "ok") && said && strstr(said, "Next try at") && !session_unlocked(), "wait: the session holds back the right password: %s", said ? said : "");
    snprintf(request, sizeof request, "{\"cmd\":\"unlock\",\"key\":\"%s\"}", kept);
    r = ask_session(&a, request, SESSION_FULL);
    CHECK(r && json_bool(r, "ok") && session_unlocked() && stat(file, &st), "wait: a kept key (fingerprint, Face ID) opens during a wait and ends the count");
    session_lock();
    wipe(kept, sizeof kept);
    arena_wipe(&a);
    session_clocks(NULL, NULL);
    if (tz_was[0]) setenv("TZ", tz_was, 1); else unsetenv("TZ");
#ifndef __wasi__   /* WebAssembly's C library: UTC only, no tzset */
    tzset();
#endif
    wipe(code, sizeof code);
}

static bool in_eff_wordlist(const char *w)
{
    uint32_t lo = 0, hi = EFF_WORD_COUNT;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(w, eff_word_at(mid));
        if (cmp == 0) return true;
        if (cmp < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}

static void fork_improvements_cases(void)
{
    char error[600];
    Vault v;

    /* 1. Format 4 & 16 KiB plaintext padding */
    fresh_folder("pad16k");
    if (!make_vault(&v)) return;
    vault_close(&v);
    uint8_t *raw = NULL;
    size_t sz = 0;
    CHECK(slurp(path, &raw, &sz) && sz > 64 && !memcmp(raw, "vaultv4\n", 8), "pad16k: new vault is format 4");
    uint64_t n1 = raw && sz >= 56 ? ((uint64_t)get32le(raw + 48) | ((uint64_t)get32le(raw + 52) << 32)) : 0;
    CHECK(n1 >= 16 && (n1 - 16) == VAULT_PAD_STEP, "pad16k: empty vault padded to 16 KiB (%llu)", (unsigned long long)(n1 - 16));
    const size_t sz1 = sz;
    free(raw);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "pad16k: open: %s", error);
    add_login(&v, "Hidden edit", "alice", "secret-pw-1", "https://example.test");
    CHECK(vault_save(&v, error, sizeof error), "pad16k: save login: %s", error);
    const size_t sz2 = file_size(path);
    CHECK(sz2 == sz1, "pad16k: adding a login does not change file size (%zu vs %zu)", sz2, sz1);
    /* grow beyond 16 KiB: jumps cleanly to 32 KiB bucket */
    char big_note[17000];
    memset(big_note, 'x', sizeof big_note - 1);
    big_note[sizeof big_note - 1] = 0;
    Json *nitem = vault_new_item(&v, ITEM_NOTE, "Big note");
    json_set_string(&v.arena, nitem, "notes", big_note);
    CHECK(vault_save(&v, error, sizeof error), "pad16k: save >16 KiB: %s", error);
    vault_close(&v);
    raw = NULL;
    CHECK(slurp(path, &raw, &sz) && sz >= 56, "pad16k: read big");
    uint64_t n2 = raw ? ((uint64_t)get32le(raw + 48) | ((uint64_t)get32le(raw + 52) << 32)) : 0;
    CHECK(n2 >= 16 && (n2 - 16) == 2 * VAULT_PAD_STEP, "pad16k: >16 KiB vault padded to 32 KiB (%llu)", (unsigned long long)(n2 - 16));
    free(raw);

    /* 2. Format 4 PQ ML-KEM-1024 recovery survival + fresh encapsulation + ct/ek tamper checks */
    fresh_folder("pq-survive");
    char code[VAULT_CODE_TEXT], code2[VAULT_CODE_TEXT];
    if (!make_vault(&v)) return;
    add_login(&v, "Before change", "u1", "p1", NULL);
    CHECK(make_code(&v, NULL, TEST_KIB, code, error, sizeof error), "pq: make 256-bit code: %s", error);
    uint8_t dk_before[32], ct_before[MLKEM1024_CT];
    memcpy(dk_before, v.keys->data, 32);
    vault_close(&v);
    raw = NULL;
    CHECK(slurp(path, &raw, &sz) && sz > 60 + 124 + 8 + 28 + MLKEM1024_EK + MLKEM1024_CT, "pq: read before passwd");
    if (raw) memcpy(ct_before, raw + 60 + 124 + 8 + 28 + MLKEM1024_EK, MLKEM1024_CT);
    char backup_copy[600];
    snprintf(backup_copy, sizeof backup_copy, "%s/old.vault", dir);
    if (raw) spill(backup_copy, raw, sz);
    free(raw);
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error), "pq: open for passwd: %s", error);
    add_login(&v, "After change", "u2", "p2", NULL);
    CHECK(vault_change_password(&v, "fresh master password 99", 24, TEST_KIB, error, sizeof error) && !error[0] && vault_has_code(&v),
          "pq: passwd keeps PQ code without error: %s", error);
    CHECK(memcmp(dk_before, v.keys->data, 32) != 0, "pq: passwd rotated data key");
    vault_close(&v);
    raw = NULL;
    CHECK(slurp(path, &raw, &sz) && sz > 60 + 124 + 8 + 28 + MLKEM1024_EK + MLKEM1024_CT, "pq: read after passwd");
    CHECK(raw && memcmp(ct_before, raw + 60 + 124 + 8 + 28 + MLKEM1024_EK, MLKEM1024_CT) != 0,
          "pq: passwd produced fresh ML-KEM-1024 ciphertext");
    free(raw);
    CHECK(vault_open_code(&v, path, code, error, sizeof error) && find_item(&v, "After change", NULL),
          "pq: printed PQ recovery code survives passwd and sees new items: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(vault_open(&v, backup_copy, PW, strlen(PW), error, sizeof error) && !find_item(&v, "After change", NULL),
          "pq: old backup opens with old password only");
    if (v.doc) vault_close(&v);
    CHECK(!vault_open(&v, path, PW, strlen(PW), error, sizeof error), "pq: old password fails on new vault");
    /* replacing PQ recovery code invalidates old code */
    CHECK(vault_open(&v, path, "fresh master password 99", 24, error, sizeof error) &&
          make_code(&v, NULL, TEST_KIB, code2, error, sizeof error) && strcmp(code, code2), "pq: replace code: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(!opens_code(code, error, sizeof error) && opens_code(code2, error, sizeof error), "pq: replaced code stops old, opens new");
    /* tampering with ML-KEM ek (invalid coefficient 4095) with refit checksum is refused as out of range */
    uint8_t bad_ek[3] = {0xff, 0xff, 0xff};
    rewrite_at(path, 60 + 124 + 8 + 28, bad_ek, 3, true);
    CHECK(!vault_open_code(&v, path, code2, error, sizeof error) && strstr(error, "out of range"),
          "pq: tampered ek modulus refused as out of range: %s", error);

    /* 3. Legacy Format 2 password-change drops legacy code cleanly and upgrades to Format 4 */
    fresh_folder("legacy-v2-drop");
    uint8_t lr18[18];
    random_bytes(lr18, 18);
    char ltext[VAULT_CODE_TEXT], lcanon[33];
    code_from(lr18, ltext, lcanon);
    const char ldoc[] = "{\"items\": [{\"id\": \"l2\", \"type\": 2, \"name\": \"Legacy2\", \"revisionDate\": \"2026-11-28T10:00:00.000Z\"}]}";
    CHECK(spec_file2(path, PW, lcanon, 2, 3, ldoc, strlen(ldoc)), "legacy v2: written");
    CHECK(vault_open(&v, path, PW, strlen(PW), error, sizeof error) && v.format == 2 && vault_has_code(&v), "legacy v2: open: %s", error);
    CHECK(vault_change_password(&v, "upgraded master pass", 20, TEST_KIB, error, sizeof error) &&
          strstr(error, "no longer opens") && !vault_has_code(&v) && v.format == 4,
          "legacy v2: passwd drops legacy code and upgrades to format 4: %s", error);
    vault_close(&v);
    CHECK(!opens_code(ltext, error, sizeof error) && opens_password("upgraded master pass", error, sizeof error),
          "legacy v2: old legacy code stops, new password opens");

    /* 4. Optional 256-bit keyfile end-to-end */
    fresh_folder("keyfile");
    char kf1[600], kf2[600];
    snprintf(kf1, sizeof kf1, "%s/vault1.key", dir);
    snprintf(kf2, sizeof kf2, "%s/vault2.key", dir);
    CHECK(vault_keyfile_make(kf1, error, sizeof error), "keyfile: make kf1: %s", error);
    CHECK(!vault_keyfile_make(kf1, error, sizeof error) && strstr(error, "exists"), "keyfile: refuses overwrite: %s", error);
    CHECK(vault_keyfile_make(kf2, error, sizeof error), "keyfile: make kf2: %s", error);
    struct stat kst;
#ifdef __wasi__
    CHECK(!stat(kf1, &kst) && kst.st_size == 32, "keyfile: 32 bytes");
#else
    CHECK(!stat(kf1, &kst) && kst.st_size == 32 && (kst.st_mode & 0777) == 0600, "keyfile: 32 bytes mode 0600");
#endif
    CHECK(vault_create_kf(&v, path, PW, strlen(PW), kf1, TEST_KIB, error, sizeof error) && vault_has_keyfile(&v),
          "keyfile: create bound vault: %s", error);
    add_login(&v, "Keyfile item", "ku", "kp", NULL);
    CHECK(make_code(&v, NULL, TEST_KIB, code, error, sizeof error), "keyfile: add PQ recovery code: %s", error);
    CHECK(vault_verify(&v, PW, strlen(PW)) && !vault_verify(&v, "wrong", 5), "keyfile: vault_verify uses bound keyfile");
    vault_close(&v);
    Buf rep = {0};
    CHECK(vault_check(path, &rep) && rep.data && strstr(rep.data, "keyfile  required"), "keyfile: vault_check reports keyfile required");
    buf_free(&rep);
    /* opening without keyfile refuses cleanly and does NOT increment wrong-password lockout */
    CHECK(!session_open_kf(&v, path, PW, strlen(PW), NULL, NULL, error, sizeof error) && strstr(error, "requires its keyfile"),
          "keyfile: missing keyfile refused clearly: %s", error);
    char waitf[620];
    snprintf(waitf, sizeof waitf, "%s.wait", path);
    CHECK(stat(waitf, &kst) != 0, "keyfile: missing keyfile does not increment lockout counter");
    /* wrong keyfile fails as wrong secret */
    CHECK(!session_open_kf(&v, path, PW, strlen(PW), kf2, NULL, error, sizeof error) && strstr(error, "Wrong master password"),
          "keyfile: wrong keyfile refused: %s", error);
    CHECK(stat(waitf, &kst) == 0, "keyfile: wrong keyfile counts toward lockout");
    /* right keyfile opens and clears lockout */
    CHECK(session_open_kf(&v, path, PW, strlen(PW), kf1, NULL, error, sizeof error) && find_item(&v, "Keyfile item", NULL),
          "keyfile: right keyfile opens: %s", error);
    if (v.doc) vault_close(&v);
    /* PQ recovery code still opens without needing the keyfile (emergency recovery!) */
    CHECK(vault_open_code(&v, path, code, error, sizeof error) && find_item(&v, "Keyfile item", NULL),
          "keyfile: PQ recovery code opens even if keyfile is lost: %s", error);
    if (v.doc) vault_close(&v);
    /* rotate to kf2 while keeping PQ recovery code */
    CHECK(vault_open_kf(&v, path, PW, strlen(PW), kf1, error, sizeof error) &&
          vault_change_password_kf(&v, "new keyfile master pw", 21, kf2, TEST_KIB, error, sizeof error) &&
          vault_has_keyfile(&v) && vault_has_code(&v), "keyfile: rotate to kf2 keeps PQ code: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(!vault_open_kf(&v, path, "new keyfile master pw", 21, kf1, error, sizeof error), "keyfile: old kf1 fails");
    CHECK(vault_open_kf(&v, path, "new keyfile master pw", 21, kf2, error, sizeof error), "keyfile: new kf2 opens: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(vault_open_code(&v, path, code, error, sizeof error), "keyfile: PQ recovery code still opens after keyfile rotation: %s", error);
    if (v.doc) vault_close(&v);
    /* remove keyfile */
    CHECK(vault_open_kf(&v, path, "new keyfile master pw", 21, kf2, error, sizeof error) &&
          vault_change_password_kf(&v, "plain password again", 20, NULL, TEST_KIB, error, sizeof error) && !vault_has_keyfile(&v),
          "keyfile: remove keyfile: %s", error);
    if (v.doc) vault_close(&v);
    CHECK(vault_open(&v, path, "plain password again", 20, error, sizeof error), "keyfile: opens without keyfile after removal: %s", error);
    if (v.doc) vault_close(&v);

    /* 5. EFF Large Wordlist check: generated words are real EFF dictionary words */
    GenOptions eo = GEN_DEFAULT;
    eo.words = 8;
    eo.separator = ' ';
    eo.capitalize = false;
    eo.number = false;
    char phrase[200];
    double ebits = 0;
    CHECK(generate(&eo, phrase, sizeof phrase, &ebits) && ebits > 103.3 && ebits < 103.5, "eff: 8 words entropy %.2f", ebits);
    int wcount = 0, valid = 0;
    char copy_p[200];
    snprintf(copy_p, sizeof copy_p, "%s", phrase);
    for (char *tok = strtok(copy_p, " "); tok; tok = strtok(NULL, " ")) {
        wcount++;
        valid += in_eff_wordlist(tok);
    }
    CHECK(wcount == 8 && valid == 8, "eff: all 8 words in EFF Large Wordlist (%d/%d): %s", valid, wcount, phrase);

#ifdef __linux__
    /* 6. Hardened secret memory: MADV_DONTDUMP (dd) and MADV_WIPEONFORK (wf) verified via /proc/self/smaps + fork */
    uint8_t *sm = secret_alloc(8192);
    CHECK(sm != NULL, "secret_mem: allocated 8 KiB");
    if (sm) {
        memset(sm, 0xA5, 8192);
        uintptr_t addr = (uintptr_t)sm;
        FILE *sf = fopen("/proc/self/smaps", "r");
        bool found_vma = false, has_dd = false, has_wf = false;
        char line[512];
        while (sf && fgets(line, sizeof line, sf)) {
            unsigned long long lo = 0, hi = 0;
            if (sscanf(line, "%llx-%llx ", &lo, &hi) == 2) {
                found_vma = (addr >= lo && addr < hi);
            } else if (found_vma && !strncmp(line, "VmFlags:", 8)) {
                has_dd = strstr(line, " dd") != NULL;
                has_wf = strstr(line, " wf") != NULL;
                break;
            }
        }
        if (sf) fclose(sf);
        CHECK(found_vma && has_dd && has_wf, "secret_mem: kernel /proc/self/smaps confirms MADV_DONTDUMP (dd=%d) and MADV_WIPEONFORK (wf=%d)", has_dd, has_wf);
        /* Buf with secret=true wiped on fork */
        Buf sb = {.secret = true};
        buf_str(&sb, "SUPER_SECRET_BUFFER_CANARY");
        int pfd[2];
        if (!pipe(pfd)) {
            pid_t ch = fork();
            if (ch == 0) {
                close(pfd[0]);
                uint8_t nz = 0;
                for (size_t i = 0; i < 8192; i++) nz |= sm[i];
                for (size_t i = 0; i < sb.size; i++) nz |= (uint8_t)sb.data[i];
                if (write(pfd[1], &nz, 1) != 1) _exit(2);
                _exit(0);
            }
            close(pfd[1]);
            uint8_t nz = 0xff;
            ssize_t r = read(pfd[0], &nz, 1);
            close(pfd[0]);
            waitpid(ch, NULL, 0);
            CHECK(r == 1 && nz == 0, "secret_mem: forked child reads all zeros from secret_alloc and secret Buf (nz=%u)", nz);
        }
        buf_free(&sb);
        secret_free(sm, 8192);
    }
#endif
}

/* Offline Password Health Audit, multi-field search, and session hardening (0.8.1). */
static void audit_and_search_cases(void)
{
    fresh_folder("audit081");
    char error[400] = "";
    /* 1. Direct vault_password_flags checks */
    CHECK(vault_password_flags("Tr0ub4dor&Horse!99", 18) == VAULT_HEALTH_OK, "audit: strong password is OK");
    CHECK((vault_password_flags("short1!", 7) & VAULT_HEALTH_SHORT) != 0, "audit: <12 chars flagged short");
    CHECK((vault_password_flags("abcdefghijklmno", 15) & VAULT_HEALTH_RUN) != 0, "audit: straight run flagged");
    CHECK((vault_password_flags("password1234", 12) & VAULT_HEALTH_LEAKED) != 0, "audit: top-10k leaked password flagged");

    /* 2. Full vault_audit over active logins (leaked, weak, reused, reprompt, trashed exclusion, zero password leak) */
    Vault v;
    if (!make_vault(&v)) return;
    const char *p_strong = "Zx9!qL2#mP8$vR4^";
    const char *p_reuse  = "Shared-Unique-Key-99!";
    const char *p_short  = "tiny8!";
    const char *p_run    = "abcdefghijklmno";
    const char *p_leaked = "password1234";
    add_login(&v, "Strong One", "strong@test", p_strong, "https://strong.test");
    add_login(&v, "Reuse A", "ra@test", p_reuse, "https://ra.test");
    Json *rb = add_login(&v, "Reuse B", "rb@test", p_reuse, "https://rb.test");
    json_set(&v.arena, rb, "reprompt", json_new_string(&v.arena, "1")); /* also verify reprompt flag int */
    Json *rp = json_new(&v.arena, J_NUMBER); rp->text = "1"; rp->length = 1;
    json_set(&v.arena, rb, "reprompt", rp);
    add_login(&v, "Short Login", "short@test", p_short, "https://short.test");
    add_login(&v, "Run Login", "run@test", p_run, "https://run.test");
    add_login(&v, "Leaked Login", "leak@test", p_leaked, "https://leak.test");
    Json *empty_del = add_login(&v, "Empty DeletedDate Leak", "ed@test", "password", "https://ed.test");
    json_set_string(&v.arena, empty_del, "deletedDate", "");
    CHECK(!item_trashed(empty_del), "audit: empty deletedDate is active, not trashed");
    Json *tr = add_login(&v, "Trashed Leak", "trash@test", p_leaked, "https://trash.test");
    CHECK(vault_trash(&v, tr, true), "audit: trashed login");

    /* Multi-field search items: card, identity, custom fields (visible + hidden + reprompt) */
    Json *card = vault_new_item(&v, ITEM_CARD, "Corporate Spend");
    json_set_string(&v.arena, json_get(card, "card"), "brand", "AmexGold");
    json_set_string(&v.arena, json_get(card, "card"), "cardholderName", "Ada Lovelace");
    Json *ident = vault_new_item(&v, ITEM_IDENTITY, "Home Profile");
    json_set_string(&v.arena, json_get(ident, "identity"), "firstName", "Grace");
    json_set_string(&v.arena, json_get(ident, "identity"), "lastName", "Hopper");
    json_set_string(&v.arena, json_get(ident, "identity"), "email", "grace@example.com");
    json_set_string(&v.arena, json_get(ident, "identity"), "company", "CompilerLab");
    Json *note = vault_new_item(&v, ITEM_NOTE, "API Metadata");
    Json *flds = json_new(&v.arena, J_ARRAY);
    Json *f1 = json_new(&v.arena, J_OBJECT);
    Json *t0 = json_new(&v.arena, J_NUMBER); t0->text = "0"; t0->length = 1;
    json_add(f1, "name", json_new_string(&v.arena, "region"), &v.arena);
    json_add(f1, "value", json_new_string(&v.arena, "us-east-cluster-7"), &v.arena);
    json_add(f1, "type", t0, &v.arena);
    json_add(flds, NULL, f1, &v.arena);
    Json *f2 = json_new(&v.arena, J_OBJECT);
    Json *t1 = json_new(&v.arena, J_NUMBER); t1->text = "1"; t1->length = 1;
    json_add(f2, "name", json_new_string(&v.arena, "secretPin"), &v.arena);
    json_add(f2, "value", json_new_string(&v.arena, "HiddenToken999"), &v.arena);
    json_add(f2, "type", t1, &v.arena);
    json_add(flds, NULL, f2, &v.arena);
    json_set(&v.arena, note, "fields", flds);

    CHECK(item_matches(&v, card, "amexgold"), "search: matches card brand");
    CHECK(item_matches(&v, card, "lovelace"), "search: matches cardholderName");
    CHECK(item_matches(&v, ident, "hopper") && item_matches(&v, ident, "grace@example.com") && item_matches(&v, ident, "compilerlab"),
          "search: matches identity lastName, email, company");
    CHECK(item_matches(&v, note, "us-east-cluster-7"), "search: matches non-hidden custom field value");
    CHECK(!item_matches(&v, note, "HiddenToken999"), "search: does NOT match hidden custom field value");

    Arena a = {0};
    VaultAuditSummary sum = {0};
    Json *aud = NULL;
    CHECK(vault_audit(&v, &a, &sum, &aud) && aud != NULL, "audit: runs cleanly");
    CHECK(sum.logins == 7 && sum.healthy == 1 && sum.logins - sum.healthy == 6 && sum.leaked == 2 && sum.reused == 2 && sum.weak == 3,
          "audit: exact counts (logins=%zu healthy=%zu flagged=%zu leaked=%zu reused=%zu weak=%zu)",
          sum.logins, sum.healthy, sum.logins - sum.healthy, sum.leaked, sum.reused, sum.weak);
    Buf ser = {0};
    json_write(aud, &ser, 0);
    const char *secrets[] = {p_strong, p_reuse, p_short, p_run, p_leaked, "Trashed Leak"};
    for (size_t i = 0; i < sizeof secrets / sizeof *secrets; i++)
        CHECK(!ser.data || !strstr(ser.data, secrets[i]), "audit: zero plaintext secret or trashed item in output (%s)", secrets[i]);
    CHECK(ser.data && strstr(ser.data, "Leaked Login") && strstr(ser.data, "Reuse A") && strstr(ser.data, "Reuse B"),
          "audit: findings name leaked and reused logins");
    buf_free(&ser);
    arena_wipe(&a);

    CHECK(vault_save(&v, error, sizeof error), "audit: save vault: %s", error);
    vault_close(&v);

    /* 3. Session checks: audit cmd, format in status/unlock, put_item NUL leaves no orphan item, makekeyfile, empty keyfile clears */
    session_start(path, "0.8.1");
    session_set_keyfile(NULL);
    Arena sa = {0};
    char kf[600], req[800];
    snprintf(req, sizeof req, "{\"cmd\":\"unlock\",\"password\":\"%s\"}", PW);
    Json *r = ask_session(&sa, req, SESSION_FULL);
    CHECK(r && json_bool(r, "ok") && json_int(r, "format", 0) == 4, "session: unlock returns format 4");
    r = ask_session(&sa, "{\"cmd\":\"status\"}", SESSION_FILL);
    CHECK(r && json_bool(r, "ok") && json_int(r, "format", 0) == 4, "session: status returns format 4");
    r = ask_session(&sa, "{\"cmd\":\"audit\"}", SESSION_FILL);
    Json *saud = r ? json_get(r, "audit") : NULL;
    CHECK(r && json_bool(r, "ok") && saud && json_int(saud, "flagged", -1) == 6 && json_int(saud, "leaked", -1) == 2 &&
          json_int(saud, "reused", -1) == 2 && json_int(saud, "weak", -1) == 3,
          "session: audit works in SESSION_FILL with exact counts");
    /* put with U+0000 password must fail AND leave ZERO orphan item behind */
    r = ask_session(&sa, "{\"cmd\":\"list\"}", SESSION_FULL);
    size_t before_cnt = r && json_get(r, "items") ? json_count(json_get(r, "items")) : 0;
    r = ask_session(&sa, "{\"cmd\":\"put\",\"item\":{\"type\":1,\"name\":\"OrphanCheck\",\"login\":{\"username\":\"u\",\"password\":\"a\\u0000b\"}}}", SESSION_FULL);
    CHECK(r && !json_bool(r, "ok") && strstr(json_string(r, "error") ? json_string(r, "error") : "", "U+0000"),
          "session: put with NUL refused");
    r = ask_session(&sa, "{\"cmd\":\"list\"}", SESSION_FULL);
    size_t after_cnt = r && json_get(r, "items") ? json_count(json_get(r, "items")) : 999;
    CHECK(after_cnt == before_cnt, "session: failed NUL put leaves zero orphan items (%zu -> %zu)", before_cnt, after_cnt);
    /* makekeyfile + passwd with keyfile + passwd with empty "" keyfile removes it */
    snprintf(kf, sizeof kf, "%s/session.key", dir);
    snprintf(req, sizeof req, "{\"cmd\":\"makekeyfile\",\"path\":\"%s\"}", kf);
    r = ask_session(&sa, req, SESSION_FULL);
    CHECK(r && json_bool(r, "ok"), "session: makekeyfile creates 256-bit keyfile");
    r = ask_session(&sa, req, SESSION_FULL);
    CHECK(r && !json_bool(r, "ok"), "session: makekeyfile refuses overwrite");
    snprintf(req, sizeof req, "{\"cmd\":\"passwd\",\"master\":\"%s\",\"password\":\"second strong pass!\",\"keyfile\":\"%s\"}", PW, kf);
    r = ask_session(&sa, req, SESSION_FULL);
    CHECK(r && json_bool(r, "ok"), "session: passwd attaches keyfile");
    r = ask_session(&sa, "{\"cmd\":\"status\"}", SESSION_FULL);
    CHECK(r && json_bool(r, "hasKeyfile"), "session: status reflects attached keyfile");
    r = ask_session(&sa, "{\"cmd\":\"passwd\",\"master\":\"second strong pass!\",\"password\":\"third strong pass!!\",\"keyfile\":\"\"}", SESSION_FULL);
    CHECK(r && json_bool(r, "ok"), "session: passwd with empty keyfile clears keyfile");
    r = ask_session(&sa, "{\"cmd\":\"status\"}", SESSION_FULL);
    CHECK(r && !json_bool(r, "hasKeyfile"), "session: status shows keyfile cleared");
    session_lock();
    arena_wipe(&sa);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);   /* a crash keeps the failures printed before it */
    const char *at = getenv("VAULT_TEST_ROOT");
    if (at && *at && chdir(at)) return 2;
    if (mkdir("build", 0700) && errno != EEXIST) return 2;
    json_cases();
    open_cases();
#ifndef __wasi__
    kill_cases();
    race_cases();
#endif
    password_cases();
    merge_and_trash_cases();
    conflict_cases();
    totp_cases();
    generator_cases();
    match_cases();
    duplicate_cases();
    history_and_reprompt_cases();
    kept_key_cases();
    session_cases();
    import_cases();
    protected_import_cases();
    version_cases();
    encoding_cases();
    unicode_cases();
    refusal_cases();
    copy_cases();
    session_copy_cases();
    code_cases();
    crafted2_cases();
#ifndef __wasi__
    code_kill_cases();
    code_full_cases();
    key_range_cases();
#endif
    session_code_cases();
    wait_cases();
    minimum_cases();
    suggest_cases();
    fork_improvements_cases();
    audit_and_search_cases();
    time_cases();
    long_date_cases();
#ifdef __linux__
    fork_cases();
#endif
    selftest_cases();
    fault_cases();
    fault2_cases();
    if (failures) { printf("vault FAIL %d of %d\n", failures, checks); return 1; }
    printf("vault PASS %d checks\n", checks);
    return 0;
}
