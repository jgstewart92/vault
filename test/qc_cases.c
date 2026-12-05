/* qc_cases DIR: the self-test cases in DIR/cases.tsv and DIR/files (test/qc), each run against this tree and judged by
   its "expected by the rule" column ("same": the "expected today" column). Files are copied into build/qc-run/ID
   first: the repair cases write. Prints PASS or FAIL per case, then a count. */
#include "vault.h"
#include "tools.h"
#include "crypto.h"
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *dir;
static int cases, failures, not_run;

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void verdict(const char *id, bool pass, const char *what, const char *got)
{
    cases++;
    if (pass) printf("PASS %s %s\n", id, what);
    else { failures++; printf("FAIL %s %s: %s\n", id, what, got); }
}

/* hex (or "HH x N", a byte N times) into a malloc'd buffer */
static uint8_t *bytes_of(const char *s, size_t *n)
{
    unsigned b;
    long times;
    if (sscanf(s, "%2x x %ld", &b, &times) == 2 && times > 0) {
        uint8_t *out = malloc((size_t)times);
        if (out) memset(out, (int)b, (size_t)times);
        *n = out ? (size_t)times : 0;
        return out;
    }
    size_t len = strlen(s);
    uint8_t *out = malloc(len / 2 + 1);
    *n = 0;
    for (size_t i = 0; out && i + 1 < len && sscanf(s + i, "%2x", &b) == 1; i += 2) out[(*n)++] = (uint8_t)b;
    return out;
}

static void hex_of(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
    out[2 * n] = 0;
}

static int remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st)) return 0;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        for (struct dirent *e; d && (e = readdir(d));) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char sub[2048];
            snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
            remove_tree(sub);
        }
        if (d) closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

static bool copy_tree(const char *from, const char *to)
{
    struct stat st;
    if (stat(from, &st)) return false;
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(to, 0700) && errno != EEXIST) return false;
        DIR *d = opendir(from);
        bool ok = d != NULL;
        for (struct dirent *e; ok && (e = readdir(d));) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char a[2048], b[2048];
            snprintf(a, sizeof a, "%s/%s", from, e->d_name);
            snprintf(b, sizeof b, "%s/%s", to, e->d_name);
            ok = copy_tree(a, b);
        }
        if (d) closedir(d);
        return ok;
    }
    FILE *in = fopen(from, "rb"), *out = fopen(to, "wb");
    bool ok = in && out;
    char buf[65536];
    for (size_t n; ok && (n = fread(buf, 1, sizeof buf, in)) > 0;) ok = fwrite(buf, 1, n, out) == n;
    if (in) fclose(in);
    if (out && fclose(out)) ok = false;
    return ok;
}

/* every file under path, by name and contents, in name order: whether anything changed */
static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void tree_digest(const char *path, Blake2b *s)
{
    struct stat st;
    if (stat(path, &st)) return;
    blake2b_update(s, path, strlen(path) + 1);
    if (!S_ISDIR(st.st_mode)) {
        FILE *f = fopen(path, "rb");
        char buf[65536];
        for (size_t n; f && (n = fread(buf, 1, sizeof buf, f)) > 0;) blake2b_update(s, buf, n);
        if (f) fclose(f);
        return;
    }
    DIR *d = opendir(path);
    char *names[512];
    size_t count = 0;
    for (struct dirent *e; d && (e = readdir(d)) && count < 512;)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[count++] = strdup(e->d_name);
    if (d) closedir(d);
    qsort(names, count, sizeof *names, by_name);
    for (size_t i = 0; i < count; i++) {
        char sub[2048];
        snprintf(sub, sizeof sub, "%s/%s", path, names[i]);
        tree_digest(sub, s);
        free(names[i]);
    }
}
static void folder_hash(const char *path, uint8_t out[32])
{
    Blake2b s;
    blake2b_init(&s, 32, NULL, 0);
    tree_digest(path, &s);
    blake2b_final(&s, out);
}

/* the cases' items digest: SHA-256 over the items in the vault's order, each as name, type, username, password, notes, first
   address and "trashed" or nothing, each followed by 0x1f, the item by 0x1e */
static void items_digest(Vault *v, char out[65], size_t *count)
{
    Buf b = {0};
    *count = 0;
    for (Json *it = vault_items(v)->child; it; it = it->next) {
        if (it->type != J_OBJECT) continue;   /* an element that is not an object is kept, and is no item (FORMAT.md) */
        char type[24];
        snprintf(type, sizeof type, "%ld", json_int(it, "type", 0));
        const char *field[] = {json_string(it, "name"), type, item_username(it), item_password(it), json_string(it, "notes"),
                               item_first_uri(it), item_trashed(it) ? "trashed" : ""};
        for (int i = 0; i < 7; i++) { if (field[i]) buf_str(&b, field[i]); buf_add(&b, "\x1f", 1); }
        buf_add(&b, "\x1e", 1);
        ++*count;
    }
    uint8_t h[32];
    sha256(b.data ? b.data : "", b.size, h);
    hex_of(h, 32, out);
    buf_free(&b);
}

static const char *after(const char *s, const char *marker) { const char *p = strstr(s, marker); return p ? p + strlen(marker) : NULL; }

static long number_before(const char *s, const char *word)   /* the integer right before " word" in s, -1 when none */
{
    for (const char *p = strstr(s, word); p; p = strstr(p + 1, word)) {
        const char *q = p;
        while (q > s && q[-1] == ' ') q--;
        const char *e = q;
        while (q > s && q[-1] >= '0' && q[-1] <= '9') q--;
        if (q < e) return strtol(q, NULL, 10);
    }
    return -1;
}

/* a case's input path under DIR: the first word of the input column */
static void input_path(const char *col, char *out, size_t size, char *base, size_t base_size, bool *folder)
{
    char first[512];
    sscanf(col, "%511s", first);
    size_t n = strlen(first);
    if (n && first[n - 1] == ',') first[--n] = 0;
    *folder = n && first[n - 1] == '/';
    if (*folder) first[--n] = 0;
    snprintf(out, size, "%s/%s", dir, first);
    const char *slash = strrchr(first, '/');
    snprintf(base, base_size, "%s", slash ? slash + 1 : first);
}

/* The vault file of a case's folder: its one .vault file (passwords.vault when it has none or several) */
static void vault_in(const char *folder, char *out, size_t size)
{
    snprintf(out, size, "%s/passwords.vault", folder);
    DIR *d = opendir(folder);
    int found = 0;
    for (struct dirent *e; d && (e = readdir(d));) {
        size_t n = strlen(e->d_name);
        if (n > 6 && !strcmp(e->d_name + n - 6, ".vault") && !found++) snprintf(out, size, "%s/%s", folder, e->d_name);
    }
    if (d) closedir(d);
    if (found > 1) snprintf(out, size, "%s/passwords.vault", folder);
}

/* The first recovery code written in s (eight groups of four of 0-9 and A-Z, joined by -), into out */
static bool code_in(const char *s, char out[VAULT_CODE_TEXT])
{
    for (const char *p = s; *p; p++) {
        size_t i = 0;
        for (; i < 39; i++) {
            const char c = p[i];
            if (i % 5 == 4 ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) break;
        }
        if (i == 39) { memcpy(out, p, 39); out[39] = 0; return true; }
    }
    return false;
}

static void open_case(const char *id, const char *what, const char *input, const char *pw_hex, const char *expect)
{
    char from[1024], name[512], work[1024], path[2048], got[1200] = "";
    bool folder;
    input_path(input, from, sizeof from, name, sizeof name, &folder);
    snprintf(work, sizeof work, "build/qc-run/%s", id);
    remove_tree(work);
    mkdir("build/qc-run", 0700);
    mkdir(work, 0700);
    char target[1600];
    snprintf(target, sizeof target, "%s/%s", work, name);
    if (!copy_tree(from, target)) { verdict(id, false, what, "the input could not be copied"); return; }
    if (folder) vault_in(target, path, sizeof path);
    else snprintf(path, sizeof path, "%s", target);
    size_t pw_n;
    uint8_t *pw = bytes_of(pw_hex, &pw_n);
    uint8_t before[32], later[32];
    folder_hash(work, before);
    Vault v;
    char error[600] = "";
    char code[VAULT_CODE_TEXT];   /* a case opened by its recovery code names the code in what it checks */
    const bool by_code = !strcmp(pw_hex, "-") && strstr(what, "recovery code") && code_in(what, code);
    bool ok = by_code ? vault_open_code(&v, path, code, error, sizeof error) : vault_open(&v, path, (const char *)pw, pw_n, error, sizeof error);
    bool pass;
    if (!strncmp(expect, "refused", 7)) {
        pass = !ok;
        if (ok) vault_close(&v);
        if (strstr(expect, "Wrong master password")) pass = pass && strstr(error, "Wrong master password");
        if (strstr(expect, "the vault file is damaged")) pass = pass && strstr(error, "damaged");
        folder_hash(work, later);
        if (strstr(expect, "no file changes")) pass = pass && !memcmp(before, later, 32);
        snprintf(got, sizeof got, "%s%s", ok ? "opened" : error, memcmp(before, later, 32) ? " (files changed)" : "");
    } else {
        pass = ok;
        size_t count = 0;
        char digest[65] = "";
        if (ok) {
            items_digest(&v, digest, &count);
            if (strstr(expect, "note says the file was damaged")) pass = pass && strstr(v.note, "damaged");
            long want = number_before(expect, "item");
            if (want >= 0) pass = pass && (long)count == want;
            const char *d = after(expect, "items digest ");
            if (d) pass = pass && !strncmp(d, digest, 64);
            snprintf(got, sizeof got, "opened, %zu items, digest %.16s..., note: %.200s", count, digest, v.note);
            vault_close(&v);
        } else snprintf(got, sizeof got, "%s", error);
        if (ok && strstr(expect, "`check` finds the vault file whole")) {
            Buf report = {0};
            bool whole = vault_check(path, &report);
            buf_free(&report);
            pass = pass && whole;
            if (!whole) snprintf(got + strlen(got), sizeof got - strlen(got), "; check: not whole");
        }
        if (ok && strstr(expect, "a damaged copy kept beside it")) {
            DIR *d = opendir(folder ? target : work);
            bool kept = false;
            for (struct dirent *e; d && (e = readdir(d));) kept = kept || strstr(e->d_name, ".damaged-");
            if (d) closedir(d);
            pass = pass && kept;
            if (!kept) snprintf(got + strlen(got), sizeof got - strlen(got), "; no damaged copy kept");
        }
    }
    if (pw) { wipe(pw, pw_n); free(pw); }
    verdict(id, pass, what, got);
}

static Json *named(Vault *v, const char *name)
{
    for (Json *it = vault_items(v)->child; it; it = it->next) if (json_string(it, "name") && !strcmp(json_string(it, "name"), name)) return it;
    return NULL;
}
static bool any_with(Vault *v, const char *field, const char *value)   /* an item whose password or notes is value */
{
    for (Json *it = vault_items(v)->child; it; it = it->next) {
        const char *s = !strcmp(field, "password") ? item_password(it) : json_string(it, field);
        if (s && !strcmp(s, value)) return true;
    }
    return false;
}

/* ST-030: B's copy merged into A's; the shared login changed on both sides */
static void merge_case(const char *id, const char *what, const char *pw_hex)
{
    char a_from[1024], b_from[1024], a_path[1024], b_path[1024], error[600], got[600];
    snprintf(a_from, sizeof a_from, "%s/files/merge-a.vault", dir);
    snprintf(b_from, sizeof b_from, "%s/files/merge-b.vault", dir);
    remove_tree("build/qc-run/merge");
    mkdir("build/qc-run", 0700);
    mkdir("build/qc-run/merge", 0700);
    snprintf(a_path, sizeof a_path, "build/qc-run/merge/a.vault");
    snprintf(b_path, sizeof b_path, "build/qc-run/merge/b.vault");
    size_t n;
    uint8_t *pw = bytes_of(pw_hex, &n);
    Vault a, b;
    bool ok = copy_tree(a_from, a_path) && copy_tree(b_from, b_path) && vault_open(&a, a_path, (char *)pw, n, error, sizeof error);
    if (ok && !vault_open(&b, b_path, (char *)pw, n, error, sizeof error)) { vault_close(&a); ok = false; }
    bool pass = false;
    if (ok) {
        size_t added, updated, conflicts;
        vault_merge(&a, b.doc, &added, &updated, &conflicts);
        Json *only = named(&a, "Only A edits");
        bool copy = false;
        for (Json *it = vault_items(&a)->child; it; it = it->next) copy = copy || strstr(json_string(it, "name") ? json_string(it, "name") : "", "(conflict copy)");
        pass = any_with(&a, "password", "alpha-2") && any_with(&a, "notes", "notes from B") && copy && only &&
               !strcmp(item_password(only) ? item_password(only) : "", "only-a-1");
        snprintf(got, sizeof got, "alpha-2 %s, notes from B %s, a conflict copy %s, Only A edits %s (%zu conflicts)",
                 any_with(&a, "password", "alpha-2") ? "kept" : "LOST", any_with(&a, "notes", "notes from B") ? "kept" : "LOST",
                 copy ? "shown" : "NOT shown", only && item_password(only) ? item_password(only) : "missing", conflicts);
        vault_close(&a);
        vault_close(&b);
    } else snprintf(got, sizeof got, "%s", error);
    wipe(pw, n);
    free(pw);
    verdict(id, pass, what, got);
}

/* ST-031: a CSV imported into a new vault, saved, opened again */
static void import_case(const char *id, const char *what, const char *input, const char *pw_hex, const char *expect)
{
    char from[1024], name[512], path[1024], error[600], report[600], got[2600];
    bool folder;
    input_path(input, from, sizeof from, name, sizeof name, &folder);
    remove_tree("build/qc-run/import");
    mkdir("build/qc-run", 0700);
    mkdir("build/qc-run/import", 0700);
    snprintf(path, sizeof path, "build/qc-run/import/passwords.vault");
    size_t n;
    uint8_t *pw = bytes_of(pw_hex, &n);
    Vault v;
    bool pass = false;
    if (vault_create_with(&v, path, (char *)pw, n, 1024, error, sizeof error)) {
        bool imported = import_file(&v, from, report, sizeof report), saved = vault_save(&v, error, sizeof error);
        vault_close(&v);
        bool opened = vault_open(&v, path, (char *)pw, n, error, sizeof error);
        char want_name[200] = "", want_user[200] = "", want_pass[200] = "";
        const char *a = after(expect, ": name "), *b = after(expect, ", user "), *c = after(expect, ", password ");
        if (a && b && c) {
            snprintf(want_name, sizeof want_name, "%.*s", (int)(strstr(a, ", user ") - a), a);
            snprintf(want_user, sizeof want_user, "%.*s", (int)(strstr(b, ", password ") - b), b);
            snprintf(want_pass, sizeof want_pass, "%s", c);
        }
        Json *it = opened ? named(&v, want_name) : NULL;
        pass = imported && saved && opened && !v.note[0] && it && !strcmp(item_username(it) ? item_username(it) : "", want_user) &&
               !strcmp(item_password(it) ? item_password(it) : "", want_pass);
        snprintf(got, sizeof got, "import: %s; saved %s; opened %s%s%s; item %s", report, saved ? "yes" : error, opened ? "yes" : error,
                 v.note[0] ? ", note: " : "", opened ? v.note : "", it ? "found" : "not found");
        if (opened) vault_close(&v);
    } else snprintf(got, sizeof got, "%s", error);
    wipe(pw, n);
    free(pw);
    verdict(id, pass, what, got);
}

/* ST-032: 10,000 items, each step within its bound */
static void big_case(const char *id, const char *what, const char *input, const char *pw_hex, const char *expect)
{
    char from[1024], name[512], path[1024], error[600], got[1600];
    bool folder;
    input_path(input, from, sizeof from, name, sizeof name, &folder);
    remove_tree("build/qc-run/big");
    mkdir("build/qc-run", 0700);
    mkdir("build/qc-run/big", 0700);
    snprintf(path, sizeof path, "build/qc-run/big/%s", name);
    size_t n;
    uint8_t *pw = bytes_of(pw_hex, &n);
    double open_most = 0, list_most = 0, match_most = 0, save_most = 0;
    const char *b = after(expect, "open with the key ");
    if (b) sscanf(b, "%lf s, list %lf s, match and search %lf s, save %lf s", &open_most, &list_most, &match_most, &save_most);
    Vault v;
    bool pass = false;
    double t = now_s();
    if (copy_tree(from, path) && vault_open(&v, path, (char *)pw, n, error, sizeof error)) {
        double opened = now_s() - t;
        char digest[65];
        size_t count;
        t = now_s();
        items_digest(&v, digest, &count);
        double listed = now_s() - t;
        t = now_s();
        Json *hits[8];
        size_t matched = matching_logins(&v, "https://s07777.example.test/login", hits, 8), found = 0;
        for (Json *it = vault_items(&v)->child; it; it = it->next) found += item_matches(&v, it, "user07777");
        double searched = now_s() - t;
        t = now_s();
        bool saved = vault_save(&v, error, sizeof error);
        double save_s = now_s() - t;
        const char *d = after(expect, "items digest ");
        pass = count == 10000 && d && !strncmp(d, digest, 64) && matched == 1 && found == 1 && saved && opened <= open_most &&
               listed <= list_most && searched <= match_most && save_s <= save_most;
        snprintf(got, sizeof got, "%zu items, digest %.16s..., match %zu, search %zu, saved %s; open %.3f s, list %.3f s, match and "
                 "search %.3f s, save %.3f s (bounds %.2f, %.2f, %.2f, %.2f)", count, digest, matched, found, saved ? "yes" : error,
                 opened, listed, searched, save_s, open_most, list_most, match_most, save_most);
        vault_close(&v);
    } else snprintf(got, sizeof got, "%s", error);
    wipe(pw, n);
    free(pw);
    verdict(id, pass, what, got);
}

/* ST-033: Argon2id at the vault's setting, in a child so its peak memory is its own */
static void argon_case(const char *id, const char *what, const char *pw_hex, const char *expect)
{
    char got[600];
    const char *tag = after(expect, "tag ");
    int fd[2];
    if (!tag || pipe(fd)) { verdict(id, false, what, "no tag in the expectation"); return; }
    pid_t child = fork();
    if (child == 0) {
        close(fd[0]);
        size_t n;
        uint8_t *pw = bytes_of(pw_hex, &n), out[32];
        double t = now_s();
        bool ok = argon2id(pw, n, "0123456789abcdef", 16, NULL, 0, NULL, 0, 262144, 3, 4, out, 32);
        double s = now_s() - t;
        struct rusage u;
        getrusage(RUSAGE_SELF, &u);
        char line[200], h[65];
        hex_of(out, 32, h);
        int len = snprintf(line, sizeof line, "%d %s %.3f %ld\n", ok, h, s, u.ru_maxrss);
        if (write(fd[1], line, (size_t)len) < 0) _exit(2);
        _exit(0);
    }
    close(fd[1]);
    char line[200] = "";
    ssize_t r = read(fd[0], line, sizeof line - 1);
    close(fd[0]);
    waitpid(child, NULL, 0);
    int ok = 0;
    char h[65] = "";
    double s = 99;
    long kib = 0;
    if (r > 0) sscanf(line, "%d %64s %lf %ld", &ok, h, &s, &kib);
    bool pass = ok && !strncmp(tag, h, 64) && s <= 2.0 && kib <= (256 + 320) * 1024;
    snprintf(got, sizeof got, "tag %.16s..., %.2f s, child peak %ld MiB", h, s, kib / 1024);
    verdict(id, pass, what, got);
}

/* ST-034: the system's generator, 1 MiB: repetition count, adaptive proportion, chi-square, 10,000 distinct draws */
static void random_case(const char *id, const char *what)
{
    enum { SIZE = 1 << 20 };
    uint8_t *b = malloc(SIZE);
    char got[400];
    if (!b || !random_bytes(b, SIZE)) { free(b); verdict(id, false, what, "no random bytes"); return; }
    int run = 1, longest = 1, windows = 0;
    long count[256] = {0};
    for (size_t i = 0; i < SIZE; i++) {
        count[b[i]]++;
        if (i && b[i] == b[i - 1]) { if (++run > longest) longest = run; } else run = 1;
    }
    for (size_t w = 0; w + 512 <= SIZE; w += 512) {
        int same = 0;
        for (size_t i = w; i < w + 512; i++) same += b[i] == b[w];
        windows += same >= 17;
    }
    double chi = 0, e = SIZE / 256.0;
    for (int i = 0; i < 256; i++) chi += (count[i] - e) * (count[i] - e) / e;
    free(b);
    enum { DRAWS = 10000 };
    uint8_t (*d)[24] = malloc(sizeof(uint8_t[DRAWS][24]));
    int repeated = 0;
    for (int i = 0; d && i < DRAWS; i++) if (!random_bytes(d[i], 24)) repeated = -1;
    for (int i = 0; d && repeated >= 0 && i < DRAWS; i++) for (int j = 0; j < i; j++) repeated += !memcmp(d[i], d[j], 24);
    free(d);
    bool pass = d != NULL && longest < 6 && windows == 0 && chi < 377.1 && repeated == 0;
    snprintf(got, sizeof got, "longest run %d, windows over %d, chi-square %.1f, repeated draws %d", longest, windows, chi, repeated);
    verdict(id, pass, what, got);
}

/* ST-035: 10,000 default passwords: shape, and each character's count against its expected count */
static void generator_case(const char *id, const char *what)
{
    static const char *const CLASS[] = {"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789", "!@#$%^&*"};
    long count[256] = {0};
    int bad_shape = 0;
    enum { N = 10000 };
    for (int i = 0; i < N; i++) {
        char p[64];
        double bits;
        if (!generate(&GEN_DEFAULT, p, sizeof p, &bits)) { bad_shape = N; break; }
        bool has[4] = {false};
        for (const char *c = p; *c; c++) {
            count[(unsigned char)*c]++;
            for (int k = 0; k < 4; k++) if (strchr(CLASS[k], *c)) has[k] = true;
        }
        bad_shape += strlen(p) != 20 || !has[0] || !has[1] || !has[2] || !has[3];
    }
    double chi = 0;
    for (int k = 0; k < 4; k++)
        for (const char *c = CLASS[k]; *c; c++) {
            double e = N * (1.0 / (double)strlen(CLASS[k]) + 16.0 / 70.0);
            chi += (count[(unsigned char)*c] - e) * (count[(unsigned char)*c] - e) / e;
        }
    /* 69 degrees of freedom, false alarm 1e-6: 140.2 (Wilson-Hilferty) */
    bool pass = bad_shape == 0 && chi < 140.2;
    char got[200];
    snprintf(got, sizeof got, "%d passwords of the wrong shape, chi-square %.1f (69 degrees, bound 140.2)", bad_shape, chi);
    verdict(id, pass, what, got);
}

/* ST-036: every row of lookalike.tsv as its rule column says */
static void lookalike_case(const char *id, const char *what, const char *input, bool rule)
{
    char from[1024], name[512], line[4096], got[900] = "";
    bool folder;
    input_path(input, from, sizeof from, name, sizeof name, &folder);
    FILE *f = fopen(from, "r");
    int rows = 0, wrong = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        line[strcspn(line, "\n")] = 0;
        char *col[6] = {0};
        int k = 0;
        for (char *p = line, *tab; k < 6 && p; p = tab) { tab = strchr(p, '\t'); if (tab) *tab++ = 0; col[k++] = p; }
        if (k < 5) continue;
        long match = strcmp(col[1], "-") ? atol(col[1]) : -1;
        bool want = !strncmp(col[rule ? 4 : 3], "yes", 3), have = uri_matches(col[0], match, col[2]);
        rows++;
        if (have != want && !wrong++) snprintf(got, sizeof got, "%s (%s) on %s: %s", col[0], col[1], col[2], have ? "yes" : "no");
    }
    if (f) fclose(f);
    char summary[1200];
    snprintf(summary, sizeof summary, "%d of %d rows differ%s%s", wrong, rows, wrong ? ", first " : "", got);
    verdict(id, rows > 0 && !wrong, what, summary);
}

/* ST-037: every row of kat.tsv */
static const char *field(char *inputs, const char *key, char *out, size_t size)   /* key=value from "a=..,b=.." */
{
    char probe[64];
    snprintf(probe, sizeof probe, "%s=", key);
    for (char *p = inputs; p && *p; p = strchr(p, ',') ? strchr(p, ',') + 1 : NULL)
        if (!strncmp(p, probe, strlen(probe))) {
            const char *v = p + strlen(probe), *end = strchr(v, ',');
            snprintf(out, size, "%.*s", (int)(end ? (size_t)(end - v) : strlen(v)), v);
            return out;
        }
    return NULL;
}
static void kat_case(const char *id, const char *what, const char *input)
{
    char from[1024], name[512], line[16384], got[600] = "";
    bool folder;
    input_path(input, from, sizeof from, name, sizeof name, &folder);
    FILE *f = fopen(from, "r");
    int rows = 0, wrong = 0, unknown = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        line[strcspn(line, "\n")] = 0;
        char *col[5] = {0};
        int k = 0;
        for (char *p = line, *tab; k < 5 && p; p = tab) { tab = strchr(p, '\t'); if (tab) *tab++ = 0; col[k++] = p; }
        if (k < 4) continue;
        static char v1[8192], v2[8192], v3[8192], v4[8192], v5[256];
        size_t n1 = 0, n2 = 0, n3 = 0, n4 = 0;
        uint8_t *a = (field(col[2], "data", v1, sizeof v1) || field(col[2], "plain", v1, sizeof v1)) ? bytes_of(v1, &n1) : NULL;
        uint8_t *key = (field(col[2], "key", v2, sizeof v2) || field(col[2], "password", v2, sizeof v2)) ? bytes_of(v2, &n2) : NULL;
        uint8_t *nonce = (field(col[2], "nonce", v3, sizeof v3) || field(col[2], "salt", v3, sizeof v3) ||
                          field(col[2], "input", v3, sizeof v3)) ? bytes_of(v3, &n3) : NULL;
        uint8_t *ad = (field(col[2], "ad", v4, sizeof v4) || field(col[2], "aad", v4, sizeof v4)) ? bytes_of(v4, &n4) : NULL;
        size_t outn = field(col[2], "out", v5, sizeof v5) ? (size_t)atol(v5) : 0;
        uint8_t out[4096];
        size_t made = 0;
        const char *p = col[1];
        if (!strcmp(p, "SHA-1")) { sha1(a, n1, out); made = 20; }
        else if (!strcmp(p, "SHA-256")) { sha256(a, n1, out); made = 32; }
        else if (!strcmp(p, "SHA-512")) { sha512(a, n1, out); made = 64; }
        else if (!strcmp(p, "BLAKE2b-512")) { blake2b(out, 64, NULL, 0, a, n1); made = 64; }
        else if (!strcmp(p, "HMAC-SHA1")) { hmac_sha1(key, n2, a, n1, out); made = 20; }
        else if (!strcmp(p, "HMAC-SHA256")) { hmac_sha256(key, n2, a, n1, out); made = 32; }
        else if (!strcmp(p, "HMAC-SHA512")) { hmac_sha512(key, n2, a, n1, out); made = 64; }
        else if (!strcmp(p, "BLAKE2b keyed")) { blake2b(out, outn, key, n2, a, n1); made = outn; }
        else if (!strcmp(p, "ChaCha20 block")) { char c[32]; chacha20_block(key, (uint32_t)atol(field(col[2], "counter", c, sizeof c) ? c : "0"), nonce, out); made = 64; }
        else if (!strcmp(p, "Poly1305")) { poly1305(key, a, n1, out); made = 16; }
        else if (!strncmp(p, "ChaCha20-Poly1305 seal", 22)) { chacha20poly1305_seal(key, nonce, ad, n4, a, n1, out); made = n1 + 16; }
        else if (!strcmp(p, "HChaCha20")) { hchacha20(key, nonce, out); made = 32; }
        else if (!strncmp(p, "XChaCha20-Poly1305 seal", 23)) { xchacha20poly1305_seal(key, nonce, ad, n4, a, n1, out); made = n1 + 16; }
        else if (!strcmp(p, "Argon2id")) {
            char m[32], t[32], l[32], s[8192];
            size_t ns = 0;
            uint8_t *secret = field(col[2], "secret", s, sizeof s) ? bytes_of(s, &ns) : NULL;
            made = argon2id(key, n2, nonce, n3, secret, ns, ad, n4, (uint32_t)atol(field(col[2], "memory_kib", m, sizeof m) ? m : "0"),
                            (uint32_t)atol(field(col[2], "passes", t, sizeof t) ? t : "0"),
                            (uint32_t)atol(field(col[2], "lanes", l, sizeof l) ? l : "0"), out, outn) ? outn : 0;
            free(secret);
        } else unknown++;
        char h[8200];
        hex_of(out, made, h);
        rows++;
        if ((!made || strcmp(h, col[3])) && !wrong++) snprintf(got, sizeof got, "%s %s: %.32s... against %.32s...", col[0], p, h, col[3]);
        free(a); free(key); free(nonce); free(ad);
    }
    if (f) fclose(f);
    char summary[800];
    snprintf(summary, sizeof summary, "%d of %d rows differ (%d primitives not known here)%s%s", wrong, rows, unknown, wrong ? ", first " : "", got);
    verdict(id, rows > 0 && !wrong && !unknown, what, summary);
}

/* ST-038: patterns that stall a backtracking matcher, each answered by JavaScript's meaning within 0.1 s */
static void regex_case(const char *id, const char *what, const char *today, const char *rule)
{
    /* the rule column: JavaScript's syntax errors refused, valid patterns answered by JavaScript's meaning; the patterns
       are those the today column lists, and what JavaScript answers on https://bank.test/ */
    static const struct { const char *re; bool js; } JS[] = {
        {"a*{1,300}+", false}, {"a?{1,300}+", false}, {"a*++++++++++++", false}, {"((((((((((((a*)+)+)+)+)+)+)+)+)+)+)+)+", true},
        {"a+++*+++++++++++", false}, {"a*{,300}+", false}, {"[a-z]{1,30000}", true}, {"a{,30000}", false},
        {"((a*){300}){300}", true}, {"a*{1,30000}", false}};
    (void)rule;
    char got[1600] = "";
    bool pass = true;
    int listed = 0;
    for (size_t i = 0; i < sizeof JS / sizeof *JS; i++) {
        if (!strstr(today, JS[i].re)) continue;
        listed++;
        double t = now_s();
        bool hit = uri_matches(JS[i].re, 4, "https://bank.test/");
        double s = now_s() - t;
        bool ok = hit == JS[i].js && s < 0.1;
        pass = pass && ok;
        size_t w = strlen(got);
        snprintf(got + w, sizeof got - w, "%s%s %s in %.3f s%s", w ? "; " : "", JS[i].re, hit ? "offered" : "not offered", s,
                 ok ? "" : " (WRONG)");
    }
    verdict(id, pass && listed > 0, what, got);
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: qc_cases DIR\n"); return 2; }
    dir = argv[1];
    char path[1024];
    snprintf(path, sizeof path, "%s/cases.tsv", dir);
    FILE *f = fopen(path, "r");
    if (!f) { printf("qc FAIL no %s\n", path); return 1; }
    static char line[65536];
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || !strncmp(line, "id\t", 3) || line[0] == '\n') continue;
        line[strcspn(line, "\n")] = 0;
        char *col[8] = {0};
        int k = 0;
        for (char *p = line, *tab; k < 8 && p; p = tab) { tab = strchr(p, '\t'); if (tab) *tab++ = 0; col[k++] = p; }
        if (k < 7) continue;
        const char *id = col[0], *what = col[2], *input = col[3], *pw = col[4], *today = col[5], *rule = col[6];
        const char *expect = !strcmp(rule, "same") ? today : rule;
        fflush(stdout);
        pid_t child = fork();   /* each case in a process of its own: a crash is that case's FAIL, not the end of the run */
        if (child > 0) {
            int status = 0;
            waitpid(child, &status, 0);
            cases++;
            if (WIFSIGNALED(status)) { failures++; printf("FAIL %s %s: crashed (signal %d)\n", id, what, WTERMSIG(status)); }
            else if (WIFEXITED(status) && WEXITSTATUS(status) == 3) not_run++;   /* no runner here: not a pass */
            else if (!WIFEXITED(status) || WEXITSTATUS(status)) failures++;
            continue;
        }
        if (child < 0) { verdict(id, false, what, "no process to run it in"); continue; }
        failures = 0;   /* the child's own count: its exit says whether its case failed */
        if (!strcmp(id, "ST-030")) merge_case(id, what, pw);
        else if (!strcmp(id, "ST-031")) import_case(id, what, input, pw, expect);
        else if (!strcmp(id, "ST-032")) big_case(id, what, input, pw, expect);
        else if (!strcmp(id, "ST-033")) argon_case(id, what, pw, expect);
        else if (!strcmp(id, "ST-034")) random_case(id, what);
        else if (!strcmp(id, "ST-035")) generator_case(id, what);
        else if (!strcmp(id, "ST-036")) lookalike_case(id, what, input, true);
        else if (!strcmp(id, "ST-037")) kat_case(id, what, input);
        else if (!strcmp(id, "ST-038")) regex_case(id, what, today, rule);
        else if (!strncmp(expect, "opens", 5) || !strncmp(expect, "refused", 7)) open_case(id, what, input, pw, expect);
        else { printf("NOT RUN %s %s: no runner here\n", id, what); fflush(stdout); _exit(3); }
        fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    fclose(f);
    if (failures) { printf("qc FAIL %d of %d cases (%d not run here)\n", failures, cases, not_run); return 1; }
    if (not_run) printf("qc PASS %d of %d cases, judged by their rule column; %d NOT RUN here (no runner in this program)\n",
                        cases - not_run, cases, not_run);
    else printf("qc PASS %d cases, judged by their rule column\n", cases);
    return 0;
}
