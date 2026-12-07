#include "selftest.h"
#include "crypto.h"
#include "crypto_pq.h"
#include "nfc.h"
#include "tools.h"
#include "vault.h"
#include "session.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifndef __wasi__
#include <sys/resource.h>
#endif

static const unsigned char MATCH_TABLE[] = {
#embed "test/match_cases.tsv"
};
static const unsigned char GOLDEN_PLAIN[] = {
#embed "test/golden/v1-plain.vault"
};
static const unsigned char GOLDEN_LATIN[] = {
#embed "test/golden/v1-latin.vault"
};
static const unsigned char GOLDEN_SCRIPTS[] = {
#embed "test/golden/v1-scripts.vault"
};
static const unsigned char GOLDEN_TYPED[] = {
#embed "test/golden/v1-typed.vault"
};
static const unsigned char GOLDEN_V2[] = {
#embed "test/golden/v2-code.vault"
};
static const char PW_V2[] = "golden v2", CODE_V2[] = "0410-6105-0R3G-G28A-1C60-T3GF-208H-4VM8";   /* tools/golden.c v2 */

/* The golden files' passwords (tools/golden.c): plain ASCII; Latin with an emoji; four scripts; and one keyed without
   NFC from decomposed letters, as an older vault may be. The Latin one is also typed decomposed, as some keyboards send
   it. */
static const char PW_PLAIN[] = "golden one";
static const char PW_LATIN[] = "Gr\xc3\xbc\xc3\x9f" "e, J\xc3\xbcrgen \xe2\x98\x95";
static const char PW_LATIN_DECOMPOSED[] = "Gru\xcc\x88\xc3\x9f" "e, Ju\xcc\x88rgen \xe2\x98\x95";
static const char PW_SCRIPTS[] = "\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c \xce\xba\xcf\x89\xce\xb4\xce\xb9\xce\xba\xcf\x8c\xcf\x82 "
                                 "\xe5\xaf\x86\xe7\xa0\x81 \xf0\x9f\x94\x91";
static const char PW_TYPED[] = "cafe\xcc\x81 cre\xcc\x80me";
static const char PW_TYPED_COMPOSED[] = "caf\xc3\xa9 cr\xc3\xa8me";
/* The synthetic samples made here: long enough for the minimum a new master password needs; the typed one
   decomposed as some keyboards send it, and composed. */
static const char PW_SAMPLE[] = "golden one sample";
static const char PW_SAMPLE_TYPED[] = "cafe\xcc\x81 cre\xcc\x80me sample";
static const char PW_SAMPLE_COMPOSED[] = "caf\xc3\xa9 cr\xc3\xa8me sample";

enum { SAMPLE_KIB = 1024, KEY_SECONDS_SAID = 10 };   /* samples' key setting; a key setting slower than this is said (chosen) */

typedef struct {
    Arena *a;
    Json *tests;
    char dir[1024];
    int passed, failed;
    Buf text;
} Run;

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

static bool same(const char *a, const char *b) { return a && b && !strcmp(a, b); }

/* A measurement in whole units, or null when it was not made (a negative value): missing is not zero. */
static Json *number(Arena *a, double value)
{
    if (value < 0) return json_new(a, J_NULL);
    char s[40];
    snprintf(s, sizeof s, "%.0f", value);
    Json *n = json_new(a, J_NUMBER);
    if (n && (n->text = arena_strndup(a, s, strlen(s)))) n->length = strlen(s);
    return n;
}

static void result(Run *r, const char *id, const char *what, const char *expected, const char *actual, bool pass, double ms)
{
    Json *t = json_new(r->a, J_OBJECT);
    if (t) {
        json_add(t, "id", json_new_string(r->a, id), r->a);
        json_add(t, "what", json_new_string(r->a, what), r->a);
        json_add(t, "expected", json_new_string(r->a, expected), r->a);
        json_add(t, "actual", json_new_string(r->a, actual), r->a);
        json_add(t, "pass", json_new(r->a, pass ? J_TRUE : J_FALSE), r->a);
        json_add(t, "ms", number(r->a, ms), r->a);
        json_add(r->tests, NULL, t, r->a);
    }
    if (pass) r->passed++; else r->failed++;
    char line[1200];
    snprintf(line, sizeof line, "%s %s %s: %s%s%s (%.0f ms)\n", pass ? "PASS" : "FAIL", id, what, actual,
             pass ? "" : "; expected: ", pass ? "" : expected, ms);
    buf_str(&r->text, line);
}

static void hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
}

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = 0;
    for (; s[0] && s[1]; s += 2) {
        unsigned v;
        if (sscanf(s, "%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
    }
    return n;
}

/* One known answer: the computed bytes against the published ones. */
static void answer(Run *r, const char *id, const char *what, const uint8_t *got, const char *want_hex, double t0)
{
    uint8_t want[128];
    size_t n = unhex(want_hex, want);
    char g[260], w[260];
    hex(got, n, g);
    hex(want, n, w);
    bool same = !memcmp(got, want, n);
    char shown[300], expected[300];
    snprintf(shown, sizeof shown, "%.16s…", g);
    snprintf(expected, sizeof expected, "%.16s…, as published", w);
    result(r, id, what, expected, same ? "the published answer" : shown, same, now_ms() - t0);
}

static void known_answers(Run *r)
{
    uint8_t out[128];
    double t = now_ms();
    sha256("abc", 3, out);
    answer(r, "K1", "SHA-256 (FIPS 180-4)", out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", t);
    t = now_ms();
    sha512("abc", 3, out);
    answer(r, "K2", "SHA-512 (FIPS 180-4)", out, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
                                               "454d4423643ce80e2a9ac94fa54ca49f", t);
    uint8_t key[32];
    memset(key, 0x0b, 20);
    t = now_ms();
    hmac_sha256(key, 20, "Hi There", 8, out);
    answer(r, "K3", "HMAC-SHA-256 (RFC 4231)", out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", t);
    t = now_ms();
    blake2b(out, 64, NULL, 0, "abc", 3);
    answer(r, "K4", "BLAKE2b (RFC 7693)", out, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc95"
                                             "18d38aa8dbf1925ab92386edd4009923", t);
    uint8_t k32[32], nonce[12];
    for (int i = 0; i < 32; i++) k32[i] = (uint8_t)i;
    unhex("000000090000004a00000000", nonce);
    t = now_ms();
    chacha20_block(k32, 1, nonce, out);
    answer(r, "K5", "ChaCha20 (RFC 8439)", out, "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2"
                                              "b5129cd1de164eb9cbd083e8a2503c4e", t);
    uint8_t pkey[32];
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey);
    const char *cfrg = "Cryptographic Forum Research Group";
    t = now_ms();
    poly1305(pkey, cfrg, strlen(cfrg), out);
    answer(r, "K6", "Poly1305 (RFC 8439)", out, "a8061dc1305136c6c22b8baf0c0127a9", t);

    uint8_t akey[32], an[12], aad[12], sealed[160], back[160];
    for (int i = 0; i < 32; i++) akey[i] = (uint8_t)(0x80 + i);
    unhex("070000004041424344454647", an);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    const char *sun = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t sn = strlen(sun);
    t = now_ms();
    chacha20poly1305_seal(akey, an, aad, 12, sun, sn, sealed);
    bool opens = chacha20poly1305_open(akey, an, aad, 12, sealed, sn + 16, back) && !memcmp(back, sun, sn);
    sealed[5] ^= 1;
    bool refuses = !chacha20poly1305_open(akey, an, aad, 12, sealed, sn + 16, back);
    sealed[5] ^= 1;
    uint8_t want_tag[16];
    unhex("1ae10b594f09e26a7e902ecbd0600691", want_tag);
    bool tag = !memcmp(sealed + sn, want_tag, 16);
    result(r, "K7", "ChaCha20-Poly1305 (RFC 8439)", "the published tag; opens; refuses a changed byte",
           tag && opens && refuses ? "the published tag; opens; refuses a changed byte"
                                   : !tag ? "a different tag" : !opens ? "does not open its own seal" : "takes a changed byte",
           tag && opens && refuses, now_ms() - t);
    uint8_t hin[16];
    unhex("000000090000004a0000000031415927", hin);
    t = now_ms();
    hchacha20(k32, hin, out);
    answer(r, "K8", "HChaCha20, XChaCha20's key step (draft-irtf-cfrg-xchacha)", out,
           "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", t);
    uint8_t pw[32], salt[16], secret[8], ad[12];
    memset(pw, 1, 32); memset(salt, 2, 16); memset(secret, 3, 8); memset(ad, 4, 12);
    t = now_ms();
    bool made = argon2id(pw, 32, salt, 16, secret, 8, ad, 12, 32, 3, 4, out, 32);
    if (made) answer(r, "K9", "Argon2id (RFC 9106)", out, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", t);
    else result(r, "K9", "Argon2id (RFC 9106)", "the published answer", "no memory for 32 KiB", false, now_ms() - t);

    t = now_ms();
    uint8_t sha3_got[32], sha3_want[32];
    sha3_256("abc", 3, sha3_got);
    unhex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", sha3_want);
    bool sha3_ok = !memcmp(sha3_got, sha3_want, 32);
    size_t pq_sz = MLKEM1024_EK + MLKEM1024_DK + MLKEM1024_CT;
    uint8_t *pq_buf = malloc(pq_sz), ss1[MLKEM1024_SS], ss2[MLKEM1024_SS], ss3[MLKEM1024_SS];
    bool kem_ok = false, rej_ok = false;
    if (pq_buf) {
        uint8_t *ek = pq_buf, *dk = pq_buf + MLKEM1024_EK, *ct = dk + MLKEM1024_DK;
        if (mlkem1024_keypair(ek, dk) && mlkem1024_encaps(ek, MLKEM1024_EK, ct, ss1) &&
            mlkem1024_decaps(dk, MLKEM1024_DK, ct, MLKEM1024_CT, ss2) && !memcmp(ss1, ss2, MLKEM1024_SS)) {
            kem_ok = true;
            ct[0] ^= 1;
            if (mlkem1024_decaps(dk, MLKEM1024_DK, ct, MLKEM1024_CT, ss3) && memcmp(ss1, ss3, MLKEM1024_SS) != 0)
                rej_ok = true;
        }
        wipe(pq_buf, pq_sz);
        free(pq_buf);
    }
    wipe(ss1, sizeof ss1); wipe(ss2, sizeof ss2); wipe(ss3, sizeof ss3);
    result(r, "K10", "SHA3-256 (FIPS 202) and ML-KEM-1024 (FIPS 203)",
           "published SHA3-256; ML-KEM-1024 shared key matches; tampered ciphertext rejected",
           sha3_ok && kem_ok && rej_ok ? "published SHA3-256; ML-KEM-1024 shared key matches; tampered ciphertext rejected"
                                       : !sha3_ok ? "SHA3-256 differs" : !kem_ok ? "ML-KEM-1024 round-trip failed"
                                       : "tampered ciphertext gave same key",
           sha3_ok && kem_ok && rej_ok, now_ms() - t);
}

/* A time as people read it: milliseconds under a second, else seconds to a tenth; "not measured" when it was not. */
static const char *duration(double ms, char out[32])
{
    if (ms < 0) snprintf(out, 32, "not measured");
    else if (ms < 1) snprintf(out, 32, "under 1 ms");
    else if (ms < 1000) snprintf(out, 32, "%.0f ms", ms);
    else snprintf(out, 32, "%.1f s", ms / 1e3);
    return out;
}

static double peak_mib(void)
{
#ifdef __wasi__
    return -1;
#else
    struct rusage u;
    if (getrusage(RUSAGE_SELF, &u)) return -1;
#ifdef __APPLE__
    return (double)u.ru_maxrss / 1048576.0;
#else
    return (double)u.ru_maxrss / 1024.0;
#endif
#endif
}

static double key_setting(Run *r, uint32_t memory_kib, double *mib)
{
    uint8_t salt[16] = {0}, out[32];
    const char *pw = "self-test";
    double t = now_ms();
    bool made = argon2id(pw, strlen(pw), salt, 16, NULL, 0, NULL, 0, memory_kib, VAULT_PASSES, VAULT_LANES, out, 32);
    double ms = now_ms() - t;
    *mib = peak_mib();
    wipe(out, sizeof out);
    char what[160], expected[200], actual[300];
    bool whole_mib = memory_kib % 1024 == 0;
    snprintf(what, sizeof what, "the key setting on this device (Argon2id, %u %s, %d passes)", whole_mib ? memory_kib / 1024 : memory_kib,
             whole_mib ? "MiB" : "KiB", VAULT_PASSES);
    snprintf(expected, sizeof expected, "made in under %d s", KEY_SECONDS_SAID);
    if (!made) snprintf(actual, sizeof actual, "this device could not give the memory: a vault with this setting will not open here");
    char took[32];
    if (made && *mib >= 0) snprintf(actual, sizeof actual, "%s; this program's peak memory so far %.0f MiB", duration(ms, took), *mib);
    else if (made) snprintf(actual, sizeof actual, "%s (memory not measured here)", duration(ms, took));
    bool fast = made && ms < KEY_SECONDS_SAID * 1e3;
    if (made && !fast) {
        size_t n = strlen(actual);
        snprintf(actual + n, sizeof actual - n, ": slow enough to notice at every unlock on this device");
    }
    result(r, "S1", what, expected, actual, fast, ms);
    return made ? ms : -1;
}

static bool write_bytes(const char *path, const void *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, size, f) == size;
    return fclose(f) == 0 && ok;
}

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st)) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            for (struct dirent *e; (e = readdir(d));) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char sub[2048];
                snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
                remove_tree(sub);
            }
            closedir(d);
        }
        rmdir(path);
    } else unlink(path);
}

static size_t items_in(Vault *v)
{
    size_t n = 0;
    for (Json *it = vault_items(v)->child; it; it = it->next) n++;
    return n;
}

static Json *named(Vault *v, const char *name)
{
    for (Json *it = vault_items(v)->child; it; it = it->next)
        if (json_string(it, "name") && !strcmp(json_string(it, "name"), name)) return it;
    return NULL;
}

/* A golden file: written into the folder, opened with each password given, what it holds compared. */
static void golden(Run *r, const char *id, const char *what, const unsigned char *bytes, size_t size, const char *const *passwords,
                   size_t tries, const char *expected, bool (*holds)(Vault *))
{
    char path[1200], error[600], actual[700] = "";
    snprintf(path, sizeof path, "%s/%s.vault", r->dir, id);
    double t = now_ms();
    bool ok = write_bytes(path, bytes, size);
    if (!ok) snprintf(actual, sizeof actual, "could not write the sample here: %s", strerror(errno));
    for (size_t i = 0; ok && i < tries; i++) {
        Vault v;
        if (!vault_open(&v, path, passwords[i], strlen(passwords[i]), error, sizeof error)) {
            snprintf(actual, sizeof actual, "password %zu of %zu refused: %s", i + 1, tries, error);
            ok = false;
            break;
        }
        if (!holds(&v)) { snprintf(actual, sizeof actual, "opened, but holds something else"); ok = false; }
        vault_close(&v);
    }
    if (ok) snprintf(actual, sizeof actual, "%s", expected);
    result(r, id, what, expected, actual, ok, now_ms() - t);
}

static bool holds_plain(Vault *v)
{
    Json *a = named(v, "Alpha"), *n = named(v, "A note");
    const char *folder_id = a ? json_string(a, "folderId") : NULL;
    return items_in(v) == 4 && a && same(item_username(a), "alpha@example.com") && same(item_password(a), "golden-alpha-1") &&
           folder_id && same(vault_folder_name(v, folder_id), "Work") && named(v, "Beta") && named(v, "Gamma") && n &&
           same(json_string(n, "notes"), "Line one\nLine two: caf\xc3\xa9");
}

static bool holds_one(Vault *v)
{
    Json *o = named(v, "Only");
    return items_in(v) == 1 && o && same(item_password(o), "golden-only");
}

static void goldens(Run *r)
{
    const char *plain[] = {PW_PLAIN}, *latin[] = {PW_LATIN, PW_LATIN_DECOMPOSED}, *scripts[] = {PW_SCRIPTS},
               *typed[] = {PW_TYPED, PW_TYPED_COMPOSED};
    golden(r, "G1", "a sample vault written in format 1", GOLDEN_PLAIN, sizeof GOLDEN_PLAIN, plain, 1,
           "opens; its 4 items, folder and note as written", holds_plain);
    golden(r, "G2", "a Latin password with an emoji, typed composed and decomposed", GOLDEN_LATIN, sizeof GOLDEN_LATIN, latin, 2,
           "opens with both forms", holds_one);
    golden(r, "G3", "a password in Cyrillic, Greek, Chinese and an emoji", GOLDEN_SCRIPTS, sizeof GOLDEN_SCRIPTS, scripts, 1,
           "opens", holds_one);
    golden(r, "G4", "a vault keyed without NFC from decomposed letters, typed so and typed composed", GOLDEN_TYPED,
           sizeof GOLDEN_TYPED, typed, 2, "opens with both forms", holds_one);
    char path[1200], error[600];
    snprintf(path, sizeof path, "%s/G1.vault", r->dir);
    Vault v;
    double t = now_ms();
    bool refused = !vault_open(&v, path, "golden two", 10, error, sizeof error);
    if (!refused) vault_close(&v);
    result(r, "G5", "the wrong password on a sample", "refused as a wrong password",
           refused ? (strstr(error, "Wrong") ? "refused as a wrong password" : error) : "it opened", refused && strstr(error, "Wrong"),
           now_ms() - t);
    /* format 2: its master password opens it, and so does its recovery code */
    const char *v2[] = {PW_V2};
    golden(r, "G6", "a sample vault in format 2 (with a recovery code), by its master password", GOLDEN_V2, sizeof GOLDEN_V2, v2, 1,
           "opens", holds_one);
    snprintf(path, sizeof path, "%s/G6.vault", r->dir);
    t = now_ms();
    bool by_code = vault_open_code(&v, path, CODE_V2, error, sizeof error);
    bool held = by_code && v.by_code && holds_one(&v);
    if (by_code) vault_close(&v);
    result(r, "G7", "the same sample by its recovery code alone", "opens with the code; what it holds as written",
           held ? "opens with the code; what it holds as written" : by_code ? "opened, but holds something else" : error, held, now_ms() - t);
}

static Json *sample_login(Vault *v, const char *name, const char *pass)
{
    Json *it = vault_new_item(v, ITEM_LOGIN, name);
    if (it) {
        Json *l = json_get(it, "login");
        json_set_string(&v->arena, l, "username", "sample");
        json_set_string(&v->arena, l, "password", pass);
    }
    return it;
}

static int backups_of(const char *path)
{
    char folder[1300];
    snprintf(folder, sizeof folder, "%s.backups", path);
    DIR *d = opendir(folder);
    int n = 0;
    if (!d) return 0;
    for (struct dirent *e; (e = readdir(d));) if (e->d_name[0] != '.') n++;
    closedir(d);
    return n;
}

/* A save on this device's storage, a damaged file repaired, a cut save, a new vault from decomposed letters. */
static double saves(Run *r)
{
    char path[1200], error[600], actual[700];
    snprintf(path, sizeof path, "%s/S.vault", r->dir);
    Vault v;
    double t = now_ms(), save_ms = -1;
    bool ok = vault_create_with(&v, path, PW_SAMPLE_TYPED, strlen(PW_SAMPLE_TYPED), SAMPLE_KIB, error, sizeof error);
    if (ok) {
        sample_login(&v, "First", "first-1");
        double s = now_ms();
        ok = vault_save(&v, error, sizeof error);
        save_ms = now_ms() - s;
        sample_login(&v, "Second", "second-2");
        ok = ok && vault_save(&v, error, sizeof error);
        vault_close(&v);
    }
    char partial[1300];
    vault_fresh_name(path, partial, sizeof partial);
    struct stat st;
    bool none_left = stat(partial, &st) != 0;
    bool back = ok && vault_open(&v, path, PW_SAMPLE_TYPED, strlen(PW_SAMPLE_TYPED), error, sizeof error);
    bool both = back && named(&v, "First") && named(&v, "Second");
    if (back) vault_close(&v);
    int backups = backups_of(path);
    if (!ok) snprintf(actual, sizeof actual, "could not save here: %s", error);
    else snprintf(actual, sizeof actual, "%s; %s; %d backup%s", both ? "read back whole" : "read back WRONG",
                  none_left ? "no partial file left" : "a partial file left", backups, backups == 1 ? "" : "s");
    result(r, "S2", "a save on this device's storage (written, flushed, read back, renamed)", "read back whole; no partial file left; backups made",
           actual, ok && both && none_left && backups >= 1, now_ms() - t);

    /* the same vault with a byte of its sealed part changed: it opens from its newest good backup */
    t = now_ms();
    FILE *f = fopen(path, "r+b");
    bool flipped = false;
    if (f && !fseek(f, 140, SEEK_SET)) {
        int c = fgetc(f);
        if (c != EOF && !fseek(f, 140, SEEK_SET)) flipped = fputc(c ^ 0x55, f) != EOF;
    }
    if (f) fclose(f);
    bool repaired = flipped && vault_open(&v, path, PW_SAMPLE_TYPED, strlen(PW_SAMPLE_TYPED), error, sizeof error);
    bool told = repaired && strstr(v.note, "damaged");
    bool kept = repaired && named(&v, "First");
    if (repaired) vault_close(&v);
    snprintf(actual, sizeof actual, "%s", !flipped ? "could not damage the sample" : !repaired ? error :
             told && kept ? "opened from its newest good backup and said so" : "opened without saying it was damaged");
    result(r, "S3", "a damaged vault file", "opens from its newest good backup and says so", actual, told && kept, now_ms() - t);

    /* a save cut off: a partial new file beside a whole vault */
    t = now_ms();
    bool wrote = write_bytes(partial, "vaultv1\n\x00\x04", 10);
    bool opened = wrote && vault_open(&v, path, PW_SAMPLE_TYPED, strlen(PW_SAMPLE_TYPED), error, sizeof error);
    bool whole = opened && named(&v, "First");
    bool saved = opened && vault_save(&v, error, sizeof error);
    if (opened) vault_close(&v);
    snprintf(actual, sizeof actual, "%s", !wrote ? "could not write the partial file" : !opened ? error :
             whole && saved ? "the whole vault opened and saved over the partial file" : "the vault did not stay whole");
    result(r, "S4", "a save cut off before its rename", "the whole vault opens and saves again", actual, whole && saved, now_ms() - t);

    /* a vault made from decomposed letters opens when they come composed (another keyboard) */
    t = now_ms();
    bool composed = vault_open(&v, path, PW_SAMPLE_COMPOSED, strlen(PW_SAMPLE_COMPOSED), error, sizeof error);
    if (composed) vault_close(&v);
    result(r, "U1", "a password made with decomposed letters, typed composed on another keyboard", "opens",
           composed ? "opens" : error, composed, now_ms() - t);
    return save_ms;
}

static void many(Run *r)
{
    char path[1200], error[600], actual[700];
    snprintf(path, sizeof path, "%s/M.vault", r->dir);
    Vault v;
    double t = now_ms();
    bool created = vault_create_with(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), SAMPLE_KIB, error, sizeof error), ok = created;
    for (int i = 0; ok && i < 10000; i++) {
        char name[32], pass[32];
        snprintf(name, sizeof name, "Item %05d", i);
        snprintf(pass, sizeof pass, "pass-%05d", i);
        ok = sample_login(&v, name, pass) != NULL;
    }
    double saved = now_ms();
    ok = ok && vault_save(&v, error, sizeof error);
    saved = now_ms() - saved;
    if (created) vault_close(&v);
    double opened = now_ms();
    bool back = ok && vault_open(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), error, sizeof error);
    opened = now_ms() - opened;
    bool all = back && items_in(&v) == 10000;
    Json *last = back ? named(&v, "Item 09999") : NULL;
    all = all && last && same(item_password(last), "pass-09999");
    if (back) vault_close(&v);
    if (!ok) snprintf(actual, sizeof actual, "could not save: %s", error);
    else snprintf(actual, sizeof actual, "%s; saved in %.0f ms, opened in %.0f ms", all ? "all 10,000 read back" : "items lost or changed",
                  saved, opened);
    result(r, "M1", "a vault of 10,000 logins", "all 10,000 read back", actual, ok && all, now_ms() - t);
}

static void conflict(Run *r)
{
    char a_path[1200], b_path[1200], error[600], actual[700];
    snprintf(a_path, sizeof a_path, "%s/A.vault", r->dir);
    snprintf(b_path, sizeof b_path, "%s/B.vault", r->dir);
    double t = now_ms();
    Vault a, b;
    bool ok = vault_create_with(&a, a_path, PW_SAMPLE, strlen(PW_SAMPLE), SAMPLE_KIB, error, sizeof error);
    if (ok) {
        sample_login(&a, "Shared", "start");
        ok = vault_save(&a, error, sizeof error);
        vault_close(&a);
    }
    uint8_t *bytes = NULL;
    size_t size = 0;
    FILE *f = ok ? fopen(a_path, "rb") : NULL;
    if (f) {
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        rewind(f);
        if (n > 0 && (bytes = malloc((size_t)n))) size = fread(bytes, 1, (size_t)n, f);
        fclose(f);
    }
    ok = ok && bytes && write_bytes(b_path, bytes, size);
    free(bytes);
    bool opened = ok && vault_open(&a, a_path, PW_SAMPLE, strlen(PW_SAMPLE), error, sizeof error);
    bool opened_b = opened && vault_open(&b, b_path, PW_SAMPLE, strlen(PW_SAMPLE), error, sizeof error);
    size_t added = 0, updated = 0, conflicts = 0, again = 1;
    bool kept_both = false;
    if (opened_b) {
        Json *x = named(&a, "Shared"), *y = named(&b, "Shared");
        item_set_password(&a, x, "changed here");
        vault_touch(&a, x);
        char first[32], later[32];   /* the other side's edit a clock tick later (times are in milliseconds) */
        vault_now(first);
        do vault_now(later); while (!strcmp(first, later));
        item_set_password(&b, y, "changed there");
        vault_touch(&b, y);
        vault_merge(&a, b.doc, &added, &updated, &conflicts);
        Json *newer = named(&a, "Shared"), *older = named(&a, "Shared (conflict copy)");
        kept_both = conflicts == 1 && newer && older && same(item_password(newer), "changed there") &&
                    same(item_password(older), "changed here");
        vault_merge(&a, b.doc, &added, &updated, &again);
        vault_close(&b);
    }
    if (opened) vault_close(&a);
    bool pass = kept_both && again == 0;
    snprintf(actual, sizeof actual, "%s", !opened_b ? error : !kept_both ? "a version was lost" :
             again ? "merging again made another copy" : "both kept, the older as a conflict copy; merging again adds nothing");
    result(r, "C1", "a login changed on two copies, then merged", "both kept, the older as a conflict copy; merging again adds nothing",
           actual, pass, now_ms() - t);
}

/* A stuck or biased source, three ways: the longest run of one byte (SP 800-90B's repetition count test; a run of 7
   happens by chance in 1 MiB about once in 3e8 runs), a chi-square of the byte counts (255 degrees; outside 140-410 by
   chance about once in 3e8, Wilson-Hilferty), and 64 draws of 32 bytes all different. The bounds are chosen from those
   odds, set so a healthy source fails once in about 1e8 self-tests. */
static void randomness(Run *r)
{
    enum { SIZE = 1 << 20 };
    double t = now_ms();
    uint8_t *b = malloc(SIZE);
    char actual[300];
    if (!b || !random_bytes(b, SIZE)) {
        free(b);
        result(r, "R1", "randomness from the system", "health tests pass", "the system gave no random bytes", false, now_ms() - t);
        return;
    }
    int run = 1, longest = 1;
    long counts[256] = {0};
    for (size_t i = 0; i < SIZE; i++) {
        counts[b[i]]++;
        if (i && b[i] == b[i - 1]) { if (++run > longest) longest = run; } else run = 1;
    }
    double chi = 0, expect = SIZE / 256.0;
    for (int i = 0; i < 256; i++) chi += (counts[i] - expect) * (counts[i] - expect) / expect;
    uint8_t draws[64][32];
    bool distinct = true;
    for (int i = 0; i < 64 && distinct; i++) {
        distinct = random_bytes(draws[i], 32);
        for (int j = 0; distinct && j < i; j++) distinct = memcmp(draws[i], draws[j], 32) != 0;
    }
    free(b);
    bool pass = longest < 7 && chi > 140 && chi < 410 && distinct;
    snprintf(actual, sizeof actual, "longest run %d; chi-square %.0f (255 degrees); 64 draws %s", longest, chi,
             distinct ? "all different" : "REPEATED");
    result(r, "R1", "randomness from the system (1 MiB)", "longest run under 7; chi-square 140-410; draws all different", actual, pass,
           now_ms() - t);
}

/* Growing waits after wrong secrets on this device's own files: 5 wrong master passwords start a wait (its file written beside the vault),
   in which the right one is held back untried; the file deleted starts again; a right password ends a count. */
static void waits(Run *r)
{
    char path[1200], file[1300], error[600], actual[700];
    snprintf(path, sizeof path, "%s/W.vault", r->dir);
    snprintf(file, sizeof file, "%s.wait", path);
    Vault v;
    struct stat st;
    double t = now_ms();
    bool ok = vault_create_with(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), SAMPLE_KIB, error, sizeof error);
    if (ok) vault_close(&v);
    int wrong = 0;
    for (int i = 0; ok && i < 5; i++) wrong += !session_open(&v, path, "not it", 6, NULL, error, sizeof error) && !strncmp(error, "Wrong master password", 21);
    const bool waits = wrong == 5 && strstr(error, ". Wrong 5 times. Next try at ") && !stat(file, &st);
    const bool held = ok && !session_open(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), NULL, error, sizeof error) && !strncmp(error, "Wrong 5 times. Next try at ", 27);
    unlink(file);
    const bool counted = ok && !session_open(&v, path, "not it", 6, NULL, error, sizeof error) && !strcmp(error, "Wrong master password") && !stat(file, &st);
    const bool opens = ok && session_open(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), NULL, error, sizeof error);
    if (opens) vault_close(&v);
    const bool ended = opens && stat(file, &st);
    const char *want = "after 5 wrong a wait, the right password held back; deleted, a fresh count; a right password ends it";
    snprintf(actual, sizeof actual, "%s", !ok ? error : wrong != 5 ? "a wrong password was not told" : !waits ? "no wait after 5 wrong" :
             !held ? "the right password was tried during the wait" : !counted ? "the file deleted, the count did not start again" :
             !opens ? error : !ended ? "a right password left the count" : want);
    result(r, "W1", "growing waits after wrong master passwords", want, actual, ok && waits && held && counted && ended, now_ms() - t);
}

/* The least a new master password must be, and the setup's made ones meeting it, on this device */
static void minimum(Run *r)
{
    double t = now_ms();
    char said[400], made[200], actual[300];
    const char *nfd10 = "cafe\xcc\x81 cre\xcc\x80me";   /* 14 bytes, 10 characters */
    bool rule = !vault_password_ok("Tr9-mk4!qZp", 11, false, said, sizeof said) && vault_password_ok("Tr9-mk4!qZpx", 12, false, said, sizeof said) &&
                !vault_password_ok(nfd10, strlen(nfd10), false, said, sizeof said) && !vault_password_ok("abcdefghijklmn", 14, false, said, sizeof said);
    int fail = 0;
    for (int i = 0; i < 100; i++)
        fail += !master_generate(i & 1, made, sizeof made, NULL, said, sizeof said) || !vault_password_ok(made, strlen(made), false, said, sizeof said);
    wipe(made, sizeof made);
    snprintf(actual, sizeof actual, "%s; %d of 100 made ones refused", rule ? "11 refused, 12 taken, 10 accented refused, a run refused" : "the rule is not kept", fail);
    result(r, "P1", "a new master password: at least 12 characters, no run; the made ones meet it",
           "11 refused, 12 taken, 10 accented refused, a run refused; 0 of 100 made ones refused", actual, rule && !fail, now_ms() - t);
}

/* Format 4 post-quantum recovery & 16 KiB length-hiding padding: a PQ recovery code survives a master password change
   (re-encapsulating the newly rotated data key), and adding an item inside the 16 KiB bucket leaves file size unchanged. */
static void pq_format4(Run *r)
{
    char path[1200], error[600], actual[700], code[VAULT_CODE_TEXT] = "";
    snprintf(path, sizeof path, "%s/F1.vault", r->dir);
    Vault v;
    struct stat st1, st2;
    double t = now_ms();
    bool ok = vault_create_with(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), SAMPLE_KIB, error, sizeof error);
    bool fmt4 = ok && v.format == 4;
    if (ok) {
        Json *it = vault_new_item(&v, ITEM_LOGIN, "PQ sample");
        if (it) item_set_password(&v, it, "p-sample-4");
        ok = ok && it && vault_code_new(&v, NULL, SAMPLE_KIB, code, error, sizeof error) && vault_code_keep(&v, error, sizeof error);
    }
    bool sz1_ok = ok && !stat(path, &st1) && st1.st_size >= VAULT_PAD_STEP;
    if (ok) {
        Json *it2 = vault_new_item(&v, ITEM_NOTE, "Padding check");
        ok = it2 && vault_save(&v, error, sizeof error);
    }
    bool pad_same = sz1_ok && ok && !stat(path, &st2) && st1.st_size == st2.st_size;
    static const char PW_NEW[] = "golden two sample";
    bool changed = ok && vault_change_password(&v, PW_NEW, sizeof PW_NEW - 1, SAMPLE_KIB, error, sizeof error);
    if (fmt4) vault_close(&v);
    bool rec_open = changed && vault_open_code(&v, path, code, error, sizeof error);
    bool rec_holds = rec_open && v.format == 4 && v.by_code && named(&v, "PQ sample") && named(&v, "Padding check");
    if (rec_open) vault_close(&v);
    wipe(code, sizeof code);
    const char *want = "format 4, 16 KiB padded size unchanged, PQ recovery code opens after password change";
    snprintf(actual, sizeof actual, "%s",
             !fmt4 ? "not format 4" : !pad_same ? "padded file size changed" : !changed ? error
             : !rec_holds ? "PQ recovery code did not open vault after password change" : want);
    result(r, "F1", "format 4 PQ recovery survival and 16 KiB padding", want, actual,
           fmt4 && pad_same && changed && rec_holds, now_ms() - t);
}

/* Optional 256-bit keyfile binding (slot kind 4) and top-10k leaked password blocklist. */
static void keyfile_and_blocklist(Run *r)
{
    char path[1200], kpath[1200], error[600], said[400], actual[700];
    snprintf(path, sizeof path, "%s/F2.vault", r->dir);
    snprintf(kpath, sizeof kpath, "%s/F2.key", r->dir);
    Vault v;
    double t = now_ms();
    bool kf_made = vault_keyfile_make(kpath, error, sizeof error);
    bool created = kf_made && vault_create_kf(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), kpath, SAMPLE_KIB, error, sizeof error);
    if (created) vault_close(&v);
    bool no_kf_refused = created && !vault_open(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), error, sizeof error);
    if (created && !no_kf_refused) vault_close(&v);
    bool kf_opens = created && vault_open_kf(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), kpath, error, sizeof error);
    bool kf_flag = kf_opens && vault_has_keyfile(&v);
    if (kf_opens) vault_close(&v);
    bool blocked = !vault_password_ok("unbelievable", 12, false, said, sizeof said);
    const char *want = "password alone refused, password+keyfile opens, top-10k leaked password refused";
    snprintf(actual, sizeof actual, "%s",
             !kf_made ? "keyfile create failed" : !created ? error : !no_kf_refused ? "opened without keyfile"
             : !kf_flag ? "did not open with keyfile" : !blocked ? "leaked password not refused" : want);
    result(r, "F2", "keyfile binding and leaked-password blocklist", want, actual,
           kf_made && created && no_kf_refused && kf_flag && blocked, now_ms() - t);
}

/* Offline password health audit: leaked top-10k, weak (short/run), exact reuse, trashed exclusion, and zero secret leak. */
static void password_health_audit(Run *r)
{
    char path[1200], error[600], actual[700];
    snprintf(path, sizeof path, "%s/F3.vault", r->dir);
    Vault v;
    double t = now_ms();
    bool ok = vault_create_with(&v, path, PW_SAMPLE, strlen(PW_SAMPLE), SAMPLE_KIB, error, sizeof error);
    bool passed = false;
    if (ok) {
        static const char *const PW_LEAK = "unbelievable";
        static const char *const PW_SHORT = "x7#kP2";
        static const char *const PW_RUN = "abcdefghijkl";
        static const char *const PW_REUSE = "R9!mQ4#vL2$zX8";
        static const char *const PW_GOOD = "K3%nT7@wB5^pJ9";
        Json *i1 = vault_new_item(&v, ITEM_LOGIN, "LeakedSite");
        Json *i2 = vault_new_item(&v, ITEM_LOGIN, "ShortSite");
        Json *i3 = vault_new_item(&v, ITEM_LOGIN, "RunSite");
        Json *i4 = vault_new_item(&v, ITEM_LOGIN, "ReuseA");
        Json *i5 = vault_new_item(&v, ITEM_LOGIN, "ReuseB");
        Json *i6 = vault_new_item(&v, ITEM_LOGIN, "StrongSite");
        Json *i7 = vault_new_item(&v, ITEM_LOGIN, "TrashedReuse");
        if (i1 && i2 && i3 && i4 && i5 && i6 && i7) {
            item_set_password(&v, i1, PW_LEAK);
            item_set_password(&v, i2, PW_SHORT);
            item_set_password(&v, i3, PW_RUN);
            item_set_password(&v, i4, PW_REUSE);
            item_set_password(&v, i5, PW_REUSE);
            item_set_password(&v, i6, PW_GOOD);
            item_set_password(&v, i7, PW_GOOD);
            vault_trash(&v, i7, true);
        }
        Arena a = {0};
        VaultAuditSummary s = {0};
        Json *out = NULL;
        bool ran = vault_audit(&v, &a, &s, &out);
        Buf text = {0};
        if (ran && out) json_write(out, &text, 0);
        bool counts_ok = ran && s.logins == 6 && s.healthy == 1 && s.leaked == 1 && s.weak == 2 && s.reused == 2 && s.reuse_groups == 1;
        bool no_secret = text.data && !strstr(text.data, PW_LEAK) && !strstr(text.data, PW_SHORT) &&
                         !strstr(text.data, PW_RUN) && !strstr(text.data, PW_REUSE) && !strstr(text.data, PW_GOOD);
        passed = counts_ok && no_secret;
        if (!ran) snprintf(actual, sizeof actual, "vault_audit failed");
        else if (!counts_ok)
            snprintf(actual, sizeof actual, "counts logins=%zu healthy=%zu leaked=%zu weak=%zu reused=%zu groups=%zu",
                     s.logins, s.healthy, s.leaked, s.weak, s.reused, s.reuse_groups);
        else if (!no_secret) snprintf(actual, sizeof actual, "plaintext password leaked into audit output");
        else snprintf(actual, sizeof actual, "6 logins (1 healthy, 1 leaked, 2 weak, 2 reused, trashed ignored), zero secrets in output");
        buf_free(&text);
        arena_wipe(&a);
        vault_close(&v);
    } else {
        snprintf(actual, sizeof actual, "%s", error);
    }
    const char *want = "6 logins (1 healthy, 1 leaked, 2 weak, 2 reused, trashed ignored), zero secrets in output";
    result(r, "F3", "offline password health audit (leaked, weak, reused, zero secret leak)", want, actual, passed, now_ms() - t);
}

static void address_rule(Run *r)
{
    double t = now_ms();
    char *table = malloc(sizeof MATCH_TABLE + 1);
    if (!table) { result(r, "A1", "the address rule", "every row as the table says", "out of memory", false, 0); return; }
    memcpy(table, MATCH_TABLE, sizeof MATCH_TABLE);
    table[sizeof MATCH_TABLE] = 0;
    int rows = 0, wrong = 0;
    char first_wrong[300] = "";
    for (char *line = table, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (line[0] == '#' || !line[0]) continue;
        char *col[6] = {0};
        int n = 0;
        for (char *p = line, *tab; n < 6 && p; p = tab) {
            tab = strchr(p, '\t');
            if (tab) *tab++ = 0;
            col[n++] = p;
        }
        if (n < 6) continue;
        long match = strcmp(col[1], "-") ? atol(col[1]) : -1;
        bool want = !strncmp(col[5], "yes", 3), got = uri_matches(col[0], match, col[2]);
        rows++;
        if (got != want && !wrong++) snprintf(first_wrong, sizeof first_wrong, "%s on %s: %s", col[0], col[2], got ? "yes" : "no");
    }
    free(table);
    char actual[400], expected[100];
    snprintf(expected, sizeof expected, "all %d rows as the table says", rows);
    if (wrong) snprintf(actual, sizeof actual, "%d of %d rows differ, first %s", wrong, rows, first_wrong);
    else snprintf(actual, sizeof actual, "all %d rows as the table says", rows);
    result(r, "A1", "the address rule against its table of lookalikes, suffixes and rules", expected, actual, !wrong && rows > 0,
           now_ms() - t);
}

/* Where the samples go: DIR, else the vault's own folder (the storage it lives on), else the temporary folder. */
static const char *choose_folder(const char *dir, const char *vault, char *out, size_t size)
{
    struct stat st;
    if (dir && *dir) { snprintf(out, size, "%s", dir); return "the folder the app gave"; }
    if (vault) {
        snprintf(out, size, "%s", vault);
        char *slash = strrchr(out, '/');
        if (slash && slash != out) {
            *slash = 0;
            if (!stat(out, &st) && S_ISDIR(st.st_mode)) return "the vault's own folder";
        }
    }
    const char *t = getenv("TMPDIR");
    snprintf(out, size, "%s", t && *t ? t : "/tmp");
    return "the temporary folder";
}

bool selftest_run(const char *dir, const char *vault, uint32_t memory_kib, const char *version, const char *platform,
                  const Json *extra, Arena *a, Json **out)
{
    Run r = {.a = a};
    if (!(r.tests = json_new(a, J_ARRAY))) return false;
    char folder[900];
    const char *where = choose_folder(dir, vault, folder, sizeof folder);
    snprintf(r.dir, sizeof r.dir, "%s/vault-self-test", folder);
    remove_tree(r.dir);
    if (mkdir(r.dir, 0700) && errno != EEXIST) return false;
    char head[600], date[32];
    vault_now(date);
    snprintf(head, sizeof head, "vault self-test\nversion %s\nplatform %s\nUnicode %s\nrun %.16s UTC\nsamples written in %s\n\n",
             version ? version : "", platform ? platform : "", nfc_unicode_version(), date, where);
    buf_str(&r.text, head);
    Buf facts = {0};
    uint32_t own_kib = 0;
    if (vault) {
        vault_facts(vault, (int64_t)time(NULL), &facts, &own_kib);
        buf_str(&r.text, "this device's vault (its header and backups only: nothing inside it was read)\n");
        buf_str(&r.text, facts.data ? facts.data : "");
        buf_str(&r.text, "\n");
    }
    if (!memory_kib) memory_kib = own_kib ? own_kib : VAULT_MEMORY_KIB;
    double t = now_ms();
    known_answers(&r);
    double mib = -1, key_ms = key_setting(&r, memory_kib, &mib);
    goldens(&r);
    double save_ms = saves(&r);
    many(&r);
    conflict(&r);
    waits(&r);
    randomness(&r);
    address_rule(&r);
    minimum(&r);
    pq_format4(&r);
    keyfile_and_blocklist(&r);
    password_health_audit(&r);
    for (const Json *e = extra && extra->type == J_ARRAY ? extra->child : NULL; e; e = e->next) {
        const char *id = json_string(e, "id"), *what = json_string(e, "what");
        if (!id || !what) continue;
        const char *expected = json_string(e, "expected"), *actual = json_string(e, "actual");
        result(&r, id, what, expected ? expected : "", actual ? actual : "", json_bool(e, "pass"), (double)json_int(e, "ms", 0));
    }
    remove_tree(r.dir);
    char tail[400];
    char all[32], unlock[32], save[32];
    snprintf(tail, sizeof tail, "\n%d passed, %d failed in %s\nunlock takes %s and a save %s on this device\n",
             r.passed, r.failed, duration(now_ms() - t, all), duration(key_ms, unlock), duration(save_ms, save));
    buf_str(&r.text, tail);
    Json *o = json_new(a, J_OBJECT);
    if (!o || r.text.failed || facts.failed) { buf_free(&r.text); buf_free(&facts); return false; }
    json_add(o, "version", json_new_string(a, version ? version : ""), a);
    json_add(o, "platform", json_new_string(a, platform ? platform : ""), a);
    json_add(o, "unicode", json_new_string(a, nfc_unicode_version()), a);
    json_add(o, "passed", number(a, r.passed), a);
    json_add(o, "failed", number(a, r.failed), a);
    json_add(o, "key_ms", number(a, key_ms), a);
    json_add(o, "key_mib", number(a, mib), a);
    json_add(o, "save_ms", number(a, save_ms), a);
    json_add(o, "vault", facts.data ? json_new_string(a, facts.data) : json_new(a, J_NULL), a);
    buf_free(&facts);
    json_add(o, "tests", r.tests, a);
    json_add(o, "report", json_new_string(a, r.text.data ? r.text.data : ""), a);
    buf_free(&r.text);
    *out = o;
    return true;
}
