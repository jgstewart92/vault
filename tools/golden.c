/* golden DIR: the sample vault files test/golden/ holds, made once and kept as they are, so every later
   version is checked against files the earlier ones wrote. Each has a small key setting (1 MiB) so a phone opens all
   of them in a moment; the contents are made up. Linked with the core as it was when a file was made: v1-typed.vault
   with the core before passwords were keyed in NFC (it keys the bytes as typed). */
#include "vault.h"
#include "tools.h"
#include <stdio.h>
#include <string.h>

static Json *login(Vault *v, const char *name, const char *user, const char *pass, const char *uri)
{
    Json *it = vault_new_item(v, ITEM_LOGIN, name);
    Json *l = json_get(it, "login");
    json_set_string(&v->arena, l, "username", user);
    json_set_string(&v->arena, l, "password", pass);
    Json *u = json_new(&v->arena, J_OBJECT);
    json_add(u, "match", json_new(&v->arena, J_NULL), &v->arena);
    json_add(u, "uri", json_new_string(&v->arena, uri), &v->arena);
    json_add(json_get(l, "uris"), NULL, u, &v->arena);
    return it;
}

static int make(const char *dir, const char *file, const char *password, bool items)
{
    char path[4096], error[600];
    snprintf(path, sizeof path, "%s/%s", dir, file);
    Vault v;
    if (!vault_create(&v, path, password, strlen(password), error, sizeof error) ||
        !vault_change_password(&v, password, strlen(password), 1024, error, sizeof error)) {
        fprintf(stderr, "%s: %s\n", file, error);
        return 1;
    }
    if (items) {
        Json *f = vault_new_folder(&v, "Work");
        Json *a = login(&v, "Alpha", "alpha@example.com", "golden-alpha-1", "https://alpha.example");
        json_set_string(&v.arena, a, "folderId", json_string(f, "id"));
        login(&v, "Beta", "beta", "golden-beta-2", "https://beta.example/login");
        login(&v, "Gamma", "gamma", "golden-gamma-3", "androidapp://com.example.gamma");
        Json *n = vault_new_item(&v, ITEM_NOTE, "A note");
        json_set_string(&v.arena, n, "notes", "Line one\nLine two: caf\xc3\xa9");
    } else login(&v, "Only", "only", "golden-only", "https://only.example");
    bool ok = vault_save(&v, error, sizeof error);
    vault_close(&v);
    if (!ok) { fprintf(stderr, "%s: %s\n", file, error); return 1; }
    printf("%s\n", path);
    return 0;
}

/* v2-code.vault: format 2, its master password and a recovery code made from fixed bytes (so its text is known). */
static int make2(const char *dir)
{
    char path[4096], error[600], code[VAULT_CODE_TEXT];
    snprintf(path, sizeof path, "%s/v2-code.vault", dir);
    Vault v;
    const uint8_t fixed[18] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18};
    if (!vault_create(&v, path, "golden v2", 9, error, sizeof error) || !vault_change_password(&v, "golden v2", 9, 1024, error, sizeof error)) {
        fprintf(stderr, "v2-code.vault: %s\n", error);
        return 1;
    }
    login(&v, "Only", "only", "golden-only", "https://only.example");
    bool ok = vault_save(&v, error, sizeof error) && vault_code_new(&v, fixed, 1024, code, error, sizeof error) &&
              vault_code_keep(&v, error, sizeof error);
    vault_close(&v);
    if (!ok) { fprintf(stderr, "v2-code.vault: %s\n", error); return 1; }
    printf("%s (code %s)\n", path, code);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: golden DIR now|typed|v2\n"); return 2; }
    if (!strcmp(argv[2], "v2")) return make2(argv[1]);
    if (!strcmp(argv[2], "typed"))   /* the password in decomposed form, keyed as typed */
        return make(argv[1], "v1-typed.vault", "cafe\xcc\x81 cre\xcc\x80me", false);
    int bad = make(argv[1], "v1-plain.vault", "golden one", true);
    bad |= make(argv[1], "v1-latin.vault", "Gr\xc3\xbc\xc3\x9f" "e, J\xc3\xbcrgen \xe2\x98\x95", false);
    bad |= make(argv[1], "v1-scripts.vault", "\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c \xce\xba\xcf\x89\xce\xb4\xce\xb9\xce\xba\xcf\x8c\xcf\x82 "
                                             "\xe5\xaf\x86\xe7\xa0\x81 \xf0\x9f\x94\x91", false);
    return bad;
}
