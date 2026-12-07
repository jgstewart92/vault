/* tools/palette.c [--check] [PALETTE_JSON]: vault's colors on every platform, generated from one palette file
   (PALETTE_JSON, default peers/palette.json: its standard's name and the values), so no platform carries a copied
   value: Android's Palette.java and res/values/palette.xml, the iPhone's Shared/Palette.h, the extension's
   firefox/palette.css (each role a CSS variable --palette-ROLE). --check writes nothing and fails when a generated
   file differs from what the palette makes. */
#include "json.h"
#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool slurp(const char *path, char **out, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    char *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return false; }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    if (got != (size_t)n) { free(buf); return false; }
    buf[n] = '\0';
    *out = buf;
    *len = (size_t)n;
    return true;
}

static bool hex6_upper(const char *in, char out[7])
{
    if (!in) return false;
    if (*in == '#') in++;
    if (strlen(in) != 6) return false;
    for (int i = 0; i < 6; i++) {
        unsigned char c = (unsigned char)in[i];
        if (!isxdigit(c)) return false;
        out[i] = (char)toupper(c);
    }
    out[6] = '\0';
    return true;
}

static void add_upper(Buf *b, const char *s)
{
    for (; *s; s++) {
        char c = (char)toupper((unsigned char)*s);
        buf_add(b, &c, 1);
    }
}

static void add_css_key(Buf *b, const char *s)
{
    for (; *s; s++) {
        char c = (*s == '_') ? '-' : *s;
        buf_add(b, &c, 1);
    }
}

static void find_root(char root[PATH_MAX])
{
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *slash = strrchr(exe, '/');
        if (slash) {
            *slash = '\0';
            char *parent = strrchr(exe, '/');
            if (parent && strcmp(parent + 1, "build") == 0) {
                *parent = '\0';
                snprintf(root, PATH_MAX, "%s", exe[0] ? exe : "/");
                return;
            }
        }
    }
    if (!getcwd(root, PATH_MAX)) snprintf(root, PATH_MAX, ".");
}

int main(int argc, char **argv)
{
    bool check = false;
    const char *src_arg = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--check") == 0) check = true;
        else if (!src_arg) src_arg = argv[i];
        else {
            fprintf(stderr, "usage: palette [--check] [PALETTE_JSON]\n");
            return 2;
        }
    }

    char root[PATH_MAX];
    find_root(root);
    char src_default[PATH_MAX + 64];
    const char *src = src_arg;
    if (!src) {
        snprintf(src_default, sizeof src_default, "%s/peers/palette.json", root);
        src = src_default;
    }

    char *raw = NULL;
    size_t raw_len = 0;
    if (!slurp(src, &raw, &raw_len)) {
        fprintf(stderr, "palette: cannot read %s\n", src);
        return 1;
    }

    Arena a = {0};
    char err[256] = "";
    Json *doc = json_parse(&a, raw, raw_len, err, sizeof err);
    free(raw);
    if (!doc || doc->type != J_OBJECT) {
        fprintf(stderr, "palette: %s: %s\n", src, err[0] ? err : "not a JSON object");
        arena_wipe(&a);
        return 1;
    }

    const char *std = json_string(doc, "standard");
    Json *vals = json_get(doc, "values");
    if (!std || !*std || !vals || vals->type != J_OBJECT || !vals->child) {
        fprintf(stderr, "palette: %s missing standard or values\n", src);
        arena_wipe(&a);
        return 1;
    }

    char head[256];
    snprintf(head, sizeof head,
             "Generated from palette.json (%s) by tools/palette.c. Do not edit: run ./build/palette.", std);

    Buf b_java = {0}, b_xml = {0}, b_h = {0}, b_css = {0};
    buf_str(&b_java, "package org.jste.vault;\n\n/** ");
    buf_str(&b_java, head);
    buf_str(&b_java, " */\nfinal class Palette {\n    private Palette() {}\n    static final String STANDARD = \"");
    buf_str(&b_java, std);
    buf_str(&b_java, "\";\n");

    buf_str(&b_xml, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- ");
    buf_str(&b_xml, head);
    buf_str(&b_xml, " -->\n<resources>\n");

    buf_str(&b_h, "/* ");
    buf_str(&b_h, head);
    buf_str(&b_h, " */\n#ifndef VAULT_PALETTE_H\n#define VAULT_PALETTE_H\n#define GUI_STANDARD \"");
    buf_str(&b_h, std);
    buf_str(&b_h, "\"\n");

    buf_str(&b_css, "/* ");
    buf_str(&b_css, head);
    buf_str(&b_css, " */\n:root {\n");

    for (Json *kv = vals->child; kv; kv = kv->next) {
        char rgb[7];
        if (kv->type != J_STRING || !kv->key || !hex6_upper(kv->text, rgb)) {
            fprintf(stderr, "palette: %s = %s is not #RRGGBB\n",
                    kv->key ? kv->key : "(null)", kv->type == J_STRING ? kv->text : "(non-string)");
            buf_free(&b_java); buf_free(&b_xml); buf_free(&b_h); buf_free(&b_css);
            arena_wipe(&a);
            return 1;
        }
        buf_str(&b_java, "    static final int ");
        add_upper(&b_java, kv->key);
        buf_str(&b_java, " = 0xFF");
        buf_str(&b_java, rgb);
        buf_str(&b_java, ";\n");

        buf_str(&b_xml, "    <color name=\"");
        buf_str(&b_xml, kv->key);
        buf_str(&b_xml, "\">#");
        buf_str(&b_xml, rgb);
        buf_str(&b_xml, "</color>\n");

        buf_str(&b_h, "#define GUI_");
        add_upper(&b_h, kv->key);
        buf_str(&b_h, " 0x");
        buf_str(&b_h, rgb);
        buf_str(&b_h, "u\n");

        buf_str(&b_css, "  --palette-");
        add_css_key(&b_css, kv->key);
        buf_str(&b_css, ": #");
        buf_str(&b_css, rgb);
        buf_str(&b_css, ";\n");
    }

    buf_str(&b_java, "}\n");
    buf_str(&b_xml, "</resources>\n");
    buf_str(&b_h, "#endif\n");
    buf_str(&b_css, "}\n");

    struct {
        const char *rel;
        Buf *buf;
    } outputs[4] = {
        { "android/src/org/jste/vault/Palette.java", &b_java },
        { "android/res/values/palette.xml",          &b_xml },
        { "ios/Shared/Palette.h",                    &b_h },
        { "firefox/palette.css",                     &b_css },
    };

    int stale = 0;
    for (size_t i = 0; i < 4; i++) {
        if (outputs[i].buf->failed) {
            fprintf(stderr, "palette: out of memory\n");
            stale = 1;
            break;
        }
        char path[PATH_MAX + 64], tmp[PATH_MAX + 80];
        snprintf(path, sizeof path, "%s/%s", root, outputs[i].rel);
        char *now = NULL;
        size_t now_len = 0;
        bool has = slurp(path, &now, &now_len);
        bool same = has && now_len == outputs[i].buf->size &&
                    memcmp(now, outputs[i].buf->data, now_len) == 0;
        free(now);
        if (same) continue;
        if (check) {
            printf("palette FAIL %s is not what %s makes: run ./build/palette\n", outputs[i].rel, src);
            stale++;
        } else {
            snprintf(tmp, sizeof tmp, "%s.new", path);
            FILE *f = fopen(tmp, "wb");
            if (!f || fwrite(outputs[i].buf->data, 1, outputs[i].buf->size, f) != outputs[i].buf->size ||
                fclose(f) != 0 || rename(tmp, path) != 0) {
                if (f) fclose(f);
                unlink(tmp);
                fprintf(stderr, "palette: failed to write %s\n", path);
                stale = 1;
                break;
            }
            printf("palette wrote %s\n", outputs[i].rel);
        }
    }

    buf_free(&b_java); buf_free(&b_xml); buf_free(&b_h); buf_free(&b_css);
    arena_wipe(&a);
    if (check) {
        if (stale) return 1;
        printf("palette PASS 4 generated files match %s\n", src);
    }
    return stale ? 1 : 0;
}
