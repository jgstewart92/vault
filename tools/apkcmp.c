/* tools/apkcmp.c (release/sign.sh) SIGNED UNSIGNED: every entry of UNSIGNED is in SIGNED with the same
   name, method, CRC, uncompressed size and raw (compressed) bytes; SIGNED holds nothing else but the JAR-signature
   entries under META-INF/ (.SF, .RSA, .EC, .DSA, MANIFEST.MF). Pure C23, zero external libraries. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_APK_BYTES = 256u * 1024u * 1024u };

typedef struct {
    char *name;
    uint16_t method;
    uint32_t crc;
    uint32_t comp_size;
    uint32_t uncomp_size;
    size_t raw_off;
    bool matched;
} ZipEntry;

typedef struct {
    uint8_t *data;
    size_t size;
    ZipEntry *entries;
    size_t count;
} ZipFile;

static uint16_t u16le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t u32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void zip_free(ZipFile *z)
{
    if (z->entries) {
        for (size_t i = 0; i < z->count; i++) free(z->entries[i].name);
        free(z->entries);
    }
    free(z->data);
    memset(z, 0, sizeof *z);
}

static bool zip_open(const char *path, ZipFile *z)
{
    memset(z, 0, sizeof *z);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "apkcmp: cannot open %s\n", path); return false; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long n = ftell(f);
    if (n < 22 || (size_t)n > MAX_APK_BYTES || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "apkcmp: bad size for %s\n", path);
        fclose(f);
        return false;
    }
    z->data = malloc((size_t)n);
    if (!z->data) { fclose(f); return false; }
    z->size = fread(z->data, 1, (size_t)n, f);
    fclose(f);
    if (z->size != (size_t)n) { zip_free(z); return false; }

    /* Locate End of Central Directory (signature 0x06054b50) with exact comment length. */
    size_t min_pos = z->size > 65557 ? z->size - 65557 : 0;
    size_t eocd = SIZE_MAX;
    for (size_t pos = z->size - 22; ; pos--) {
        if (u32le(z->data + pos) == 0x06054b50u) {
            uint16_t clen = u16le(z->data + pos + 20);
            if (pos + 22 + clen == z->size) { eocd = pos; break; }
        }
        if (pos == min_pos) break;
    }
    if (eocd == SIZE_MAX) {
        fprintf(stderr, "apkcmp: no valid EOCD in %s\n", path);
        zip_free(z);
        return false;
    }

    uint16_t disk = u16le(z->data + eocd + 4);
    uint16_t cd_disk = u16le(z->data + eocd + 6);
    uint16_t count = u16le(z->data + eocd + 10);
    uint32_t cd_size = u32le(z->data + eocd + 12);
    uint32_t cd_off = u32le(z->data + eocd + 16);
    if (disk != 0 || cd_disk != 0 || count == 0xFFFFu || cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu ||
        (size_t)cd_off + (size_t)cd_size > eocd) {
        fprintf(stderr, "apkcmp: unsupported or corrupt central directory in %s\n", path);
        zip_free(z);
        return false;
    }

    z->entries = calloc(count, sizeof(ZipEntry));
    if (!z->entries) { zip_free(z); return false; }

    size_t pos = cd_off;
    size_t end = (size_t)cd_off + (size_t)cd_size;
    for (size_t i = 0; i < count; i++) {
        if (pos + 46 > end || u32le(z->data + pos) != 0x02014b50u) {
            fprintf(stderr, "apkcmp: corrupt central directory header %zu in %s\n", i, path);
            zip_free(z);
            return false;
        }
        uint16_t method = u16le(z->data + pos + 10);
        uint32_t crc = u32le(z->data + pos + 16);
        uint32_t csize = u32le(z->data + pos + 20);
        uint32_t usize = u32le(z->data + pos + 24);
        uint16_t nlen = u16le(z->data + pos + 28);
        uint16_t elen = u16le(z->data + pos + 30);
        uint16_t clen = u16le(z->data + pos + 32);
        uint32_t lhoff = u32le(z->data + pos + 42);
        if (pos + 46 + nlen + elen + clen > end) {
            fprintf(stderr, "apkcmp: truncated central directory entry %zu in %s\n", i, path);
            zip_free(z);
            return false;
        }
        char *name = malloc((size_t)nlen + 1);
        if (!name) { zip_free(z); return false; }
        memcpy(name, z->data + pos + 46, nlen);
        name[nlen] = '\0';
        if (memchr(name, '\0', nlen) != NULL) {
            free(name);
            fprintf(stderr, "apkcmp: NUL byte in entry name in %s\n", path);
            zip_free(z);
            return false;
        }
        for (size_t j = 0; j < z->count; j++) {
            if (strcmp(z->entries[j].name, name) == 0) {
                fprintf(stderr, "apkcmp: duplicate entry %s in %s\n", name, path);
                free(name);
                zip_free(z);
                return false;
            }
        }
        if ((size_t)lhoff + 30 > z->size || u32le(z->data + lhoff) != 0x04034b50u) {
            fprintf(stderr, "apkcmp: bad local file header for %s in %s\n", name, path);
            free(name);
            zip_free(z);
            return false;
        }
        uint16_t lnlen = u16le(z->data + lhoff + 26);
        uint16_t lelen = u16le(z->data + lhoff + 28);
        size_t raw_off = (size_t)lhoff + 30 + (size_t)lnlen + (size_t)lelen;
        if (raw_off > z->size || (size_t)csize > z->size - raw_off) {
            fprintf(stderr, "apkcmp: payload out of bounds for %s in %s\n", name, path);
            free(name);
            zip_free(z);
            return false;
        }
        z->entries[z->count++] = (ZipEntry){
            .name = name,
            .method = method,
            .crc = crc,
            .comp_size = csize,
            .uncomp_size = usize,
            .raw_off = raw_off,
            .matched = false,
        };
        pos += 46 + (size_t)nlen + (size_t)elen + (size_t)clen;
    }
    return true;
}

static bool is_sig_entry(const char *name)
{
    if (strncmp(name, "META-INF/", 9) != 0) return false;
    const char *base = name + 9;
    if (!*base || strchr(base, '/') != NULL) return false;
    if (strcmp(base, "MANIFEST.MF") == 0) return true;
    const char *dot = strrchr(base, '.');
    if (!dot || dot == base) return false;
    return strcmp(dot, ".SF") == 0 || strcmp(dot, ".RSA") == 0 ||
           strcmp(dot, ".EC") == 0 || strcmp(dot, ".DSA") == 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: apkcmp SIGNED UNSIGNED\n");
        return 2;
    }
    ZipFile s, u;
    if (!zip_open(argv[1], &s)) return 1;
    if (!zip_open(argv[2], &u)) { zip_free(&s); return 1; }

    size_t bad = 0;
    for (size_t i = 0; i < u.count; i++) {
        ZipEntry *ue = &u.entries[i];
        ZipEntry *se = NULL;
        for (size_t j = 0; j < s.count; j++) {
            if (!s.entries[j].matched && strcmp(s.entries[j].name, ue->name) == 0) {
                se = &s.entries[j];
                break;
            }
        }
        if (!se) {
            printf("missing in signed: %s\n", ue->name);
            bad++;
            continue;
        }
        se->matched = true;
        if (ue->method != se->method || ue->crc != se->crc ||
            ue->uncomp_size != se->uncomp_size || ue->comp_size != se->comp_size ||
            memcmp(u.data + ue->raw_off, s.data + se->raw_off, ue->comp_size) != 0) {
            printf("differs: %s\n", ue->name);
            bad++;
        }
    }

    for (size_t j = 0; j < s.count; j++) {
        if (s.entries[j].matched) continue;
        if (is_sig_entry(s.entries[j].name)) {
            printf("signature entry: %s\n", s.entries[j].name);
        } else {
            printf("extra in signed: %s\n", s.entries[j].name);
            bad++;
        }
    }

    printf("apkcmp %s %zu entries compared, %zu differ\n", bad ? "FAIL" : "PASS", u.count, bad);
    zip_free(&s);
    zip_free(&u);
    return bad ? 1 : 0;
}
