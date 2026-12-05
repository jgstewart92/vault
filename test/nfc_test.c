/* nfc_test NormalizationTest.txt: Unicode's own conformance file for NFC (c2 = NFC(c1) = NFC(c2) = NFC(c3) and
   c4 = NFC(c4) = NFC(c5) on every line), the same version as nfc_tables.h, and every character Part 1 doesn't list
   staying as it is. */
#include "nfc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t field(const char *s, char *out)   /* "0044 0307" -> UTF-8 */
{
    size_t n = 0;
    while (*s && *s != ';') {
        char *end;
        unsigned long c = strtoul(s, &end, 16);
        if (end == s) { s++; continue; }
        s = end;
        if (c < 0x80) out[n++] = (char)c;
        else if (c < 0x800) { out[n++] = (char)(0xC0 | c >> 6); out[n++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out[n++] = (char)(0xE0 | c >> 12); out[n++] = (char)(0x80 | (c >> 6 & 0x3F)); out[n++] = (char)(0x80 | (c & 0x3F)); }
        else { out[n++] = (char)(0xF0 | c >> 18); out[n++] = (char)(0x80 | (c >> 12 & 0x3F)); out[n++] = (char)(0x80 | (c >> 6 & 0x3F)); out[n++] = (char)(0x80 | (c & 0x3F)); }
    }
    return n;
}

static bool is_nfc(const char *in, size_t n, const char *want, size_t wn)
{
    char out[512];
    size_t on;
    return nfc(in, n, out, &on) && on == wn && !memcmp(out, want, wn);
}

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    if (!f) { printf("nfc FAIL no NormalizationTest.txt given\n"); return 1; }
    char line[2048], c[5][256];
    size_t len[5];
    long lines = 0, failures = 0, part = -1;
    static unsigned char listed[0x110000];
    char version[32] = "";
    while (fgets(line, sizeof line, f)) {
        if (!lines && sscanf(line, "# NormalizationTest-%31[0-9.]", version) == 1) {
            size_t vn = strlen(version);
            if (vn && version[vn - 1] == '.') version[vn - 1] = 0;
        }
        if (line[0] == '@') { part = strtol(line + 5, NULL, 10); continue; }
        if (line[0] == '#' || line[0] == '\n') continue;
        const char *p = line;
        for (int k = 0; k < 5; k++) {
            len[k] = field(p, c[k]);
            p = strchr(p, ';');
            if (!p) break;
            p++;
        }
        if (part == 1) listed[strtoul(line, NULL, 16)] = 1;
        lines++;
        bool ok = is_nfc(c[0], len[0], c[1], len[1]) && is_nfc(c[1], len[1], c[1], len[1]) && is_nfc(c[2], len[2], c[1], len[1]) &&
                  is_nfc(c[3], len[3], c[3], len[3]) && is_nfc(c[4], len[4], c[3], len[3]);
        if (!ok && failures++ < 10) printf("FAIL line: %s", line);
    }
    fclose(f);
    long others = 0;
    for (unsigned long u = 0; u < 0x110000; u++) {
        if (listed[u] || (u >= 0xD800 && u <= 0xDFFF)) continue;
        char one[8];
        size_t n = field((char[16]){0}, one);
        char hex[16];
        snprintf(hex, sizeof hex, "%lX", u);
        n = field(hex, one);
        if (!is_nfc(one, n, one, n) && failures++ < 10) printf("FAIL U+%04lX changes\n", u);
        others++;
    }
    char out[16];
    size_t on;
    bool bad = !nfc("\xff", 1, out, &on) && !nfc("\xc0\xaf", 2, out, &on) && !nfc("\xed\xa0\x80", 3, out, &on) && !nfc("\xe2\x82", 2, out, &on);
    if (!bad && failures++ < 10) printf("FAIL a byte string that is not UTF-8 was taken\n");
    if (strcmp(version, nfc_unicode_version())) { printf("FAIL the test file is Unicode %s, the tables %s\n", version, nfc_unicode_version()); failures++; }
    if (failures || !lines) { printf("nfc FAIL %ld of %ld lines and %ld single characters\n", failures, lines, others); return 1; }
    printf("nfc PASS %ld lines of Unicode %s's NormalizationTest and %ld characters left as they are\n", lines, version, others);
    return 0;
}
