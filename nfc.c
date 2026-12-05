#include "nfc.h"
#include "crypto.h"
#include <stdlib.h>
#include <string.h>
#include "nfc_tables.h"

enum { S_BASE = 0xAC00, L_BASE = 0x1100, V_BASE = 0x1161, T_BASE = 0x11A7, L_COUNT = 19, V_COUNT = 21, T_COUNT = 28,
       N_COUNT = V_COUNT * T_COUNT, S_COUNT = L_COUNT * N_COUNT };

const char *nfc_unicode_version(void) { return NFC_UNICODE; }

static uint8_t combining_class(uint32_t c)
{
    size_t lo = 0, hi = sizeof NFC_CCC / sizeof *NFC_CCC;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (NFC_CCC[mid].c == c) return NFC_CCC[mid].ccc;
        if (NFC_CCC[mid].c < c) lo = mid + 1; else hi = mid;
    }
    return 0;
}

static bool decomposition(uint32_t c, uint32_t *a, uint32_t *b)
{
    size_t lo = 0, hi = sizeof NFC_DECOMP / sizeof *NFC_DECOMP;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (NFC_DECOMP[mid].c == c) { *a = NFC_DECOMP[mid].a; *b = NFC_DECOMP[mid].b; return true; }
        if (NFC_DECOMP[mid].c < c) lo = mid + 1; else hi = mid;
    }
    return false;
}

static uint32_t composite(uint32_t a, uint32_t b)
{
    if (a >= L_BASE && a < L_BASE + L_COUNT && b >= V_BASE && b < V_BASE + V_COUNT)
        return S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT;
    if (a >= S_BASE && a < S_BASE + S_COUNT && (a - S_BASE) % T_COUNT == 0 && b > T_BASE && b < T_BASE + T_COUNT)
        return a + (b - T_BASE);
    size_t lo = 0, hi = sizeof NFC_COMPOSE / sizeof *NFC_COMPOSE;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (NFC_COMPOSE[mid].a == a && NFC_COMPOSE[mid].b == b) return NFC_COMPOSE[mid].c;
        if (NFC_COMPOSE[mid].a < a || (NFC_COMPOSE[mid].a == a && NFC_COMPOSE[mid].b < b)) lo = mid + 1; else hi = mid;
    }
    return 0;
}

/* The full canonical decomposition of c appended at out[*n] (at most 4 code points for any character). */
static void decompose(uint32_t c, uint32_t *out, size_t *n)
{
    if (c >= S_BASE && c < S_BASE + S_COUNT) {
        uint32_t s = c - S_BASE;
        out[(*n)++] = L_BASE + s / N_COUNT;
        out[(*n)++] = V_BASE + s % N_COUNT / T_COUNT;
        if (s % T_COUNT) out[(*n)++] = T_BASE + s % T_COUNT;
        return;
    }
    uint32_t a, b;
    if (!decomposition(c, &a, &b)) { out[(*n)++] = c; return; }
    decompose(a, out, n);
    if (b) decompose(b, out, n);
}

size_t utf8_get(const unsigned char *s, size_t size, size_t i, uint32_t *c)
{
    unsigned char b = s[i];
    size_t need;
    uint32_t v, least;
    if (b < 0x80) { *c = b; return 1; }
    if (b >= 0xC2 && b <= 0xDF) { need = 1; v = b & 0x1F; least = 0x80; }
    else if (b >= 0xE0 && b <= 0xEF) { need = 2; v = b & 0x0F; least = 0x800; }
    else if (b >= 0xF0 && b <= 0xF4) { need = 3; v = b & 0x07; least = 0x10000; }
    else return 0;
    for (size_t k = 1; k <= need; k++) {
        if (i + k >= size || (s[i + k] & 0xC0) != 0x80) return 0;
        v = v << 6 | (s[i + k] & 0x3F);
    }
    if (v < least || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 0;
    *c = v;
    return need + 1;
}

size_t utf8_put(uint32_t c, char *out)
{
    if (c < 0x80) { out[0] = (char)c; return 1; }
    if (c < 0x800) { out[0] = (char)(0xC0 | c >> 6); out[1] = (char)(0x80 | (c & 0x3F)); return 2; }
    if (c < 0x10000) {
        out[0] = (char)(0xE0 | c >> 12); out[1] = (char)(0x80 | (c >> 6 & 0x3F)); out[2] = (char)(0x80 | (c & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | c >> 18); out[1] = (char)(0x80 | (c >> 12 & 0x3F)); out[2] = (char)(0x80 | (c >> 6 & 0x3F));
    out[3] = (char)(0x80 | (c & 0x3F));
    return 4;
}

static bool normalize(const char *in, size_t size, char *out, size_t *out_size, bool compose)
{
    const unsigned char *s = (const unsigned char *)in;
    uint32_t *cp = malloc((4 * size + 1) * sizeof *cp);
    if (!cp) return false;
    size_t n = 0;
    for (size_t i = 0; i < size;) {
        uint32_t c;
        size_t used = utf8_get(s, size, i, &c);
        if (!used) { wipe(cp, (4 * size + 1) * sizeof *cp); free(cp); return false; }
        decompose(c, cp, &n);
        i += used;
    }
    /* canonical order: within each run of non-starters, a stable sort by combining class */
    for (size_t i = 1; i < n; i++) {
        uint8_t k = combining_class(cp[i]);
        if (!k) continue;
        for (size_t j = i; j > 0; j--) {
            uint8_t before = combining_class(cp[j - 1]);
            if (!before || before <= k) break;
            uint32_t t = cp[j]; cp[j] = cp[j - 1]; cp[j - 1] = t;
        }
    }
    /* canonical composition (UAX #15's algorithm): each character joins the last starter unless something between
       blocks it; two adjacent starters may join too */
    size_t kept = compose ? 0 : n;
    if (n && compose) {
        size_t starter = 0;
        int last = combining_class(cp[0]) ? 256 : 0;
        kept = 1;
        for (size_t i = 1; i < n; i++) {
            uint32_t c = cp[i];
            int k = combining_class(c);
            uint32_t joined = composite(cp[starter], c);
            if (joined && (last < k || last == 0)) { cp[starter] = joined; continue; }
            if (!k) starter = kept;
            last = k;
            cp[kept++] = c;
        }
    }
    size_t o = 0;
    for (size_t i = 0; i < kept; i++) o += utf8_put(cp[i], out + o);
    *out_size = o;
    wipe(cp, (4 * size + 1) * sizeof *cp);
    free(cp);
    return true;
}

bool nfc(const char *in, size_t size, char *out, size_t *out_size) { return normalize(in, size, out, out_size, true); }
bool nfd(const char *in, size_t size, char *out, size_t *out_size) { return normalize(in, size, out, out_size, false); }
