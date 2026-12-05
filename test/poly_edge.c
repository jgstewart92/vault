/* poly_edge: vault's poly1305 against OpenSSL's on inputs whose accumulator ends in [p, 2^130) or wraps past 2^130, the cases
   random keys never reach (RFC 8439 appendix A.3 vectors 5-11 are of this kind; their tags here come from OpenSSL, not from memory).
   r = 1 (key bytes 0-15 = 01 00 ...): h is the plain sum of the blocks (2^128 + m each), so three blocks summing to 2^130 - 5 + d
   (d 0..4) end exactly at p + d; four and more blocks wrap. Exit 0 when every tag agrees. */
#include "crypto.h"
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned __int128 u128;
static int bad, total;
static uint64_t st = 0x9e3779b97f4a7c15ull;
static uint64_t next(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st; }
static void put128(uint8_t *p, u128 v) { for (int i = 0; i < 16; i++) p[i] = (uint8_t)(v >> (8 * i)); }

static void ossl(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t tag[16])
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    EVP_MAC_CTX *c = EVP_MAC_CTX_new(mac);
    size_t out = 0;
    if (!mac || !c || !EVP_MAC_init(c, key, 32, NULL) || !EVP_MAC_update(c, m, n) || !EVP_MAC_final(c, tag, &out, 16) || out != 16) { fprintf(stderr, "OpenSSL Poly1305 failed\n"); exit(2); }
    EVP_MAC_CTX_free(c);
    EVP_MAC_free(mac);
}

static void one(const char *what, const uint8_t key[32], const uint8_t *m, size_t n)
{
    uint8_t a[16], b[16];
    poly1305(key, m, n, a);
    ossl(key, m, n, b);
    total++;
    if (memcmp(a, b, 16)) {
        if (bad++ < 8) {
            printf("DIFF %s (%zu bytes): vault ", what, n);
            for (int i = 0; i < 16; i++) printf("%02x", a[i]);
            printf(" openssl ");
            for (int i = 0; i < 16; i++) printf("%02x", b[i]);
            printf("\n");
        }
    }
}

int main(void)
{
    uint8_t key[32], m[256];
    /* RFC 8439 A.3 #5-#11 shapes: r = 2 or 1, s = 0 or all ones, blocks of ff, fe, fb and the wrap cases */
    memset(key, 0, 32), key[0] = 2;
    memset(m, 0xff, 16); one("A.3#5 r=2 ff*16", key, m, 16);
    memset(key + 16, 0xff, 16); memset(m, 0, 16); m[0] = 2; one("A.3#6 r=2 s=ff 02", key, m, 16);
    memset(key, 0, 32), key[0] = 1;
    memset(m, 0xff, 16); m[16] = 0xf0; memset(m + 17, 0xff, 15); m[32] = 0x11; memset(m + 33, 0, 15); one("A.3#7", key, m, 48);
    memset(m, 0xff, 16); m[16] = 0xfb; memset(m + 17, 0xfe, 15); memset(m + 32, 0x01, 16); one("A.3#8", key, m, 48);
    memset(key, 0, 32), key[0] = 2; memset(m, 0xff, 16); m[0] = 0xfd; one("A.3#9", key, m, 16);
    memset(key, 0, 32), key[0] = 1, key[8] = 4;
    static const uint8_t v10[64] = {0xe3, 0x35, 0x94, 0xd7, 0x50, 0x5e, 0x43, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0x33, 0x94, 0xd7, 0x50, 0x5e, 0x43, 0x79, 0xcd, 1, 0, 0, 0, 0, 0, 0, 0,
                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    one("A.3#10", key, v10, 64);
    one("A.3#11", key, v10, 48);
    /* r = 1: three full blocks summing to exactly 2^130 - 5 + d */
    memset(key, 0, 32), key[0] = 1;
    const u128 top = ~(u128)0;   /* 2^128 - 1 */
    for (int d = 0; d < 5; d++)
        for (int k = 0; k < 4000; k++) {
            const u128 target = top - 4 + (u128)d;   /* a + b + c = 2^128 - 5 + d */
            const u128 rnd = (u128)next() << 64 | next();
            u128 a = target == top ? rnd : rnd % (target + 1), b = target - a, c = 0;
            if (k & 1) { c = b / 2; b -= c; }
            put128(m, a), put128(m + 16, b), put128(m + 32, c);
            for (int i = 0; i < 16; i++) key[16 + i] = (k & 2) ? (uint8_t)next() : 0;
            char w[64];
            snprintf(w, sizeof w, "r=1 sum p+%d", d);
            one(w, key, m, 48);
        }
    /* r = 1: sums just under p, and wraps past 2^130 with four to sixteen blocks of ff (partial and full last blocks) */
    for (int nb = 2; nb <= 16; nb++)
        for (size_t tail = 0; tail < 16; tail++) {
            memset(m, 0xff, 256);
            for (int i = 0; i < 16; i++) key[16 + i] = (uint8_t)next();
            one("r=1 ff blocks", key, m, (size_t)nb * 16 - tail);
        }
    /* random small r (a few bits) with ff and fe blocks */
    for (int k = 0; k < 20000; k++) {
        memset(key, 0, 32);
        key[0] = (uint8_t)(next() & 0x0f), key[(next() % 4) * 4] |= (uint8_t)(1u << (next() % 4));
        for (int i = 16; i < 32; i++) key[i] = (uint8_t)next();
        const size_t n = 1 + next() % 96;
        for (size_t i = 0; i < n; i++) m[i] = (next() & 3) ? 0xff : (uint8_t)(0xf0 | (next() & 0xf));
        one("small r", key, m, n);
    }
    printf("poly_edge: %d of %d tags differ from OpenSSL's\n", bad, total);
    return bad != 0;
}
