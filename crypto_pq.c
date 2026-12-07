/* SHA-3, SHAKE (FIPS 202) and ML-KEM-1024 (FIPS 203): separate compilation unit from symmetric crypto.c. */
#include "crypto_pq.h"
#include "crypto.h"
#include <string.h>

/* ---- SHA-3 and SHAKE (FIPS 202): the Keccak-f[1600] sponge ---- */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008};
/* rho's rotation and pi's destination, lane by lane along pi's cycle from lane 1 */
static const int KECCAK_ROT[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int KECCAK_PI[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static uint64_t rotl64(uint64_t x, int n) { return x << n | x >> (64 - n); }

static void keccak_f1600(uint64_t a[25])
{
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], t;
        for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; x++) {
            t = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) a[y + x] ^= t;
        }
        t = a[1];
        for (int i = 0; i < 24; i++) { uint64_t next = a[KECCAK_PI[i]]; a[KECCAK_PI[i]] = rotl64(t, KECCAK_ROT[i]); t = next; }
        for (int y = 0; y < 25; y += 5) {
            for (int x = 0; x < 5; x++) c[x] = a[y + x];
            for (int x = 0; x < 5; x++) a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
        }
        a[0] ^= KECCAK_RC[round];
    }
}

typedef struct { uint64_t a[25]; size_t rate, pos; } Keccak;   /* pos: bytes absorbed into, or squeezed from, this block */

static void keccak_init(Keccak *k, size_t rate) { memset(k, 0, sizeof *k); k->rate = rate; }

static void keccak_byte_xor(Keccak *k, size_t i, uint8_t v) { k->a[i / 8] ^= (uint64_t)v << (8 * (i % 8)); }

static void keccak_absorb(Keccak *k, const void *data, size_t size)
{
    const uint8_t *p = data;
    while (size--) {
        keccak_byte_xor(k, k->pos++, *p++);
        if (k->pos == k->rate) { keccak_f1600(k->a); k->pos = 0; }
    }
}

/* the padding with its domain bits (0x06 for SHA-3, 0x1f for SHAKE), then the sponge is ready to squeeze */
static void keccak_finish(Keccak *k, uint8_t domain)
{
    keccak_byte_xor(k, k->pos, domain);
    keccak_byte_xor(k, k->rate - 1, 0x80);
    keccak_f1600(k->a);
    k->pos = 0;
}

static void keccak_squeeze(Keccak *k, uint8_t *out, size_t size)
{
    while (size--) {
        if (k->pos == k->rate) { keccak_f1600(k->a); k->pos = 0; }
        *out++ = (uint8_t)(k->a[k->pos / 8] >> (8 * (k->pos % 8)));
        k->pos++;
    }
}

static void keccak_once(size_t rate, uint8_t domain, const void *data, size_t size, uint8_t *out, size_t out_size)
{
    Keccak k;
    keccak_init(&k, rate);
    keccak_absorb(&k, data, size);
    keccak_finish(&k, domain);
    keccak_squeeze(&k, out, out_size);
    wipe(&k, sizeof k);
}

void sha3_256(const void *data, size_t size, uint8_t out[32]) { keccak_once(136, 0x06, data, size, out, 32); }
void sha3_512(const void *data, size_t size, uint8_t out[64]) { keccak_once(72, 0x06, data, size, out, 64); }
void shake128(const void *data, size_t size, uint8_t *out, size_t out_size) { keccak_once(168, 0x1f, data, size, out, out_size); }
void shake256(const void *data, size_t size, uint8_t *out, size_t out_size) { keccak_once(136, 0x1f, data, size, out, out_size); }

/* ---- ML-KEM-1024 (FIPS 203): k = 4, eta1 = eta2 = 2, du = 11, dv = 5 ----
   Constant time where secrets are involved: no branch and no table index depends on a secret. Coefficients stay in
   [0, q) and every reduction is a multiplication and a masked subtraction (Barrett with 2^32 / q), never the CPU's
   divide, Compress's division included; Decaps compares the ciphertexts and picks the implicit-rejection key with masks.
   What is not constant time, by design: rejection sampling of the matrix (from the public rho) and the checks on the
   public encapsulation key and on the lengths. Limits: this is C, so a compiler is free to turn a mask back into a
   branch (gcc and clang at -O2 do not for these forms; not checked by a tool on every build), and nothing here guards
   against power or fault attacks on the device. */

enum { Q = 3329, K4 = 4, POLY_BYTES = 384 };
typedef struct { uint16_t c[256]; } Poly256;

static const uint16_t ZETAS[128] = {   /* 17^BitRev7(i) mod q (FIPS 203 Appendix A) */
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154};
static const uint16_t GAMMAS[128] = {   /* 17^(2 BitRev7(i) + 1) mod q */
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175};

static uint32_t csubq(uint32_t x) { x -= Q; return x + (Q & (0u - (x >> 31))); }   /* [0, 2q) -> [0, q) */
static uint32_t divq(uint32_t a, uint32_t *rem)   /* floor(a / q) for a < 2^31, without a divide */
{
    uint32_t t = (uint32_t)(((uint64_t)a * 1290167u) >> 32), r = a - t * Q;   /* 1290167 = floor(2^32 / q): t is low by at most 1 */
    uint32_t over = 1u ^ ((r - Q) >> 31);   /* 1 when r >= q */
    *rem = r - (Q & (0u - over));
    return t + over;
}
static uint32_t modq(uint32_t a) { uint32_t r; divq(a, &r); return r; }
static uint32_t mulq(uint32_t a, uint32_t b) { return modq(a * b); }

static void ntt(Poly256 *f)
{
    int i = 1;
    for (int len = 128; len >= 2; len /= 2)
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = ZETAS[i++];
            for (int j = start; j < start + len; j++) {
                uint32_t t = mulq(zeta, f->c[j + len]);
                f->c[j + len] = (uint16_t)csubq(f->c[j] + Q - t);
                f->c[j] = (uint16_t)csubq(f->c[j] + t);
            }
        }
}

static void ntt_inverse(Poly256 *f)
{
    int i = 127;
    for (int len = 2; len <= 128; len *= 2)
        for (int start = 0; start < 256; start += 2 * len) {
            uint32_t zeta = ZETAS[i--];
            for (int j = start; j < start + len; j++) {
                uint32_t t = f->c[j];
                f->c[j] = (uint16_t)csubq(t + f->c[j + len]);
                f->c[j + len] = (uint16_t)mulq(zeta, f->c[j + len] + Q - t);
            }
        }
    for (int j = 0; j < 256; j++) f->c[j] = (uint16_t)mulq(f->c[j], 3303);   /* 128^-1 mod q */
}

/* h += f x g in the NTT domain (MultiplyNTTs with BaseCaseMultiply) */
static void ntt_mul_add(Poly256 *h, const Poly256 *f, const Poly256 *g)
{
    for (int i = 0; i < 128; i++) {
        uint32_t a0 = f->c[2*i], a1 = f->c[2*i+1], b0 = g->c[2*i], b1 = g->c[2*i+1];
        uint32_t c0 = modq(a0 * b0 + mulq(modq(a1 * b1), GAMMAS[i]));
        uint32_t c1 = modq(a0 * b1 + a1 * b0);
        h->c[2*i] = (uint16_t)csubq(h->c[2*i] + c0);
        h->c[2*i+1] = (uint16_t)csubq(h->c[2*i+1] + c1);
    }
}

static void poly_add(Poly256 *h, const Poly256 *f) { for (int j = 0; j < 256; j++) h->c[j] = (uint16_t)csubq(h->c[j] + f->c[j]); }
static void poly_sub(Poly256 *h, const Poly256 *f) { for (int j = 0; j < 256; j++) h->c[j] = (uint16_t)csubq(h->c[j] + Q - f->c[j]); }

/* ByteEncode_d and ByteDecode_d (d <= 12), little-endian bits; ByteDecode_12 reduces mod q (one masked subtraction) */
static void byte_encode(uint8_t *out, const Poly256 *f, int d)
{
    uint32_t acc = 0;
    int bits = 0;
    for (int j = 0; j < 256; j++) {
        acc |= (uint32_t)f->c[j] << bits;
        bits += d;
        while (bits >= 8) { *out++ = (uint8_t)acc; acc >>= 8; bits -= 8; }
    }
}

static void byte_decode(Poly256 *f, const uint8_t *in, int d)
{
    uint32_t acc = 0, mask = (1u << d) - 1;
    int bits = 0;
    for (int j = 0; j < 256; j++) {
        while (bits < d) { acc |= (uint32_t)*in++ << bits; bits += 8; }
        f->c[j] = (uint16_t)(d == 12 ? csubq(acc & mask) : acc & mask);
        acc >>= d; bits -= d;
    }
}

static void compress(Poly256 *f, int d)   /* round(2^d x / q) mod 2^d */
{
    for (int j = 0; j < 256; j++) {
        uint32_t r;
        f->c[j] = (uint16_t)(divq(((uint32_t)f->c[j] << d) + Q / 2, &r) & ((1u << d) - 1));
    }
}

static void decompress(Poly256 *f, int d)   /* round(q y / 2^d) */
{
    for (int j = 0; j < 256; j++) f->c[j] = (uint16_t)(((uint32_t)f->c[j] * Q + (1u << (d - 1))) >> d);
}

/* SampleNTT: the matrix entry A[i][j] from SHAKE128(rho || j || i), by rejection (rho is public) */
static void sample_ntt(Poly256 *a, const uint8_t rho[32], uint8_t j, uint8_t i)
{
    Keccak k;
    keccak_init(&k, 168);
    uint8_t seed[34];
    memcpy(seed, rho, 32);
    seed[32] = j; seed[33] = i;
    keccak_absorb(&k, seed, 34);
    keccak_finish(&k, 0x1f);
    int n = 0;
    while (n < 256) {
        uint8_t b[3];
        keccak_squeeze(&k, b, 3);
        uint32_t d1 = b[0] | (uint32_t)(b[1] & 15) << 8, d2 = b[1] >> 4 | (uint32_t)b[2] << 4;
        if (d1 < Q) a->c[n++] = (uint16_t)d1;
        if (d2 < Q && n < 256) a->c[n++] = (uint16_t)d2;
    }
}

/* SamplePolyCBD_2 from PRF_2(s, b) = SHAKE256(s || b, 128 bytes) */
static void sample_cbd2(Poly256 *f, const uint8_t s[32], uint8_t b)
{
    uint8_t in[33], buf[128];
    memcpy(in, s, 32);
    in[32] = b;
    shake256(in, 33, buf, sizeof buf);
    for (int j = 0; j < 256; j++) {
        uint32_t bits = buf[j / 2] >> (4 * (j % 2));
        uint32_t x = (bits & 1) + (bits >> 1 & 1), y = (bits >> 2 & 1) + (bits >> 3 & 1);
        f->c[j] = (uint16_t)csubq(x + Q - y);
    }
    wipe(in, sizeof in);
    wipe(buf, sizeof buf);
}

typedef struct { Poly256 a[K4][K4]; } Matrix;

/* the stack the callees of a public function used, zeroed before it returns: what the compiler spilled there (the
   lanes of Keccak-f, coefficients) is no named variable a wipe() could reach. 32 KiB: decaps uses 18 KiB below its caller. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void wipe_stack(void) { uint8_t below[32768]; wipe(below, sizeof below); }

static void expand_matrix(Matrix *m, const uint8_t rho[32])
{
    for (int i = 0; i < K4; i++)
        for (int j = 0; j < K4; j++) sample_ntt(&m->a[i][j], rho, (uint8_t)j, (uint8_t)i);
}

/* K-PKE.KeyGen from d: ek_pke (1568 bytes) and dk_pke (1536 bytes) */
static void pke_keygen(const uint8_t d[32], uint8_t ek[MLKEM1024_EK], uint8_t dk[K4 * POLY_BYTES])
{
    uint8_t in[33], g[64];
    memcpy(in, d, 32);
    in[32] = K4;
    sha3_512(in, 33, g);   /* rho = g[0..31], sigma = g[32..63] */
    Matrix a;
    expand_matrix(&a, g);
    Poly256 s[K4], e[K4], t;
    for (int i = 0; i < K4; i++) { sample_cbd2(&s[i], g + 32, (uint8_t)i); ntt(&s[i]); }
    for (int i = 0; i < K4; i++) { sample_cbd2(&e[i], g + 32, (uint8_t)(K4 + i)); ntt(&e[i]); }
    for (int i = 0; i < K4; i++) {
        t = e[i];
        for (int j = 0; j < K4; j++) ntt_mul_add(&t, &a.a[i][j], &s[j]);
        byte_encode(ek + POLY_BYTES * i, &t, 12);
        byte_encode(dk + POLY_BYTES * i, &s[i], 12);
    }
    memcpy(ek + K4 * POLY_BYTES, g, 32);
    wipe(in, sizeof in); wipe(g, sizeof g); wipe(s, sizeof s); wipe(e, sizeof e); wipe(&t, sizeof t);
}

/* K-PKE.Encrypt(ek, m, r) */
static void pke_encrypt(const uint8_t ek[MLKEM1024_EK], const uint8_t m[32], const uint8_t r[32], uint8_t c[MLKEM1024_CT])
{
    Matrix a;
    expand_matrix(&a, ek + K4 * POLY_BYTES);
    Poly256 t[K4], y[K4], u, v, e;
    for (int i = 0; i < K4; i++) byte_decode(&t[i], ek + POLY_BYTES * i, 12);
    for (int i = 0; i < K4; i++) { sample_cbd2(&y[i], r, (uint8_t)i); ntt(&y[i]); }
    for (int i = 0; i < K4; i++) {
        memset(&u, 0, sizeof u);
        for (int j = 0; j < K4; j++) ntt_mul_add(&u, &a.a[j][i], &y[j]);   /* the transpose */
        ntt_inverse(&u);
        sample_cbd2(&e, r, (uint8_t)(K4 + i));
        poly_add(&u, &e);
        compress(&u, 11);
        byte_encode(c + 352 * i, &u, 11);
    }
    memset(&v, 0, sizeof v);
    for (int j = 0; j < K4; j++) ntt_mul_add(&v, &t[j], &y[j]);
    ntt_inverse(&v);
    sample_cbd2(&e, r, (uint8_t)(2 * K4));
    poly_add(&v, &e);
    byte_decode(&e, m, 1);
    decompress(&e, 1);
    poly_add(&v, &e);
    compress(&v, 5);
    byte_encode(c + 352 * K4, &v, 5);
    wipe(y, sizeof y); wipe(&u, sizeof u); wipe(&v, sizeof v); wipe(&e, sizeof e);
}

/* K-PKE.Decrypt(dk_pke, c) */
static void pke_decrypt(const uint8_t dk[K4 * POLY_BYTES], const uint8_t c[MLKEM1024_CT], uint8_t m[32])
{
    Poly256 w, s, u, sum;
    memset(&sum, 0, sizeof sum);
    for (int i = 0; i < K4; i++) {
        byte_decode(&u, c + 352 * i, 11);
        decompress(&u, 11);
        ntt(&u);
        byte_decode(&s, dk + POLY_BYTES * i, 12);
        ntt_mul_add(&sum, &s, &u);
    }
    ntt_inverse(&sum);
    byte_decode(&w, c + 352 * K4, 5);
    decompress(&w, 5);
    poly_sub(&w, &sum);
    compress(&w, 1);
    byte_encode(m, &w, 1);
    wipe(&w, sizeof w); wipe(&s, sizeof s); wipe(&u, sizeof u); wipe(&sum, sizeof sum);
}

/* the modulus check of FIPS 203 7.2: every 12-bit coefficient of the encapsulation key is below q */
bool mlkem1024_ek_check(const uint8_t *ek, size_t ek_size)
{
    if (!ek || ek_size != MLKEM1024_EK) return false;
    for (int i = 0; i < K4; i++)
        for (int j = 0; j < 128; j++) {
            const uint8_t *p = ek + POLY_BYTES * i + 3 * j;
            if ((p[0] | (p[1] & 15) << 8) >= Q || (p[1] >> 4 | p[2] << 4) >= Q) return false;
        }
    return true;
}

/* the hash check of FIPS 203 7.3: the H(ek) inside the decapsulation key is the hash of the ek beside it */
bool mlkem1024_dk_check(const uint8_t *dk, size_t dk_size)
{
    if (!dk || dk_size != MLKEM1024_DK) return false;
    uint8_t h[32];
    sha3_256(dk + K4 * POLY_BYTES, MLKEM1024_EK, h);
    return equal_secret(h, dk + K4 * POLY_BYTES + MLKEM1024_EK, 32);
}

void mlkem1024_keypair_derand(const uint8_t d[32], const uint8_t z[32], uint8_t ek[MLKEM1024_EK], uint8_t dk[MLKEM1024_DK])
{
    pke_keygen(d, ek, dk);
    memcpy(dk + K4 * POLY_BYTES, ek, MLKEM1024_EK);
    sha3_256(ek, MLKEM1024_EK, dk + K4 * POLY_BYTES + MLKEM1024_EK);
    memcpy(dk + K4 * POLY_BYTES + MLKEM1024_EK + 32, z, 32);
    wipe_stack();
}

bool mlkem1024_keypair(uint8_t ek[MLKEM1024_EK], uint8_t dk[MLKEM1024_DK])
{
    uint8_t dz[64];
    if (!random_bytes(dz, sizeof dz)) return false;
    mlkem1024_keypair_derand(dz, dz + 32, ek, dk);
    wipe(dz, sizeof dz);
    return true;
}

bool mlkem1024_encaps_derand(const uint8_t *ek, size_t ek_size, const uint8_t m[32], uint8_t c[MLKEM1024_CT], uint8_t key[MLKEM1024_SS])
{
    if (!mlkem1024_ek_check(ek, ek_size)) return false;
    uint8_t in[64], kr[64];
    memcpy(in, m, 32);
    sha3_256(ek, MLKEM1024_EK, in + 32);
    sha3_512(in, 64, kr);   /* K = kr[0..31], r = kr[32..63] */
    pke_encrypt(ek, m, kr + 32, c);
    memcpy(key, kr, 32);
    wipe(in, sizeof in); wipe(kr, sizeof kr);
    wipe_stack();
    return true;
}

bool mlkem1024_encaps(const uint8_t *ek, size_t ek_size, uint8_t c[MLKEM1024_CT], uint8_t key[MLKEM1024_SS])
{
    uint8_t m[32];
    bool ok = random_bytes(m, sizeof m) && mlkem1024_encaps_derand(ek, ek_size, m, c, key);
    wipe(m, sizeof m);
    return ok;
}

bool mlkem1024_decaps(const uint8_t *dk, size_t dk_size, const uint8_t *c, size_t c_size, uint8_t key[MLKEM1024_SS])
{
    if (!c || c_size != MLKEM1024_CT || !mlkem1024_dk_check(dk, dk_size)) return false;
    const uint8_t *ek = dk + K4 * POLY_BYTES, *h = ek + MLKEM1024_EK, *z = h + 32;
    uint8_t in[64], kr[64], reject[32], again[MLKEM1024_CT];
    pke_decrypt(dk, c, in);
    memcpy(in + 32, h, 32);
    sha3_512(in, 64, kr);
    Keccak j;   /* J(z || c) = SHAKE256(z || c, 32) */
    keccak_init(&j, 136);
    keccak_absorb(&j, z, 32);
    keccak_absorb(&j, c, MLKEM1024_CT);
    keccak_finish(&j, 0x1f);
    keccak_squeeze(&j, reject, 32);
    pke_encrypt(ek, in, kr + 32, again);
    /* 0xff when the ciphertext is its own; read back through volatile so the compiler cannot know it is 0 or 0xff and
       turn the masks into a choice of address (clang -O2 on x86-64 otherwise loads from kr or reject through a cmov'd
       pointer) */
    volatile uint8_t keep_v = (uint8_t)(0u - (uint32_t)equal_secret(again, c, MLKEM1024_CT));
    uint8_t keep = keep_v;
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)((kr[i] & keep) | (reject[i] & (uint8_t)~keep));
    keep_v = 0;
    wipe_stack();
    wipe(in, sizeof in); wipe(kr, sizeof kr); wipe(reject, sizeof reject); wipe(again, sizeof again); wipe(&j, sizeof j);
    return true;
}
