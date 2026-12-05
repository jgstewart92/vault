#include "crypto.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <stdlib.h>   /* arc4random_buf */
#elif defined(__ANDROID__)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__wasi__)
#include <unistd.h>   /* getentropy */
#else
#include <sys/random.h>
#endif

static uint32_t load32_le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t load32_be(const uint8_t *p) { return (uint32_t)p[3] | (uint32_t)p[2] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[0] << 24; }
static uint64_t load64_le(const uint8_t *p) { return (uint64_t)load32_le(p) | (uint64_t)load32_le(p + 4) << 32; }
static uint64_t load64_be(const uint8_t *p) { return (uint64_t)load32_be(p) << 32 | load32_be(p + 4); }
static void store32_le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void store32_be(uint8_t *p, uint32_t v) { p[3] = (uint8_t)v; p[2] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v >> 16); p[0] = (uint8_t)(v >> 24); }
static void store64_le(uint8_t *p, uint64_t v) { store32_le(p, (uint32_t)v); store32_le(p + 4, (uint32_t)(v >> 32)); }
static void store64_be(uint8_t *p, uint64_t v) { store32_be(p, (uint32_t)(v >> 32)); store32_be(p + 4, (uint32_t)v); }
static uint32_t rotl32(uint32_t x, int n) { return x << n | x >> (32 - n); }
static uint32_t rotr32(uint32_t x, int n) { return x >> n | x << (32 - n); }
static uint64_t rotr64(uint64_t x, int n) { return x >> n | x << (64 - n); }

void wipe(void *p, size_t size)
{
    volatile uint8_t *v = p;
    while (size--) *v++ = 0;
}

bool equal_secret(const void *a, const void *b, size_t size)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t d = 0;
    for (size_t i = 0; i < size; i++) d |= (uint8_t)(x[i] ^ y[i]);
    return d == 0;
}

/* ---- SHA-1, SHA-256 (64-byte blocks), SHA-512 (128-byte blocks) ---- */

typedef struct { uint32_t h[8]; uint64_t length; uint8_t buf[64]; size_t used; } Md32;
typedef struct { uint64_t h[8]; uint64_t length; uint8_t buf[128]; size_t used; } Md64;

static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load32_be(p + 4*i);
    for (int i = 16; i < 80; i++) w[i] = rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        uint32_t t = rotl32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    wipe(w, sizeof w);
}

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load32_be(p + 4*i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
    wipe(w, sizeof w);
}

static void md32_update(Md32 *s, void (*block)(uint32_t *, const uint8_t *), const void *data, size_t size)
{
    const uint8_t *p = data;
    s->length += size;
    while (size) {
        size_t k = 64 - s->used < size ? 64 - s->used : size;
        memcpy(s->buf + s->used, p, k);
        s->used += k; p += k; size -= k;
        if (s->used == 64) { block(s->h, s->buf); s->used = 0; }
    }
}

static void md32_final(Md32 *s, void (*block)(uint32_t *, const uint8_t *))
{
    uint64_t bits = s->length * 8;
    uint8_t pad = 0x80, zero = 0, len[8];
    md32_update(s, block, &pad, 1);
    while (s->used != 56) md32_update(s, block, &zero, 1);
    store64_be(len, bits);
    md32_update(s, block, len, 8);
}

void sha1(const void *data, size_t size, uint8_t out[20])
{
    Md32 s = {.h = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}};
    md32_update(&s, sha1_block, data, size);
    md32_final(&s, sha1_block);
    for (int i = 0; i < 5; i++) store32_be(out + 4*i, s.h[i]);
    wipe(&s, sizeof s);
}

void sha256(const void *data, size_t size, uint8_t out[32])
{
    Md32 s = {.h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}};
    md32_update(&s, sha256_block, data, size);
    md32_final(&s, sha256_block);
    for (int i = 0; i < 8; i++) store32_be(out + 4*i, s.h[i]);
    wipe(&s, sizeof s);
}

static const uint64_t K512[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817};
static const uint64_t IV512[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};

static void sha512_block(uint64_t h[8], const uint8_t *p)
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load64_be(p + 8*i);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i-15], 1) ^ rotr64(w[i-15], 8) ^ (w[i-15] >> 7);
        uint64_t s1 = rotr64(w[i-2], 19) ^ rotr64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t t1 = k + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        uint64_t t2 = (rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
    wipe(w, sizeof w);
}

static void md64_update(Md64 *s, const void *data, size_t size)
{
    const uint8_t *p = data;
    s->length += size;
    while (size) {
        size_t k = 128 - s->used < size ? 128 - s->used : size;
        memcpy(s->buf + s->used, p, k);
        s->used += k; p += k; size -= k;
        if (s->used == 128) { sha512_block(s->h, s->buf); s->used = 0; }
    }
}

static void md64_final(Md64 *s, uint8_t out[64])
{
    uint64_t bits = s->length * 8;
    uint8_t pad = 0x80, zero = 0, len[16] = {0};
    md64_update(s, &pad, 1);
    while (s->used != 112) md64_update(s, &zero, 1);
    store64_be(len + 8, bits);   /* lengths below 2^61 bytes: the high half is zero */
    md64_update(s, len, 16);
    for (int i = 0; i < 8; i++) store64_be(out + 8*i, s->h[i]);
}

void sha512(const void *data, size_t size, uint8_t out[64])
{
    Md64 s = {0};
    memcpy(s.h, IV512, sizeof s.h);
    md64_update(&s, data, size);
    md64_final(&s, out);
    wipe(&s, sizeof s);
}

/* ---- HMAC ---- */

typedef enum { H1, H256, H512 } Hash;

static void hmac(Hash which, const void *key, size_t key_size, const void *data, size_t size, uint8_t *out)
{
    size_t block = which == H512 ? 128 : 64, length = which == H1 ? 20 : which == H256 ? 32 : 64;
    uint8_t k[128] = {0}, pad[128], inner[64];
    if (key_size > block) {
        if (which == H1) sha1(key, key_size, k);
        else if (which == H256) sha256(key, key_size, k);
        else sha512(key, key_size, k);
    } else if (key_size) memcpy(k, key, key_size);
    for (int round = 0; round < 2; round++) {
        for (size_t i = 0; i < block; i++) pad[i] = k[i] ^ (round ? 0x5c : 0x36);
        const void *msg = round ? inner : data;
        size_t msg_size = round ? length : size;
        if (which == H512) {
            Md64 s = {0};
            memcpy(s.h, IV512, sizeof s.h);
            md64_update(&s, pad, block);
            md64_update(&s, msg, msg_size);
            md64_final(&s, round ? out : inner);
            wipe(&s, sizeof s);
        } else {
            Md32 s = {0};
            void (*f)(uint32_t *, const uint8_t *) = which == H1 ? sha1_block : sha256_block;
            if (which == H1) memcpy(s.h, (uint32_t[]){0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}, 20);
            else memcpy(s.h, (uint32_t[]){0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                                          0x1f83d9ab, 0x5be0cd19}, 32);
            md32_update(&s, f, pad, block);
            md32_update(&s, f, msg, msg_size);
            md32_final(&s, f);
            for (size_t i = 0; i < length / 4; i++) store32_be((round ? out : inner) + 4*i, s.h[i]);
            wipe(&s, sizeof s);
        }
    }
    wipe(k, sizeof k); wipe(pad, sizeof pad); wipe(inner, sizeof inner);
}

void hmac_sha1(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[20]) { hmac(H1, key, key_size, data, size, out); }
void hmac_sha256(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[32]) { hmac(H256, key, key_size, data, size, out); }
void hmac_sha512(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64]) { hmac(H512, key, key_size, data, size, out); }

/* ---- PBKDF2-HMAC-SHA-256 (RFC 8018 5.2) and HKDF-Expand-SHA-256 (RFC 5869 2.3) ----
   HMAC-SHA-256 with the key's two padded blocks hashed once (the inner and outer states kept), so each of PBKDF2's
   iterations costs two compressions. */

typedef struct { uint32_t inner[8], outer[8]; } HmacKey;

static void hmac256_key(HmacKey *k, const void *key, size_t key_size)
{
    uint8_t kb[64] = {0}, pad[64];
    if (key_size > 64) sha256(key, key_size, kb);
    else if (key_size) memcpy(kb, key, key_size);
    for (int round = 0; round < 2; round++) {
        uint32_t *h = round ? k->outer : k->inner;
        memcpy(h, (uint32_t[]){0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}, 32);
        for (int i = 0; i < 64; i++) pad[i] = kb[i] ^ (round ? 0x5c : 0x36);
        sha256_block(h, pad);
    }
    wipe(kb, sizeof kb); wipe(pad, sizeof pad);
}

/* HMAC of a || b || c (any lengths); out may be one of them */
static void hmac256_parts(const HmacKey *k, const void *a, size_t an, const void *b, size_t bn, const void *c, size_t cn, uint8_t out[32])
{
    Md32 s = {.length = 64};   /* the key's block already hashed */
    uint8_t inner[32];
    memcpy(s.h, k->inner, 32);
    md32_update(&s, sha256_block, a, an);
    md32_update(&s, sha256_block, b, bn);
    md32_update(&s, sha256_block, c, cn);
    md32_final(&s, sha256_block);
    for (int i = 0; i < 8; i++) store32_be(inner + 4*i, s.h[i]);
    s = (Md32){.length = 64};
    memcpy(s.h, k->outer, 32);
    md32_update(&s, sha256_block, inner, 32);
    md32_final(&s, sha256_block);
    for (int i = 0; i < 8; i++) store32_be(out + 4*i, s.h[i]);
    wipe(&s, sizeof s); wipe(inner, sizeof inner);
}

/* HMAC of 32 bytes, each hash one block padded here: PBKDF2's inner loop. u becomes HMAC(u). */
static void hmac256_32(const HmacKey *k, uint8_t block[64], uint32_t h[8])
{
    memcpy(h, k->inner, 32);
    sha256_block(h, block);
    for (int i = 0; i < 8; i++) store32_be(block + 4*i, h[i]);
    memcpy(h, k->outer, 32);
    sha256_block(h, block);
    for (int i = 0; i < 8; i++) store32_be(block + 4*i, h[i]);
}

void pbkdf2_sha256(const void *password, size_t password_size, const void *salt, size_t salt_size, uint32_t iterations,
                   uint8_t *out, size_t out_size)
{
    HmacKey k;
    hmac256_key(&k, password, password_size);
    uint8_t block[64] = {0}, t[32], count[4];
    uint32_t h[8];
    block[32] = 0x80;   /* a 32-byte message after the 64-byte key block: 768 bits */
    block[62] = 0x03;
    for (uint32_t i = 1; out_size; i++) {
        store32_be(count, i);
        hmac256_parts(&k, salt, salt_size, count, 4, NULL, 0, block);   /* U1 = HMAC(P, S || INT(i)) */
        memcpy(t, block, 32);
        for (uint32_t j = 1; j < iterations; j++) {
            hmac256_32(&k, block, h);
            for (int b = 0; b < 32; b++) t[b] ^= block[b];
        }
        size_t n = out_size < 32 ? out_size : 32;
        memcpy(out, t, n);
        out += n;
        out_size -= n;
    }
    wipe(&k, sizeof k); wipe(block, sizeof block); wipe(t, sizeof t); wipe(h, sizeof h);
}

bool hkdf_sha256_expand(const void *prk, size_t prk_size, const void *info, size_t info_size, uint8_t *out, size_t out_size)
{
    if (out_size > 255 * 32) return false;
    HmacKey k;
    hmac256_key(&k, prk, prk_size);
    uint8_t t[32];
    size_t have = 0;
    for (uint8_t i = 1; out_size; i++) {   /* T(i) = HMAC(PRK, T(i-1) || info || i), T(0) empty */
        hmac256_parts(&k, t, have, info, info_size, &i, 1, t);
        have = 32;
        size_t n = out_size < 32 ? out_size : 32;
        memcpy(out, t, n);
        out += n;
        out_size -= n;
    }
    wipe(&k, sizeof k); wipe(t, sizeof t);
    return true;
}

/* ---- AES-256 decryption (FIPS 197) in CBC mode (SP 800-38A 6.2) ----
   No lookup table anywhere: SubBytes and InvSubBytes are computed on bit planes (bit b of up to 64 bytes in one word):
   the inverse in GF(2^8) as x^254 (0 gives 0) by eleven bitsliced multiplications, with the affine map before or after
   it; MixColumns' products are shifts and masked XORs. No branch and no memory address depends on a secret byte. Up to
   four CBC blocks are decrypted together (they are independent), so one S-box pass serves 64 bytes. */

typedef struct { uint64_t p[8]; } Planes;

static void planes_of(Planes *x, const uint8_t *s, size_t n)   /* n <= 64 */
{
    memset(x, 0, sizeof *x);
    for (size_t i = 0; i < n; i++)
        for (int b = 0; b < 8; b++) x->p[b] |= (uint64_t)(s[i] >> b & 1) << i;
}

static void bytes_of(const Planes *x, uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t v = 0;
        for (int b = 0; b < 8; b++) v |= (uint8_t)((x->p[b] >> i & 1) << b);
        s[i] = v;
    }
}

static void gf_mul(Planes *c, const Planes *a, const Planes *b)   /* modulo x^8 + x^4 + x^3 + x + 1; c may be a or b */
{
    uint64_t t[15] = {0};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) t[i + j] ^= a->p[i] & b->p[j];
    for (int k = 14; k >= 8; k--) { t[k - 4] ^= t[k]; t[k - 5] ^= t[k]; t[k - 7] ^= t[k]; t[k - 8] ^= t[k]; }   /* x^8 = x^4 + x^3 + x + 1 */
    memcpy(c->p, t, sizeof c->p);
    wipe(t, sizeof t);
}

static void gf_inverse(Planes *x)   /* x^254 */
{
    Planes x2, x3, x12, y;
    gf_mul(&x2, x, x);
    gf_mul(&x3, &x2, x);
    gf_mul(&y, &x3, &x3);     /* x^6 */
    gf_mul(&x12, &y, &y);
    gf_mul(&y, &x12, &x3);    /* x^15 */
    for (int i = 0; i < 4; i++) gf_mul(&y, &y, &y);   /* x^240 */
    gf_mul(&y, &y, &x12);     /* x^252 */
    gf_mul(x, &y, &x2);
    wipe(&x2, sizeof x2); wipe(&x3, sizeof x3); wipe(&x12, sizeof x12); wipe(&y, sizeof y);
}

static void sub_bytes(uint8_t *s, size_t n, bool inverse)
{
    Planes x, y;
    planes_of(&x, s, n);
    const uint64_t all = n == 64 ? ~(uint64_t)0 : ((uint64_t)1 << n) - 1;
    if (inverse) {   /* the affine map undone (FIPS 197 5.3.2): b_i = b_(i+2) ^ b_(i+5) ^ b_(i+7) ^ bit i of 0x05, then the inverse */
        for (int i = 0; i < 8; i++) y.p[i] = x.p[(i + 2) & 7] ^ x.p[(i + 5) & 7] ^ x.p[(i + 7) & 7] ^ (0x05 >> i & 1 ? all : 0);
        gf_inverse(&y);
        bytes_of(&y, s, n);
    } else {   /* the inverse, then (5.1.1) b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ bit i of 0x63 */
        gf_inverse(&x);
        for (int i = 0; i < 8; i++)
            y.p[i] = x.p[i] ^ x.p[(i + 4) & 7] ^ x.p[(i + 5) & 7] ^ x.p[(i + 6) & 7] ^ x.p[(i + 7) & 7] ^ (0x63 >> i & 1 ? all : 0);
        bytes_of(&y, s, n);
    }
    wipe(&x, sizeof x); wipe(&y, sizeof y);
}

static uint8_t xtime(uint8_t a) { return (uint8_t)(a << 1 ^ (0x1b & -(a >> 7))); }

static void aes256_expand(const uint8_t key[32], uint8_t w[240])   /* FIPS 197 5.2, Nk = 8: 60 words */
{
    memcpy(w, key, 32);
    uint8_t rcon = 1;
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, w + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t r = t[0];
            t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = r;   /* RotWord */
            sub_bytes(t, 4, false);
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if (i % 8 == 4) sub_bytes(t, 4, false);
        for (int j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - 8) + j] ^ t[j];
        wipe(t, sizeof t);
    }
}

static void inv_shift_rows(uint8_t s[16])   /* byte r + 4c is row r, column c; row r moves r columns right */
{
    uint8_t t[16];
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) t[r + 4 * ((c + r) & 3)] = s[r + 4 * c];
    memcpy(s, t, 16);
    wipe(t, sizeof t);
}

static void inv_mix_columns(uint8_t s[16])   /* each column times {0b}x^3 + {0d}x^2 + {09}x + {0e} (5.3.3) */
{
    for (int c = 0; c < 4; c++) {
        uint8_t *a = s + 4 * c, m9[4], m11[4], m13[4], m14[4];
        for (int r = 0; r < 4; r++) {
            uint8_t x2 = xtime(a[r]), x4 = xtime(x2), x8 = xtime(x4);
            m9[r] = x8 ^ a[r]; m11[r] = x8 ^ x2 ^ a[r]; m13[r] = x8 ^ x4 ^ a[r]; m14[r] = x8 ^ x4 ^ x2;
        }
        for (int r = 0; r < 4; r++) a[r] = m14[r] ^ m11[(r + 1) & 3] ^ m13[(r + 2) & 3] ^ m9[(r + 3) & 3];
        wipe(m9, 4); wipe(m11, 4); wipe(m13, 4); wipe(m14, 4);
    }
}

static void aes256_decrypt_blocks(const uint8_t w[240], uint8_t *s, size_t n)   /* InvCipher (5.3) of n <= 4 blocks */
{
    for (size_t i = 0; i < 16 * n; i++) s[i] ^= w[224 + i % 16];
    for (int round = 13; round >= 0; round--) {
        for (size_t b = 0; b < n; b++) inv_shift_rows(s + 16 * b);
        sub_bytes(s, 16 * n, true);
        for (size_t i = 0; i < 16 * n; i++) s[i] ^= w[16 * round + i % 16];
        if (round)
            for (size_t b = 0; b < n; b++) inv_mix_columns(s + 16 * b);
    }
}

bool aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16], const void *in, size_t size, uint8_t *out)
{
    if (size % 16) return false;
    const uint8_t *p = in;
    uint8_t w[240], prev[16], c[64], s[64];
    aes256_expand(key, w);
    memcpy(prev, iv, 16);
    for (size_t done = 0, n; done < size; done += 16 * n) {
        n = size - done >= 64 ? 4 : (size - done) / 16;
        memcpy(c, p + done, 16 * n);   /* kept: out may be in */
        memcpy(s, c, 16 * n);
        aes256_decrypt_blocks(w, s, n);
        for (size_t i = 0; i < 16 * n; i++) out[done + i] = s[i] ^ (i < 16 ? prev[i] : c[i - 16]);
        memcpy(prev, c + 16 * (n - 1), 16);
    }
    wipe(w, sizeof w); wipe(prev, sizeof prev); wipe(c, sizeof c); wipe(s, sizeof s);
    return true;
}

/* ---- BLAKE2b ---- */

static const uint8_t SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15}, {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4}, { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13}, { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11}, {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5}, {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15}, {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}};

#define B2G(a, b, c, d, x, y) do { \
    a = a + b + (x); d = rotr64(d ^ a, 32); c = c + d; b = rotr64(b ^ c, 24); \
    a = a + b + (y); d = rotr64(d ^ a, 16); c = c + d; b = rotr64(b ^ c, 63); } while (0)

static void blake2b_compress(Blake2b *s, const uint8_t *block, bool last)
{
    uint64_t m[16], v[16];
    for (int i = 0; i < 16; i++) m[i] = load64_le(block + 8*i);
    for (int i = 0; i < 8; i++) { v[i] = s->h[i]; v[i + 8] = IV512[i]; }
    v[12] ^= s->t[0]; v[13] ^= s->t[1];
    if (last) v[14] = ~v[14];
    for (int r = 0; r < 12; r++) {
        const uint8_t *z = SIGMA[r];
        B2G(v[0], v[4], v[ 8], v[12], m[z[ 0]], m[z[ 1]]);
        B2G(v[1], v[5], v[ 9], v[13], m[z[ 2]], m[z[ 3]]);
        B2G(v[2], v[6], v[10], v[14], m[z[ 4]], m[z[ 5]]);
        B2G(v[3], v[7], v[11], v[15], m[z[ 6]], m[z[ 7]]);
        B2G(v[0], v[5], v[10], v[15], m[z[ 8]], m[z[ 9]]);
        B2G(v[1], v[6], v[11], v[12], m[z[10]], m[z[11]]);
        B2G(v[2], v[7], v[ 8], v[13], m[z[12]], m[z[13]]);
        B2G(v[3], v[4], v[ 9], v[14], m[z[14]], m[z[15]]);
    }
    for (int i = 0; i < 8; i++) s->h[i] ^= v[i] ^ v[i + 8];
    wipe(m, sizeof m); wipe(v, sizeof v);
}

bool blake2b_init(Blake2b *s, size_t out_size, const void *key, size_t key_size)
{
    if (out_size < 1 || out_size > 64 || key_size > 64) return false;
    memset(s, 0, sizeof *s);
    memcpy(s->h, IV512, sizeof s->h);
    s->h[0] ^= 0x01010000u ^ (uint64_t)key_size << 8 ^ out_size;
    s->out = out_size;
    if (key_size) {
        uint8_t block[128] = {0};
        memcpy(block, key, key_size);
        blake2b_update(s, block, 128);
        wipe(block, sizeof block);
    }
    return true;
}

void blake2b_update(Blake2b *s, const void *data, size_t size)
{
    const uint8_t *p = data;
    while (size) {
        if (s->used == 128) {   /* a full block is compressed only once more input shows it is not the last */
            s->t[0] += 128;
            if (s->t[0] < 128) s->t[1]++;
            blake2b_compress(s, s->buf, false);
            s->used = 0;
        }
        size_t k = 128 - s->used < size ? 128 - s->used : size;
        memcpy(s->buf + s->used, p, k);
        s->used += k; p += k; size -= k;
    }
}

void blake2b_final(Blake2b *s, uint8_t *out)
{
    s->t[0] += s->used;
    if (s->t[0] < s->used) s->t[1]++;
    memset(s->buf + s->used, 0, 128 - s->used);
    blake2b_compress(s, s->buf, true);
    uint8_t full[64];
    for (int i = 0; i < 8; i++) store64_le(full + 8*i, s->h[i]);
    memcpy(out, full, s->out);
    wipe(full, sizeof full);
    wipe(s, sizeof *s);
}

void blake2b(uint8_t *out, size_t out_size, const void *key, size_t key_size, const void *data, size_t size)
{
    Blake2b s;
    if (!blake2b_init(&s, out_size, key, key_size)) return;
    blake2b_update(&s, data, size);
    blake2b_final(&s, out);
}

/* ---- Argon2id (RFC 9106) ---- */

typedef struct { uint64_t v[128]; } Block;

/* H' (RFC 9106 3.3): a hash of any length from BLAKE2b. */
static void hprime(uint8_t *out, uint32_t out_size, const uint8_t *in, size_t in_size)
{
    uint8_t len[4];
    store32_le(len, out_size);
    Blake2b s;
    if (out_size <= 64) {
        blake2b_init(&s, out_size, NULL, 0);
        blake2b_update(&s, len, 4);
        blake2b_update(&s, in, in_size);
        blake2b_final(&s, out);
        return;
    }
    uint8_t v[64];
    blake2b_init(&s, 64, NULL, 0);
    blake2b_update(&s, len, 4);
    blake2b_update(&s, in, in_size);
    blake2b_final(&s, v);
    memcpy(out, v, 32);
    uint32_t done = 32, left = out_size - 32;
    while (left > 64) {
        blake2b(v, 64, NULL, 0, v, 64);
        memcpy(out + done, v, 32);
        done += 32; left -= 32;
    }
    blake2b(out + done, left, NULL, 0, v, 64);
    wipe(v, sizeof v);
}

static uint64_t fblamka(uint64_t x, uint64_t y) { return x + y + 2 * (uint64_t)(uint32_t)x * (uint32_t)y; }

#define GB(a, b, c, d) do { \
    a = fblamka(a, b); d = rotr64(d ^ a, 32); c = fblamka(c, d); b = rotr64(b ^ c, 24); \
    a = fblamka(a, b); d = rotr64(d ^ a, 16); c = fblamka(c, d); b = rotr64(b ^ c, 63); } while (0)

#define ROUND(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) do { \
    GB(v0, v4, v8, v12); GB(v1, v5, v9, v13); GB(v2, v6, v10, v14); GB(v3, v7, v11, v15); \
    GB(v0, v5, v10, v15); GB(v1, v6, v11, v12); GB(v2, v7, v8, v13); GB(v3, v4, v9, v14); } while (0)

/* next = G(prev, ref), or next ^= G(prev, ref) with xor: rows of the 1 KiB block, then its columns. */
static void fill_block(const Block *prev, const Block *ref, Block *next, bool with_xor)
{
    Block r, t;
    for (int i = 0; i < 128; i++) r.v[i] = ref->v[i] ^ prev->v[i];
    t = r;
    if (with_xor) for (int i = 0; i < 128; i++) t.v[i] ^= next->v[i];
    uint64_t *v = r.v;
    for (int i = 0; i < 8; i++)
        ROUND(v[16*i], v[16*i+1], v[16*i+2], v[16*i+3], v[16*i+4], v[16*i+5], v[16*i+6], v[16*i+7],
              v[16*i+8], v[16*i+9], v[16*i+10], v[16*i+11], v[16*i+12], v[16*i+13], v[16*i+14], v[16*i+15]);
    for (int i = 0; i < 8; i++)
        ROUND(v[2*i], v[2*i+1], v[2*i+16], v[2*i+17], v[2*i+32], v[2*i+33], v[2*i+48], v[2*i+49],
              v[2*i+64], v[2*i+65], v[2*i+80], v[2*i+81], v[2*i+96], v[2*i+97], v[2*i+112], v[2*i+113]);
    for (int i = 0; i < 128; i++) next->v[i] = t.v[i] ^ r.v[i];
}

typedef struct { Block *memory; uint32_t lanes, lane_length, segment_length, passes, blocks; } Argon;

static void next_addresses(Block *address, Block *input, const Block *zero)
{
    input->v[6]++;
    fill_block(zero, input, address, false);
    fill_block(zero, address, address, false);
}

static uint32_t index_alpha(const Argon *a, uint32_t pass, uint32_t slice, uint32_t index, uint32_t rand, bool same_lane)
{
    uint32_t area;
    if (pass == 0) {
        if (slice == 0) area = index - 1;
        else if (same_lane) area = slice * a->segment_length + index - 1;
        else area = slice * a->segment_length + (index == 0 ? (uint32_t)-1 : 0);
    } else {
        if (same_lane) area = a->lane_length - a->segment_length + index - 1;
        else area = a->lane_length - a->segment_length + (index == 0 ? (uint32_t)-1 : 0);
    }
    uint64_t relative = rand;
    relative = relative * relative >> 32;
    relative = area - 1 - ((uint64_t)area * relative >> 32);
    uint32_t start = pass != 0 && slice != 3 ? (slice + 1) * a->segment_length : 0;
    return (uint32_t)((start + relative) % a->lane_length);
}

static void fill_segment(const Argon *a, uint32_t pass, uint32_t lane, uint32_t slice)
{
    bool independent = pass == 0 && slice < 2;   /* Argon2id: Argon2i addressing in the first half of the first pass */
    Block address, input, zero;
    if (independent) {
        memset(&zero, 0, sizeof zero);
        memset(&input, 0, sizeof input);
        input.v[0] = pass; input.v[1] = lane; input.v[2] = slice;
        input.v[3] = a->blocks; input.v[4] = a->passes; input.v[5] = 2;   /* type: Argon2id */
    }
    uint32_t start = 0;
    if (pass == 0 && slice == 0) {
        start = 2;
        if (independent) next_addresses(&address, &input, &zero);
    }
    uint32_t current = lane * a->lane_length + slice * a->segment_length + start;
    uint32_t previous = current % a->lane_length == 0 ? current + a->lane_length - 1 : current - 1;
    for (uint32_t i = start; i < a->segment_length; i++, current++, previous++) {
        if (current % a->lane_length == 1) previous = current - 1;
        uint64_t rand;
        if (independent) {
            if (i % 128 == 0) next_addresses(&address, &input, &zero);
            rand = address.v[i % 128];
        } else rand = a->memory[previous].v[0];
        uint32_t ref_lane = (uint32_t)((rand >> 32) % a->lanes);
        if (pass == 0 && slice == 0) ref_lane = lane;
        uint32_t ref_index = index_alpha(a, pass, slice, i, (uint32_t)rand, ref_lane == lane);
        fill_block(&a->memory[previous], &a->memory[a->lane_length * ref_lane + ref_index], &a->memory[current], pass != 0);
    }
    if (independent) { wipe(&address, sizeof address); wipe(&input, sizeof input); }
}

bool argon2id(const void *password, size_t password_size, const void *salt, size_t salt_size,
              const void *secret, size_t secret_size, const void *ad, size_t ad_size,
              uint32_t memory_kib, uint32_t passes, uint32_t lanes, uint8_t *out, size_t out_size)
{
    if (lanes < 1 || lanes > 16 || passes < 1 || memory_kib < 8 * lanes || out_size < 4 || out_size > 1024 ||
        salt_size < 8 || password_size > 0xffffffffu || salt_size > 0xffffffffu || secret_size > 32 || ad_size > 0xffffffffu)
        return false;
    Argon a = {.lanes = lanes, .passes = passes};
    a.segment_length = memory_kib / (4 * lanes);
    a.lane_length = 4 * a.segment_length;
    a.blocks = a.lane_length * lanes;
    a.memory = calloc(a.blocks, sizeof *a.memory);
    if (!a.memory) return false;

    uint8_t h0[72], word[4];
    Blake2b s;
    blake2b_init(&s, 64, NULL, 0);
    uint32_t params[6] = {lanes, (uint32_t)out_size, memory_kib, passes, 0x13, 2};
    for (int i = 0; i < 6; i++) { store32_le(word, params[i]); blake2b_update(&s, word, 4); }
    const void *parts[4] = {password, salt, secret, ad};
    size_t sizes[4] = {password_size, salt_size, secret ? secret_size : 0, ad ? ad_size : 0};
    for (int i = 0; i < 4; i++) {
        store32_le(word, (uint32_t)sizes[i]);
        blake2b_update(&s, word, 4);
        if (sizes[i]) blake2b_update(&s, parts[i], sizes[i]);
    }
    blake2b_final(&s, h0);
    uint8_t bytes[1024];
    for (uint32_t l = 0; l < lanes; l++)
        for (uint32_t j = 0; j < 2; j++) {
            store32_le(h0 + 64, j);
            store32_le(h0 + 68, l);
            hprime(bytes, 1024, h0, 72);
            for (int i = 0; i < 128; i++) a.memory[l * a.lane_length + j].v[i] = load64_le(bytes + 8*i);
        }
    for (uint32_t pass = 0; pass < passes; pass++)
        for (uint32_t slice = 0; slice < 4; slice++)
            for (uint32_t lane = 0; lane < lanes; lane++) fill_segment(&a, pass, lane, slice);
    Block last = a.memory[a.lane_length - 1];
    for (uint32_t l = 1; l < lanes; l++)
        for (int i = 0; i < 128; i++) last.v[i] ^= a.memory[l * a.lane_length + a.lane_length - 1].v[i];
    for (int i = 0; i < 128; i++) store64_le(bytes + 8*i, last.v[i]);
    hprime(out, (uint32_t)out_size, bytes, 1024);
    wipe(bytes, sizeof bytes); wipe(h0, sizeof h0); wipe(&last, sizeof last);
    wipe(a.memory, (size_t)a.blocks * sizeof *a.memory);
    free(a.memory);
    return true;
}

/* ---- ChaCha20, HChaCha20, Poly1305 (RFC 8439) ---- */

#define QR(a, b, c, d) do { \
    a += b; d = rotl32(d ^ a, 16); c += d; b = rotl32(b ^ c, 12); \
    a += b; d = rotl32(d ^ a, 8); c += d; b = rotl32(b ^ c, 7); } while (0)

static void chacha_rounds(uint32_t x[16])
{
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]); QR(x[1], x[5], x[9], x[13]); QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]); QR(x[2], x[7], x[8], x[13]); QR(x[3], x[4], x[9], x[14]);
    }
}

static void chacha_setup(uint32_t s[16], const uint8_t key[32])
{
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;   /* "expand 32-byte k" */
    for (int i = 0; i < 8; i++) s[4 + i] = load32_le(key + 4*i);
}

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t s[16], x[16];
    chacha_setup(s, key);
    s[12] = counter;
    for (int i = 0; i < 3; i++) s[13 + i] = load32_le(nonce + 4*i);
    memcpy(x, s, sizeof x);
    chacha_rounds(x);
    for (int i = 0; i < 16; i++) store32_le(out + 4*i, x[i] + s[i]);
    wipe(s, sizeof s); wipe(x, sizeof x);
}

void hchacha20(const uint8_t key[32], const uint8_t input[16], uint8_t out[32])
{
    uint32_t x[16];
    chacha_setup(x, key);
    for (int i = 0; i < 4; i++) x[12 + i] = load32_le(input + 4*i);
    chacha_rounds(x);
    for (int i = 0; i < 4; i++) { store32_le(out + 4*i, x[i]); store32_le(out + 16 + 4*i, x[12 + i]); }
    wipe(x, sizeof x);
}

static void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, size_t size)
{
    uint8_t stream[64];
    while (size) {
        chacha20_block(key, counter++, nonce, stream);
        size_t k = size < 64 ? size : 64;
        for (size_t i = 0; i < k; i++) out[i] = in[i] ^ stream[i];
        in += k; out += k; size -= k;
    }
    wipe(stream, sizeof stream);
}

typedef struct { uint32_t r[5], h[5], pad[4]; uint8_t buf[16]; size_t used; } Poly;

static void poly_init(Poly *p, const uint8_t key[32])
{
    memset(p, 0, sizeof *p);
    p->r[0] = load32_le(key + 0) & 0x3ffffff;
    p->r[1] = (load32_le(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (load32_le(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (load32_le(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (load32_le(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 4; i++) p->pad[i] = load32_le(key + 16 + 4*i);
}

static void poly_block(Poly *p, const uint8_t *m, uint32_t hibit)
{
    uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    h0 += load32_le(m + 0) & 0x3ffffff;
    h1 += (load32_le(m + 3) >> 2) & 0x3ffffff;
    h2 += (load32_le(m + 6) >> 4) & 0x3ffffff;
    h3 += (load32_le(m + 9) >> 6) & 0x3ffffff;
    h4 += (load32_le(m + 12) >> 8) | hibit;
    uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
    uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
    uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
    uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
    uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;
    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

static void poly_update(Poly *p, const void *data, size_t size)
{
    const uint8_t *m = data;
    while (size) {
        size_t k = 16 - p->used < size ? 16 - p->used : size;
        memcpy(p->buf + p->used, m, k);
        p->used += k; m += k; size -= k;
        if (p->used == 16) { poly_block(p, p->buf, 1u << 24); p->used = 0; }
    }
}

static void poly_final(Poly *p, uint8_t tag[16])
{
    if (p->used) {
        p->buf[p->used] = 1;
        for (size_t i = p->used + 1; i < 16; i++) p->buf[i] = 0;
        poly_block(p, p->buf, 0);
    }
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1;   /* all ones when h >= p: take g */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    h0 = h0 | h1 << 26;
    h1 = h1 >> 6 | h2 << 20;
    h2 = h2 >> 12 | h3 << 14;
    h3 = h3 >> 18 | h4 << 8;
    uint64_t f;
    f = (uint64_t)h0 + p->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + p->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + p->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + p->pad[3] + (f >> 32); h3 = (uint32_t)f;
    store32_le(tag, h0); store32_le(tag + 4, h1); store32_le(tag + 8, h2); store32_le(tag + 12, h3);
    wipe(p, sizeof *p);
}

void poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16])
{
    Poly p;
    poly_init(&p, key);
    poly_update(&p, data, size);
    poly_final(&p, tag);
}

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const void *ad, size_t ad_size,
                     const uint8_t *cipher, size_t size, uint8_t tag[16])
{
    uint8_t block[64], zero[16] = {0}, lengths[16];
    chacha20_block(key, 0, nonce, block);
    Poly p;
    poly_init(&p, block);
    poly_update(&p, ad, ad_size);
    poly_update(&p, zero, (16 - ad_size % 16) % 16);
    poly_update(&p, cipher, size);
    poly_update(&p, zero, (16 - size % 16) % 16);
    store64_le(lengths, ad_size);
    store64_le(lengths + 8, size);
    poly_update(&p, lengths, 16);
    poly_final(&p, tag);
    wipe(block, sizeof block);
}

void chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12], const void *ad, size_t ad_size,
                           const void *plain, size_t size, uint8_t *out)
{
    chacha20_xor(key, 1, nonce, plain, out, size);
    aead_tag(key, nonce, ad, ad_size, out, size, out + size);
}

bool chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12], const void *ad, size_t ad_size,
                           const uint8_t *sealed, size_t sealed_size, uint8_t *out)
{
    if (sealed_size < 16) return false;
    size_t size = sealed_size - 16;
    uint8_t tag[16];
    aead_tag(key, nonce, ad, ad_size, sealed, size, tag);
    bool ok = equal_secret(tag, sealed + size, 16);
    if (ok) chacha20_xor(key, 1, nonce, sealed, out, size);
    wipe(tag, sizeof tag);
    return ok;
}

static void xkey(const uint8_t key[32], const uint8_t nonce[24], uint8_t sub[32], uint8_t short_nonce[12])
{
    hchacha20(key, nonce, sub);
    memset(short_nonce, 0, 4);
    memcpy(short_nonce + 4, nonce + 16, 8);
}

void xchacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[24], const void *ad, size_t ad_size,
                            const void *plain, size_t size, uint8_t *out)
{
    uint8_t sub[32], n[12];
    xkey(key, nonce, sub, n);
    chacha20poly1305_seal(sub, n, ad, ad_size, plain, size, out);
    wipe(sub, sizeof sub);
}

bool xchacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[24], const void *ad, size_t ad_size,
                            const uint8_t *sealed, size_t sealed_size, uint8_t *out)
{
    uint8_t sub[32], n[12];
    xkey(key, nonce, sub, n);
    bool ok = chacha20poly1305_open(sub, n, ad, ad_size, sealed, sealed_size, out);
    wipe(sub, sizeof sub);
    return ok;
}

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

/* ---- randomness ---- */

bool random_bytes(void *out, size_t size)
{
    uint8_t *p = out;
#ifdef _WIN32
    while (size) {
        ULONG k = size > 0x10000000 ? 0x10000000 : (ULONG)size;
        if (BCryptGenRandom(NULL, p, k, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
        p += k; size -= k;
    }
#elif defined(__APPLE__)
    arc4random_buf(p, size);   /* the kernel's generator: it cannot fail */
#elif defined(__ANDROID__)
    /* bionic has getrandom() from Android 9 only, and Android 7's kernels (3.10) lack the call: /dev/urandom then */
    while (size) {
        long n = syscall(__NR_getrandom, p, size > 256 ? 256 : size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        p += n; size -= (size_t)n;
    }
    if (size) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        while (size) {
            ssize_t n = read(fd, p, size);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); return false; }
            p += n; size -= (size_t)n;
        }
        close(fd);
    }
#elif defined(__wasi__)
    while (size) {   /* the host's generator (WASI random_get, in a browser its crypto.getRandomValues), 256 bytes a call */
        size_t k = size > 256 ? 256 : size;
        if (getentropy(p, k)) return false;
        p += k; size -= k;
    }
#else
    while (size) {
        ssize_t n = getrandom(p, size > 256 ? 256 : size, 0);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        p += n; size -= (size_t)n;
    }
#endif
    return true;
}

bool random_below(uint32_t limit, uint32_t *out)
{
    if (limit < 1) return false;
    uint32_t floor = (uint32_t)(-limit) % limit;   /* 2^32 mod limit: values below it would bias the result */
    for (;;) {
        uint32_t v;
        if (!random_bytes(&v, sizeof v)) return false;
        if (v >= floor) { *out = v % limit; return true; }
    }
}
