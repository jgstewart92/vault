/* Differential check against OpenSSL (a test-only oracle, linked here and nowhere else): random inputs of every length
   that matters, the same answer from both, for SHA-1/256/512, SHA-3, SHAKE, HMAC, PBKDF2, HKDF-Expand, AES-256-CBC, BLAKE2b,
   ChaCha20-Poly1305, HChaCha20 (through OpenSSL's raw ChaCha20), Argon2id and ML-KEM-1024. */
#include "crypto.h"
#include "crypto_pq.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <stdio.h>
#include <string.h>

static int failures, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; if (failures < 20) { printf("FAIL %s:%d ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } } while (0)

static uint32_t next(void)
{
    uint32_t v;
    random_bytes(&v, sizeof v);
    return v;
}

static void fill(uint8_t *p, size_t n) { random_bytes(p, n); }

/* ML-KEM-1024 against OpenSSL's: the same keys from the same seed (d || z), the same encapsulation from the same m, and
   each side decapsulating the other's, a changed ciphertext included (both give the same implicit-rejection key) */
static EVP_PKEY *ossl_mlkem_from_seed(const uint8_t seed[64])
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, 64), OSSL_PARAM_construct_end()};
    if (g && EVP_PKEY_keygen_init(g) == 1 && EVP_PKEY_CTX_set_params(g, p) == 1) EVP_PKEY_generate(g, &key);
    EVP_PKEY_CTX_free(g);
    return key;
}

static bool ossl_encaps(EVP_PKEY *key, const uint8_t *m, uint8_t *c, uint8_t *k)
{
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t cn = MLKEM1024_CT, kn = 32;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)m, 32), OSSL_PARAM_construct_end()};
    bool ok = x && EVP_PKEY_encapsulate_init(x, m ? p : NULL) == 1 && EVP_PKEY_encapsulate(x, c, &cn, k, &kn) == 1 && cn == MLKEM1024_CT && kn == 32;
    EVP_PKEY_CTX_free(x);
    return ok;
}

static bool ossl_decaps(EVP_PKEY *key, const uint8_t *c, uint8_t *k)
{
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t kn = 32;
    bool ok = x && EVP_PKEY_decapsulate_init(x, NULL) == 1 && EVP_PKEY_decapsulate(x, k, &kn, c, MLKEM1024_CT) == 1 && kn == 32;
    EVP_PKEY_CTX_free(x);
    return ok;
}

static int mlkem_cases;

static void mlkem_oracle(int rounds)
{
    for (int round = 0; round < rounds; round++) {
        uint8_t seed[64], m[32], ek[MLKEM1024_EK], dk[MLKEM1024_DK], ek2[MLKEM1024_EK], dk2[MLKEM1024_DK];
        uint8_t c1[MLKEM1024_CT], c2[MLKEM1024_CT], k1[32], k2[32];
        size_t n1 = 0, n2 = 0;
        fill(seed, 64); fill(m, 32);
        mlkem1024_keypair_derand(seed, seed + 32, ek, dk);
        EVP_PKEY *key = ossl_mlkem_from_seed(seed);
        bool got = key && EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, ek2, sizeof ek2, &n1) == 1 &&
                   EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, dk2, sizeof dk2, &n2) == 1;
        CHECK(got && n1 == MLKEM1024_EK && n2 == MLKEM1024_DK && !memcmp(ek, ek2, n1) && !memcmp(dk, dk2, n2), "ml-kem keys from one seed, round %d", round);
        if (!got) { EVP_PKEY_free(key); continue; }
        /* the same m: the same ciphertext and key */
        CHECK(mlkem1024_encaps_derand(ek, sizeof ek, m, c1, k1) && ossl_encaps(key, m, c2, k2) && !memcmp(c1, c2, sizeof c1) && !memcmp(k1, k2, 32),
              "ml-kem encapsulation from one m, round %d", round);
        /* OpenSSL encapsulates, ours decapsulates; ours encapsulates, OpenSSL decapsulates */
        CHECK(ossl_encaps(key, NULL, c2, k2) && mlkem1024_decaps(dk, sizeof dk, c2, sizeof c2, k1) && !memcmp(k1, k2, 32), "openssl encaps, ours decaps, round %d", round);
        CHECK(mlkem1024_encaps(ek, sizeof ek, c1, k1) && ossl_decaps(key, c1, k2) && !memcmp(k1, k2, 32), "ours encaps, openssl decaps, round %d", round);
        c1[next() % sizeof c1] ^= (uint8_t)(1u << (next() % 8));
        uint8_t r1[32], r2[32];
        CHECK(mlkem1024_decaps(dk, sizeof dk, c1, sizeof c1, r1) && ossl_decaps(key, c1, r2) && !memcmp(r1, r2, 32) && memcmp(r1, k1, 32),
              "a changed ciphertext: the same implicit-rejection key from both, round %d", round);
        EVP_PKEY_free(key);
        mlkem_cases++;
    }
}

int main(void)
{
    static uint8_t msg[4096], key[256], a[1024], b[1024], c[4200], d[4200];
    for (int round = 0; round < 3000; round++) {
        size_t n = round < 600 ? (size_t)round : next() % sizeof msg, kn = next() % 200;
        fill(msg, n); fill(key, kn);
        unsigned len;
        sha1(msg, n, a); EVP_Digest(msg, n, b, &len, EVP_sha1(), NULL); CHECK(!memcmp(a, b, 20), "sha1 %zu", n);
        sha256(msg, n, a); EVP_Digest(msg, n, b, &len, EVP_sha256(), NULL); CHECK(!memcmp(a, b, 32), "sha256 %zu", n);
        sha512(msg, n, a); EVP_Digest(msg, n, b, &len, EVP_sha512(), NULL); CHECK(!memcmp(a, b, 64), "sha512 %zu", n);
        blake2b(a, 64, NULL, 0, msg, n); EVP_Digest(msg, n, b, &len, EVP_blake2b512(), NULL); CHECK(!memcmp(a, b, 64), "blake2b %zu", n);
        sha3_256(msg, n, a); EVP_Digest(msg, n, b, &len, EVP_sha3_256(), NULL); CHECK(!memcmp(a, b, 32), "sha3-256 %zu", n);
        sha3_512(msg, n, a); EVP_Digest(msg, n, b, &len, EVP_sha3_512(), NULL); CHECK(!memcmp(a, b, 64), "sha3-512 %zu", n);
        size_t xn = 1 + next() % 600;
        shake128(msg, n, c, xn); { EVP_MD_CTX *h = EVP_MD_CTX_new(); EVP_DigestInit_ex(h, EVP_shake128(), NULL); EVP_DigestUpdate(h, msg, n); EVP_DigestFinalXOF(h, d, xn); EVP_MD_CTX_free(h); }
        CHECK(!memcmp(c, d, xn), "shake128 %zu -> %zu", n, xn);
        shake256(msg, n, c, xn); { EVP_MD_CTX *h = EVP_MD_CTX_new(); EVP_DigestInit_ex(h, EVP_shake256(), NULL); EVP_DigestUpdate(h, msg, n); EVP_DigestFinalXOF(h, d, xn); EVP_MD_CTX_free(h); }
        CHECK(!memcmp(c, d, xn), "shake256 %zu -> %zu", n, xn);
        size_t out;
        hmac_sha1(key, kn, msg, n, a); EVP_Q_mac(NULL, "HMAC", NULL, "SHA1", NULL, key, kn, msg, n, b, 64, &out);
        CHECK(!memcmp(a, b, 20), "hmac-sha1 %zu/%zu", kn, n);
        hmac_sha256(key, kn, msg, n, a); EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, kn, msg, n, b, 64, &out);
        CHECK(!memcmp(a, b, 32), "hmac-sha256 %zu/%zu", kn, n);
        hmac_sha512(key, kn, msg, n, a); EVP_Q_mac(NULL, "HMAC", NULL, "SHA512", NULL, key, kn, msg, n, b, 64, &out);
        CHECK(!memcmp(a, b, 64), "hmac-sha512 %zu/%zu", kn, n);

        uint8_t k32[32], nonce[12], ad[64];
        size_t an = next() % 64;
        fill(k32, 32); fill(nonce, 12); fill(ad, an);
        chacha20poly1305_seal(k32, nonce, ad, an, msg, n, c);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0;
        EVP_EncryptInit_ex(x, EVP_chacha20_poly1305(), NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
        EVP_EncryptInit_ex(x, NULL, NULL, k32, nonce);
        EVP_EncryptUpdate(x, NULL, &l1, ad, (int)an);
        EVP_EncryptUpdate(x, d, &l1, msg, (int)n);
        EVP_EncryptFinal_ex(x, d + l1, &l2);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, d + n);
        EVP_CIPHER_CTX_free(x);
        CHECK(!memcmp(c, d, n + 16), "chacha20-poly1305 %zu/%zu", an, n);
        CHECK(chacha20poly1305_open(k32, nonce, ad, an, c, n + 16, d) && !memcmp(d, msg, n), "aead round trip %zu", n);
        if (n) { c[next() % (n + 16)] ^= (uint8_t)(1u << (next() % 8)); CHECK(!chacha20poly1305_open(k32, nonce, ad, an, c, n + 16, d), "aead flip %zu", n); }

        /* HChaCha20 is the ChaCha20 block before the input is added back: words 0-3 and 12-15 */
        uint8_t in16[16], h[32], zero[64] = {0}, ks[64];
        fill(in16, 16);
        hchacha20(k32, in16, h);
        x = EVP_CIPHER_CTX_new();
        EVP_EncryptInit_ex(x, EVP_chacha20(), NULL, k32, in16);
        EVP_EncryptUpdate(x, ks, &l1, zero, 64);
        EVP_CIPHER_CTX_free(x);
        static const uint32_t sigma[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
        bool ok = true;
        for (int w = 0; w < 4; w++) {
            uint32_t s0 = (uint32_t)ks[4*w] | (uint32_t)ks[4*w+1] << 8 | (uint32_t)ks[4*w+2] << 16 | (uint32_t)ks[4*w+3] << 24;
            uint32_t s1 = (uint32_t)ks[48+4*w] | (uint32_t)ks[49+4*w] << 8 | (uint32_t)ks[50+4*w] << 16 | (uint32_t)ks[51+4*w] << 24;
            uint32_t i1 = (uint32_t)in16[4*w] | (uint32_t)in16[4*w+1] << 8 | (uint32_t)in16[4*w+2] << 16 | (uint32_t)in16[4*w+3] << 24;
            uint32_t h0 = (uint32_t)h[4*w] | (uint32_t)h[4*w+1] << 8 | (uint32_t)h[4*w+2] << 16 | (uint32_t)h[4*w+3] << 24;
            uint32_t h1 = (uint32_t)h[16+4*w] | (uint32_t)h[17+4*w] << 8 | (uint32_t)h[18+4*w] << 16 | (uint32_t)h[19+4*w] << 24;
            ok = ok && h0 == s0 - sigma[w] && h1 == s1 - i1;
        }
        CHECK(ok, "hchacha20 against chacha20");
    }

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    CHECK(kdf != NULL, "OpenSSL has ARGON2ID");
    for (int round = 0; kdf && round < 60; round++) {
        uint32_t lanes = 1 + next() % 4, mem = 8 * lanes + next() % 300, passes = 1 + next() % 3;
        size_t pn = next() % 40, sn = 8 + next() % 24, tn = 4 + next() % 100, kn = round % 2 ? next() % 32 : 0, adn = round % 3 ? next() % 40 : 0;
        uint8_t pw[40], salt[32], sec[32], adx[40];
        fill(pw, pn); fill(salt, sn); fill(sec, kn); fill(adx, adn);
        bool mine = argon2id(pw, pn, salt, sn, kn ? sec : NULL, kn, adn ? adx : NULL, adn, mem, passes, lanes, a, tn);
        EVP_KDF_CTX *kc = EVP_KDF_CTX_new(kdf);
        OSSL_PARAM params[9], *p = params;
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pw, pn);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sn);
        *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes);
        *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
        *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
        if (kn) *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, sec, kn);
        if (adn) *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_ARGON2_AD, adx, adn);
        *p = OSSL_PARAM_construct_end();
        int theirs = EVP_KDF_derive(kc, b, tn, params);
        EVP_KDF_CTX_free(kc);
        CHECK(mine && theirs == 1 && !memcmp(a, b, tn), "argon2id m=%u t=%u p=%u out=%zu pw=%zu salt=%zu secret=%zu ad=%zu",
              mem, passes, lanes, tn, pn, sn, kn, adn);
    }
    EVP_KDF_free(kdf);

    /* AES-256-CBC decryption against OpenSSL's encryption (no padding), 0 to 300 blocks, in place half the time; PBKDF2
       and HKDF-Expand against OpenSSL's KDFs, every length of password, salt, info and output that matters */
    static uint8_t plain[4800], sealed[4800], back[4800];
    for (int round = 0; round < 1000; round++) {
        uint8_t k32[32], iv[16];
        size_t n = 16 * (round < 20 ? (size_t)round : next() % 301);
        fill(k32, 32); fill(iv, 16); fill(plain, n);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        int l1 = 0, l2 = 0;
        EVP_EncryptInit_ex(x, EVP_aes_256_cbc(), NULL, k32, iv);
        EVP_CIPHER_CTX_set_padding(x, 0);
        EVP_EncryptUpdate(x, sealed, &l1, plain, (int)n);
        EVP_EncryptFinal_ex(x, sealed + l1, &l2);
        EVP_CIPHER_CTX_free(x);
        bool in_place = round % 2;
        if (in_place) memcpy(back, sealed, n);
        CHECK((size_t)(l1 + l2) == n && aes256_cbc_decrypt(k32, iv, in_place ? back : sealed, n, back) && !memcmp(back, plain, n),
              "aes-256-cbc %zu bytes%s", n, in_place ? " in place" : "");
    }
    EVP_KDF *pbkdf2 = EVP_KDF_fetch(NULL, "PBKDF2", NULL), *hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    CHECK(pbkdf2 && hkdf, "OpenSSL has PBKDF2 and HKDF");
    for (int round = 0; pbkdf2 && hkdf && round < 400; round++) {
        size_t pn = next() % 150, sn = next() % 150, tn = 1 + next() % 100;
        uint32_t iter = 1 + next() % (round % 10 ? 30 : 3000);
        int pkcs5 = 1;   /* 1: OpenSSL's SP 800-132 lower limits (iterations, key length, salt) off for the comparison */
        fill(key, pn); fill(msg, sn);
        pbkdf2_sha256(key, pn, msg, sn, iter, a, tn);
        EVP_KDF_CTX *kc = EVP_KDF_CTX_new(pbkdf2);
        OSSL_PARAM params[6], *p = params;
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, key, pn);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, msg, sn);
        *p++ = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter);
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
        *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5);
        *p = OSSL_PARAM_construct_end();
        int theirs = EVP_KDF_derive(kc, b, tn, params);
        EVP_KDF_CTX_free(kc);
        CHECK(theirs == 1 && !memcmp(a, b, tn), "pbkdf2-sha256 pw=%zu salt=%zu c=%u out=%zu", pn, sn, iter, tn);

        size_t kn = 1 + next() % 100, in = next() % 200, on = round < 20 ? 255 * 32 - (size_t)round : 1 + next() % 300;
        int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
        fill(key, kn); fill(msg, in);
        static uint8_t okm[255 * 32], mine_okm[255 * 32];
        CHECK(hkdf_sha256_expand(key, kn, msg, in, mine_okm, on), "hkdf-expand %zu bytes given", on);
        kc = EVP_KDF_CTX_new(hkdf);
        p = params;
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
        *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, kn);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, msg, in);
        *p = OSSL_PARAM_construct_end();

        theirs = EVP_KDF_derive(kc, okm, on, params);
        EVP_KDF_CTX_free(kc);
        CHECK(theirs == 1 && !memcmp(mine_okm, okm, on), "hkdf-expand-sha256 prk=%zu info=%zu out=%zu", kn, in, on);
    }
    EVP_KDF_free(pbkdf2);
    EVP_KDF_free(hkdf);
    mlkem_oracle(2000);
    if (failures) { printf("oracle FAIL %d of %d\n", failures, checks); return 1; }
    printf("oracle PASS %d random cases agree with OpenSSL %s (ML-KEM-1024: %d keys, each one seed, one m, both ways, one changed ciphertext)\n",
           checks, OpenSSL_version(OPENSSL_VERSION_STRING), mlkem_cases);
    return 0;
}
