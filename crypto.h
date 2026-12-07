#ifndef VAULT_CRYPTO_H
#define VAULT_CRYPTO_H

/* The vault's symmetric cryptography, written from the standards and checked against their test vectors and against
   OpenSSL and the reference argon2 tool (test/): SHA-1, SHA-256, SHA-512 (FIPS 180-4), HMAC (RFC 2104), BLAKE2b
   (RFC 7693), Argon2id (RFC 9106), ChaCha20 and Poly1305 (RFC 8439), XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03);
   and, only to open Bitwarden's password-protected export, PBKDF2 (RFC 8018), HKDF-Expand (RFC 5869) and AES-256-CBC
   decryption (FIPS 197, SP 800-38A). Post-quantum primitives (SHA-3, SHAKE, ML-KEM-1024) live in crypto_pq.h. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void sha1(const void *data, size_t size, uint8_t out[20]);
void sha256(const void *data, size_t size, uint8_t out[32]);
void sha512(const void *data, size_t size, uint8_t out[64]);
void hmac_sha1(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[20]);
void hmac_sha256(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[32]);
void hmac_sha512(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64]);
/* PBKDF2 with HMAC-SHA-256 (RFC 8018 5.2): any output length; iterations 0 counts as 1. */
void pbkdf2_sha256(const void *password, size_t password_size, const void *salt, size_t salt_size, uint32_t iterations,
                   uint8_t *out, size_t out_size);
/* HKDF-Expand with SHA-256 (RFC 5869 2.3): false, writing nothing, for more than 255 x 32 bytes. */
bool hkdf_sha256_expand(const void *prk, size_t prk_size, const void *info, size_t info_size, uint8_t *out, size_t out_size);
/* AES-256 decryption (FIPS 197) in CBC mode (SP 800-38A 6.2), any padding left in place: false, writing nothing, when size
   is not a multiple of 16. out may be in. No tables: the S-box is computed, so its time and memory accesses do not
   depend on the key or the data. */
bool aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16], const void *in, size_t size, uint8_t *out);

typedef struct { uint64_t h[8], t[2]; uint8_t buf[128]; size_t used, out; } Blake2b;
bool blake2b_init(Blake2b *s, size_t out_size, const void *key, size_t key_size);   /* out 1..64, key 0..64 */
void blake2b_update(Blake2b *s, const void *data, size_t size);
void blake2b_final(Blake2b *s, uint8_t *out);
void blake2b(uint8_t *out, size_t out_size, const void *key, size_t key_size, const void *data, size_t size);

/* Argon2id version 0x13. memory in KiB (at least 8 x lanes), passes at least 1, lanes 1..16; secret and ad may be NULL.
   False when the parameters are out of range or memory runs out. */
bool argon2id(const void *password, size_t password_size, const void *salt, size_t salt_size,
              const void *secret, size_t secret_size, const void *ad, size_t ad_size,
              uint32_t memory_kib, uint32_t passes, uint32_t lanes, uint8_t *out, size_t out_size);

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
void hchacha20(const uint8_t key[32], const uint8_t input[16], uint8_t out[32]);
void poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16]);

/* AEAD: out is size + 16 bytes (the tag last). open returns false, and writes nothing, when the tag does not match. */
void chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12], const void *ad, size_t ad_size,
                           const void *plain, size_t size, uint8_t *out);
bool chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12], const void *ad, size_t ad_size,
                           const uint8_t *sealed, size_t sealed_size, uint8_t *out);
void xchacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[24], const void *ad, size_t ad_size,
                            const void *plain, size_t size, uint8_t *out);
bool xchacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[24], const void *ad, size_t ad_size,
                            const uint8_t *sealed, size_t sealed_size, uint8_t *out);

/* The operating system's random bytes; false only when it has none to give (the caller then stops: never a weak source). */
bool random_bytes(void *out, size_t size);
/* A uniform number below limit (limit >= 1), by rejection. */
bool random_below(uint32_t limit, uint32_t *out);
void wipe(void *p, size_t size);
bool equal_secret(const void *a, const void *b, size_t size);   /* time independent of where they differ */

#endif
