#ifndef VAULT_CRYPTO_PQ_H
#define VAULT_CRYPTO_PQ_H

/* Post-quantum cryptography (zero external dependencies): SHA-3 and SHAKE (FIPS 202), ML-KEM-1024 (FIPS 203).
   Separated from symmetric crypto.c so standalone tools and vault share one module without leaking unrelated
   exports into vault's browser extension. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void sha3_256(const void *data, size_t size, uint8_t out[32]);   /* FIPS 202 */
void sha3_512(const void *data, size_t size, uint8_t out[64]);
void shake128(const void *data, size_t size, uint8_t *out, size_t out_size);
void shake256(const void *data, size_t size, uint8_t *out, size_t out_size);

/* ML-KEM-1024 (FIPS 203). Every function that takes a key or ciphertext from outside takes its length and returns false,
   writing nothing, for a wrong length or a key that fails FIPS 203's input checks (section 7): the modulus check on ek,
   the hash check on dk. decaps returns true for any well-formed ciphertext: a changed one gives the implicit-rejection
   key (pseudo-random, from dk's z), never an error. keypair and encaps return false only when the system has no random
   bytes. d, z, m are the standard's seeds; keep them secret like the keys. */
#define MLKEM1024_EK 1568
#define MLKEM1024_DK 3168
#define MLKEM1024_CT 1568
#define MLKEM1024_SS 32
void mlkem1024_keypair_derand(const uint8_t d[32], const uint8_t z[32], uint8_t ek[MLKEM1024_EK], uint8_t dk[MLKEM1024_DK]);
bool mlkem1024_keypair(uint8_t ek[MLKEM1024_EK], uint8_t dk[MLKEM1024_DK]);
bool mlkem1024_encaps_derand(const uint8_t *ek, size_t ek_size, const uint8_t m[32], uint8_t c[MLKEM1024_CT], uint8_t key[MLKEM1024_SS]);
bool mlkem1024_encaps(const uint8_t *ek, size_t ek_size, uint8_t c[MLKEM1024_CT], uint8_t key[MLKEM1024_SS]);
bool mlkem1024_decaps(const uint8_t *dk, size_t dk_size, const uint8_t *c, size_t c_size, uint8_t key[MLKEM1024_SS]);
bool mlkem1024_ek_check(const uint8_t *ek, size_t ek_size);
bool mlkem1024_dk_check(const uint8_t *dk, size_t dk_size);

#endif
