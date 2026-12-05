#ifndef VAULT_NFC_H
#define VAULT_NFC_H
/* Unicode Normalization Form C (UAX #15), so one master password typed on any keyboard or system is one key: "é" as
   one character or as "e" and a combining accent gives the same bytes. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* NFC of the UTF-8 in[0..size). out needs room for 3 * size + 4 bytes (NFC's largest growth); *out_size its length.
   false when in is not UTF-8: such a password is keyed as the bytes given. */
bool nfc(const char *in, size_t size, char *out, size_t *out_size);
/* NFD: the same, decomposed and not composed again (out: 3 * size + 4 bytes too). */
bool nfd(const char *in, size_t size, char *out, size_t *out_size);
const char *nfc_unicode_version(void);
/* UTF-8, strict (no overlong forms, surrogates or values past U+10FFFF): the character at s[i], and its length; 0 when
   none starts there. utf8_put writes c (at most 4 bytes) and gives the length. */
size_t utf8_get(const unsigned char *s, size_t size, size_t i, uint32_t *c);
size_t utf8_put(uint32_t c, char *out);
#endif
