/* argon_print PASSWORD SALT LOG2_KIB PASSES LANES: our Argon2id tag in hex, for comparing with the reference argon2 tool. */
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv)
{
    if (argc != 6) return 2;
    uint8_t out[32];
    if (!argon2id(argv[1], strlen(argv[1]), argv[2], strlen(argv[2]), NULL, 0, NULL, 0, 1u << atoi(argv[3]),
                  (uint32_t)atoi(argv[4]), (uint32_t)atoi(argv[5]), out, 32)) return 1;
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
