/* Firefox's way into vault where no vault program can run, as on Firefox for Android: the core built as WebAssembly
   (WASI), its files kept in the extension's own storage by firefox/wasi.js. Requests and replies are session.c's UTF-8
   JSON, the SESSION_OWN set: what the extension needs to hold its own vault, not the apps' whole set (no vault key, no
   export, no item edits: session.h). The page copies a request into memory from vault_alloc,
   calls vault_request, reads vault_reply_size bytes at vault_reply, then calls vault_done, which wipes the reply. */
#include "session.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>

#define EXPORT(name) __attribute__((export_name(name)))

static char path_kept[512], version_kept[64];
static Buf reply;
static char report[640];

EXPORT("vault_start") void vault_start(const char *path, const char *version)
{
    snprintf(path_kept, sizeof path_kept, "%s", path);
    snprintf(version_kept, sizeof version_kept, "%s", version);
    session_start(path_kept, version_kept);
}

EXPORT("vault_alloc") char *vault_alloc(size_t size) { return malloc(size + 1); }

EXPORT("vault_free") void vault_free(char *p, size_t size)
{
    if (!p) return;
    wipe(p, size);
    free(p);
}

EXPORT("vault_request") size_t vault_request(const char *text, size_t length)
{
    buf_free(&reply);
    session_request(text, length, SESSION_OWN, &reply);
    return reply.data ? reply.size : 0;
}

EXPORT("vault_reply") const char *vault_reply(void) { return reply.data; }

EXPORT("vault_done") void vault_done(void)
{
    if (reply.data) wipe(reply.data, reply.size);
    buf_free(&reply);
}

/* another manager's export, as its bytes, and the file password of a Bitwarden export protected by one (0, or an
   empty string: none yet): 1 imported and saved, 0 not, 2 a file password is wanted (none was given, or a wrong one);
   the report at vault_report */
EXPORT("vault_import") int vault_import(const char *data, size_t length, const char *password)
{
    bool ask = false;
    if (session_import(data, length, password && *password ? password : NULL, &ask, report, sizeof report)) return 1;
    return ask ? 2 : 0;
}
EXPORT("vault_report") const char *vault_report(void) { return report; }

EXPORT("vault_tick") void vault_tick(void) { session_tick(); }

/* ML-KEM-1024 encapsulation (FIPS 203), for a page whose Web Crypto has none: ek (1568 bytes) in, the ciphertext
   (1568 bytes) and the shared key (32 bytes) out, in memory from vault_alloc; 1 on success, 0 for an ek of the wrong
   length or one failing the modulus check, or no random bytes. The caller wipes the key with vault_free. c and key
   come with their sizes, which must be 1568 and 32: memory 0 is a real address here (vault's data starts at 1024),
   so a failed vault_alloc passed on, or a short buffer, would otherwise be written over without a fault. */
EXPORT("mlkem1024_encaps") int wasm_mlkem1024_encaps(const uint8_t *ek, size_t ek_size, uint8_t *c, size_t c_size, uint8_t *key, size_t key_size)
{
    if (!ek || !c || !key || c_size != MLKEM1024_CT || key_size != MLKEM1024_SS) return 0;
    return mlkem1024_encaps(ek, ek_size, c, key) ? 1 : 0;
}
