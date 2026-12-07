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
