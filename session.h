#ifndef VAULT_SESSION_H
#define VAULT_SESSION_H

/* One vault kept open for a program that talks in requests: the Firefox extension's native host, and the Android and
   iPhone apps.
   A request is JSON {"cmd": ..., ...}; the reply {"ok": true|false, "error": ..., ...} carries back the request's
   "rid". The vault locks after 15 minutes without a request, seen at the next request or session_tick (a host ticks while idle) (Bitwarden's default vault timeout). */
#include "json.h"
#include <stdbool.h>
#include <stddef.h>

void session_start(const char *vault_path, const char *version);
void session_set_keyfile(const char *keyfile_path);
/* Which commands a caller gets. SESSION_FILL: the fill-and-save set, for the Firefox extension talking to the vault
   program. SESSION_FULL: also what only the apps use (list, show, edit and delete items; export; the vault key, and
   unlock with a kept key; a self-test folder). SESSION_OWN: the Firefox extension holding its own vault (Firefox for
   Android): the fill-and-save set plus making the vault, its copies, a merge, a new master password and the recovery
   code (each secret change behind the master password or the code), never the key, items as a whole or an export. */
enum { SESSION_FILL = 0, SESSION_FULL = 1, SESSION_OWN = 2 };
void session_request(const char *text, size_t length, int set, Buf *reply);
bool session_unlocked(void);
void session_tick(void);   /* locks once 15 minutes have passed since the last request */
void session_lock(void);
/* An export of another manager, as raw bytes (a CSV may be in any encoding): imported and saved. A report line. A Bitwarden
   export protected by a file password takes it in password (NULL: none yet); with none, or a wrong one, *ask is set
   (tools.h import_text_password) and the caller asks for it, then calls again. */
bool session_import(const char *data, size_t length, const char *password, bool *ask, char *report, size_t size);

/* Growing waits after wrong secrets, for every front end: after 5 wrong master passwords or recovery
   codes in a row, each further try waits first, 30 s, doubling, at most 1 hour, counted in PATH.wait beside the vault.
   session_open opens with the password (code NULL) or the recovery code (password ignored) unless a wait is running,
   which it says in error ("Wrong 6 times. Next try at 14:32:10", the local clock) without trying; a wrong secret is
   counted and the wait it starts is added to the error; a right one ends the count. session_right ends it after an
   unlock the platform vouched for (fingerprint, Face ID: their own lockouts). */
#include "vault.h"
bool session_open(Vault *v, const char *vault_path, const char *password, size_t password_size, const char *code, char *error, size_t error_size);
bool session_open_kf(Vault *v, const char *vault_path, const char *password, size_t password_size, const char *keyfile, const char *code, char *error, size_t error_size);
bool session_waiting(const char *vault_path, char *said, size_t size);   /* a wait running: true, and said as above */
void session_right(const char *vault_path);
/* The clocks session.c reads, in seconds: the wall clock (time()) and one that counts from the device's start, sleep
   included. Tests set their own; NULL puts the device's back. */
void session_clocks(int64_t (*wall)(void), int64_t (*boot)(void));

#endif
