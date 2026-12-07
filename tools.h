#ifndef VAULT_TOOLS_H
#define VAULT_TOOLS_H

/* What a password manager does with its items: make passwords, read authenticator codes, match a page's address to a
   login, and bring items in from other managers or send them out. */
#include "vault.h"

/* Passwords. A random one: length 5..128 from the classes chosen, at least min_numbers digits and min_special of
   !@#$%^&*, ambiguous characters (I l O 0 1) left out on request. A passphrase: real English words drawn uniformly
   from the EFF Large Wordlist (7,776 words, 12.92 bits each, CC-BY-3.0; LICENSE-WORDLISTS), joined by separator,
   optionally capitalised and with one digit added. Bits is the entropy as generated. False only when the system has no
   random bytes, or no class is chosen. */
typedef struct {
    int length;
    bool upper, lower, digits, special, avoid_ambiguous;
    int min_numbers, min_special;
    int words;            /* > 0: a passphrase of that many words instead */
    char separator;
    bool capitalize, number;
} GenOptions;
extern const GenOptions GEN_DEFAULT;   /* 20 characters from all four classes, at least one digit and one special */
bool generate(const GenOptions *o, char *out, size_t size, double *bits);
/* A master password made for the first setup, the one generator every front end shows: 8 EFF words with
   a number (~110 bits; '-' between, capitalised), or with characters 20 random characters (GEN_DEFAULT, ~122 bits). It
   meets vault_password_ok by construction (at least 32 or 20 characters; tested on 1,000 draws of each). said: its
   bits and, in words, the time one 4070-class card would need on average at 200 guesses a second (THREATS.md's
   ESTIMATE). Bits as generate gives. Never written anywhere by the core. False only without random bytes. */
enum { MASTER_WORDS = 8, MASTER_CHARACTERS = 20, MASTER_CARD_GUESSES = 200 };
bool master_generate(bool characters, char *out, size_t size, double *bits, char *said, size_t said_size);

/* An authenticator code now (time t) from a secret as Bitwarden stores it: plain base32, otpauth://totp/...?secret=
   with algorithm, digits and period, or steam://. The code, and the seconds it stays valid. */
bool totp_code(const char *secret, int64_t t, char *code, size_t size, int *seconds_left, int *period);

/* A login's address matches a page by its rule, numbered as Bitwarden numbers them: null or 0 the site (no Public
   Suffix List here, a licence: the login's own host and the hosts under it, a leading www. dropped, and the domains of
   one company together; never a sibling under a shared suffix such as github.io), 1 the host and port (default ports
   dropped), 2 the start and 3 the whole address (raw, case included), 4 a JavaScript-style regular expression
   (case-blind), 5 never. An Android app (androidapp://package, Bitwarden's form) matches only that same app. */
bool uri_matches(const char *login_uri, long match, const char *page_uri);
/* A login's address whose rule would offer it on every page (a regular expression such as .* or a*: it matches
   unrelated addresses alike): shown wherever the login is shown or brought in, so it is seen before it fills
   anywhere. */
bool uri_matches_every_page(const char *login_uri, long match);
/* What a login's address rules need saying, or NULL: a regular expression that matches every page (it would
   be offered on any site), or one that does not read (JavaScript would refuse it, or it is too large here: offered
   nowhere). */
const char *item_address_warning(const Json *item);
/* The host of an address ("https://a.b.com:8443/x" gives "a.b.com"); false when it has none. */
bool uri_host(const char *uri, char *host, size_t size);
/* Logins in the vault (not in the trash) that match a page, best first: an exact host before a base-domain match. */
size_t matching_logins(Vault *v, const char *page_uri, Json **out, size_t max);

/* Import: a Bitwarden JSON export, plain or protected by a file password (Bitwarden's ".json (Encrypted)", "Password
   protected"; on its phone apps ".json (Password protected)"), or CSV from Bitwarden, Firefox, Chrome, Edge, KeePassXC,
   LastPass or 1Password (columns found by their names). Only an exact copy of an item already in the vault (every field
   the same) is left out, and the report names it. A report line in report. A protected export with no password, or a
   wrong one, sets *ask (when ask is not NULL; the report says which): the caller asks for the file password and calls
   again. An export locked to a Bitwarden account ("Account restricted") is refused with how to export again. */
bool import_file_password(Vault *v, const char *path, const char *password, bool *ask, char *report, size_t size);
bool import_text_password(Vault *v, const char *text, size_t length, const char *password, bool *ask, char *report, size_t size);
bool import_file(Vault *v, const char *path, char *report, size_t size);   /* no file password */
bool import_text(Vault *v, const char *text, size_t length, char *report, size_t size);
/* Export: Bitwarden's JSON, not encrypted (Bitwarden and most managers import it), written 0600 through a fresh file. */
bool export_json(Vault *v, const char *path, char *error, size_t size);

/* Search: an item whose name, user, addresses, notes or folder hold every word of the query (case-blind). */
bool item_matches(Vault *v, const Json *item, const char *query);
int item_type(const Json *item);
bool item_trashed(const Json *item);
bool item_reprompt(const Json *item);   /* Bitwarden's "master password re-prompt": ask again before showing, copying or filling */
/* A new password for a login: the old one goes into passwordHistory (newest first, 5 kept), as Bitwarden does. */
void item_set_password(Vault *v, Json *item, const char *password);
const char *item_username(const Json *item);
const char *item_password(const Json *item);
const char *item_totp(const Json *item);
const char *item_first_uri(const Json *item);
/* The item a name or id means: an id, an exact name (case-blind), else the only item the query matches. NULL with how
   many matched when not exactly one. */
Json *find_item(Vault *v, const char *query, size_t *matches);

#endif
