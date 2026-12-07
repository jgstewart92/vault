/* vault: the password manager as one static program. `vault` alone in a terminal unlocks once and takes commands;
   `vault COMMAND` does one thing; `vault native-host` is the Firefox extension's other end. */
#include "tools.h"
#include "crypto.h"
#include "session.h"
#include "selftest.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define VERSION "0.8.1"

static Vault v;
static bool unlocked;
static char vault_path[4600], keyfile_path[4600];
static const char *active_keyfile(void) { return keyfile_path[0] ? keyfile_path : NULL; }
static char listed[100][80];   /* the ids of the last list shown, for numbers in interactive use (a merge replaces items, never ids) */
static size_t listed_count;
static int64_t last_input;   /* the last line typed (now_s): 15 minutes after it, a prompt gives up while the vault is open */
static bool idle_out;       /* one did: the command stops, saves nothing, and the vault locks */
static char out_buffer[BUFSIZ];   /* stdout's buffer: what was printed, wiped at a lock */

/* ---- the terminal ---- */

/* Seconds that only go forward, the computer's sleep counted: a clock set back never keeps the vault open. */
static int64_t now_s(void)
{
    struct timespec t;
#ifdef CLOCK_BOOTTIME
    if (!clock_gettime(CLOCK_BOOTTIME, &t)) return (int64_t)t.tv_sec;
#endif
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec;
}

/* The terminal's settings while a secret is typed with echo off: put back if Ctrl-C (or a kill) ends the program then. */
static struct termios tty_saved;
static volatile sig_atomic_t tty_saved_fd = -1;
static void tty_restore(int sig)
{
    if (tty_saved_fd >= 0) tcsetattr(tty_saved_fd, TCSAFLUSH, &tty_saved);
    signal(sig, SIG_DFL);
    raise(sig);
}

static bool read_line(const char *prompt, char *out, size_t size, bool secret)
{
    if (idle_out) { out[0] = 0; return false; }   /* the rest of a command left past the idle lock: no more prompts */
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "vault: no terminal to ask on\n"); return false; }
    struct termios old, quiet;
    bool tty = !tcgetattr(fd, &old);
    if (secret && tty) {
        tty_saved = old;
        tty_saved_fd = fd;
        signal(SIGINT, tty_restore); signal(SIGTERM, tty_restore); signal(SIGHUP, tty_restore); signal(SIGQUIT, tty_restore);
        quiet = old; quiet.c_lflag &= ~(tcflag_t)ECHO; quiet.c_lflag |= ECHONL; tcsetattr(fd, TCSAFLUSH, &quiet);
    }
    if (write(fd, prompt, strlen(prompt)) < 0) {}
    size_t n = 0;
    bool ok = false, over = false;
    for (;;) {
        const int64_t until = unlocked && last_input ? last_input + 15 * 60 : 0;
        if (until) {   /* a second at a time, so a suspend is seen too */
            int64_t now = now_s();
            if (now >= until) { idle_out = true; break; }
            struct pollfd p = {.fd = fd, .events = POLLIN};
            if (poll(&p, 1, until - now > 1 ? 1000 : (int)(until - now) * 1000) <= 0) continue;
        }
        char c;
        ssize_t r = read(fd, &c, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        if (c == '\n') { ok = true; break; }
        if (c == '\r') continue;
        if (n + 1 < size) out[n++] = c;
        else over = true;
    }
    if (n >= 4095) over = true;   /* a terminal's line stops at 4095 bytes and drops the rest unseen */
    out[n] = 0;
    if (idle_out) wipe(out, size);
    if (over) {   /* never a shortened password: a vault keyed with the whole one would answer "wrong" */
        ok = false;
        wipe(out, size);
        const char *told = "\nlonger than vault takes here: nothing was used\n";
        if (write(fd, told, strlen(told)) < 0) {}
    }
    if (secret && tty) {
        tcsetattr(fd, TCSAFLUSH, &old);
        tty_saved_fd = -1;
        signal(SIGINT, SIG_DFL); signal(SIGTERM, SIG_DFL); signal(SIGHUP, SIG_DFL); signal(SIGQUIT, SIG_DFL);
    }
    close(fd);
    if (ok) last_input = now_s();
    return ok;
}

static bool input_ended, editing;   /* a question went unanswered (the input ended): an edit asks no more and saves nothing */
static bool ask(const char *prompt, char *out, size_t size)
{
    if (editing && input_ended) return false;
    bool ok = read_line(prompt, out, size, false);
    input_ended |= !ok;
    return ok;
}
static bool ask_secret(const char *prompt, char *out, size_t size)
{
    if (editing && input_ended) return false;
    bool ok = read_line(prompt, out, size, true);
    input_ended |= !ok;
    return ok;
}

/* Said on the terminal itself, not stdout: what is made for a master password never goes where output is redirected. */
static void tell_tty(const char *text)
{
    int fd = open("/dev/tty", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    if (write(fd, text, strlen(text)) < 0) {}
    close(fd);
}

/* A new master password typed twice: false (both wiped) when either is not given. */
static bool ask_twice(const char *prompt, char *a, char *b, size_t size)
{
    if (ask_secret(prompt, a, size) && ask_secret("Again: ", b, size)) return true;
    wipe(a, size);
    wipe(b, size);
    return false;
}

static void base64(const uint8_t *in, size_t n, Buf *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i+1] << 8 : 0) | (i + 2 < n ? in[i+2] : 0);
        char q[4] = {t[v >> 18 & 63], t[v >> 12 & 63], i + 1 < n ? t[v >> 6 & 63] : '=', i + 2 < n ? t[v & 63] : '='};
        buf_add(out, q, 4);
    }
}

/* The terminal's own clipboard (OSC 52): kitty, foot, WezTerm, Alacritty, Konsole, tmux and others take it. */
static bool terminal_copy(const char *text, size_t size)
{
    int fd = open("/dev/tty", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    Buf b = {.secret = true};
    buf_str(&b, "\033]52;c;");
    base64((const uint8_t *)text, size, &b);
    buf_str(&b, "\a");
    bool ok = !b.failed && write(fd, b.data, b.size) == (ssize_t)b.size;
    buf_free(&b);
    close(fd);
    return ok;
}

static void copy_and_forget(const char *what, const char *text, size_t size)
{
    if (!text || !size) { printf("%s is empty\n", what); return; }
    const char *term = getenv("TERM");
    if ((term && !strcmp(term, "linux")) || !terminal_copy(text, size)) { printf("A text console has no clipboard: use `show --reveal`\n"); return; }
    printf("%s sent to the terminal's clipboard (OSC 52), cleared in 30 s. A terminal that does not take OSC 52 drops it:\n"
           "if nothing pastes, use `show --reveal`.\n", what);
    fflush(stdout);
    /* the clearer, 30 s later, holds nothing of the vault: its copy of the open vault and of what was printed is wiped
       first (on a system without MADV_WIPEONFORK it has them all). Its parent ends at once and is reaped here, so the
       clearer is no one's zombie. */
    pid_t child = fork();
    if (child == 0) {
        vault_close(&v);
        wipe(out_buffer, sizeof out_buffer);
        if (fork() == 0) {   /* deaf to the terminal's hangup and keys (it keeps the terminal it clears): the 30 s are kept */
            signal(SIGHUP, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGQUIT, SIG_IGN); signal(SIGTERM, SIG_IGN);
            sleep(30);
            terminal_copy("", 0);
            _exit(0);
        }
        _exit(0);
    }
    if (child > 0) while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    else printf("Could not start the clearer (%s): clear the clipboard yourself.\n", strerror(errno));
}

/* ---- the vault ---- */

static bool unlock(void)
{
    if (unlocked) return true;
    char password[8192], error[600];
    for (int attempt = 0; attempt < 3; attempt++) {
        if (session_waiting(vault_path, error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return false; }   /* asked after it */
        if (!ask_secret("Master password: ", password, sizeof password)) return false;
        bool ok = session_open_kf(&v, vault_path, password, strlen(password), active_keyfile(), NULL, error, sizeof error);   /* a wait after wrong ones */
        wipe(password, sizeof password);
        if (ok) {
            unlocked = true;
            if (v.note[0]) fprintf(stderr, "vault: %s\n", v.note);
            return true;
        }
        fprintf(stderr, "vault: %s\n", error);
        if (!strstr(error, "Wrong master password") || strstr(error, "Next try at")) return false;
    }
    return false;
}

static bool save(void)
{
    if (idle_out) return false;   /* a command left at a prompt past the idle lock saves nothing */
    char error[600];
    if (vault_save(&v, error, sizeof error)) return true;
    fprintf(stderr, "vault: NOT SAVED: %s\n", error);
    return false;
}

static void lock(void)
{
    fflush(stdout);
    wipe(out_buffer, sizeof out_buffer);
    if (unlocked) vault_close(&v);
    unlocked = false;
    listed_count = 0;
    wipe(listed, sizeof listed);
}

static Json *item_for(const char *query)
{
    char *end;
    long n = strtol(query, &end, 10);
    if (!*end && n >= 1 && (size_t)n <= listed_count) {   /* by its id: the item as it is now, even after a merge */
        for (Json *it = listed[n - 1][0] ? vault_items(&v)->child : NULL; it; it = it->next)
            if (json_string(it, "id") && !strcmp(json_string(it, "id"), listed[n - 1])) return it;
        fprintf(stderr, "vault: item %ld of the last list is no longer in the vault: list again\n", n);
        return NULL;
    }
    size_t matches;
    Json *it = find_item(&v, query, &matches);
    if (!it && matches) fprintf(stderr, "vault: %zu items match \"%s\": be more exact, or use the number from `list`\n", matches, query);
    else if (!it) fprintf(stderr, "vault: nothing matches \"%s\"\n", query);
    return it;
}

/* The master password asked again before what an unattended terminal must not do: a second way in, a new master
   password, every password written out. */
static bool master_again(const char *why)
{
    char password[8192];
    printf("%s.\n", why);
    bool ok = ask_secret("Master password: ", password, sizeof password) && vault_verify(&v, password, strlen(password));
    wipe(password, sizeof password);
    if (!ok && !idle_out) fprintf(stderr, "vault: wrong master password: nothing was changed\n");
    return ok;
}

/* Bitwarden's re-prompt: an item marked so shows, copies or fills its secrets only after the master password again. */
static bool reprompt_ok(const Json *it)
{
    if (!item_reprompt(it)) return true;
    char password[8192];
    bool ok = ask_secret("This item asks for the master password: ", password, sizeof password) && vault_verify(&v, password, strlen(password));
    wipe(password, sizeof password);
    if (!ok && !idle_out) fprintf(stderr, "vault: wrong master password\n");
    return ok;
}

/* ---- commands ---- */

/* The length of text when it is one of j's strings, which may hold U+0000 within it; SIZE_MAX when it is not one. */
static size_t length_in(const Json *j, const char *text)
{
    for (; j && text; j = j->next) {
        if (j->type == J_STRING && j->text == text) return j->length;
        size_t n = length_in(j->child, text);
        if (n != SIZE_MAX) return n;
    }
    return SIZE_MAX;
}

static size_t text_length(const Json *item, const char *text)
{
    if (!text) return 0;
    size_t n = item ? length_in(item->child, text) : SIZE_MAX;
    return n == SIZE_MAX ? strlen(text) : n;
}

/* A control character the terminal would act on (C0 but tab and line feed, DEL, or C1 in UTF-8: C2 80 to C2 9F): its
   code, else -1. Stored text from a page or an import is shown, never run (OSC 52, a title, an answer-back). */
static int control_at(const char *s, size_t n, size_t i)
{
    const unsigned char c = (unsigned char)s[i];
    if ((c < 0x20 && c != '\t' && c != '\n') || c == 0x7f) return c;
    if (c == 0xc2 && i + 1 < n && (unsigned char)s[i + 1] >= 0x80 && (unsigned char)s[i + 1] <= 0x9f) return (unsigned char)s[i + 1];
    return -1;
}

/* text as the terminal shows it: U+0000 and each control character as \u00XX, a line feed as a space (in out when
   one is there, cut to size) */
static const char *marked(const Json *item, const char *text, char *out, size_t size)
{
    if (!text) return NULL;
    size_t n = text_length(item, text), k = 0;
    bool plain = n == strlen(text);
    for (size_t i = 0; i < n && plain; i++) plain = control_at(text, n, i) < 0 && text[i] != '\n';
    if (plain) return text;
    for (size_t i = 0; i < n && k + 7 < size; i++) {
        const int c = control_at(text, n, i);
        if (c >= 0) { k += (size_t)snprintf(out + k, size - k, "\\u%04x", c); i += c >= 0x80; }
        else out[k++] = text[i] == '\n' ? ' ' : text[i];
    }
    out[k] = 0;
    return out;
}

static void cmd_list(const char *query, bool trash)
{
    listed_count = 0;
    size_t wn = 4, wu = 4;
    Json *found[1000];
    size_t n = 0;
    for (Json *it = vault_items(&v)->child; it && n < 1000; it = it->next) {
        if (it->type != J_OBJECT) continue;   /* kept as it is, and no item */
        if (item_trashed(it) != trash || (query && !item_matches(&v, it, query))) continue;
        found[n++] = it;
        char nb[200], ub[200];
        const char *name = marked(it, json_string(it, "name"), nb, sizeof nb), *user = marked(it, item_username(it), ub, sizeof ub);
        if (name && strlen(name) > wn) wn = strlen(name);
        if (user && strlen(user) > wu) wu = strlen(user);
    }
    if (wn > 32) wn = 32;
    if (wu > 28) wu = 28;
    if (!n) { printf(trash ? "The trash is empty\n" : query ? "Nothing matches\n" : "The vault is empty: `add` or `import FILE`\n"); return; }
    printf("%3s  %-*s  %-*s  %s\n", "#", (int)wn, "NAME", (int)wu, "USER", "ADDRESS");
    printf("%.*s\n", (int)(wn + wu + 30), "------------------------------------------------------------------------------------------------------------------------");
    static const char *const kinds[] = {"", "", "(note)", "(card)", "(identity)"};
    for (size_t i = 0; i < n; i++) {
        char nb[200], ub[200];
        const char *name = marked(found[i], json_string(found[i], "name"), nb, sizeof nb),
                   *user = marked(found[i], item_username(found[i]), ub, sizeof ub), *uri = item_first_uri(found[i]);
        char host[256] = "";
        char hb[256];
        if (uri && !uri_host(uri, host, sizeof host)) snprintf(host, sizeof host, "%.200s", marked(NULL, uri, hb, sizeof hb));
        int type = item_type(found[i]);
        printf("%3zu  %-*.*s  %-*.*s  %s%s\n", i + 1, (int)wn, (int)wn, name ? name : "", (int)wu, (int)wu, user ? user : "",
               host, type >= 2 && type <= 4 ? kinds[type] : "");
        const char *id = json_string(found[i], "id");
        if (i < 100) snprintf(listed[listed_count++], sizeof listed[0], "%s", id && strlen(id) < sizeof listed[0] ? id : "");
    }
}

static const char *marked(const Json *item, const char *text, char *out, size_t size);

static void row(const Json *it, const char *label, const char *value)
{
    size_t n = value ? text_length(it, value) : 0;
    if (!n) return;
    char lb[200];
    printf("%-10s ", marked(NULL, label, lb, sizeof lb));   /* a stored member name, as any stored text: no escape reaches the terminal */
    for (size_t i = 0; i < n; i++) {
        const int c = control_at(value, n, i);
        if (c >= 0) { printf("\\u%04x", c); i += c >= 0x80; }
        else putchar(value[i]);
    }
    putchar('\n');
}

static void cmd_show(Json *it, bool reveal)
{
    const char *hidden = "********  (--reveal or `reveal` shows it)";
    const bool closed = !reveal && item_reprompt(it);   /* as the apps close it: no code, notes or fields before the password */
    row(it, "Name", json_string(it, "name"));
    row(it, "Folder", vault_folder_name(&v, json_string(it, "folderId")));
    if (item_trashed(it)) row(it, "Trash", json_string(it, "deletedDate"));
    Json *login = json_get(it, "login");
    if (login) {
        row(it, "User", item_username(it));
        if (item_password(it)) row(it, "Password", reveal ? item_password(it) : hidden);
        if (item_totp(it) && closed) row(it, "Code", hidden);
        else if (item_totp(it)) {
            char code[16], line[64];
            int left;
            if (totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, &left, NULL)) {
                snprintf(line, sizeof line, "%s  (%d s left)", code, left);
                row(it, "Code", line);
            } else row(it, "Code", "the authenticator key does not read");
            wipe(code, sizeof code);
            wipe(line, sizeof line);
        }
        Json *uris = json_get(login, "uris");
        for (Json *u = uris ? uris->child : NULL; u; u = u->next) row(it, "Address", json_string(u, "uri"));
        row(it, "Warning", item_address_warning(it));
    }
    Json *card = json_get(it, "card");
    if (card) {
        row(it, "Holder", json_string(card, "cardholderName"));
        row(it, "Brand", json_string(card, "brand"));
        row(it, "Number", reveal ? json_string(card, "number") : json_string(card, "number") ? hidden : NULL);
        char expiry[32] = "";
        if (json_string(card, "expMonth") || json_string(card, "expYear"))
            snprintf(expiry, sizeof expiry, "%s/%s", json_string(card, "expMonth") ? json_string(card, "expMonth") : "?",
                     json_string(card, "expYear") ? json_string(card, "expYear") : "?");
        row(it, "Expires", expiry);
        row(it, "Code", reveal ? json_string(card, "code") : json_string(card, "code") ? hidden : NULL);
    }
    Json *who = json_get(it, "identity");
    for (Json *f = who ? who->child : NULL; f; f = f->next)
        if (f->type == J_STRING)
            row(it, f->key, (!strcmp(f->key, "ssn") && !reveal) || (closed && (!strcmp(f->key, "passportNumber") || !strcmp(f->key, "licenseNumber")))
                                ? hidden : f->text);
    Json *fields = json_get(it, "fields");
    for (Json *f = fields ? fields->child : NULL; f; f = f->next) {
        char label[64];
        char lb[200];
        snprintf(label, sizeof label, "%.50s", json_string(f, "name") ? marked(it, json_string(f, "name"), lb, sizeof lb) : "field");
        bool secret = json_int(f, "type", 0) == 1;
        row(it, label, (secret && !reveal) || closed ? hidden : json_string(f, "value"));
    }
    row(it, "Notes", closed && json_string(it, "notes") ? hidden : json_string(it, "notes"));
    if (closed) printf("This item asks for the master password before its secrets: reveal %s\n", "ITEM");
    row(it, "Updated", json_string(it, "revisionDate"));
}

static bool prompt_field(Json *object, const char *key, const char *label, bool secret)
{
    char line[4096], prompt[200];
    const char *now = json_string(object, key);
    if (secret) snprintf(prompt, sizeof prompt, "%s%s: ", label, now ? " (Enter keeps it)" : "");
    else snprintf(prompt, sizeof prompt, "%s%s%.60s%s: ", label, now ? " [" : "", now ? now : "", now ? "]" : "");
    bool ok = secret ? ask_secret(prompt, line, sizeof line) : ask(prompt, line, sizeof line);
    if (ok && line[0]) json_set_string(&v.arena, object, key, !strcmp(line, "-") ? NULL : line);
    wipe(line, sizeof line);
    wipe(prompt, sizeof prompt);
    return ok;
}

static void cmd_edit(Json *it, bool fresh)
{
    Json *login = json_get(it, "login");
    if (!fresh) printf("Enter keeps a value; a lone - clears it\n");
    prompt_field(it, "name", "Name", false);
    if (login) {
        prompt_field(login, "username", "User", false);
        char line[600];
        snprintf(line, sizeof line, "Password (%s): ", fresh || !item_password(it) ? "Enter makes one" : "Enter keeps it, g makes one");
        char pw[1024];
        if (ask_secret(line, pw, sizeof pw)) {
            if ((fresh && !pw[0]) || !strcmp(pw, "g")) {
                double bits;
                if (generate(&GEN_DEFAULT, pw, sizeof pw, &bits)) printf("A new password of %d characters (%.0f bits)\n", GEN_DEFAULT.length, bits);
                else { pw[0] = 0; fprintf(stderr, "vault: no password could be made (no random bytes): the password is as it was\n"); }
            }
            if (pw[0]) item_set_password(&v, it, pw);   /* the old one goes into the item's password history */
            wipe(pw, sizeof pw);
        }
        Json *uris = json_get(login, "uris");
        char now[600] = "";
        if (uris && uris->child && json_string(uris->child, "uri")) snprintf(now, sizeof now, " [%.500s]", json_string(uris->child, "uri"));
        char prompt[700], address[2048];
        snprintf(prompt, sizeof prompt, "Address%s: ", now);
        if (ask(prompt, address, sizeof address) && address[0]) {
            if (!uris || uris->type != J_ARRAY) uris = json_set(&v.arena, login, "uris", json_new(&v.arena, J_ARRAY));
            if (!strcmp(address, "-")) { if (uris->child) json_remove(uris, uris->child); }
            else if (uris->child) json_set_string(&v.arena, uris->child, "uri", address);
            else {
                Json *u = json_new(&v.arena, J_OBJECT);
                json_add(u, "match", json_new(&v.arena, J_NULL), &v.arena);
                json_add(u, "uri", json_new_string(&v.arena, address), &v.arena);
                json_add(uris, NULL, u, &v.arena);
            }
        }
        wipe(now, sizeof now); wipe(prompt, sizeof prompt); wipe(address, sizeof address);
        prompt_field(login, "totp", "Authenticator key (otpauth:// or base32)", true);
    }
    prompt_field(it, "notes", "Notes", false);
    vault_touch(&v, it);
}

static void print_generated(const GenOptions *o)
{
    char out[300];
    double bits;
    if (!generate(o, out, sizeof out, &bits)) { fprintf(stderr, "vault: no password: choose at least one kind of character\n"); return; }
    printf("%s\n", out);
    fprintf(stderr, "(%.0f bits)\n", bits);
    wipe(out, sizeof out);
}

static bool gen_options(int argc, char **argv, GenOptions *o)
{
    *o = GEN_DEFAULT;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-n") && i + 1 < argc) o->length = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--words") && i + 1 < argc) o->words = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--no-special")) o->special = false;
        else if (!strcmp(argv[i], "--no-digits")) o->digits = false;
        else if (!strcmp(argv[i], "--no-upper")) o->upper = false;
        else if (!strcmp(argv[i], "--no-lower")) o->lower = false;
        else if (!strcmp(argv[i], "--unambiguous")) o->avoid_ambiguous = true;
        else { fprintf(stderr, "vault gen: unknown %s\n", argv[i]); return false; }
    }
    return true;
}

static void cmd_audit(bool as_json)
{
    Arena a = {0};
    VaultAuditSummary s = {0};
    Json *out = NULL;
    if (!vault_audit(&v, &a, &s, &out) || !out) {
        fprintf(stderr, "vault: password health audit failed\n");
        arena_wipe(&a);
        return;
    }
    if (as_json) {
        Buf b = {0};
        json_write(out, &b, 2);
        buf_add(&b, "\n", 1);
        if (b.data) fputs(b.data, stdout);
        buf_free(&b);
        arena_wipe(&a);
        return;
    }
    if (!s.logins) {
        printf("Password health: no active logins with passwords to check.\n");
        arena_wipe(&a);
        return;
    }
    Json *issues = json_get(out, "issues");
    size_t nissues = json_count(issues);
    if (!nissues) {
        printf("Password health: all %zu active logins look healthy (0 leaked, 0 weak, 0 reused).\n", s.logins);
        arena_wipe(&a);
        return;
    }
    printf("Password health: %zu logins checked — %zu healthy, %zu leaked, %zu weak, %zu reused (%zu %s)\n",
           s.logins, s.healthy, s.leaked, s.weak, s.reused, s.reuse_groups, s.reuse_groups == 1 ? "group" : "groups");
    size_t wn = 4, wu = 4;
    for (Json *it = issues->child; it; it = it->next) {
        char nb[200], ub[200];
        const char *name = marked(NULL, json_string(it, "name"), nb, sizeof nb);
        const char *user = marked(NULL, json_string(it, "username"), ub, sizeof ub);
        if (name && strlen(name) > wn) wn = strlen(name);
        if (user && strlen(user) > wu) wu = strlen(user);
    }
    if (wn > 30) wn = 30;
    if (wu > 24) wu = 24;
    const bool tty = isatty(1);
    const char *sep = tty ? " │ " : " | ";
    printf("\n%-*s%s%-*s%s%s\n", (int)wn, "NAME", sep, (int)wu, "USER", sep, "ISSUES");
    for (size_t i = 0; i < wn; i++) fputs(tty ? "─" : "-", stdout);
    fputs(tty ? "─┼─" : "-+-", stdout);
    for (size_t i = 0; i < wu; i++) fputs(tty ? "─" : "-", stdout);
    fputs(tty ? "─┼─" : "-+-", stdout);
    for (int i = 0; i < 36; i++) fputs(tty ? "─" : "-", stdout);
    putchar('\n');
    for (Json *it = issues->child; it; it = it->next) {
        char nb[200], ub[200];
        const char *name = marked(NULL, json_string(it, "name"), nb, sizeof nb);
        const char *user = marked(NULL, json_string(it, "username"), ub, sizeof ub);
        Buf desc = {0};
        if (json_bool(it, "leaked")) buf_str(&desc, "LEAKED (top-10k)");
        if (json_bool(it, "short")) { if (desc.size) buf_str(&desc, ", "); buf_str(&desc, "WEAK (<12 chars)"); }
        if (json_bool(it, "run")) { if (desc.size) buf_str(&desc, ", "); buf_str(&desc, "WEAK (run/repeat)"); }
        if (json_bool(it, "reused")) {
            char rhead[64];
            snprintf(rhead, sizeof rhead, "%sREUSED (x%ld", desc.size ? ", " : "", json_int(it, "reuseCount", 2));
            buf_str(&desc, rhead);
            Json *peers = json_get(it, "reusedWith");
            int k = 0;
            for (Json *p = peers ? peers->child : NULL; p && k < 3; p = p->next, k++) {
                char pb[120];
                const char *pn = marked(NULL, p->type == J_STRING ? p->text : "", pb, sizeof pb);
                buf_str(&desc, k ? ", " : ": ");
                if (pn) { size_t l = strlen(pn); buf_add(&desc, pn, l < 40 ? l : 40); }
            }
            buf_str(&desc, ")");
        }
        printf("%-*.*s%s%-*.*s%s%s\n", (int)wn, (int)wn, name ? name : "", sep, (int)wu, (int)wu, user ? user : "", sep, desc.data ? desc.data : "");
        buf_free(&desc);
    }
    arena_wipe(&a);
}

static const char *HELP =
    "vault " VERSION ": a password manager kept in one file, with no network\n"
    "\n"
    "  vault                 unlock once and type commands (the same words as below)\n"
    "  vault init            make a new vault (there is no way back from a lost master password)\n"
    "  vault list [WORDS]    names, users and addresses (no passwords); trash lists the trash\n"
    "  vault show ITEM [--reveal]   one item; passwords hidden unless --reveal\n"
    "  vault get ITEM FIELD  one value for scripts: password, user, code, notes, address, name, or a field's name\n"
    "  vault copy ITEM [user|code]  password (or user, code) to the terminal's clipboard, cleared in 30 s\n"
    "  vault code ITEM       the authenticator code\n"
    "  vault add [login|note]   a new item, asked for field by field\n"
    "  vault edit ITEM       change an item\n"
    "  vault rm ITEM [--purge]  to the trash (or gone for good); vault restore ITEM brings it back\n"
    "  vault gen [-n 20] [--words 8] [--no-special] [--no-digits] [--no-upper] [--no-lower] [--unambiguous]\n"
    "  vault import FILE     Bitwarden JSON (plain or password-protected) or CSV; Firefox, Chrome, Edge, KeePassXC,\n"
    "                        LastPass, 1Password CSV\n"
    "  vault export FILE     Bitwarden JSON, NOT encrypted: delete it after use\n"
    "  vault merge FILE      bring in another copy of this vault (taken to another computer and changed there)\n"
    "  vault save-copy DEST  a copy elsewhere (another disk, a USB stick, a synced folder): the same password opens it\n"
    "  vault check-copy FILE does a copy you kept open, and how it differs from this vault (nothing is written to it)\n"
    "  vault passwd [--new-keyfile FILE|--no-keyfile]  change the master password (and optional keyfile)\n"
    "  vault keyfile-new FILE make a 256-bit keyfile (0600) to pair with the master password\n"
    "  vault recovery        make a 256-bit post-quantum recovery code (survives password changes)\n"
    "  vault recover         open with the recovery code, then set a new master password\n"
    "  vault check           is the vault whole, and its backups (no password needed)\n"
    "  vault audit [--json]  offline password health audit (leaked top-10k, weak, reused; never prints passwords)\n"
    "  vault selftest        test vault on this computer; a report to send, with nothing of the vault in it\n"
    "  vault where           which vault file this uses\n"
    "  vault firefox         connect the Firefox extension to this program\n"
    "\n"
    "ITEM is a name, a few words of it, an id, or a number from the last list.\n"
    "The vault is vault-data/passwords.vault beside this program when that folder exists (a USB stick),\n"
    "else ~/.local/share/vault/passwords.vault; VAULT_FILE or --vault PATH chooses another.\n"
    "An optional 256-bit keyfile can be bound via --keyfile FILE or VAULT_KEYFILE.\n"
    "Every save also goes into passwords.vault.backups/; a damaged vault opens from the newest good backup.\n";

static bool needs_vault(const char *cmd)
{
    static const char *const no[] = {"help", "--help", "-h", "init", "gen", "check", "selftest", "where", "firefox", "version", "--version",
                                     "save-copy", "recover", "keyfile-new", NULL};
    for (const char *const *n = no; *n; n++) if (!strcmp(cmd, *n)) return false;
    return true;
}

static int firefox_setup(void);
static int native_host(void);

static int run(int argc, char **argv)
{
    const char *cmd = argv[0];
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) { fputs(HELP, stdout); return 0; }
    if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) { printf("vault %s\n", VERSION); return 0; }
    if (!strcmp(cmd, "where")) { printf("%s\n", vault_path); return 0; }
    if (!strcmp(cmd, "check")) {
        Buf report = {0};
        bool whole = vault_check(vault_path, &report);
        fputs(report.data ? report.data : "", stdout);
        buf_free(&report);
        return whole ? 0 : 1;
    }
    if (!strcmp(cmd, "selftest")) {
        struct utsname u;
        char platform[400] = "";
        if (!uname(&u)) snprintf(platform, sizeof platform, "%s %s %s", u.sysname, u.release, u.machine);
        Arena a = {0};
        Json *out = NULL;
        if (!selftest_run(NULL, vault_path, 0, VERSION, platform, NULL, &a, &out)) {
            fprintf(stderr, "vault selftest: no folder to write its samples in (the vault's, or TMPDIR)\n");
            arena_wipe(&a);
            return 2;
        }
        fputs(json_string(out, "report"), stdout);
        long failed = json_int(out, "failed", 1);
        arena_wipe(&a);
        return failed ? 1 : 0;
    }
    if (!strcmp(cmd, "save-copy")) {   /* the file as saved: no password needed to copy it */
        if (argc < 2) { fprintf(stderr, "vault: save-copy DEST (a file, or a folder)\n"); return 2; }
        char note[5200], error[5200];
        if (!vault_save_copy(vault_path, argv[1], note, sizeof note, error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return 1; }
        printf("%s\n", note);
        return 0;
    }
    if (!strcmp(cmd, "gen")) { GenOptions o; if (!gen_options(argc - 1, argv + 1, &o)) return 2; print_generated(&o); return 0; }
    if (!strcmp(cmd, "keyfile-new")) {
        if (argc < 2) { fprintf(stderr, "vault: keyfile-new FILE\n"); return 2; }
        char error[600];
        if (!vault_keyfile_make(argv[1], error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return 1; }
        printf("Made 256-bit keyfile %s (0600). Keep a backup of it apart from the vault.\n", argv[1]);
        return 0;
    }
    if (!strcmp(cmd, "firefox")) return firefox_setup();
    if (!strcmp(cmd, "init")) {
        if (vault_present(vault_path)) { fprintf(stderr, "vault: %s already exists (or its backups do)\n", vault_path); return 1; }
        char a[8192], b[8192], error[600];
        printf("A new vault at %s\nIts master password is the way in. A recovery code (vault recovery) is a second one, for when it is "
               "forgotten: without one, nothing gets round a forgotten master password.\nIt needs at least 12 characters. Enter alone "
               "makes one for you.\n", vault_path);
        /* the first setup: Enter alone makes one (row 17), shown on the terminal only; the person types it (no clipboard) */
        bool characters = false;
        for (;;) {
            if (!ask_secret("Master password: ", a, sizeof a)) return 1;
            if (a[0] && strcmp(a, "c") && strcmp(a, "w")) {
                if (vault_password_ok(a, strlen(a), false, error, sizeof error)) break;
                fprintf(stderr, "vault: %s\n", error);
                continue;
            }
            if (a[0]) characters = !strcmp(a, "c");
            char made[200], said[300], shown[1200];
            if (!master_generate(characters, made, sizeof made, NULL, said, sizeof said)) { fprintf(stderr, "vault: the system gave no random bytes\n"); return 1; }
            snprintf(shown, sizeof shown, "\n    %s\n\n%s.\nWrite it down or keep it in another password manager now: it is the only way in besides the "
                     "recovery code. Then type it at the prompt (or your own). Enter alone: another; %s\n\n", made, said,
                     characters ? "w and Enter: 8 words instead." : "c and Enter: 20 random characters instead.");
            tell_tty(shown);
            wipe(made, sizeof made);
            wipe(shown, sizeof shown);
        }
        if (!ask_secret("Again: ", b, sizeof b)) { wipe(a, sizeof a); return 1; }
        if (strcmp(a, b)) { fprintf(stderr, "vault: the two do not match\n"); wipe(a, sizeof a); wipe(b, sizeof b); return 1; }
        vault_make_parent(vault_path);
        bool ok = vault_create_kf(&v, vault_path, a, strlen(a), active_keyfile(), 0, error, sizeof error);
        wipe(a, sizeof a); wipe(b, sizeof b);
        if (!ok) { fprintf(stderr, "vault: %s\n", error); return 1; }
        unlocked = true;
        printf("Made. `vault recovery` makes a recovery code; `vault import FILE` brings in a Bitwarden export; `vault add` adds one item.\n");
        if (active_keyfile()) printf("Keyfile bound: %s (keep a backup apart from the vault).\n", active_keyfile());
        /* setup's last step: a copy away from this computer, offered at once; not now is fine */
        char dest[4096], note[5200];
        printf("\nA copy elsewhere keeps the vault when this computer or its disk is lost: a USB stick, another disk, a synced "
               "folder. It opens with the same master password.\n");
        if (ask("Save a copy elsewhere now? A file or folder for it (Enter: not now): ", dest, sizeof dest) && dest[0]) {
            if (vault_save_copy(vault_path, dest, note, sizeof note, error, sizeof error)) printf("%s\n", note);
            else fprintf(stderr, "vault: %s (vault save-copy DEST tries again)\n", error);
        } else printf("Not now: `vault save-copy DEST` saves one; `vault check` says when one is due.\n");
        return 0;
    }
    if (!strcmp(cmd, "recover")) {   /* the master password forgotten: the recovery code opens the vault, then a new one */
        char code[400], a[8192], b[8192], error[600];
        lock();   /* a vault open here is closed (and wiped) first: this one opens it again */
        if (session_waiting(vault_path, error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return 1; }
        if (!ask_secret("Recovery code: ", code, sizeof code)) return 1;
        bool ok = session_open(&v, vault_path, NULL, 0, code, error, sizeof error);
        wipe(code, sizeof code);
        if (!ok) { fprintf(stderr, "vault: %s\n", error); return 1; }
        unlocked = true;
        if (v.note[0]) fprintf(stderr, "vault: %s\n", v.note);
        printf("Opened with the recovery code. Now a new master password (the recovery code keeps working):\n");
        const char *new_kf = active_keyfile();
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--new-keyfile") && i + 1 < argc) new_kf = argv[++i];
            else if (!strcmp(argv[i], "--no-keyfile")) new_kf = NULL;
            else { fprintf(stderr, "vault recover: unknown %s\n", argv[i]); return 2; }
        }
        if (!ask_twice("New master password: ", a, b, sizeof a)) return 1;
        bool same = !strcmp(a, b);
        ok = same && vault_change_password_kf(&v, a, strlen(a), new_kf, 0, error, sizeof error);
        wipe(a, sizeof a); wipe(b, sizeof b);
        if (!same) { fprintf(stderr, "vault: the two do not match; the master password is as it was (vault recover again)\n"); return 1; }
        if (!ok) { fprintf(stderr, "vault: %s\n", error); return 1; }
        printf("Changed: the new master password opens the vault, and so does the recovery code.\n");
        return 0;
    }
    if (!unlock()) return 1;
    if (!strcmp(cmd, "recovery")) {
        char code[VAULT_CODE_TEXT], answer[64], error[600];
        if (!v.by_code && !master_again("A recovery code is a second way in: the master password first")) return 1;
        if (vault_has_code(&v)) {
            printf("This vault has a recovery code. A new one replaces it: the old one will open only backups made before now.\n");
            if (!ask("Type yes to make a new one: ", answer, sizeof answer) || strcmp(answer, "yes")) { printf("Nothing changed.\n"); return 1; }
        } else
            printf("A post-quantum (ML-KEM-1024, 256-bit) recovery code opens this vault when the master password is forgotten, "
                   "and keeps working when you change the master password. Format 4 opens in vault 0.8.0 or later.\n");
        if (!vault_code_new(&v, NULL, 0, code, error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return 1; }
        printf("\nRecovery code (write it on paper and keep it apart from this computer: whoever has it opens the vault):\n\n"
               "    %s\n\nIt is shown this once, and takes effect once it is written down or printed.\n", code);
        const bool had = vault_has_code(&v);
        bool asked = ask("Written down? Type yes (p: save a page to print first; anything else: no new code): ", answer, sizeof answer);
        if (asked && !strcmp(answer, "p")) {   /* the page, written only where its owner says, to print and then delete */
            char to[4096], sheet[VAULT_SHEET_TEXT];
            if (ask("A new file for the page (it holds the code: delete it once printed): ", to, sizeof to) && to[0]) {
                int fd = vault_code_sheet(code, vault_path, (int64_t)time(NULL), sheet, sizeof sheet) ?
                         open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
                size_t n = strlen(sheet);
                bool written = fd >= 0 && write(fd, sheet, n) == (ssize_t)n && !fsync(fd);
                if (fd >= 0) close(fd);
                if (written) printf("Written: %s. Print it (lp %s), keep the paper apart from this computer, then delete the file.\n", to, to);
                else fprintf(stderr, "vault: the page was not written to %s: %s\n", to, fd < 0 && errno == EEXIST ? "a file is there already" : strerror(errno));
                wipe(sheet, sizeof sheet);
            }
            asked = ask("Written down or printed? Type yes (anything else: no new code): ", answer, sizeof answer);
        }
        wipe(code, sizeof code);
        if (!asked || strcmp(answer, "yes")) {
            printf(had ? "No new code: the one made before still opens the vault.\n" : "No code was made.\n");
            return 1;
        }
        if (!vault_code_keep(&v, error, sizeof error)) {
            fprintf(stderr, "vault: %s\n", error);
            printf(had ? "No new code: the one made before still opens the vault.\n" : "No code was made.\n");
            return 1;
        }
        printf("In force. `vault recover` opens the vault with it and sets a new master password.\n");
        if (error[0]) printf("Note: %s\n", error);
        return 0;
    }
    if (!strcmp(cmd, "list") || !strcmp(cmd, "ls") || !strcmp(cmd, "find")) {
        Buf q = {0};
        for (int i = 1; i < argc; i++) { if (i > 1) buf_str(&q, " "); buf_str(&q, argv[i]); }
        cmd_list(q.data, false);
        buf_free(&q);
        return 0;
    }
    if (!strcmp(cmd, "trash")) { cmd_list(NULL, true); return 0; }
    if (!strcmp(cmd, "audit")) {
        bool as_json = argc > 1 && !strcmp(argv[1], "--json");
        if (argc > 2 || (argc == 2 && !as_json)) { fprintf(stderr, "vault audit: unknown %s\n", argv[1]); return 2; }
        cmd_audit(as_json);
        return 0;
    }
    if ((!strcmp(cmd, "show") || !strcmp(cmd, "reveal")) && argc >= 2) {
        Json *it = item_for(argv[1]);
        if (!it) return 1;
        bool reveal = !strcmp(cmd, "reveal") || (argc > 2 && !strcmp(argv[2], "--reveal"));
        if (reveal && !reprompt_ok(it)) return 1;
        cmd_show(it, reveal);
        return 0;
    }
    if (!strcmp(cmd, "get") && argc >= 3) {
        Json *it = item_for(argv[1]);
        if (!it) return 1;
        const char *f = argv[2], *value = NULL;
        char code[16];
        bool plain = !strcmp(f, "user") || !strcmp(f, "username") || !strcmp(f, "name") || !strcmp(f, "address") || !strcmp(f, "uri");
        if (!plain && !reprompt_ok(it)) return 1;
        if (!strcmp(f, "password")) value = item_password(it);
        else if (!strcmp(f, "user") || !strcmp(f, "username")) value = item_username(it);
        else if (!strcmp(f, "notes")) value = json_string(it, "notes");
        else if (!strcmp(f, "name")) value = json_string(it, "name");
        else if (!strcmp(f, "address") || !strcmp(f, "uri")) value = item_first_uri(it);
        else if (!strcmp(f, "code") || !strcmp(f, "totp")) value = totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, NULL, NULL) ? code : NULL;
        else {
            Json *fields = json_get(it, "fields");
            for (Json *x = fields ? fields->child : NULL; x && !value; x = x->next)
                if (json_string(x, "name") && !strcasecmp(json_string(x, "name"), f)) value = json_string(x, "value");
        }
        char nb[300];
        if (!value) { fprintf(stderr, "vault: %s has no %s\n", marked(it, json_string(it, "name"), nb, sizeof nb), f); return 1; }
        fwrite(value, 1, text_length(it, value), stdout);   /* whole, U+0000 and all */
        putchar('\n');
        wipe(code, sizeof code);
        return 0;
    }
    if (!strcmp(cmd, "copy") && argc >= 2) {
        Json *it = item_for(argv[1]);
        if (!it) return 1;
        const char *what = argc > 2 ? argv[2] : "password";
        char code[16];
        if (strcmp(what, "user") && !reprompt_ok(it)) return 1;
        const char *text = !strcmp(what, "user") ? item_username(it)
                         : !strcmp(what, "code") ? (totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, NULL, NULL) ? code : NULL)
                         : item_password(it);
        copy_and_forget(!strcmp(what, "user") ? "The username" : !strcmp(what, "code") ? "The code" : "The password", text, text_length(it, text));
        wipe(code, sizeof code);
        return 0;
    }
    if (!strcmp(cmd, "code") && argc >= 2) {
        Json *it = item_for(argv[1]);
        char code[16];
        int left;
        if (!it || !reprompt_ok(it)) return 1;
        if (!totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, &left, NULL)) { fprintf(stderr, "vault: no authenticator key\n"); return 1; }
        printf("%s\n", code);
        fprintf(stderr, "(%d s left)\n", left);
        wipe(code, sizeof code);
        return 0;
    }
    if (!strcmp(cmd, "add")) {
        int type = argc > 1 && !strcmp(argv[1], "note") ? ITEM_NOTE : ITEM_LOGIN;
        Json *it = vault_new_item(&v, type, "");
        input_ended = false;
        editing = true;
        cmd_edit(it, true);
        editing = false;
        if (input_ended) { fprintf(stderr, "vault: the input ended before every question was answered: nothing was saved\n"); return 1; }
        if (!json_string(it, "name") || !*json_string(it, "name")) {
            const char *uri = item_first_uri(it);
            char host[256];
            json_set_string(&v.arena, it, "name", uri && uri_host(uri, host, sizeof host) ? host : "Unnamed");
        }
        if (!save()) return 1;
        char nb[300];
        printf("Saved \"%s\"\n", marked(it, json_string(it, "name"), nb, sizeof nb));
        return 0;
    }
    if (!strcmp(cmd, "edit") && argc >= 2) {
        Json *it = item_for(argv[1]);
        if (!it || !reprompt_ok(it)) return 1;
        input_ended = false;
        editing = true;
        cmd_edit(it, false);
        editing = false;
        if (input_ended) { fprintf(stderr, "vault: the input ended before every question was answered: nothing was saved\n"); return 1; }
        return save() ? 0 : 1;
    }
    if (!strcmp(cmd, "rm") && argc >= 2) {
        Json *it = item_for(argv[1]);
        if (!it) return 1;
        char name[300];
        char nb[300];
        snprintf(name, sizeof name, "%s", json_string(it, "name") ? marked(it, json_string(it, "name"), nb, sizeof nb) : "");
        bool purge = argc > 2 && !strcmp(argv[2], "--purge");
        if (purge) {
            char yes[16];
            printf("\"%s\" will be gone for good. Type yes: ", name);
            fflush(stdout);
            if (!ask("", yes, sizeof yes) || strcmp(yes, "yes")) { printf("Kept\n"); return 0; }
            vault_purge(&v, it);
        } else vault_trash(&v, it, true);
        if (!save()) return 1;
        printf(purge ? "\"%s\" is gone\n" : "\"%s\" is in the trash (`restore` brings it back)\n", name);
        return 0;
    }
    if (!strcmp(cmd, "restore") && argc >= 2) {
        Json *it = NULL;
        for (Json *x = vault_items(&v)->child; x && !it; x = x->next)
            if (item_trashed(x) && (json_string(x, "name") && !strcasecmp(json_string(x, "name"), argv[1]))) it = x;
        if (!it) it = item_for(argv[1]);
        if (!it) return 1;
        vault_trash(&v, it, false);
        return save() ? 0 : 1;
    }
    if (!strcmp(cmd, "import") && argc >= 2) {
        char report[1200], file_password[4096];
        bool ask = false, ok = import_file_password(&v, argv[1], NULL, &ask, report, sizeof report), protected_file = ask;
        for (int tries = 0; ask && tries < 3; tries++) {   /* a Bitwarden export with a file password: asked, three tries */
            if (tries) printf("%s\n", report);
            if (!ask_secret("File password of this Bitwarden export (chosen when it was exported): ", file_password, sizeof file_password)) {
                wipe(file_password, sizeof file_password);
                printf("Nothing was imported\n");
                return 1;
            }
            ok = import_file_password(&v, argv[1], file_password, &ask, report, sizeof report);
            wipe(file_password, sizeof file_password);
        }
        printf("%s\n", report);
        if (!ok) return 1;
        if (!save()) return 1;
        printf(protected_file ? "Saved. Delete %s now: it holds every password behind its file password alone.\n" :
                                "Saved. Delete %s now: it is not encrypted.\n", argv[1]);
        return 0;
    }
    if (!strcmp(cmd, "export") && argc >= 2) {
        char error[600];
        if (!master_again("An export holds every password unencrypted: the master password first")) return 1;
        if (!export_json(&v, argv[1], error, sizeof error)) { fprintf(stderr, "vault: %s\n", error); return 1; }
        printf("Wrote %s: NOT encrypted. Anyone who reads it has every password: delete it after use.\n", argv[1]);
        return 0;
    }
    if (!strcmp(cmd, "check-copy") && argc >= 2) {
        Buf report = {0};
        bool opens = vault_check_copy(&v, argv[1], &report);
        fputs(report.data ? report.data : "", stdout);
        if (opens) printf("To bring its items in: vault merge %s\n", argv[1]);
        buf_free(&report);
        return opens ? 0 : 1;
    }
    if (!strcmp(cmd, "merge") && argc >= 2) {   /* a copy of this vault opens with its key; another, with its own password */
        size_t added = 0, updated = 0, conflicts = 0;
        char error[5200];
        bool merged = vault_merge_copy(&v, argv[1], &added, &updated, &conflicts, error, sizeof error);
        if (!merged && strstr(error, "not with this vault's key")) {
            Vault other;
            char password[8192];
            if (!ask_secret("That vault's own master password: ", password, sizeof password)) return 1;
            bool ok = vault_open_readonly(&other, argv[1], password, strlen(password), error, sizeof error);   /* nothing written beside it */
            wipe(password, sizeof password);
            if (!ok) { fprintf(stderr, "vault: %s\n", error); return 1; }
            merged = vault_merge(&v, other.doc, &added, &updated, &conflicts);
            vault_close(&other);
            if (!merged) snprintf(error, sizeof error, "out of memory while merging: nothing was saved");
        }
        if (!merged) { fprintf(stderr, "vault: %s\n", error); return 1; }
        if (!save()) return 1;
        printf("Merged: %zu new, %zu newer", added, updated);
        if (conflicts) printf(", %zu edited on both sides kept both versions (the older named \"(conflict copy)\")", conflicts);
        printf("\n");
        return 0;
    }
    if (!strcmp(cmd, "passwd")) {
        const char *new_kf = active_keyfile();
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--new-keyfile") && i + 1 < argc) new_kf = argv[++i];
            else if (!strcmp(argv[i], "--no-keyfile")) new_kf = NULL;
            else { fprintf(stderr, "vault passwd: unknown %s\n", argv[i]); return 2; }
        }
        char a[8192], b[8192], error[600];
        if (!v.by_code && !master_again("The master password now")) return 1;
        if (!ask_twice("New master password: ", a, b, sizeof a)) return 1;
        bool same = !strcmp(a, b);
        bool ok = same && vault_change_password_kf(&v, a, strlen(a), new_kf, 0, error, sizeof error);
        wipe(a, sizeof a); wipe(b, sizeof b);
        if (!same) { fprintf(stderr, "vault: the two do not match; nothing changed\n"); return 1; }
        if (!ok) { fprintf(stderr, "vault: %s\n", error); return 1; }
        if (new_kf) snprintf(keyfile_path, sizeof keyfile_path, "%s", new_kf);
        else keyfile_path[0] = 0;
        printf("Changed. Backups made before now still open with the old password.\n");
        if (vault_has_code(&v)) printf("The post-quantum recovery code was re-wrapped for the new key and keeps working.\n");
        if (error[0]) printf("%s (vault recovery).\n", error);   /* legacy format 2 recovery code dropped */
        return 0;
    }
    fprintf(stderr, "vault: unknown command \"%s\" (vault help)\n", cmd);
    return 2;
}

/* Interactive: unlocked once, commands typed until quit or end of input; locks itself after 15 minutes idle. */
static int interactive(void)
{
    if (!vault_present(vault_path)) {
        printf("No vault yet at %s\n", vault_path);
        char *init[] = {"init"};
        if (run(1, init)) return 1;
    } else if (!unlock()) return 1;
    printf("vault %s: %zu items. Type help, or a few words to find an item. Two empty lines or quit to leave.\n", VERSION,
           json_count(vault_items(&v)));
    char copies[400];
    if (vault_copy_said(vault_path, (int64_t)time(NULL), copies, sizeof copies)) printf("Note: %s (save-copy DEST)\n", copies);
    char line[2048];
    int empties = 0;
    for (;;) {
        bool got = ask(unlocked ? "vault> " : "vault (locked)> ", line, sizeof line);
        if (!got && idle_out) { idle_out = false; lock(); printf("\nLocked after 15 minutes idle\n"); continue; }
        if (!got) break;
        if (!line[0]) { if (++empties == 2) break; continue; }
        empties = 0;
        if (!strcmp(line, "quit") || !strcmp(line, "exit") || !strcmp(line, "q")) break;
        if (!strcmp(line, "lock")) { lock(); printf("Locked\n"); continue; }
        char *argv[17];   /* 16 words, and room for "find" before them */
        int argc = 0;
        for (char *t = strtok(line, " "); t && argc < 16; t = strtok(NULL, " ")) argv[argc++] = t;
        if (!argc) continue;   /* spaces alone */
        bool command = needs_vault(argv[0]) ? false : true;
        static const char *const known[] = {"list", "ls", "find", "trash", "audit", "show", "reveal", "get", "copy", "code", "add",
                                            "edit", "rm", "restore", "import", "export", "merge", "passwd", "save-copy", "check-copy", "recovery", NULL};
        for (const char *const *k = known; *k; k++) if (!strcmp(argv[0], *k)) command = true;
        if (!command) {   /* a few words: find them */
            for (int i = argc; i > 0; i--) argv[i] = argv[i - 1];
            argv[0] = "find";
            argc++;
        }
        run(argc, argv);
        wipe(line, sizeof line);
        if (idle_out) { idle_out = false; lock(); printf("\nLocked after 15 minutes idle: the unfinished command saved nothing\n"); }
    }
    lock();
    return 0;
}

/* ---- Firefox ---- */

static int firefox_setup(void)
{
    char exe[4096];
    if (!vault_program_path(exe, sizeof exe)) { fprintf(stderr, "vault: cannot find this program's path\n"); return 1; }
    const char *home = getenv("HOME");
    char dir[4200], file[4400];
#ifdef __APPLE__
    snprintf(dir, sizeof dir, "%s/Library/Application Support/Mozilla/NativeMessagingHosts", home ? home : ".");
#else
    snprintf(dir, sizeof dir, "%s/.mozilla/native-messaging-hosts", home ? home : ".");
#endif
    snprintf(file, sizeof file, "%s/org.jste.vault.json", dir);
    vault_make_parent(file);
    Arena a = {0};
    Buf text = {0};
    Json *m = json_new(&a, J_OBJECT), *ids = json_new(&a, J_ARRAY);   /* written by the JSON writer: any path, escaped */
    json_add(m, "name", json_new_string(&a, "org.jste.vault"), &a);
    json_add(m, "description", json_new_string(&a, "vault: passwords from a local file"), &a);
    json_add(m, "path", json_new_string(&a, exe), &a);
    json_add(m, "type", json_new_string(&a, "stdio"), &a);
    json_add(ids, NULL, json_new_string(&a, "vault@jste.org"), &a);
    json_add(m, "allowed_extensions", ids, &a);
    json_write(m, &text, 2);
    buf_add(&text, "\n", 1);
    arena_wipe(&a);
    FILE *f = text.failed ? NULL : fopen(file, "w");
    if (!f) { fprintf(stderr, "vault: cannot write %s: %s\n", file, strerror(errno)); buf_free(&text); return 1; }
    const bool written = fwrite(text.data, 1, text.size, f) == text.size;
    buf_free(&text);
    if (fclose(f) || !written) { fprintf(stderr, "vault: cannot write %s\n", file); return 1; }
    char usual[4600];
    const char *env = getenv("VAULT_FILE");
    if (env) unsetenv("VAULT_FILE");
    vault_default_path(usual, sizeof usual);
    if (env) setenv("VAULT_FILE", env, 1);
    if (strcmp(usual, vault_path))   /* Firefox starts the program without --vault, and without this shell's VAULT_FILE */
        printf("Note: Firefox starts this program without --vault or VAULT_FILE, so the extension uses %s, not %s.\n", usual, vault_path);
    char folder[4096];
    vault_program_folder(folder, sizeof folder);
    printf("Firefox will start %s for the extension.\nVault: %s\n"
           "Now add the extension: %s/firefox/vault.xpi (Firefox > Add-ons > gear > Install Add-on From File),\n"
           "or for a try without signing: about:debugging > This Firefox > Load Temporary Add-on > %s/firefox/manifest.json\n",
           exe, vault_path, folder, folder);
    return 0;
}

/* Native messaging: each message a 32-bit length in this machine's order, then that much UTF-8 JSON. */
static bool read_message(Buf *out, int timeout_ms, bool *timed_out)
{
    *timed_out = false;
    struct pollfd p = {.fd = 0, .events = POLLIN};
    int r = poll(&p, 1, timeout_ms);
    if (r == 0) { *timed_out = true; return false; }
    if (r < 0) return errno == EINTR ? (*timed_out = true, false) : false;
    uint32_t size;
    if (fread(&size, 4, 1, stdin) != 1 || size > (64u << 20)) return false;
    char *data = malloc(size);
    bool ok = data && fread(data, 1, size, stdin) == size;
    if (ok) buf_add(out, data, size);
    if (data) { wipe(data, size); free(data); }
    return ok && !out->failed;
}

static void send_message(const Buf *reply)
{
    uint32_t size = (uint32_t)reply->size;
    fwrite(&size, 4, 1, stdout);
    fwrite(reply->data, 1, reply->size, stdout);
    fflush(stdout);
    wipe(out_buffer, sizeof out_buffer);
}

static int native_host(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);   /* poll looks at the pipe: nothing may wait in stdio's buffer */
    session_start(vault_path, VERSION);
    session_set_keyfile(active_keyfile());
    for (;;) {
        Buf in = {.secret = true};
        bool timed_out;
        bool got = read_message(&in, session_unlocked() ? 30000 : -1, &timed_out);
        session_tick();
        if (!got) { buf_free(&in); if (timed_out) continue; break; }
        Buf out = {.secret = true};
        session_request(in.data, in.size, false, &out);
        buf_free(&in);
        send_message(&out);
        buf_free(&out);
    }
    session_lock();
    return 0;
}

int main(int argc, char **argv)
{
#ifdef __linux__
    prctl(PR_SET_DUMPABLE, 0);   /* no core dumps, and other programs of the same account cannot read its memory */
#endif
    setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
    setvbuf(stdout, out_buffer, isatty(1) ? _IOLBF : _IOFBF, sizeof out_buffer);
    int first = 1;
    bool vault_given = false, kf_given = false;
    while (first + 1 < argc) {
        if (!strcmp(argv[first], "--vault")) { snprintf(vault_path, sizeof vault_path, "%s", argv[first + 1]); vault_given = true; first += 2; }
        else if (!strcmp(argv[first], "--keyfile")) { snprintf(keyfile_path, sizeof keyfile_path, "%s", argv[first + 1]); kf_given = true; first += 2; }
        else break;
    }
    if (!vault_given) vault_default_path(vault_path, sizeof vault_path);
    if (!kf_given) {
        const char *env_kf = getenv("VAULT_KEYFILE");
        if (env_kf && *env_kf) snprintf(keyfile_path, sizeof keyfile_path, "%s", env_kf);
    }
    vault_real_path(vault_path, vault_path, sizeof vault_path);
    /* Firefox starts a native host with the manifest's path and the extension's id */
    if (argc > first && (!strcmp(argv[first], "native-host") || strstr(argv[first], "native-messaging-hosts") ||
                         strstr(argv[first], "org.jste.vault.json") || !strcmp(argv[first], "vault@jste.org")))
        return native_host();
    if (argc <= first) return isatty(0) ? interactive() : (fputs(HELP, stdout), 0);
    int code = run(argc - first, argv + first);
    if (idle_out) { printf("\nLocked after 15 minutes idle: the unfinished command saved nothing\n"); code = 1; }
    lock();
    return code;
}
