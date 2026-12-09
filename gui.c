/* vault-gui: the password manager's window (the view shell of peers/ctg, on SDL3). The same vault file as `vault`; F1 lists the
   keys. Copies go to the clipboard marked as a password (KDE's clipboard history leaves them out) and are cleared after
   30 s; the vault locks itself after 15 minutes without input (both chosen values, like Bitwarden's). */
#include "tools.h"
#include "session.h"
#include "crypto.h"
#include "view.h"
#include "esc2.h"
#include "selftest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define GUI_VERSION "0.8.1"
enum { CLIP_SECONDS = 30, LOCK_MINUTES = 15, FIELD_MAX = 8192, EDIT_MAX = 24, LIST_MAX = 20000 };

typedef struct { char text[FIELD_MAX]; size_t len, cur; } Field;
/* everything typed or copied that may be secret, in one page-locked block wiped on lock */
static struct Secrets { Field password, again, search, reprompt, edit[EDIT_MAX]; char clip[FIELD_MAX], gen[512], made[200], code_text[VAULT_CODE_TEXT + 600]; } *sec;

static Vault v;
static bool unlocked, running = true, help, creating, on_again;   /* on_again: typing goes to the second password */
static bool recovering, renewing;   /* the lock screen takes the recovery code; then a new master password is set */
static char vault_path[4600], keyfile_path[4600], notice[1024], banner[512];
static Uint32 notice_colour;
static Uint64 notice_at, last_input, clip_at;
static bool clip_owned;
static esc2 escape_key;
static enum { LOCKED, MAIN, EDIT, GENERATOR } screen;
static enum { F_ALL, F_FAVORITES, F_LOGINS, F_NOTES, F_CARDS, F_IDENTITIES, F_TRASH, FILTERS } filter;
static const char *const filter_name[FILTERS] = {"All", "Favorites", "Logins", "Notes", "Cards", "Identities", "Trash"};
static Json *shown[LIST_MAX];
static size_t shown_count, sel, top;
static bool reveal, confirm_delete;

/* the editor: each field is a string member of an object, the addresses (one a line), the folder by name, or favorite */
typedef enum { K_TEXT, K_URIS, K_FOLDER, K_FAVORITE, K_REPROMPT } Kind;
typedef struct { const char *label; Json *object; const char *key; bool secret, multiline; Kind kind; } EditField;
static EditField ef[EDIT_MAX];
static int ef_count, ef_focus;
static Json *editing;
static bool edit_new, edit_reveal, edit_favorite, edit_reprompt;

static GenOptions gen;
static bool gen_into_edit;

/* Bitwarden's re-prompt: an item marked so shows, copies or edits its secrets after the master password again, once
   each time it is chosen. */
static Json *verified;
static bool asking;
static int pending_action, pending_arg;

/* clickable places, rebuilt each frame */
typedef enum { H_ROW, H_FILTER, H_COPY_USER, H_COPY_PASS, H_COPY_CODE, H_COPY_TEXT, H_REVEAL, H_EDIT, H_TRASH, H_RESTORE,
               H_LOCK, H_HEALTH, H_NEW, H_GEN, H_FIELD, H_GEN_TOGGLE, H_GEN_USE, H_SAVE, H_DISCARD,
               H_MADE_MAKE, H_MADE_KIND, H_MADE_USE, H_KF_PICK, H_KF_NEW, H_KF_CLEAR,
               H_VKB_TOGGLE, H_VKB_SHUFFLE, H_VKB_MODE, H_VKB_SHIFT, H_VKB_CHAR, H_VKB_DEL, H_VKB_CLEAR, H_VKB_DONE } Action;
typedef struct { float x, y, w, h; Action action; int arg; const char *text; } Hit;
static Hit hits[256];
static int hit_count;

/* In-window Vault Secure Keyboard (default OFF on desktop; Ctrl+B or button toggles).
   Clicks write straight into the active field with zero OS keystroke events. */
enum { VKB_QWERTY, VKB_SYMBOLS, VKB_CROCKFORD };
enum { VKB_SHIFT_OFF, VKB_SHIFT_ONCE, VKB_SHIFT_CAPS };
static bool vkb_on, vkb_shuffled;
static int vkb_mode, vkb_shift;
static char vkb_digits[10], vkb_letters[26], vkb_symbols[32], vkb_crock_digits[10], vkb_crock_letters[22];

static void vkb_shuffle_buf(char *a, size_t n)
{
    for (size_t i = n; i > 1; i--) {
        uint32_t bound = (uint32_t)i, limit = UINT32_MAX - (UINT32_MAX % bound), r = 0;
        do {
            if (!random_bytes(&r, sizeof r)) return;
        } while (r >= limit);
        size_t j = (size_t)(r % bound);
        char t = a[i - 1];
        a[i - 1] = a[j];
        a[j] = t;
    }
}

static void vkb_reset_order(bool do_shuffle)
{
    static const char base_d[] = "1234567890";
    static const char base_l[] = "qwertyuiopasdfghjklzxcvbnm";
    static const char base_s[] = "!@#$%^&*()-_=+[]{}\\|;:'\",.<>/?`~";
    static const char base_cd[] = "0123456789";
    static const char base_cl[] = "ABCDEFGHJKMNPQRSTVWXYZ";
    memcpy(vkb_digits, base_d, sizeof vkb_digits);
    memcpy(vkb_letters, base_l, sizeof vkb_letters);
    memcpy(vkb_symbols, base_s, sizeof vkb_symbols);
    memcpy(vkb_crock_digits, base_cd, sizeof vkb_crock_digits);
    memcpy(vkb_crock_letters, base_cl, sizeof vkb_crock_letters);
    if (do_shuffle) {
        vkb_shuffle_buf(vkb_digits, sizeof vkb_digits);
        vkb_shuffle_buf(vkb_letters, sizeof vkb_letters);
        vkb_shuffle_buf(vkb_symbols, sizeof vkb_symbols);
        vkb_shuffle_buf(vkb_crock_digits, sizeof vkb_crock_digits);
        vkb_shuffle_buf(vkb_crock_letters, sizeof vkb_crock_letters);
    }
}

static void vkb_ensure(void)
{
    if (!vkb_digits[0]) vkb_reset_order(false);
}

static bool made_chars, made_gone;

static Field *vkb_target(bool *multiline)
{
    if (multiline) *multiline = false;
    if (asking) return &sec->reprompt;
    if (screen == LOCKED) {
        if (creating && made_gone) return NULL;
        return (creating || renewing) && on_again ? &sec->again : &sec->password;
    }
    if (screen == EDIT && ef_focus >= 0 && ef_focus < ef_count &&
        ef[ef_focus].kind != K_FAVORITE && ef[ef_focus].kind != K_REPROMPT) {
        if (multiline) *multiline = ef[ef_focus].multiline;
        return &sec->edit[ef_focus];
    }
    return NULL;
}

static void vkb_toggle(void)
{
    vkb_ensure();
    vkb_on = !vkb_on;
    vkb_shift = VKB_SHIFT_OFF;
    if (vkb_on) vkb_mode = (screen == LOCKED && recovering && !asking) ? VKB_CROCKFORD : VKB_QWERTY;
    dirty = 1;
}

static void hit(float x, float y, float w, float h, Action a, int arg, const char *text)
{
    if (hit_count < 256) hits[hit_count++] = (Hit){x, y, w, h, a, arg, text};
}

static void say(Uint32 colour, const char *format, const char *a)
{
    snprintf(notice, sizeof notice, format, a ? a : "");
    notice_colour = colour;
    notice_at = SDL_GetTicks();
    dirty = 1;
}

/* ---- text fields ---- */

static void field_set(Field *f, const char *s)
{
    wipe(f->text, sizeof f->text);
    snprintf(f->text, sizeof f->text, "%s", s ? s : "");
    f->len = f->cur = strlen(f->text);
}

static void field_clear(Field *f) { wipe(f, sizeof *f); }

static void field_insert(Field *f, const char *s, bool multiline)
{
    for (; *s; s++) {
        if ((*s == '\n' || *s == '\r') && !multiline) continue;
        if (f->len + 1 >= sizeof f->text) return;
        memmove(f->text + f->cur + 1, f->text + f->cur, f->len - f->cur + 1);
        f->text[f->cur++] = *s == '\r' ? '\n' : *s;
        f->len++;
    }
}

static size_t prev_char(const Field *f, size_t i) { while (i > 0 && (f->text[--i] & 0xc0) == 0x80) {} return i; }
static size_t next_char(const Field *f, size_t i) { if (i < f->len) i++; while (i < f->len && (f->text[i] & 0xc0) == 0x80) i++; return i; }

static void field_key(Field *f, SDL_Keycode k, SDL_Keymod mod, bool multiline)
{
    if (k == SDLK_BACKSPACE && f->cur) {
        size_t p = prev_char(f, f->cur);
        memmove(f->text + p, f->text + f->cur, f->len - f->cur + 1);
        f->len -= f->cur - p; f->cur = p;
    } else if (k == SDLK_DELETE && f->cur < f->len) {
        size_t n = next_char(f, f->cur);
        memmove(f->text + f->cur, f->text + n, f->len - n + 1);
        f->len -= n - f->cur;
    } else if (k == SDLK_LEFT) f->cur = prev_char(f, f->cur);
    else if (k == SDLK_RIGHT) f->cur = next_char(f, f->cur);
    else if (k == SDLK_HOME) { if (multiline) while (f->cur && f->text[f->cur - 1] != '\n') f->cur--; else f->cur = 0; }
    else if (k == SDLK_END) { if (multiline) while (f->cur < f->len && f->text[f->cur] != '\n') f->cur++; else f->cur = f->len; }
    else if (k == SDLK_V && (mod & SDL_KMOD_CTRL)) {
        char *paste = SDL_GetClipboardText();
        if (paste) { field_insert(f, paste, multiline); wipe(paste, strlen(paste)); SDL_free(paste); }
    } else if ((k == SDLK_RETURN || k == SDLK_KP_ENTER) && multiline) field_insert(f, "\n", true);
    dirty = 1;
}

/* ---- Help's self-test (T): run off the window's thread, its report shown; Enter copies it as plain text (it holds
   nothing of the vault) ---- */
static SDL_Thread *st_thread;
static SDL_AtomicInt st_ready;
static Arena st_arena;
static Json *st_out;
static bool st_shown;
static int st_top;

static int SDLCALL selftest_thread(void *data)
{
    (void)data;
    struct utsname u;
    char platform[400] = "";
    if (!uname(&u)) snprintf(platform, sizeof platform, "%s %s %s", u.sysname, u.release, u.machine);
    Json *out = NULL;
    st_out = selftest_run(NULL, vault_path, 0, GUI_VERSION, platform, NULL, &st_arena, &out) ? out : NULL;
    SDL_SetAtomicInt(&st_ready, 1);
    return 0;
}

static void say(Uint32 colour, const char *format, const char *a);
static void selftest_start(void)
{
    st_shown = true;
    st_top = 0;
    if (st_thread) return;   /* one at a time: the one running shows when it ends */
    arena_wipe(&st_arena);
    st_out = NULL;
    SDL_SetAtomicInt(&st_ready, 0);
    if (!(st_thread = SDL_CreateThread(selftest_thread, "selftest", NULL))) {
        st_shown = false;
        say(G_ERROR, "Could not start the self-test: %s", SDL_GetError());
    }
}

static void selftest_tick(void)
{
    if (!st_thread || !SDL_GetAtomicInt(&st_ready)) return;
    SDL_WaitThread(st_thread, NULL);
    st_thread = NULL;
    dirty = 1;
}

static void copy_report(void)
{
    const char *report = st_out && !st_thread ? json_string(st_out, "report") : NULL;
    if (!report) return;
    if (SDL_SetClipboardText(report)) say(G_SUCCESS, "%sThe self-test report is copied: nothing of the vault is in it", NULL);
    else say(G_ERROR, "Could not copy: %s", SDL_GetError());
}

/* ---- Help's copies elsewhere: C saves one through the system's save dialog, K checks one through its open dialog. The
   dialog answers on a thread of its own, so its path waits here for the window's tick. ---- */
enum { PICK_NONE, PICK_SAVE, PICK_CHECK, PICK_SHEET, PICK_IMPORT, PICK_KEYFILE, PICK_NEW_KEYFILE, PICK_FAILED };
enum { ASK_CODE = -1, ASK_FILE = -2 };   /* pending_action: the master password before a recovery code; an export's file password */
static const char *ask_why = "";   /* ASK_FILE: why the file password is asked (none yet, or a wrong one) */
static void import_picked(const char *password);
static bool setup_copy;   /* a vault just made: a copy elsewhere offered as setup's last step */
static void write_sheet(void);
static SDL_AtomicInt picked_kind;
static char picked[4600], picked_ready[4600];
static bool ck_shown, ck_opens;
static bool im_shown, im_ok;   /* an import's result, shown whole */
static char im_text[1800];
static Buf ck_report;

static void SDLCALL picked_file(void *kind, const char *const *files, int filter)
{
    (void)filter;
    if (files && !files[0]) return;   /* cancelled */
    snprintf(picked, sizeof picked, "%s", files ? files[0] : SDL_GetError());
    SDL_SetAtomicInt(&picked_kind, files ? (int)(intptr_t)kind : PICK_FAILED);
    SDL_PushEvent(&(SDL_Event){.type = SDL_EVENT_USER});   /* wakes the window's loop */
}

static const SDL_DialogFileFilter VAULT_FILES[] = {{"Vault file", "vault"}};
static const SDL_DialogFileFilter PAGE_FILES[] = {{"Plain text page", "txt"}};
static const SDL_DialogFileFilter EXPORT_FILES[] = {{"Export of Bitwarden or another manager", "json;csv"}};
static const SDL_DialogFileFilter KEY_FILES[] = {{"Keyfile", "*"}};

static const char *base_name(const char *path)
{
    const char *s = strrchr(path, '/');
    return s && s[1] ? s + 1 : path;
}

static void copies_banner(void)   /* after unlock and after a copy: say when one is due, if nothing else is said */
{
    char said[400];
    bool due = vault_copy_said(vault_path, (int64_t)time(NULL), said, sizeof said);
    if (due && (!banner[0] || !strncmp(banner, "Copies: ", 8))) snprintf(banner, sizeof banner, "Copies: %s. F1, then C saves one.", said);
    else if (!due && !strncmp(banner, "Copies: ", 8)) banner[0] = 0;
}

static void copies_tick(void)
{
    int kind = SDL_GetAtomicInt(&picked_kind);
    if (kind == PICK_NONE) return;
    snprintf(picked_ready, sizeof picked_ready, "%s", picked);
    SDL_SetAtomicInt(&picked_kind, PICK_NONE);
    if (kind == PICK_FAILED) say(G_ERROR, "The file dialog did not open: %.900s", picked_ready);
    else if (kind == PICK_SHEET) write_sheet();
    else if (kind == PICK_IMPORT) import_picked(NULL);
    else if (kind == PICK_KEYFILE) {
        snprintf(keyfile_path, sizeof keyfile_path, "%s", picked_ready);
        say(G_SUCCESS, "Keyfile chosen: %.900s", base_name(keyfile_path));
    } else if (kind == PICK_NEW_KEYFILE) {
        char error[600];
        if (vault_keyfile_make(picked_ready, error, sizeof error)) {
            snprintf(keyfile_path, sizeof keyfile_path, "%s", picked_ready);
            say(G_SUCCESS, "Made 256-bit keyfile (0600): %.800s — keep a backup apart from the vault", base_name(keyfile_path));
        } else say(G_ERROR, "%.900s", error);
    } else if (kind == PICK_SAVE) {
        char note[5200], error[5200];
        if (vault_save_copy(vault_path, picked_ready, note, sizeof note, error, sizeof error)) { say(G_SUCCESS, "%.1000s", note); copies_banner(); }
        else say(G_ERROR, "%.1000s", error);
    } else if (!unlocked) say(G_WARNING, "%sUnlock first: a copy is checked with the open vault's key", NULL);
    else {
        buf_free(&ck_report);
        ck_opens = vault_check_copy(&v, picked_ready, &ck_report);
        ck_shown = true;
        st_top = 0;
    }
    dirty = 1;
}

/* ---- the clipboard: marked secret for KDE, cleared after CLIP_SECONDS while still ours ---- */

static const char *const CLIP_TYPES[] = {"text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING",
                                         "x-kde-passwordManagerHint"};

static const void *SDLCALL clip_data(void *userdata, const char *mime, size_t *size)
{
    (void)userdata;
    if (mime && !strcmp(mime, "x-kde-passwordManagerHint")) { *size = 6; return "secret"; }
    *size = strlen(sec->clip);
    return sec->clip;
}

static bool clip_replacing;

static void SDLCALL clip_gone(void *userdata)
{
    (void)userdata;
    if (clip_replacing) return;
    clip_owned = false;
    if (sec) wipe(sec->clip, sizeof sec->clip);
}

static void copy(const char *what, const char *text)
{
    if (!text || !*text) { say(G_WARNING, "%s is empty", what); return; }
    snprintf(sec->clip, sizeof sec->clip, "%s", text);
    clip_replacing = true;
    bool ok = SDL_SetClipboardData(clip_data, clip_gone, NULL, CLIP_TYPES, SDL_arraysize(CLIP_TYPES));
    clip_replacing = false;
    if (!ok) {
        wipe(sec->clip, sizeof sec->clip);
        say(G_ERROR, "Could not copy: %s", SDL_GetError());
        return;
    }
    clip_owned = true;
    clip_at = SDL_GetTicks();
    char line[128];
    snprintf(line, sizeof line, "%s copied: cleared in %d s", what, CLIP_SECONDS);
    say(G_SUCCESS, "%s", line);
}

static void clip_tick(void)
{
    if (clip_owned && SDL_GetTicks() - clip_at > CLIP_SECONDS * 1000) {
        SDL_ClearClipboardData();
        clip_owned = false;
        wipe(sec->clip, sizeof sec->clip);
        say(G_SECONDARY, "%sClipboard cleared", NULL);
    }
}

/* ---- the vault ---- */

/* F1 then R: a recovery code, shown here once and in force only at Enter (written down); replacing one that is set
   asks for R a second time. */
static bool code_shown, code_confirm, code_had;

/* Offline password health audit cache (zero plaintext passwords ever stored here) */
static VaultAuditSummary audit_sum;
static Arena audit_arena;
static Json *audit_doc;
static Buf audit_report;
static bool audit_shown;

static void refresh_audit(void)
{
    arena_wipe(&audit_arena);
    audit_doc = NULL;
    buf_free(&audit_report);
    audit_sum = (VaultAuditSummary){0};
    if (!unlocked) return;
    if (!vault_audit(&v, &audit_arena, &audit_sum, &audit_doc) || !audit_doc) return;
    char head[320];
    Json *issues = json_get(audit_doc, "issues");
    size_t nissues = json_count(issues);
    if (!audit_sum.logins) {
        buf_str(&audit_report, "No active logins with passwords to check.\n");
        return;
    }
    if (!nissues) {
        snprintf(head, sizeof head, "All %zu active logins look healthy (0 leaked, 0 weak, 0 reused).\n", audit_sum.logins);
        buf_str(&audit_report, head);
        return;
    }
    snprintf(head, sizeof head,
             "%zu logins checked: %zu healthy, %zu leaked (top-10k), %zu weak, %zu reused (%zu %s).\n"
             "Offline check only — no passwords are ever printed or sent anywhere.\n\n",
             audit_sum.logins, audit_sum.healthy, audit_sum.leaked, audit_sum.weak, audit_sum.reused,
             audit_sum.reuse_groups, audit_sum.reuse_groups == 1 ? "group" : "groups");
    buf_str(&audit_report, head);
    for (Json *it = issues ? issues->child : NULL; it; it = it->next) {
        const char *name = json_string(it, "name"), *user = json_string(it, "username");
        bool leaked = json_bool(it, "leaked"), is_short = json_bool(it, "short"), is_run = json_bool(it, "run"), reused = json_bool(it, "reused");
        buf_str(&audit_report, leaked ? "FAIL " : "WARN ");
        buf_str(&audit_report, name && *name ? name : "Unnamed");
        if (user && *user) { buf_str(&audit_report, " ("); buf_str(&audit_report, user); buf_str(&audit_report, ")"); }
        buf_str(&audit_report, "  —  ");
        bool any = false;
        if (leaked) { buf_str(&audit_report, "LEAKED (top-10k)"); any = true; }
        if (is_short) { if (any) buf_str(&audit_report, ", "); buf_str(&audit_report, "WEAK (<12 chars)"); any = true; }
        if (is_run) { if (any) buf_str(&audit_report, ", "); buf_str(&audit_report, "WEAK (run/repeat)"); any = true; }
        if (reused) {
            char rhead[64];
            snprintf(rhead, sizeof rhead, "%sREUSED (x%ld", any ? ", " : "", json_int(it, "reuseCount", 2));
            buf_str(&audit_report, rhead);
            Json *peers = json_get(it, "reusedWith");
            int k = 0;
            for (Json *p = peers ? peers->child : NULL; p && k < 3; p = p->next, k++) {
                buf_str(&audit_report, k ? ", " : ": ");
                if (p->type == J_STRING && p->text) {
                    size_t pn = strlen(p->text);
                    buf_add(&audit_report, p->text, pn < 40 ? pn : 40);
                }
            }
            buf_str(&audit_report, ")");
        }
        buf_str(&audit_report, "\n");
    }
}

static unsigned audit_flags_for(const Json *it, long *reuse_count)
{
    if (reuse_count) *reuse_count = 0;
    if (!audit_doc || !it) return VAULT_HEALTH_OK;
    const char *id = json_string(it, "id");
    if (!id || !*id) return VAULT_HEALTH_OK;
    Json *issues = json_get(audit_doc, "issues");
    for (Json *r = issues ? issues->child : NULL; r; r = r->next) {
        const char *rid = json_string(r, "id");
        if (!rid || strcmp(rid, id)) continue;
        unsigned f = VAULT_HEALTH_OK;
        if (json_bool(r, "leaked")) f |= VAULT_HEALTH_LEAKED;
        if (json_bool(r, "short")) f |= VAULT_HEALTH_SHORT;
        if (json_bool(r, "run")) f |= VAULT_HEALTH_RUN;
        if (json_bool(r, "reused")) {
            f |= VAULT_HEALTH_REUSED;
            if (reuse_count) *reuse_count = json_int(r, "reuseCount", 2);
        }
        return f;
    }
    return VAULT_HEALTH_OK;
}

/* The first setup's "Make one for me": the core's master_generate, shown on this screen only, never
   on the clipboard; "Use this password" puts it in both fields, and only Enter makes the vault. MADE_SECONDS after it
   was made it is wiped, with the fields that hold it, and the screen shows nothing but Resume, which makes a new one. */
enum { MADE_SECONDS = 300 };
static int made_seconds = MADE_SECONDS;   /* tests shorten it */
static Uint64 made_at;
static char made_said[300];

static void made_forget(bool gone)
{
    if (sec->made[0]) {
        if (strstr(sec->password.text, sec->made)) field_clear(&sec->password);
        if (strstr(sec->again.text, sec->made)) field_clear(&sec->again);
    }
    wipe(sec->made, sizeof sec->made);
    made_said[0] = 0;
    made_gone = gone;
    if (gone) notice[0] = 0;   /* nothing on the screen but Resume */
    dirty = 1;
}

static void make_one(void)
{
    made_forget(false);
    if (!master_generate(made_chars, sec->made, sizeof sec->made, NULL, made_said, sizeof made_said)) {
        say(G_ERROR, "%sThe system gave no random bytes: type one of your own", NULL);
        return;
    }
    made_at = SDL_GetTicks();
}

static void use_made(void)
{
    if (!sec->made[0]) return;
    field_set(&sec->password, sec->made);
    field_set(&sec->again, sec->made);
    on_again = false;
    say(G_SUCCESS, "%sIn both fields. Enter makes the vault", NULL);
}

static void lock(void)
{
    if (clip_owned) {
        SDL_ClearClipboardData();
        clip_owned = false;
    }
    wipe(sec->clip, sizeof sec->clip);
    if (unlocked) vault_close(&v);
    unlocked = false;
    screen = LOCKED;
    shown_count = sel = top = 0;
    editing = NULL;
    reveal = edit_reveal = false;
    verified = NULL;
    asking = false;
    audit_shown = false;
    arena_wipe(&audit_arena);
    audit_doc = NULL;
    buf_free(&audit_report);
    audit_sum = (VaultAuditSummary){0};
    code_shown = code_confirm = false;   /* a code on the screen goes with the lock (vault_close drops it unkept) */
    wipe(sec->code_text, sizeof sec->code_text);
    field_clear(&sec->password); field_clear(&sec->again); field_clear(&sec->search); field_clear(&sec->reprompt);
    for (int i = 0; i < EDIT_MAX; i++) field_clear(&sec->edit[i]);
    wipe(sec->gen, sizeof sec->gen);
    made_forget(false);
    banner[0] = 0;
    creating = !vault_present(vault_path);
    on_again = recovering = renewing = false;
    vkb_shift = VKB_SHIFT_OFF;
    vkb_mode = VKB_QWERTY;
    vkb_ensure();
    SDL_StartTextInput(win);
    dirty = 1;
}

static bool in_filter(const Json *it)
{
    int t = item_type(it);
    if (filter == F_TRASH) return item_trashed(it);
    if (item_trashed(it)) return false;
    return filter == F_ALL || (filter == F_FAVORITES && json_bool(it, "favorite")) || (filter == F_LOGINS && t == ITEM_LOGIN) ||
           (filter == F_NOTES && t == ITEM_NOTE) || (filter == F_CARDS && t == ITEM_CARD) || (filter == F_IDENTITIES && t == ITEM_IDENTITY);
}

static int by_name(const void *a, const void *b)
{
    const char *x = json_string(*(Json *const *)a, "name"), *y = json_string(*(Json *const *)b, "name");
    return strcasecmp(x ? x : "", y ? y : "");
}

static void refresh(void)
{
    Json *keep = sel < shown_count ? shown[sel] : NULL;
    shown_count = 0;
    if (!unlocked) return;
    for (Json *it = vault_items(&v)->child; it && shown_count < LIST_MAX; it = it->next)
        if (it->type == J_OBJECT && in_filter(it) && (!sec->search.len || item_matches(&v, it, sec->search.text))) shown[shown_count++] = it;
    qsort(shown, shown_count, sizeof *shown, by_name);
    sel = 0;
    for (size_t i = 0; i < shown_count; i++) if (shown[i] == keep) sel = i;
    confirm_delete = false;
    refresh_audit();
    dirty = 1;
}

static bool save(void)
{
    char error[600];
    if (vault_save(&v, error, sizeof error)) return true;
    say(G_ERROR, "NOT SAVED: %s", error);
    return false;
}

static void try_unlock(void)
{
    char error[600];
    const bool made = creating;
    const char *kf = keyfile_path[0] ? keyfile_path : NULL;
    if (creating) {
        if (strcmp(sec->password.text, sec->again.text)) { say(G_ERROR, "%sThe two passwords differ", NULL); return; }
        if (!sec->password.len) { say(G_ERROR, "%sChoose a master password", NULL); return; }
        vault_make_parent(vault_path);
        if (!vault_create_kf(&v, vault_path, sec->password.text, sec->password.len, kf, 0, error, sizeof error)) { say(G_ERROR, "%s", error); return; }
    } else if (recovering) {
        if (!session_open_kf(&v, vault_path, NULL, 0, NULL, sec->password.text, error, sizeof error)) { say(G_ERROR, "%s", error); return; }
        field_clear(&sec->password);
        unlocked = true;
        recovering = false;
        renewing = true;   /* opened: a new master password before the list */
        on_again = false;
        say(G_SUCCESS, "%sOpened with the recovery code: choose a new master password", NULL);
        return;
    } else if (renewing) {
        if (strcmp(sec->password.text, sec->again.text)) { say(G_ERROR, "%sThe two passwords differ", NULL); return; }
        if (!sec->password.len) { say(G_ERROR, "%sChoose a master password", NULL); return; }
        if (!vault_change_password_kf(&v, sec->password.text, sec->password.len, kf, 0, error, sizeof error)) { say(G_ERROR, "%s", error); return; }
        renewing = false;
    } else if (!session_open_kf(&v, vault_path, sec->password.text, sec->password.len, kf, NULL, error, sizeof error)) {   /* a wait after wrong ones */
        say(G_ERROR, "%s", error);
        field_set(&sec->password, "");
        return;
    }
    field_clear(&sec->password); field_clear(&sec->again);
    made_forget(false);
    unlocked = true;
    creating = false;
    screen = MAIN;
    snprintf(banner, sizeof banner, "%s", v.note);
    copies_banner();
    notice[0] = 0;
    setup_copy = made;
    refresh();
}

/* ---- editing ---- */

static void add_field(const char *label, Json *object, const char *key, bool secret, bool multiline, Kind kind)
{
    if (ef_count >= EDIT_MAX) return;
    ef[ef_count] = (EditField){label, object, key, secret, multiline, kind};
    Field *f = &sec->edit[ef_count];
    if (kind == K_URIS) {
        Buf b = {0};
        Json *uris = json_get(object, "uris");
        for (Json *u = uris ? uris->child : NULL; u; u = u->next) {
            const char *s = json_string(u, "uri");
            if (!s) continue;
            if (b.size) buf_str(&b, "\n");
            buf_str(&b, s);
        }
        field_set(f, b.data);
        buf_free(&b);
    } else if (kind == K_FOLDER) field_set(f, vault_folder_name(&v, json_string(object, "folderId")));
    else if (kind == K_TEXT) field_set(f, json_string(object, key));
    else field_set(f, "");
    ef_count++;
}

static const char *nice_label(const char *key)
{
    static const struct { const char *key, *label; } names[] = {
        {"cardholderName", "Holder"}, {"brand", "Brand"}, {"number", "Number"}, {"expMonth", "Exp. month"},
        {"expYear", "Exp. year"}, {"code", "Code"}, {"title", "Title"}, {"firstName", "First name"},
        {"middleName", "Middle name"}, {"lastName", "Last name"}, {"address1", "Address 1"}, {"address2", "Address 2"},
        {"address3", "Address 3"}, {"city", "City"}, {"state", "State"}, {"postalCode", "Postal code"},
        {"country", "Country"}, {"company", "Company"}, {"email", "Email"}, {"phone", "Phone"}, {"ssn", "SSN"},
        {"username", "User"}, {"passportNumber", "Passport"}, {"licenseNumber", "License"}};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) if (!strcmp(names[i].key, key)) return names[i].label;
    return key;
}

static void start_edit(Json *it, bool fresh)
{
    editing = it;
    edit_new = fresh;
    edit_reveal = false;
    ef_count = ef_focus = 0;
    edit_favorite = json_bool(it, "favorite");
    add_field("Name", it, "name", false, false, K_TEXT);
    add_field("Folder", it, "folderId", false, false, K_FOLDER);
    Json *login = json_get(it, "login");
    if (login) {
        add_field("User", login, "username", false, false, K_TEXT);
        add_field("Password", login, "password", true, false, K_TEXT);
        add_field("Addresses", login, "uris", false, true, K_URIS);
        add_field("Authenticator", login, "totp", true, false, K_TEXT);
    }
    const char *sub = json_get(it, "card") ? "card" : json_get(it, "identity") ? "identity" : NULL;
    if (sub)
        for (Json *f = json_get(it, sub)->child; f && ef_count < EDIT_MAX - 3; f = f->next)
            if (f->type == J_STRING || f->type == J_NULL)
                add_field(nice_label(f->key), json_get(it, sub), f->key, !strcmp(f->key, "number") || !strcmp(f->key, "code") || !strcmp(f->key, "ssn"), false, K_TEXT);
    add_field("Notes", it, "notes", false, true, K_TEXT);
    add_field("Favorite", it, "favorite", false, false, K_FAVORITE);
    add_field("Ask again", it, "reprompt", false, false, K_REPROMPT);
    edit_reprompt = item_reprompt(it);
    screen = EDIT;
    SDL_StartTextInput(win);
    dirty = 1;
}

static void finish_edit(bool keep)
{
    if (!editing) { screen = MAIN; return; }
    Arena *a = &v.arena;
    if (keep) {
        for (int i = 0; i < ef_count; i++) {
            EditField *e = &ef[i];
            const char *text = sec->edit[i].text;
            if (e->kind == K_TEXT) {
                const char *was = json_string(e->object, e->key);
                if (!was && !*text) continue;
                if (!strcmp(e->key, "password") && json_get(editing, "login") == e->object) item_set_password(&v, editing, text);
                else json_set_string(a, e->object, e->key, *text ? text : NULL);
            } else if (e->kind == K_FOLDER) {
                const char *id = NULL;
                if (*text) {
                    for (Json *f = vault_folders(&v)->child; f && !id; f = f->next)
                        if (json_string(f, "name") && !strcmp(json_string(f, "name"), text)) id = json_string(f, "id");
                    if (!id) { Json *f = vault_new_folder(&v, text); id = json_string(f, "id"); }
                }
                json_set_string(a, editing, "folderId", id);
            } else if (e->kind == K_URIS) {
                Json *uris = json_new(a, J_ARRAY);
                for (const char *p = text; *p;) {
                    size_t n = strcspn(p, "\n");
                    if (n) {
                        Json *u = json_new(a, J_OBJECT);
                        json_add(u, "match", json_new(a, J_NULL), a);
                        json_add(u, "uri", json_new_string(a, arena_strndup(a, p, n)), a);
                        json_add(uris, NULL, u, a);
                    }
                    p += n + (p[n] == '\n');
                }
                json_set(a, e->object, "uris", uris);
            } else if (e->kind == K_FAVORITE) json_set(a, editing, "favorite", json_new(a, edit_favorite ? J_TRUE : J_FALSE));
            else if (e->kind == K_REPROMPT) {
                Json *n = json_new(a, J_NUMBER);
                n->text = arena_strndup(a, edit_reprompt ? "1" : "0", 1);
                n->length = 1;
                json_set(a, editing, "reprompt", n);
            }
        }
        const char *name = json_string(editing, "name");
        if (!name || !*name) {
            char host[256];
            const char *uri = item_first_uri(editing);
            json_set_string(a, editing, "name", uri && uri_host(uri, host, sizeof host) ? host : "Unnamed");
        }
        vault_touch(&v, editing);
        if (save()) say(G_SUCCESS, "Saved %s", json_string(editing, "name"));
    } else if (edit_new) {
        json_remove(vault_items(&v), editing);
        say(G_SECONDARY, "%sNew item dropped", NULL);
    } else say(G_SECONDARY, "%sChanges dropped", NULL);
    for (int i = 0; i < EDIT_MAX; i++) field_clear(&sec->edit[i]);
    Json *was = editing;
    editing = NULL;
    screen = MAIN;
    refresh();
    for (size_t i = 0; i < shown_count; i++) if (shown[i] == was) sel = i;
}

static void new_item(void)
{
    int type = filter == F_NOTES ? ITEM_NOTE : filter == F_CARDS ? ITEM_CARD : filter == F_IDENTITIES ? ITEM_IDENTITY : ITEM_LOGIN;
    Json *it = vault_new_item(&v, type, "");
    if (it) start_edit(it, true);
}

static void regenerate(void)
{
    double bits;
    if (!generate(&gen, sec->gen, sizeof sec->gen, &bits)) { snprintf(sec->gen, sizeof sec->gen, "(choose at least one kind)"); return; }
    dirty = 1;
}

static void open_generator(bool into_edit)
{
    gen_into_edit = into_edit;
    screen = GENERATOR;
    regenerate();
}

static void use_generated(void)
{
    if (gen_into_edit) {
        for (int i = 0; i < ef_count; i++)
            if (ef[i].kind == K_TEXT && !strcmp(ef[i].key, "password")) { field_set(&sec->edit[i], sec->gen); ef_focus = i; }
        screen = EDIT;
        say(G_SUCCESS, "%sNew password in the field: Ctrl+S saves", NULL);
    } else {
        copy("The new password", sec->gen);
        screen = unlocked ? MAIN : LOCKED;
    }
}

/* ---- drawing ---- */

static void button(const char *label, float x, float y, Action a, int arg, bool on)
{
    int w = (int)utf8_cells(label) * cw + cw;
    fill(on ? G_HOVER : G_SURFACE, x, y, (float)w, (float)lh + 4);
    fill(G_SEP, x, y + (float)lh + 3, (float)w, 1);
    draw_str(label, on ? G_TEXT : G_LINK, (int)x + cw / 2, (int)y + 2);
    hit(x, y, (float)w, (float)lh + 4, a, arg, NULL);
}

/* A field's text on a row: dots for a secret, the caret where typing goes. Lines for a multi-line one. */
static int draw_field(const Field *f, int x, int y, int cells, bool secret, bool focused, bool multiline)
{
    int rows = 1;
    if (multiline) { rows = 1; for (size_t i = 0; i < f->len; i++) rows += f->text[i] == '\n'; if (rows < 3) rows = 3; if (rows > 8) rows = 8; }
    fill(G_SURFACE, (float)x, (float)y, (float)(cells * cw + cw), (float)(rows * lh + 6));
    if (focused) {
        fill(G_FOCUS, (float)x, (float)(y + rows * lh + 4), (float)(cells * cw + cw), 2);
    }
    int line = 0, col = 0, caret_line = 0, caret_col = 0;
    char cell[8];
    for (size_t i = 0; i <= f->len; ) {
        if (i == f->cur) { caret_line = line; caret_col = col; }
        if (i == f->len) break;
        if (f->text[i] == '\n') { line++; col = 0; i++; continue; }
        Uint32 cp;
        size_t n = utf8((const unsigned char *)f->text, i, f->len, &cp);
        if (!n) n = 1;
        if (line < rows && col < cells) {
            if (secret) draw_cp(0x2022, G_TEXT, x + cw / 2 + col * cw, y + 3 + line * lh, 0);
            else { snprintf(cell, sizeof cell, "%.*s", (int)n, f->text + i); draw_str(cell, G_TEXT, x + cw / 2 + col * cw, y + 3 + line * lh); }
        }
        col++;
        i += n;
    }
    if (focused && caret_line < rows && caret_col <= cells)
        fill(G_FOCUS, (float)(x + cw / 2 + caret_col * cw), (float)(y + 3 + caret_line * lh), 2, (float)lh);
    return rows * lh + 6;
}

static size_t row_bytes(const char *p, size_t n, int cols);
static void draw_made(int x, int y, int w)
{
    button(sec->made[0] ? "Another  Ctrl+G" : "Make one for me  Ctrl+G", (float)x, (float)y, H_MADE_MAKE, 0, false);
    button(made_chars ? "8 words instead  Ctrl+T" : "20 characters instead  Ctrl+T", (float)(x + 26 * cw), (float)y, H_MADE_KIND, 0, false);
    if (!sec->made[0]) return;
    y += 2 * lh;
    const int cells = w / cw, inner = cells > 2 ? cells - 2 : 1;
    size_t starts[8], lens[8], mlen = strlen(sec->made);
    int mrows = 0;
    for (size_t at = 0; at < mlen && mrows < 8; ) {
        size_t take = mlen - at > (size_t)inner ? (size_t)inner : mlen - at;
        if (at + take < mlen)
            for (size_t k = take; k > 0; k--) if (sec->made[at + k - 1] == '-') { take = k; break; }
        starts[mrows] = at;
        lens[mrows] = take;
        mrows++;
        at += take;
    }
    if (!mrows) mrows = 1;
    fill(G_SURFACE, (float)x, (float)y - 4, (float)w, (float)(mrows * lh + 8));
    for (int r = 0; r < mrows; r++, y += lh) {
        char row[200];
        snprintf(row, sizeof row, "%.*s", (int)lens[r], sec->made + starts[r]);
        draw_str(row, G_TEXT, x + cw, y);   /* monospace: each character told apart */
    }
    y += lh;
    for (size_t at = 0, n = strlen(made_said), k; at < n; at += k, y += lh) {   /* its bits and the guessing time, wrapped */
        char row[300];
        k = row_bytes(made_said + at, n - at, cells);
        snprintf(row, sizeof row, "%.*s", (int)k, made_said + at);
        draw_str(row, G_SECONDARY, x, y);
        while (at + k < n && made_said[at + k] == ' ') k++;
    }
    draw_fit("Write it down or keep it in another password manager now:", G_WARNING, x, y + lh / 2, cells);
    draw_fit("it is the only way in besides the recovery code.", G_WARNING, x, y + lh / 2 + lh, cells);
    button("Use this password  Ctrl+U", (float)x, (float)(y + 3 * lh), H_MADE_USE, 0, false);
}

static int vkb_height(void) { return 6 * (lh + 8) + 18; }

static void vkb_key(const char *label, float x, float y, float w, float h, Action a, int arg, bool accent)
{
    fill(accent ? G_HOVER : G_SURFACE, x, y, w, h);
    fill(accent ? G_FOCUS : G_SEP, x, y + h - 1, w, 1);
    int tx = (int)(x + (w - (float)((int)utf8_cells(label) * cw)) / 2.0f);
    if (tx < (int)x + 2) tx = (int)x + 2;
    draw_str(label, accent ? G_FOCUS : G_TEXT, tx, (int)y + 3);
    hit(x, y, w, h, a, arg, NULL);
}

static void draw_vkb(int x, int y, int w)
{
    vkb_ensure();
    int h = vkb_height();
    fill(G_SEP, (float)(x - 1), (float)(y - 1), (float)(w + 2), (float)(h + 2));
    fill(G_RECESSED, (float)x, (float)y, (float)w, (float)h);
    int pad = cw / 2, gap = 4, kh = lh + 6;
    int rx = x + pad, rw = w - 2 * pad, ry = y + 4;
    const char *title = vkb_mode == VKB_CROCKFORD ? "● Vault keyboard (code)"
        : vkb_shuffled ? "● Vault keyboard (shuffled)" : "● Vault keyboard";
    draw_fit(title, G_READING, rx, ry + 2, (rw - 28 * cw) / cw);
    button("Shuffle", (float)(rx + rw - 27 * cw), (float)ry, H_VKB_SHUFFLE, 0, vkb_shuffled);
    button("System  Ctrl+B", (float)(rx + rw - 16 * cw), (float)ry, H_VKB_TOGGLE, 0, false);
    ry += lh + 8;

    const char *r0 = vkb_mode == VKB_CROCKFORD ? vkb_crock_digits : vkb_mode == VKB_SYMBOLS ? vkb_symbols : vkb_digits;
    const char *r1 = vkb_mode == VKB_CROCKFORD ? vkb_crock_letters : vkb_mode == VKB_SYMBOLS ? vkb_symbols + 10 : vkb_letters;
    const char *r2 = vkb_mode == VKB_CROCKFORD ? vkb_crock_letters + 8 : vkb_mode == VKB_SYMBOLS ? vkb_symbols + 20 : vkb_letters + 10;
    const char *r3 = vkb_mode == VKB_CROCKFORD ? vkb_crock_letters + 16 : vkb_mode == VKB_SYMBOLS ? vkb_symbols + 28 : vkb_letters + 19;
    int n0 = 10, n1 = vkb_mode == VKB_CROCKFORD ? 8 : 10, n2 = vkb_mode == VKB_CROCKFORD ? 8 : vkb_mode == VKB_SYMBOLS ? 8 : 9;
    int n3 = vkb_mode == VKB_CROCKFORD ? 6 : vkb_mode == VKB_SYMBOLS ? 4 : 7;
    const char *rows_src[3] = {r0, r1, r2};
    int rows_n[3] = {n0, n1, n2};
    bool upper = vkb_mode == VKB_QWERTY && vkb_shift != VKB_SHIFT_OFF;

    for (int r = 0; r < 3; r++) {
        float kw = (float)(rw - (rows_n[r] - 1) * gap) / (float)rows_n[r];
        for (int i = 0; i < rows_n[r]; i++) {
            char ch = rows_src[r][i];
            if (r > 0 && upper && ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
            char lbl[2] = {ch, 0};
            vkb_key(lbl, (float)rx + (float)i * (kw + (float)gap), (float)ry, kw, (float)kh, H_VKB_CHAR, (unsigned char)ch, false);
        }
        ry += kh + gap;
    }

    /* Row 3: left modifier + remaining chars + Del */
    float side = (float)rw * 0.14f;
    float mid_w = (float)rw - 2.0f * side - 2.0f * (float)gap;
    if (vkb_mode == VKB_QWERTY) {
        const char *sl = vkb_shift == VKB_SHIFT_CAPS ? "CAPS" : vkb_shift == VKB_SHIFT_ONCE ? "SHFT" : "shft";
        vkb_key(sl, (float)rx, (float)ry, side, (float)kh, H_VKB_SHIFT, 0, vkb_shift != VKB_SHIFT_OFF);
    } else if (vkb_mode == VKB_SYMBOLS) {
        vkb_key("ABC", (float)rx, (float)ry, side, (float)kh, H_VKB_MODE, VKB_QWERTY, false);
    } else {
        vkb_key("-", (float)rx, (float)ry, side, (float)kh, H_VKB_CHAR, '-', false);
    }
    float kw3 = (mid_w - (float)(n3 - 1) * (float)gap) / (float)n3;
    float mx = (float)rx + side + (float)gap;
    for (int i = 0; i < n3; i++) {
        char ch = r3[i];
        if (upper && ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
        char lbl[2] = {ch, 0};
        vkb_key(lbl, mx + (float)i * (kw3 + (float)gap), (float)ry, kw3, (float)kh, H_VKB_CHAR, (unsigned char)ch, false);
    }
    vkb_key("Del", (float)rx + (float)rw - side, (float)ry, side, (float)kh, H_VKB_DEL, 0, false);
    ry += kh + gap;

    /* Row 4: mode switch, Clear, Space, Done */
    float w_mode = (float)rw * 0.15f, w_clr = (float)rw * 0.14f, w_done = (float)rw * 0.20f;
    float w_spc = (float)rw - w_mode - w_clr - w_done - 3.0f * (float)gap;
    float bx = (float)rx;
    if (vkb_mode == VKB_CROCKFORD)
        vkb_key("ABC", bx, (float)ry, w_mode, (float)kh, H_VKB_MODE, VKB_QWERTY, false);
    else if (screen == LOCKED && recovering && !asking)
        vkb_key("CODE", bx, (float)ry, w_mode, (float)kh, H_VKB_MODE, VKB_CROCKFORD, false);
    else
        vkb_key(vkb_mode == VKB_SYMBOLS ? "ABC" : "?123", bx, (float)ry, w_mode, (float)kh,
                H_VKB_MODE, vkb_mode == VKB_SYMBOLS ? VKB_QWERTY : VKB_SYMBOLS, vkb_mode == VKB_SYMBOLS);
    bx += w_mode + (float)gap;
    vkb_key("Clear", bx, (float)ry, w_clr, (float)kh, H_VKB_CLEAR, 0, false);
    bx += w_clr + (float)gap;
    vkb_key("Space", bx, (float)ry, w_spc, (float)kh, H_VKB_CHAR, ' ', false);
    bx += w_spc + (float)gap;
    const char *done_lbl = asking ? "OK" : screen == EDIT ? "Hide"
        : (creating || renewing) && !on_again ? "Next" : creating ? "Make" : "Unlock";
    vkb_key(done_lbl, bx, (float)ry, w_done, (float)kh, H_VKB_DONE, 0, true);
}

static void draw_locked(void)
{
    int w = SDL_min(out_w - 4 * cw, 64 * cw), x = (out_w - w) / 2;
    int y = vkb_on ? SDL_max(lh, out_h / 8 - lh) : out_h / 3 - 3 * lh;
    if (creating && made_gone) {   /* the time ran out: nothing of it, nothing else, until Resume */
        button("Resume  Enter", (float)((out_w - 14 * cw) / 2), (float)(out_h / 2 - lh), H_MADE_MAKE, 0, false);
        return;
    }
    draw_str(creating ? "Make a vault" : "vault", G_HEADING, x, y);   /* a screen's title: heading yellow */
    if (!vkb_on) button("Vault keyboard  Ctrl+B", (float)(x + w - 24 * cw), (float)y, H_VKB_TOGGLE, 0, false);
    draw_fit(vault_path, G_SECONDARY, x, y + lh, w / cw);
    y += 3 * lh;
    draw_str(creating || renewing ? "New master password" : recovering ? "Recovery code" : "Master password", G_SECONDARY, x, y);
    draw_field(&sec->password, x, y + lh, w / cw - 1, !recovering, !on_again, false);   /* a code is typed in the clear */
    if (creating || renewing) {
        y += 3 * lh;
        draw_str("Again", G_SECONDARY, x, y);
        draw_field(&sec->again, x, y + lh, w / cw - 1, true, on_again, false);
        int ky = y + 3 * lh;
        char kline[260];
        if (keyfile_path[0]) {
            snprintf(kline, sizeof kline, "● Keyfile: %.120s", base_name(keyfile_path));
            draw_fit(kline, G_READING, x, ky + 2, 34);
            button("Change  Ctrl+K", (float)(x + 35 * cw), (float)ky, H_KF_PICK, 0, false);
            button("Clear  Ctrl+X", (float)(x + 51 * cw), (float)ky, H_KF_CLEAR, 0, false);
        } else {
            draw_fit("○ Keyfile: none (optional)", G_SECONDARY, x, ky + 2, 30);
            button("Choose  Ctrl+K", (float)(x + 30 * cw), (float)ky, H_KF_PICK, 0, false);
            button("New keyfile", (float)(x + 47 * cw), (float)ky, H_KF_NEW, 0, false);
        }
        draw_fit(creating ? "A recovery code (F1, then R, once it is open) is a second way in if it is forgotten."
                          : "Opened with the recovery code, which keeps working after this.", G_WARNING, x, ky + 2 * lh, w / cw);
        draw_fit(creating ? "Tab moves between the two; Enter makes the vault." : "Tab moves between the two; Enter sets it.", G_SECONDARY,
                 x, ky + 3 * lh, w / cw);
        if (creating && !vkb_on) draw_made(x, ky + 5 * lh, w);
    } else {
        draw_fit(recovering ? "Enter opens it with the recovery code. Ctrl+R: the master password instead."
                            : "Enter opens it. Ctrl+R: the recovery code instead. Esc Esc closes.", G_SECONDARY, x, y + 3 * lh, w / cw);
        if (!recovering) {
            int ky = y + 5 * lh;
            char kline[260];
            if (keyfile_path[0]) {
                snprintf(kline, sizeof kline, "● Keyfile: %.120s", base_name(keyfile_path));
                draw_fit(kline, G_READING, x, ky + 2, 34);
                button("Change  Ctrl+K", (float)(x + 35 * cw), (float)ky, H_KF_PICK, 0, false);
                button("Clear  Ctrl+X", (float)(x + 51 * cw), (float)ky, H_KF_CLEAR, 0, false);
            } else {
                draw_fit("○ Keyfile: none (optional)", G_SECONDARY, x, ky + 2, 30);
                button("Choose  Ctrl+K", (float)(x + 30 * cw), (float)ky, H_KF_PICK, 0, false);
            }
        }
    }
    if (vkb_on) {
        int vy = out_h - vkb_height() - 2 * lh;
        if (vy < y + 7 * lh) vy = y + 7 * lh;
        draw_vkb(x, vy, w);
    }
}

static void detail_row(const char *label, const char *value, int x, int *y, int cells, Action copy_action, int arg, bool secret)
{
    if (!value || !*value) return;
    draw_str(label, G_SECONDARY, x, *y);
    int vx = x + 12 * cw, room = cells - 12 - 8;
    if (secret && !reveal) {
        char dots[64];
        size_t n = utf8_cells(value) < 16 ? utf8_cells(value) : 16;
        for (size_t i = 0; i < n; i++) draw_cp(0x2022, G_TEXT, vx + (int)i * cw, *y, 0);
        (void)dots;
    } else {
        /* several lines for notes */
        const char *p = value;
        int lines = 0;
        while (*p && lines < 12) {
            size_t n = strcspn(p, "\n");
            char line[1024];
            snprintf(line, sizeof line, "%.*s", (int)(n < sizeof line - 1 ? n : sizeof line - 1), p);
            draw_fit(line, G_TEXT, vx, *y + lines * lh, room);
            lines++;
            p += n + (p[n] == '\n');
        }
        if (lines > 1) *y += (lines - 1) * lh;
    }
    if (copy_action != H_ROW) button("Copy", (float)(x + (cells - 6) * cw), (float)(*y - 2), copy_action, arg, false);
    *y += lh + lh / 2;
}

static void draw_detail(Json *it, int x, int y, int w)
{
    int cells = w / cw;
    bool closed = item_reprompt(it) && it != verified;
    char line[600];
    snprintf(line, sizeof line, "%s%s", json_string(it, "name") ? json_string(it, "name") : "", json_bool(it, "favorite") ? "  *" : "");
    draw_fit(line, G_TEXT, x, y, cells);
    const char *folder = vault_folder_name(&v, json_string(it, "folderId"));
    if (folder) draw_fit(folder, G_SECONDARY, x, y + lh, cells);
    y += 2 * lh + lh / 2;
    Json *login = json_get(it, "login");
    if (login) {
        detail_row("User", item_username(it), x, &y, cells, H_COPY_USER, 0, false);
        if (item_password(it)) {
            detail_row("Password", item_password(it), x, &y, cells, H_COPY_PASS, 0, true);
            button(reveal ? "Hide" : "Show", (float)(x + (cells - 13) * cw), (float)(y - lh - lh / 2 - 2), H_REVEAL, 0, reveal);
            if (!item_trashed(it)) {
                long rcnt = 0;
                unsigned hf = audit_flags_for(it, &rcnt);
                Buf hb = {0};
                if (!hf) buf_str(&hb, "● OK (unique, >=12 chars, not in top-10k)");
                else {
                    if (hf & VAULT_HEALTH_LEAKED) buf_str(&hb, "■ LEAKED (top-10k)");
                    if (hf & VAULT_HEALTH_SHORT) { if (hb.size) buf_str(&hb, ", "); buf_str(&hb, "▲ Weak (<12 chars)"); }
                    if (hf & VAULT_HEALTH_RUN) { if (hb.size) buf_str(&hb, ", "); buf_str(&hb, "▲ Weak (run/repeat)"); }
                    if (hf & VAULT_HEALTH_REUSED) {
                        char rb[64];
                        snprintf(rb, sizeof rb, "%s▲ Reused (%ld logins)", hb.size ? ", " : "", rcnt);
                        buf_str(&hb, rb);
                    }
                }
                draw_str("Health", G_SECONDARY, x, y);
                draw_fit(hb.data ? hb.data : "", (hf & VAULT_HEALTH_LEAKED) ? G_ERROR : hf ? G_WARNING : G_READING, x + 12 * cw, y, cells - 14);
                buf_free(&hb);
                y += lh + lh / 2;
            }
        }
        Json *history = json_get(it, "passwordHistory");
        size_t older = json_count(history);
        if (older) {
            Buf b = {.secret = true};
            if (reveal && !closed)
                for (Json *h = history->child; h; h = h->next) {
                    char row[600];
                    snprintf(row, sizeof row, "%.10s  %.500s\n", json_string(h, "lastUsedDate") ? json_string(h, "lastUsedDate") : "",
                             json_string(h, "password") ? json_string(h, "password") : "");
                    buf_str(&b, row);
                    wipe(row, sizeof row);
                }
            else {
                char row[80];
                snprintf(row, sizeof row, "%zu kept (Show lists them)", older);
                buf_str(&b, row);
            }
            if (b.size && b.data[b.size - 1] == '\n') b.data[--b.size] = 0;
            detail_row("Older", b.data, x, &y, cells, H_ROW, 0, false);
            buf_free(&b);
        }
        char code[16];
        int left, period;
        if (item_totp(it) && closed) detail_row("Code", "asks for the master password (Ctrl+T)", x, &y, cells, H_COPY_CODE, 0, false);
        else if (item_totp(it) && totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, &left, &period)) {
            char shown_code[48];
            snprintf(shown_code, sizeof shown_code, "%.3s %s   %2d s", code, code + 3, left);
            detail_row("Code", shown_code, x, &y, cells, H_COPY_CODE, 0, false);
            wipe(shown_code, sizeof shown_code);
            wipe(code, sizeof code);
            float track_w = (float)(cells - 20) * (float)cw;
            float bar = track_w * (float)left / (float)(period > 0 ? period : 30);
            fill(G_SEP, (float)(x + 12 * cw), (float)(y - lh / 2 - 2), track_w, 4);
            fill(left <= 5 ? G_WARNING_FILL : G_SUCCESS_FILL, (float)(x + 12 * cw), (float)(y - lh / 2 - 2), bar, 4);
            wipe(code, sizeof code);
        } else if (item_totp(it)) detail_row("Code", "the authenticator key does not read", x, &y, cells, H_ROW, 0, false);
        Json *uris = json_get(login, "uris");
        int k = 0;
        for (Json *u = uris ? uris->child : NULL; u; u = u->next, k++) detail_row("Address", json_string(u, "uri"), x, &y, cells, H_COPY_TEXT, k, false);
        if (item_address_warning(it)) detail_row("Warning", item_address_warning(it), x, &y, cells, H_ROW, 0, false);
    }
    Json *card = json_get(it, "card"), *who = json_get(it, "identity");
    Json *sub = card ? card : who;
    int k = 100;
    for (Json *f = sub ? sub->child : NULL; f; f = f->next, k++)
        if (f->type == J_STRING) detail_row(nice_label(f->key), f->text, x, &y, cells, H_COPY_TEXT, k,
                                            closed || !strcmp(f->key, "number") || !strcmp(f->key, "code") || !strcmp(f->key, "ssn"));
    Json *fields = json_get(it, "fields");
    k = 200;
    for (Json *f = fields ? fields->child : NULL; f; f = f->next, k++)
        detail_row(json_string(f, "name") ? json_string(f, "name") : "Field", json_string(f, "value"), x, &y, cells, H_COPY_TEXT, k,
                   closed || json_int(f, "type", 0) == 1);
    detail_row("Notes", json_string(it, "notes"), x, &y, cells, H_COPY_TEXT, 300, closed);
    if (closed) draw_fit("This item asks for the master password before its secrets show.", G_WARNING, x, y, cells);
    if (closed) y += lh + lh / 2;
    y += lh / 2;
    float bx = (float)x;
    if (item_trashed(it)) { button("Restore", bx, (float)y, H_RESTORE, 0, false); bx += 9 * cw; }
    else { button("Edit  F2", bx, (float)y, H_EDIT, 0, false); bx += 10 * cw; }
    button(item_trashed(it) ? (confirm_delete ? "Delete for good: again" : "Delete for good") : (confirm_delete ? "To trash: again" : "To trash"),
           bx, (float)y, H_TRASH, 0, confirm_delete);
    char stamp[80];
    snprintf(stamp, sizeof stamp, "Changed %.16s UTC", json_string(it, "revisionDate") ? json_string(it, "revisionDate") : "");
    char *t = strchr(stamp, 'T');
    if (t && t[1] >= '0' && t[1] <= '9') *t = ' ';   /* the date-time T, not UTC's */
    draw_fit(stamp, G_BOUNDARY, x, y + 2 * lh, cells);
}

static const char *copy_text(Json *it, int arg)
{
    if (arg < 100) {
        Json *uris = json_get(json_get(it, "login"), "uris");
        int k = 0;
        for (Json *u = uris ? uris->child : NULL; u; u = u->next, k++) if (k == arg) return json_string(u, "uri");
        return NULL;
    }
    if (arg < 200) {
        Json *sub = json_get(it, "card") ? json_get(it, "card") : json_get(it, "identity");
        int k = 100;
        for (Json *f = sub ? sub->child : NULL; f; f = f->next, k++) if (k == arg) return f->type == J_STRING ? f->text : NULL;
        return NULL;
    }
    if (arg < 300) {
        Json *fields = json_get(it, "fields");
        int k = 200;
        for (Json *f = fields ? fields->child : NULL; f; f = f->next, k++) if (k == arg) return json_string(f, "value");
        return NULL;
    }
    return json_string(it, "notes");
}

static int top_height(void) { return 2 * lh + lh / 2; }
static int row_height(void) { return 2 * lh + lh / 3; }
static int list_width(void) { return SDL_max(34 * cw, out_w * 2 / 5); }

static void draw_main(void)
{
    int th = top_height();
    fill(G_RECESSED, 0, 0, (float)out_w, (float)th);
    fill(G_SEP, 0, (float)(th - 1), (float)out_w, 1);
    int sx = cw, sw = SDL_max(20, list_width() / cw - 3);
    draw_field(&sec->search, sx, lh / 2, sw, false, screen == MAIN, false);
    if (!sec->search.len) draw_str("Search: type", G_BOUNDARY, sx + cw, lh / 2 + 3);
    int fx = list_width() + cw;
    for (int f = 0; f < FILTERS; f++) {
        button(filter_name[f], (float)fx, (float)(lh / 2), H_FILTER, f, (int)filter == f);
        fx += (int)(strlen(filter_name[f]) + 2) * cw;
    }
    size_t nissues = audit_doc ? json_count(json_get(audit_doc, "issues")) : 0;
    char hbtn[48];
    if (audit_sum.leaked) snprintf(hbtn, sizeof hbtn, "■ Health (%zu)", nissues);
    else if (nissues) snprintf(hbtn, sizeof hbtn, "▲ Health (%zu)", nissues);
    else snprintf(hbtn, sizeof hbtn, "● Health");
    int hbw = ((int)utf8_cells(hbtn) + 2) * cw;
    button(hbtn, (float)(out_w - 7 * cw - hbw), (float)(lh / 2), H_HEALTH, 0, audit_shown);
    button("Lock", (float)(out_w - 6 * cw), (float)(lh / 2), H_LOCK, 0, false);
    int y = th, lw = list_width(), rh = row_height(), rows = (out_h - th - 2 * lh) / rh;
    if (sel < top) top = sel;
    if (rows > 0 && sel >= top + (size_t)rows) top = sel - (size_t)rows + 1;
    fill(G_RECESSED, 0, (float)th, (float)lw, (float)(out_h - th));
    fill(G_SEP, (float)lw, (float)th, 1, (float)(out_h - th));
    for (size_t i = top; i < shown_count && (int)(i - top) < rows; i++) {
        Json *it = shown[i];
        int ry = y + (int)(i - top) * rh;
        if (i == sel) { fill(G_HOVER, 0, (float)ry, (float)lw, (float)rh); fill(G_FOCUS, 0, (float)ry, 3, (float)rh); }
        const char *name = json_string(it, "name"), *user = item_username(it);
        static const char *const kinds[] = {"", "", "note", "card", "identity"};
        int t = item_type(it);
        char second[300];
        snprintf(second, sizeof second, "%s", user && *user ? user : t >= 2 && t <= 4 ? kinds[t] : "");
        unsigned hf = (t == ITEM_LOGIN && !item_trashed(it)) ? audit_flags_for(it, NULL) : 0;
        const char *tag = (hf & VAULT_HEALTH_LEAKED) ? "■ LEAK" : (hf & VAULT_HEALTH_REUSED) ? "▲ REUSE" : hf ? "▲ WEAK" : NULL;
        int tag_cells = tag ? (int)utf8_cells(tag) + 2 : 0;
        draw_fit(name ? name : "", G_TEXT, cw, ry + lh / 6, lw / cw - 2 - tag_cells);
        if (tag) draw_str(tag, (hf & VAULT_HEALTH_LEAKED) ? G_ERROR : G_WARNING, lw - tag_cells * cw + cw, ry + lh / 6);
        draw_fit(second, G_SECONDARY, cw, ry + lh / 6 + lh, lw / cw - 2);
        hit(0, (float)ry, (float)lw, (float)rh, H_ROW, (int)i, NULL);
    }
    if (!shown_count)
        draw_fit(vault_items(&v)->child ? "Nothing matches" : "The vault is empty: Ctrl+N adds a login; vault import FILE brings in an export",
                 G_SECONDARY, cw, th + lh, lw / cw - 2);
    int dx = lw + 2 * cw, dw = out_w - lw - 3 * cw;
    if (banner[0]) {
        fill(G_SURFACE, (float)(dx - cw), (float)(th + lh / 2), (float)(dw + cw), (float)(2 * lh));
        draw_fit(banner, G_WARNING, dx, th + lh / 2 + lh / 2, dw / cw);
    }
    if (sel < shown_count) draw_detail(shown[sel], dx, th + lh + (banner[0] ? 3 * lh : 0), dw);
    char count[160];
    snprintf(count, sizeof count, "%zu of %zu  ·  Format %d · %s%s", shown_count, json_count(vault_items(&v)), v.format,
             vault_has_code(&v) ? "● PQ recovery" : "○ no recovery",
             vault_has_keyfile(&v) ? " · ● keyfile" : "");
    draw_fit(count, vault_has_code(&v) ? G_READING : G_BOUNDARY, cw, out_h - lh - lh / 3, lw / cw - 1);
}

static void draw_edit(void)
{
    int x = 2 * cw, y = lh, w = SDL_min(out_w - 4 * cw, 100 * cw), cells = w / cw - 14;
    draw_str(edit_new ? "New item" : "Edit", G_HEADING, x, y);
    draw_fit("Tab next field · Ctrl+S or Esc saves · F8 drops the changes · Ctrl+G makes a password · Ctrl+R shows secrets",
             G_SECONDARY, x + 10 * cw, y, w / cw - 10);
    y += 2 * lh;
    for (int i = 0; i < ef_count; i++) {
        draw_str(ef[i].label, i == ef_focus ? G_TEXT : G_SECONDARY, x, y + 3);
        if (ef[i].kind == K_FAVORITE || ef[i].kind == K_REPROMPT) {
            bool on = ef[i].kind == K_FAVORITE ? edit_favorite : edit_reprompt;
            button(on ? (ef[i].kind == K_REPROMPT ? "Yes: the master password before showing, copying or filling (Space)" : "Yes (Space)")
                      : "No (Space)", (float)(x + 14 * cw), (float)y, H_FIELD, i, i == ef_focus);
            y += lh + lh;
            continue;
        }
        int h = draw_field(&sec->edit[i], x + 14 * cw, y, cells, ef[i].secret && !edit_reveal, i == ef_focus, ef[i].multiline);
        hit((float)(x + 14 * cw), (float)y, (float)(cells * cw), (float)h, H_FIELD, i, NULL);
        y += h + lh / 2;
    }
    y += lh / 2;
    button("Save  Ctrl+S", (float)x, (float)y, H_SAVE, 0, false);
    button("Drop changes  F8", (float)(x + 15 * cw), (float)y, H_DISCARD, 0, false);
    button("Make a password  Ctrl+G", (float)(x + 35 * cw), (float)y, H_GEN, 1, false);
    button(vkb_on ? "System keyboard  Ctrl+B" : "Vault keyboard  Ctrl+B", (float)(x + 61 * cw), (float)y, H_VKB_TOGGLE, 0, vkb_on);
    if (vkb_on) {
        int kw = SDL_min(out_w - 4 * cw, 64 * cw);
        draw_vkb((out_w - kw) / 2, out_h - vkb_height() - 2 * lh, kw);
    }
}

static void draw_generator(void)
{
    int w = SDL_min(out_w - 4 * cw, 70 * cw), h = 16 * lh, x = (out_w - w) / 2, y = (out_h - h) / 3;
    fill(G_SEP, (float)(x - 1), (float)(y - 1), (float)(w + 2), (float)(h + 2));
    fill(G_ELEVATED, (float)x, (float)y, (float)w, (float)h);
    x += 2 * cw; y += lh;
    draw_str("New password", G_HEADING, x, y);
    y += 2 * lh;
    draw_fit(sec->gen, G_TEXT, x, y, w / cw - 4);
    y += 2 * lh;
    char line[80];
    if (gen.words) snprintf(line, sizeof line, "Words: %d   (Left / Right)", gen.words);
    else snprintf(line, sizeof line, "Length: %d   (Left / Right)", gen.length);
    draw_str(line, G_SECONDARY, x, y);
    y += lh + lh / 2;
    const struct { const char *label; bool on; } opts[] = {
        {"A-Z  u", gen.upper}, {"a-z  l", gen.lower}, {"0-9  d", gen.digits}, {"!@#$%^&*  s", gen.special},
        {"No look-alikes (I l O 0 1)  a", gen.avoid_ambiguous}, {"Words instead  w", gen.words > 0}};
    for (int i = 0; i < 6; i++) {
        snprintf(line, sizeof line, "[%c] %s", opts[i].on ? 'x' : ' ', opts[i].label);
        bool applies = !gen.words || i >= 5;   /* words use letters of their own */
        draw_str(line, opts[i].on && applies ? G_TEXT : G_BOUNDARY, x, y);
        hit((float)x, (float)y, (float)(30 * cw), (float)lh, H_GEN_TOGGLE, i, NULL);
        y += lh;
    }
    y += lh / 2;
    button(gen_into_edit ? "Use it  Enter" : "Copy  Enter", (float)x, (float)y, H_GEN_USE, 0, false);
    draw_str("Space: another   y: back to the usual   Esc: close", G_SECONDARY, x + 16 * cw, y + 2);
}

static void draw_help(void)
{
    static const char *const lines[] = {
        "vault " GUI_VERSION ": passwords in one local file", "",
        "Type         Search (name, user, address, notes, folder)",
        "Up / Down    Choose an item   PgUp / PgDn  a page",
        "Enter        Copy its password (cleared in 30 s)",
        "Ctrl+U       Copy the username  Ctrl+T  the authenticator code",
        "Ctrl+R       Show or hide the secrets",
        "Ctrl+N       New login (a note, card or identity in their lists)",
        "F2           Edit             Delete  to the trash (twice)",
        "Ctrl+G       Make a password  Ctrl+L  lock   Ctrl+H  password health audit",
        "Ctrl+1..7    All, Favorites, Logins, Notes, Cards, Identities, Trash",
        "Esc          Clear the search  Esc Esc  close (locks)",
        "F1           Show or hide this    T  run the self-test (a report to send)",
        "             H  password health audit (offline: leaked, weak, reused)",
        "             C  save a copy elsewhere    K  check a copy you kept",
        "             R  a recovery code (master password first)",
        "             I  import an export: Bitwarden .json (plain or password-protected), CSV",
        "             P  on the code shown: save a page to print", "",
        "Lock screen: Ctrl+K chooses a 256-bit keyfile, Ctrl+X clears it.",
        "Ctrl+B       Toggle Vault's on-screen keyboard on Lock, Edit and Ask prompts.",
        "The vault locks after 15 minutes without input.",
        "Every save keeps a backup; a damaged vault opens from the newest good one."};
    int rows = (int)SDL_arraysize(lines) + 1, pad = 2 * cw, w = SDL_min(out_w - 2 * cw, 66 * cw), h = rows * lh + 2 * pad;
    int x = (out_w - w) / 2, y = lh * 2;
    fill(G_SEP, (float)(x - 1), (float)(y - 1), (float)(w + 2), (float)(h + 2));
    fill(G_ELEVATED, (float)x, (float)y, (float)w, (float)h);
    for (int i = 0; i < rows - 1; i++) draw_fit(lines[i], i ? G_SECONDARY : G_HEADING, x + pad, y + pad + i * lh, (w - 2 * pad) / cw);
    draw_fit(vault_path, G_BOUNDARY, x + pad, y + pad + (rows - 1) * lh, (w - 2 * pad) / cw);
}

/* The bytes of p (n of them) that fill one row of cols cells: broken after the last space that fits, else at cols
   characters, and never nothing (a row too narrow still takes one character). */
static size_t row_bytes(const char *p, size_t n, int cols)
{
    size_t i = 0, space = 0;
    for (int cells = 0; i < n; cells++) {
        size_t step = 1;
        while (i + step < n && ((unsigned char)p[i + step] & 0xc0) == 0x80) step++;
        if (cells >= cols) return space ? space : i ? i : step;
        if (p[i] == ' ') space = i + 1;
        i += step;
    }
    return n;
}

static void draw_report(const char *title, Uint32 title_colour, const char *report, const char *keys)
{
    int pad = 2 * cw, w = SDL_min(out_w - 2 * cw, 110 * cw), h = out_h - 4 * lh, x = (out_w - w) / 2, y = 2 * lh;
    int cols = (w - 2 * pad) / cw, rows = (h - 2 * pad) / lh - 3;
    fill(G_SEP, (float)(x - 1), (float)(y - 1), (float)(w + 2), (float)(h + 2));
    fill(G_ELEVATED, (float)x, (float)y, (float)w, (float)h);
    draw_fit(title, title_colour, x + pad, y + pad, cols);
    int row = 0, shown_rows = 0;   /* a long line wraps at a space onto the rows under it; Up and Down move by rows */
    for (const char *p = report; p && *p && shown_rows < rows;) {
        const char *end = strchr(p, '\n');
        size_t n = end ? (size_t)(end - p) : strlen(p), done = 0;
        const bool fail = !strncmp(p, "FAIL", 4);
        do {
            const size_t k = row_bytes(p + done, n - done, cols);
            if (row >= st_top && shown_rows < rows) {
                char one[400];
                snprintf(one, sizeof one, "%.*s", (int)SDL_min(k, sizeof one - 1), p + done);
                draw_fit(one, fail ? G_ERROR : G_SECONDARY, x + pad, y + pad + (2 + shown_rows) * lh, cols);
                shown_rows++;
            }
            row++;
            done += k;
        } while (done < n);
        p = end ? end + 1 : p + n;
    }
    draw_fit(keys, G_BOUNDARY, x + pad, y + h - pad - lh, cols);
}

static void draw_selftest(void)
{
    const char *report = st_out && !st_thread ? json_string(st_out, "report") : NULL;
    char title[160];
    if (st_thread) snprintf(title, sizeof title, "Self-test running: a few seconds");
    else if (!report) snprintf(title, sizeof title, "The self-test found no folder to write its samples in");
    else snprintf(title, sizeof title, "Self-test: %ld passed, %ld failed", json_int(st_out, "passed", 0), json_int(st_out, "failed", 0));
    draw_report(title, !report ? G_TEXT : json_int(st_out, "failed", 1) ? G_ERROR : G_SUCCESS, report,
                "Enter  copy the report    Up / Down  scroll    Esc  close");
}

static void draw_copycheck(void)
{
    draw_report(ck_opens ? "The copy opens: what it holds, against this vault" : "The copy does not open with this vault's key",
                ck_opens ? G_SUCCESS : G_ERROR, ck_report.data,
                ck_opens ? "Enter  merge it into this vault    Up / Down  scroll    Esc  close" : "Up / Down  scroll    Esc  close");
}

static void draw_audit(void)
{
    size_t nissues = audit_doc ? json_count(json_get(audit_doc, "issues")) : 0;
    char title[160];
    if (audit_sum.leaked) snprintf(title, sizeof title, "■ Password health: %zu leaked, %zu weak, %zu reused", audit_sum.leaked, audit_sum.weak, audit_sum.reused);
    else if (nissues) snprintf(title, sizeof title, "▲ Password health: %zu weak, %zu reused", audit_sum.weak, audit_sum.reused);
    else snprintf(title, sizeof title, "● Password health: all %zu logins OK", audit_sum.logins);
    draw_report(title, audit_sum.leaked ? G_ERROR : nissues ? G_WARNING : G_SUCCESS,
                audit_report.data ? audit_report.data : "No logins checked.",
                "Up / Down  scroll    Esc  close");
}


static void make_code(void)
{
    const bool had = vault_has_code(&v);
    if (had && !code_confirm) {
        code_confirm = true;
        say(G_WARNING, "%sA recovery code is set. F1, then R again makes a new one, and the old one stops opening the vault", NULL);
        return;
    }
    code_confirm = false;
    asking = true;   /* the master password again: an unlocked window left alone makes no code */
    hit_count = 0;
    pending_action = ASK_CODE;
    field_clear(&sec->reprompt);
    SDL_StartTextInput(win);
}

static void make_code_now(void)
{
    const bool had = vault_has_code(&v);
    char made[VAULT_CODE_TEXT], error[600];
    if (!vault_code_new(&v, NULL, 0, made, error, sizeof error)) { say(G_ERROR, "%s", error); return; }
    code_had = had;
    snprintf(sec->code_text, sizeof sec->code_text, "%s\n\nWrite it on paper and keep it apart from this computer: whoever has it opens the vault.\n"
             "If the master password is forgotten: Ctrl+R on the lock screen, this code, then a new master password.%s", made,
             had ? "\nThe code made before opens only backups made before now." :
                   "\nThis 256-bit post-quantum (ML-KEM-1024) recovery code keeps working across master password changes "
                   "(format 4, vault 0.8.0 or later).");
    wipe(made, sizeof made);
    code_shown = true;
    st_top = 0;
}

/* Enter on the code: written down, so it takes effect; the overlay stays when it could not be saved (Enter again) */
static void keep_code(void)
{
    char error[600];
    if (!vault_code_keep(&v, error, sizeof error)) { say(G_ERROR, "%.900s", error); return; }
    code_shown = false;
    wipe(sec->code_text, sizeof sec->code_text);
    if (error[0]) say(G_WARNING, "%.900s", error);   /* in force, but something after it went wrong */
    else say(G_SUCCESS, "%sThe new recovery code is in force", NULL);
}

static void draw_code(void)
{
    draw_report("Recovery code: shown this once", G_WARNING, sec->code_text,
                "Enter  written down or printed: it takes effect    P  save a page to print    Esc  no new code");
}

/* The page to print, to the file the save dialog gave: owner-only, said to be deleted once printed; the code stays shown */
static void write_sheet(void)
{
    char code[VAULT_CODE_TEXT], sheet[VAULT_SHEET_TEXT];
    if (!code_shown) { say(G_WARNING, "%sNo code is shown: the page was not written", NULL); return; }
    snprintf(code, sizeof code, "%.*s", VAULT_CODE_TEXT - 1, sec->code_text);
    int fd = vault_code_sheet(code, vault_path, (int64_t)time(NULL), sheet, sizeof sheet) ?
             open(picked_ready, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
    size_t n = strlen(sheet);
    bool written = fd >= 0 && !fchmod(fd, 0600) && write(fd, sheet, n) == (ssize_t)n && !fsync(fd);
    if (fd >= 0) close(fd);
    wipe(code, sizeof code); wipe(sheet, sizeof sheet);
    if (written) say(G_SUCCESS, "Page written to %.900s: print it, keep the paper apart from this computer, then delete the file", picked_ready);
    else say(G_ERROR, "The page was not written to %.900s", picked_ready);
}

static void draw_setup_copy(void)
{
    draw_report("One more step: a copy elsewhere", G_WARNING,
                "A copy away from this computer keeps the vault when the computer or its disk is lost or broken: a USB stick, "
                "another disk, a synced folder. It opens with the same master password.\n\n"
                "Later: F1, then C saves one, and a banner after unlock says when one is due.",
                "C  save a copy now (a file dialog)    Esc  not now");
}

static void merge_checked(void)   /* restore: the checked copy's items brought in, nothing here lost */
{
    size_t added = 0, updated = 0, conflicts = 0;
    char error[1000], done[200];
    if (!vault_merge_copy(&v, picked_ready, &added, &updated, &conflicts, error, sizeof error)) { say(G_ERROR, "%.1000s", error); return; }
    if (!save()) return;
    ck_shown = false;
    snprintf(done, sizeof done, "Merged: %zu new, %zu newer, %zu kept both ways (the older named \"(conflict copy)\")", added, updated, conflicts);
    say(G_SUCCESS, "%s", done);
    refresh();
}

static bool modal_open(void)
{
    return asking || st_shown || audit_shown || ck_shown || im_shown || code_shown || setup_copy || help;
}

static void render(void)
{
    hit_count = 0;
    fill(G_BG, 0, 0, (float)out_w, (float)out_h);
    if (screen == LOCKED) draw_locked();
    else if (screen == EDIT) draw_edit();
    else draw_main();
    if (screen == GENERATOR) { hit_count = 0; draw_generator(); }
    if (notice[0]) {
        fill(G_RECESSED, 0, (float)(out_h - lh - lh / 2), (float)out_w, (float)(lh + lh / 2));
        draw_fit(notice, notice_colour, screen == MAIN ? list_width() + 2 * cw : 2 * cw, out_h - lh - lh / 4, out_w / cw - 4);
    }
    if (modal_open()) hit_count = 0;   /* modal overlays block all background hits */
    if (asking) {
        int w = SDL_min(out_w - 4 * cw, 64 * cw), x = (out_w - w) / 2, y = vkb_on ? SDL_max(lh, out_h / 6) : out_h / 3;
        fill(G_SEP, (float)(x - 1), (float)(y - 1), (float)(w + 2), (float)(6 * lh + 2));
        fill(G_ELEVATED, (float)x, (float)y, (float)w, (float)(6 * lh));
        draw_fit(pending_action == ASK_FILE ? ask_why : pending_action == ASK_CODE ? "A recovery code: the master password first" :
                 "This item asks for the master password",
                 G_TEXT, x + 2 * cw, y + lh, w / cw - 4);
        draw_field(&sec->reprompt, x + 2 * cw, y + 2 * lh + lh / 2, w / cw - 5, true, true, false);
        draw_fit("Enter goes on · Esc gives up", G_SECONDARY, x + 2 * cw, y + 4 * lh + lh / 2, w / cw - 28);
        button(vkb_on ? "System  Ctrl+B" : "Vault keyboard  Ctrl+B", (float)(x + w - 26 * cw), (float)(y + 4 * lh + lh / 2 - 2), H_VKB_TOGGLE, 0, vkb_on);
        if (vkb_on) draw_vkb(x, y + 6 * lh + lh / 2, w);
    }
    if (st_shown) draw_selftest();
    if (audit_shown) draw_audit();
    if (ck_shown) draw_copycheck();
    if (im_shown) draw_report(im_ok ? "Imported" : "Not imported", im_ok ? G_SUCCESS : G_ERROR, im_text, "Up / Down  scroll    Esc  close");
    if (code_shown) draw_code();
    if (setup_copy) draw_setup_copy();
    if (help) draw_help();
    SDL_RenderPresent(ren);
}

/* ---- input ---- */

static Json *current(void) { return screen == MAIN && sel < shown_count ? shown[sel] : NULL; }

static void copy_code(Json *it)
{
    char code[16];
    if (it && totp_code(item_totp(it), (int64_t)time(NULL), code, sizeof code, NULL, NULL)) { copy("The code", code); wipe(code, sizeof code); }
    else say(G_WARNING, "%sNo authenticator code here", NULL);
}

static void trash_current(void)
{
    Json *it = current();
    if (!it) return;
    if (!confirm_delete) { confirm_delete = true; say(G_WARNING, "%s", item_trashed(it) ? "Once more deletes it for good" : "Once more moves it to the trash"); return; }
    confirm_delete = false;
    char name[300];
    snprintf(name, sizeof name, "%s", json_string(it, "name") ? json_string(it, "name") : "");
    if (item_trashed(it)) vault_purge(&v, it); else vault_trash(&v, it, true);
    if (save()) say(G_SUCCESS, filter == F_TRASH ? "Deleted %s" : "%s is in the trash (Ctrl+7 shows it)", name);
    refresh();
}

static void perform(int action, int arg)
{
    Json *it = current();
    if (!it) return;
    if (action == H_COPY_PASS) copy("The password", item_password(it));
    else if (action == H_COPY_CODE) copy_code(it);
    else if (action == H_COPY_TEXT) copy("It", copy_text(it, arg));
    else if (action == H_REVEAL) reveal = !reveal;
    else if (action == H_EDIT) start_edit(it, false);
}

static void guarded(int action, int arg)
{
    Json *it = current();
    if (!it) return;
    if (action == H_REVEAL && reveal) { reveal = false; dirty = 1; return; }   /* hiding asks nothing */
    if (!item_reprompt(it) || it == verified) { perform(action, arg); return; }
    asking = true;
    hit_count = 0;
    pending_action = action;
    pending_arg = arg;
    field_clear(&sec->reprompt);
    SDL_StartTextInput(win);
    dirty = 1;
}

/* F1, then I: an export from the open dialog brought in. A Bitwarden export protected by a file password asks for it in
   the asking box, again after a wrong one. */
static void import_picked(const char *password)
{
    if (!unlocked) { say(G_WARNING, "%sUnlock first: an import goes into the open vault", NULL); return; }
    char report[1200];
    bool ask = false, ok = import_file_password(&v, picked_ready, password, &ask, report, sizeof report);
    if (ask) {
        ask_why = password ? "Wrong file password: type it again" : "File password of this Bitwarden export (set when exported)";
        asking = true;
        hit_count = 0;
        pending_action = ASK_FILE;
        field_clear(&sec->reprompt);
        SDL_StartTextInput(win);
        if (password) say(G_ERROR, "%.900s", report);
    } else if (!ok || save()) {
        im_ok = ok;
        snprintf(im_text, sizeof im_text, "%.1200s%s%.400s%s", report, ok ? ".\n\nDelete " : "", ok ? picked_ready : "",
                 !ok ? "" : password ? " now: it holds every password behind its file password alone." : " now: it is not encrypted.");
        im_shown = true;
        st_top = 0;
        notice[0] = 0;
    }
    refresh();
    dirty = 1;
}

static void answer_reprompt(void)
{
    if (pending_action == ASK_FILE) {
        char typed[FIELD_MAX];
        snprintf(typed, sizeof typed, "%.*s", (int)sec->reprompt.len, sec->reprompt.text);
        field_clear(&sec->reprompt);
        asking = false;
        import_picked(typed);
        wipe(typed, sizeof typed);
        return;
    }
    if (pending_action == ASK_CODE) {
        bool right = vault_verify(&v, sec->reprompt.text, sec->reprompt.len);
        field_clear(&sec->reprompt);
        if (!right) { say(G_ERROR, "%sWrong master password: no code made", NULL); dirty = 1; return; }
        asking = false;
        make_code_now();
        return;
    }
    Json *it = current();
    bool ok = it && vault_verify(&v, sec->reprompt.text, sec->reprompt.len);
    field_clear(&sec->reprompt);
    if (!ok) { say(G_ERROR, "%sWrong master password", NULL); dirty = 1; return; }
    asking = false;
    verified = it;
    perform(pending_action, pending_arg);
}

static void act(const Hit *h)
{
    Json *it = current();
    switch (h->action) {
    case H_ROW: sel = (size_t)h->arg; confirm_delete = false; reveal = false; break;
    case H_FILTER: filter = h->arg; sel = 0; refresh(); break;
    case H_COPY_USER: if (it) copy("The username", item_username(it)); break;
    case H_COPY_PASS: case H_COPY_CODE: case H_COPY_TEXT: case H_REVEAL: case H_EDIT: guarded(h->action, h->arg); break;
    case H_TRASH: trash_current(); break;
    case H_RESTORE: if (it) { vault_trash(&v, it, false); if (save()) say(G_SUCCESS, "Restored %s", json_string(it, "name")); refresh(); } break;
    case H_LOCK: lock(); break;
    case H_HEALTH: if (unlocked) { refresh_audit(); audit_shown = !audit_shown; st_top = 0; } break;
    case H_KF_PICK: SDL_ShowOpenFileDialog(picked_file, (void *)(intptr_t)PICK_KEYFILE, win, KEY_FILES, 1, NULL, false); break;
    case H_KF_NEW: SDL_ShowSaveFileDialog(picked_file, (void *)(intptr_t)PICK_NEW_KEYFILE, win, KEY_FILES, 1, NULL); break;
    case H_KF_CLEAR: keyfile_path[0] = 0; say(G_SECONDARY, "%sKeyfile cleared", NULL); break;
    case H_MADE_MAKE: if (creating) make_one(); break;
    case H_MADE_KIND: if (creating) { made_chars = !made_chars; make_one(); } break;
    case H_MADE_USE: if (creating && !made_gone) use_made(); break;
    case H_NEW: new_item(); break;
    case H_GEN: open_generator(h->arg == 1); break;
    case H_FIELD:
        if (ef_focus == h->arg && ef[h->arg].kind == K_FAVORITE) edit_favorite = !edit_favorite;
        if (ef_focus == h->arg && ef[h->arg].kind == K_REPROMPT) edit_reprompt = !edit_reprompt;
        ef_focus = h->arg;
        break;
    case H_GEN_TOGGLE: {
        bool *flags[] = {&gen.upper, &gen.lower, &gen.digits, &gen.special, &gen.avoid_ambiguous};
        if (h->arg < 5) *flags[h->arg] = !*flags[h->arg]; else gen.words = gen.words ? 0 : 5;
        regenerate();
        break;
    }
    case H_GEN_USE: use_generated(); break;
    case H_SAVE: finish_edit(true); break;
    case H_DISCARD: finish_edit(false); break;
    case H_VKB_TOGGLE: vkb_toggle(); break;
    case H_VKB_SHUFFLE: vkb_shuffled = !vkb_shuffled; vkb_reset_order(vkb_shuffled); break;
    case H_VKB_MODE: vkb_mode = h->arg; vkb_shift = VKB_SHIFT_OFF; break;
    case H_VKB_SHIFT: if (vkb_mode == VKB_QWERTY) vkb_shift = (vkb_shift + 1) % 3; break;
    case H_VKB_CHAR: {
        bool ml = false;
        Field *f = vkb_target(&ml);
        if (f) {
            char ch[2] = {(char)h->arg, 0};
            field_insert(f, ch, ml);
            if (vkb_mode == VKB_QWERTY && vkb_shift == VKB_SHIFT_ONCE) vkb_shift = VKB_SHIFT_OFF;
        }
        break;
    }
    case H_VKB_DEL: {
        bool ml = false;
        Field *f = vkb_target(&ml);
        if (f) field_key(f, SDLK_BACKSPACE, 0, ml);
        break;
    }
    case H_VKB_CLEAR: {
        Field *f = vkb_target(NULL);
        if (f) field_clear(f);
        break;
    }
    case H_VKB_DONE:
        if (asking) answer_reprompt();
        else if (screen == LOCKED) {
            if ((creating || renewing) && !on_again) on_again = true;
            else { try_unlock(); on_again = false; }
        } else if (screen == EDIT) vkb_on = false;
        break;
    }
    dirty = 1;
}

static void key(const SDL_KeyboardEvent *e)
{
    SDL_Keycode k = e->key;
    bool ctrl = e->mod & SDL_KMOD_CTRL;
    if (k == SDLK_ESCAPE) {
        if (esc2_press(&escape_key, SDL_GetTicks(), e->repeat)) { running = false; return; }
        if (asking) {
            asking = false;
            field_clear(&sec->reprompt);
            if (pending_action == ASK_FILE) say(G_SECONDARY, "%sNothing was imported", NULL);
        }
        else if (help) help = false;
        else if (st_shown) st_shown = false;
        else if (audit_shown) audit_shown = false;
        else if (ck_shown) ck_shown = false;
        else if (im_shown) im_shown = false;
        else if (setup_copy) { setup_copy = false; say(G_SECONDARY, "%sNot now: F1, then C saves a copy elsewhere", NULL); }
        else if (code_shown) {
            code_shown = false;
            wipe(sec->code_text, sizeof sec->code_text);
            say(G_SECONDARY, "%s", code_had ? "No new code: the one made before still opens the vault" : "No code was made");
        }
        else if (screen == GENERATOR) screen = gen_into_edit ? EDIT : unlocked ? MAIN : LOCKED;
        else if (screen == EDIT) finish_edit(true);
        else if (screen == MAIN && sec->search.len) { field_set(&sec->search, ""); refresh(); }
        dirty = 1;
        return;
    }
    esc2_other(&escape_key);
    if (k == SDLK_F1) { if (!e->repeat) help = !help; dirty = 1; return; }
    if (help && k == SDLK_T) { help = false; selftest_start(); dirty = 1; return; }
    if (help && k == SDLK_H && unlocked && screen != LOCKED) { help = false; refresh_audit(); audit_shown = true; st_top = 0; dirty = 1; return; }
    if (help && k == SDLK_R && unlocked && screen != LOCKED) { help = false; make_code(); dirty = 1; return; }
    if (help && k == SDLK_C) { help = false; SDL_ShowSaveFileDialog(picked_file, (void *)(intptr_t)PICK_SAVE, win, VAULT_FILES, 1, NULL); return; }
    if (help && k == SDLK_K) { help = false; SDL_ShowOpenFileDialog(picked_file, (void *)(intptr_t)PICK_CHECK, win, VAULT_FILES, 1, NULL, false); return; }
    if (help && k == SDLK_I) { help = false; SDL_ShowOpenFileDialog(picked_file, (void *)(intptr_t)PICK_IMPORT, win, EXPORT_FILES, 1, NULL, false); return; }
    if (help) return;
    if (setup_copy) {
        if (k == SDLK_C) { setup_copy = false; SDL_ShowSaveFileDialog(picked_file, (void *)(intptr_t)PICK_SAVE, win, VAULT_FILES, 1, NULL); }
        dirty = 1;
        return;
    }
    if (code_shown && k == SDLK_P) { SDL_ShowSaveFileDialog(picked_file, (void *)(intptr_t)PICK_SHEET, win, PAGE_FILES, 1, NULL); return; }
    if (st_shown || audit_shown || ck_shown || code_shown || im_shown) {
        if ((k == SDLK_RETURN || k == SDLK_KP_ENTER) && code_shown) keep_code();
        else if ((k == SDLK_RETURN || k == SDLK_KP_ENTER) && st_shown) copy_report();
        else if ((k == SDLK_RETURN || k == SDLK_KP_ENTER) && ck_opens) merge_checked();
        else if (k == SDLK_DOWN) st_top++;
        else if (k == SDLK_UP && st_top > 0) st_top--;
        else if (k == SDLK_PAGEDOWN) st_top += 10;
        else if (k == SDLK_PAGEUP) st_top = SDL_max(0, st_top - 10);
        dirty = 1;
        return;
    }
    if (asking) {
        if (ctrl && k == SDLK_B) vkb_toggle();
        else if (k == SDLK_RETURN || k == SDLK_KP_ENTER) answer_reprompt();
        else field_key(&sec->reprompt, k, e->mod, false);
        dirty = 1;
        return;
    }
    if (screen == LOCKED) {
        if (creating && made_gone) { if (k == SDLK_RETURN || k == SDLK_KP_ENTER || (k == SDLK_G && ctrl)) make_one(); return; }
        if (ctrl && k == SDLK_B) { vkb_toggle(); return; }
        if (creating && ctrl && k == SDLK_G) { make_one(); return; }
        if (creating && ctrl && k == SDLK_T) { made_chars = !made_chars; make_one(); return; }
        if (creating && ctrl && k == SDLK_U) { use_made(); return; }
        if (k == SDLK_TAB && (creating || renewing)) { on_again = !on_again; dirty = 1; return; }
        if (k == SDLK_K && ctrl && !recovering) { SDL_ShowOpenFileDialog(picked_file, (void *)(intptr_t)PICK_KEYFILE, win, KEY_FILES, 1, NULL, false); return; }
        if (k == SDLK_X && ctrl && !recovering && keyfile_path[0]) { keyfile_path[0] = 0; say(G_SECONDARY, "%sKeyfile cleared", NULL); return; }
        if (k == SDLK_R && ctrl && !creating && !renewing) { recovering = !recovering; vkb_mode = recovering ? VKB_CROCKFORD : VKB_QWERTY; field_clear(&sec->password); dirty = 1; return; }
        if (k == SDLK_RETURN || k == SDLK_KP_ENTER) { try_unlock(); on_again = false; }
        else field_key((creating || renewing) && on_again ? &sec->again : &sec->password, k, e->mod, false);
        return;
    }
    if (screen == GENERATOR) {
        if (k == SDLK_RETURN || k == SDLK_KP_ENTER) use_generated();
        else if (k == SDLK_SPACE) regenerate();
        else if (k == SDLK_LEFT || k == SDLK_RIGHT) {
            int d = k == SDLK_LEFT ? -1 : 1;
            if (gen.words) gen.words = SDL_clamp(gen.words + d, 3, 12); else gen.length = SDL_clamp(gen.length + d, 5, 128);
            regenerate();
        } else if (k == SDLK_U) { gen.upper = !gen.upper; regenerate(); }
        else if (k == SDLK_L) { gen.lower = !gen.lower; regenerate(); }
        else if (k == SDLK_D) { gen.digits = !gen.digits; regenerate(); }
        else if (k == SDLK_S) { gen.special = !gen.special; regenerate(); }
        else if (k == SDLK_A) { gen.avoid_ambiguous = !gen.avoid_ambiguous; regenerate(); }
        else if (k == SDLK_W) { gen.words = gen.words ? 0 : 5; regenerate(); }
        else if (k == SDLK_Y) { gen = GEN_DEFAULT; regenerate(); }
        dirty = 1;
        return;
    }
    if (screen == EDIT) {
        if (ctrl && k == SDLK_B) { vkb_toggle(); return; }
        if (ctrl && k == SDLK_S) finish_edit(true);
        else if (k == SDLK_F8) finish_edit(false);
        else if (ctrl && k == SDLK_G) open_generator(true);
        else if (ctrl && k == SDLK_R) edit_reveal = !edit_reveal;
        else if (k == SDLK_TAB) ef_focus = (ef_focus + ((e->mod & SDL_KMOD_SHIFT) ? ef_count - 1 : 1)) % ef_count;
        else if (ef[ef_focus].kind == K_FAVORITE) { if (k == SDLK_SPACE) edit_favorite = !edit_favorite; }
        else if (ef[ef_focus].kind == K_REPROMPT) { if (k == SDLK_SPACE) edit_reprompt = !edit_reprompt; }
        else if ((k == SDLK_RETURN || k == SDLK_KP_ENTER) && !ef[ef_focus].multiline) ef_focus = (ef_focus + 1) % ef_count;
        else field_key(&sec->edit[ef_focus], k, e->mod, ef[ef_focus].multiline);
        dirty = 1;
        return;
    }
    /* the list */
    Json *it = current();
    size_t page = (size_t)SDL_max(1, (out_h - top_height() - 2 * lh) / row_height());
    if (k == SDLK_DOWN && sel + 1 < shown_count) { sel++; reveal = confirm_delete = false; }
    else if (k == SDLK_UP && sel > 0) { sel--; reveal = confirm_delete = false; }
    else if (k == SDLK_PAGEDOWN) sel = shown_count ? SDL_min(sel + page, shown_count - 1) : 0;
    else if (k == SDLK_PAGEUP) sel = sel > page ? sel - page : 0;
    else if (k == SDLK_RETURN || k == SDLK_KP_ENTER) guarded(H_COPY_PASS, 0);
    else if (ctrl && k == SDLK_U) { if (it) copy("The username", item_username(it)); }
    else if (ctrl && k == SDLK_T) guarded(H_COPY_CODE, 0);
    else if (ctrl && k == SDLK_R) guarded(H_REVEAL, 0);
    else if (ctrl && k == SDLK_N) new_item();
    else if (ctrl && k == SDLK_G) open_generator(false);
    else if (ctrl && k == SDLK_H) { refresh_audit(); audit_shown = true; st_top = 0; }
    else if (ctrl && k == SDLK_L) lock();
    else if (ctrl && k >= SDLK_1 && k <= SDLK_7) { filter = (int)(k - SDLK_1); sel = 0; refresh(); }
    else if (k == SDLK_F2 && it) guarded(H_EDIT, 0);
    else if (k == SDLK_DELETE && it) trash_current();
    else if (!ctrl && (k == SDLK_BACKSPACE || k == SDLK_LEFT || k == SDLK_RIGHT || k == SDLK_HOME || k == SDLK_END)) {
        field_key(&sec->search, k, e->mod, false);
        refresh();
    } else if (ctrl && k == SDLK_V) { field_key(&sec->search, k, e->mod, false); refresh(); }
    dirty = 1;
}

static void text(const char *t)
{
    if (help || st_shown || audit_shown || ck_shown || code_shown || im_shown || setup_copy) return;
    if (asking) { field_insert(&sec->reprompt, t, false); dirty = 1; return; }
    if (screen == EDIT && ef[ef_focus].kind != K_FAVORITE && ef[ef_focus].kind != K_REPROMPT) field_insert(&sec->edit[ef_focus], t, ef[ef_focus].multiline);
    else if (screen == MAIN) { field_insert(&sec->search, t, false); refresh(); }
    dirty = 1;
}

static void event(SDL_Event *e)
{
    SDL_ConvertEventToRenderCoordinates(ren, e);
    switch (e->type) {
    case SDL_EVENT_QUIT: case SDL_EVENT_WINDOW_CLOSE_REQUESTED: running = false; break;
    case SDL_EVENT_KEY_DOWN: last_input = SDL_GetTicks(); key(&e->key); break;
    case SDL_EVENT_TEXT_INPUT:
        last_input = SDL_GetTicks();
        if (screen == LOCKED && !help && !(creating && made_gone)) { field_insert((creating || renewing) && on_again ? &sec->again : &sec->password, e->text.text, false); dirty = 1; }
        else text(e->text.text);
        break;
    case SDL_EVENT_MOUSE_BUTTON_DOWN:
        last_input = SDL_GetTicks();
        if (asking) {
            for (int i = hit_count - 1; i >= 0; i--)
                if (e->button.x >= hits[i].x && e->button.x < hits[i].x + hits[i].w && e->button.y >= hits[i].y && e->button.y < hits[i].y + hits[i].h) {
                    act(&hits[i]);
                    break;
                }
            break;
        }
        if (modal_open()) break;   /* no click-through to background controls while a modal is open */
        for (int i = hit_count - 1; i >= 0; i--)
            if (e->button.x >= hits[i].x && e->button.x < hits[i].x + hits[i].w && e->button.y >= hits[i].y && e->button.y < hits[i].y + hits[i].h) {
                act(&hits[i]);
                break;
            }
        break;
    case SDL_EVENT_MOUSE_WHEEL:
        if (st_shown || audit_shown || ck_shown || im_shown) {
            int d = e->wheel.y > 0 ? -3 : 3;
            st_top = st_top + d > 0 ? st_top + d : 0;
            dirty = 1;
        } else if (modal_open()) {
            /* modal blocks background list scrolling */
        } else if (screen == MAIN && shown_count) {
            int d = e->wheel.y > 0 ? -3 : 3;
            sel = (size_t)SDL_clamp((long)sel + d, 0, (long)shown_count - 1);
            dirty = 1;
        }
        break;
    case SDL_EVENT_WINDOW_FOCUS_LOST: esc2_other(&escape_key); break;
    case SDL_EVENT_WINDOW_DISPLAY_SCALE_CHANGED: view_set_font(); dirty = 1; break;
    case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED: case SDL_EVENT_WINDOW_EXPOSED: dirty = 1; break;
    }
}

/* Once a second and after input: the clipboard's 30 s, the 15-minute lock, notices fading, codes moving. */
static void tick(void)
{
    clip_tick();
    selftest_tick();
    copies_tick();
    static Json *last_current;
    Json *now = current();
    if (screen == MAIN && now != last_current) {   /* another item shown: secrets hidden, asked again, no half-done delete */
        reveal = confirm_delete = false;
        if (verified != now) verified = NULL;
        last_current = now;
    }
    if (unlocked && SDL_GetTicks() - last_input > (Uint64)LOCK_MINUTES * 60000) { lock(); say(G_SECONDARY, "%sLocked after 15 minutes without input", NULL); }
    if (notice[0] && SDL_GetTicks() - notice_at > 8000) { notice[0] = 0; dirty = 1; }
    if (sec->made[0] && SDL_GetTicks() - made_at >= (Uint64)made_seconds * 1000) made_forget(true);   /* row 17: wiped after 5 min */
    Json *it = current();
    if (it && item_totp(it)) dirty = 1;
}

int main(int argc, char **argv)
{
    prctl(PR_SET_DUMPABLE, 0);
    setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
    bool vault_given = false, kf_given = false;
    for (int i = 1; i < argc; ) {
        if (i + 1 < argc && !strcmp(argv[i], "--vault")) { snprintf(vault_path, sizeof vault_path, "%s", argv[i + 1]); vault_given = true; i += 2; }
        else if (i + 1 < argc && !strcmp(argv[i], "--keyfile")) { snprintf(keyfile_path, sizeof keyfile_path, "%s", argv[i + 1]); kf_given = true; i += 2; }
        else { fprintf(stderr, "usage: vault-gui [--vault PATH] [--keyfile PATH]\n"); return 2; }
    }
    if (!vault_given) vault_default_path(vault_path, sizeof vault_path);
    if (!kf_given) {
        const char *env_kf = getenv("VAULT_KEYFILE");
        if (env_kf && *env_kf) snprintf(keyfile_path, sizeof keyfile_path, "%s", env_kf);
    }
    vault_real_path(vault_path, vault_path, sizeof vault_path);
    sec = mmap(NULL, sizeof *sec, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (sec == MAP_FAILED) return 1;
    mlock(sec, sizeof *sec);
#ifdef MADV_DONTDUMP
    madvise(sec, sizeof *sec, MADV_DONTDUMP);
#endif
#ifdef MADV_WIPEONFORK
    madvise(sec, sizeof *sec, MADV_WIPEONFORK);
#endif
    gen = GEN_DEFAULT;
    SDL_SetHint(SDL_HINT_APP_ID, "vault");
    if (view_init("Vault", "vault", GUI_VERSION) < 0) return 1;
    SDL_SetWindowMinimumSize(win, 720, 480);
    lock();
    last_input = SDL_GetTicks();
    while (running) {
        tick();
        if (dirty) { dirty = 0; render(); }
        SDL_Event e;
        if (!SDL_WaitEventTimeout(&e, 1000)) continue;
        do { event(&e); } while (running && SDL_PollEvent(&e));
    }
    if (screen == EDIT) finish_edit(true);   /* closing keeps unsaved work */
    if (clip_owned) SDL_ClearClipboardData();
    if (st_thread) SDL_WaitThread(st_thread, NULL);   /* its samples removed before the window goes */
    arena_wipe(&st_arena);
    lock();
    wipe(sec, sizeof *sec);
    SDL_Quit();
    return 0;
}
