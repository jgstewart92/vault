/* vault-gui driven headless (SDL's dummy video, software renderer): make a vault, add a login through the editor,
   search, copy (marked secret for KDE, cleared after 30 s), reveal, trash and restore, the generator, lock and unlock,
   the 15-minute lock and Esc Esc. Screenshots of each screen go to build/gui-shots/ as PNG. */
#define main gui_main
#include "../gui.c"
#undef main
#include <sys/stat.h>

static int failures, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)   /* said at once: a later crash keeps it */

static int64_t moved, started;   /* seconds the test moved the clocks on, from the date it began them at */
static int64_t moved_wall(void) { if (!started) started = (int64_t)time(NULL); return started + moved; }
static int64_t moved_boot(void) { return 1000 + moved; }

/* each event as the main loop handles it: the event, then the loop's tick */
static void press(SDL_Keycode k, SDL_Keymod mod)
{
    SDL_Event e = {.key = {.type = SDL_EVENT_KEY_DOWN, .key = k, .mod = mod, .down = true}};
    event(&e);
    tick();
}

static void type(const char *t)
{
    SDL_Event e = {.text = {.type = SDL_EVENT_TEXT_INPUT, .text = t}};
    event(&e);
    tick();
}

static void click_on(Action a, int arg)
{
    render();
    for (int i = 0; i < hit_count; i++)
        if (hits[i].action == a && hits[i].arg == arg) {
            SDL_Event e = {.button = {.type = SDL_EVENT_MOUSE_BUTTON_DOWN, .button = 1, .x = hits[i].x + 2, .y = hits[i].y + 2}};
            event(&e);
            return;
        }
    printf("(no place to click for action %d/%d)\n", a, arg);
}

/* ---- PNG, stored (no compression): enough for a screenshot to look at ---- */
static uint32_t crc_table[256];
static uint32_t crc(uint32_t c, const uint8_t *p, size_t n)
{
    if (!crc_table[1]) for (uint32_t i = 0; i < 256; i++) { uint32_t x = i; for (int k = 0; k < 8; k++) x = x & 1 ? 0xedb88320u ^ (x >> 1) : x >> 1; crc_table[i] = x; }
    c = ~c;
    while (n--) c = crc_table[(c ^ *p++) & 255] ^ (c >> 8);
    return ~c;
}
static void be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void chunk(FILE *f, const char *type4, const uint8_t *data, size_t n)
{
    uint8_t len[4], c[4];
    be32(len, (uint32_t)n);
    fwrite(len, 1, 4, f);
    uint32_t sum = crc(0, (const uint8_t *)type4, 4);
    sum = crc(sum, data, n);
    fwrite(type4, 1, 4, f); fwrite(data, 1, n, f);
    be32(c, sum); fwrite(c, 1, 4, f);
}

static void shot(const char *name)
{
    render();
    SDL_Surface *s = SDL_RenderReadPixels(ren, NULL);
    if (!s) return;
    SDL_Surface *rgb = SDL_ConvertSurface(s, SDL_PIXELFORMAT_RGB24);
    SDL_DestroySurface(s);
    if (!rgb) return;
    mkdir("build/gui-shots", 0700);
    char path[256];
    snprintf(path, sizeof path, "build/gui-shots/%s.png", name);
    FILE *f = fopen(path, "wb");
    size_t row = (size_t)rgb->w * 3 + 1, raw_size = row * (size_t)rgb->h;
    uint8_t *raw = malloc(raw_size);
    for (int y = 0; y < rgb->h; y++) { raw[y * row] = 0; memcpy(raw + y * row + 1, (uint8_t *)rgb->pixels + y * rgb->pitch, row - 1); }
    size_t blocks = (raw_size + 65534) / 65535, z_size = 2 + raw_size + blocks * 5 + 4;
    uint8_t *z = malloc(z_size), *w = z;
    *w++ = 0x78; *w++ = 0x01;
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < raw_size; i++) { a = (a + raw[i]) % 65521; b = (b + a) % 65521; }
    for (size_t off = 0; off < raw_size; off += 65535) {
        size_t n = raw_size - off < 65535 ? raw_size - off : 65535;
        *w++ = off + n >= raw_size;
        *w++ = (uint8_t)n; *w++ = (uint8_t)(n >> 8); *w++ = (uint8_t)~n; *w++ = (uint8_t)(~n >> 8);
        memcpy(w, raw + off, n); w += n;
    }
    be32(w, b << 16 | a); w += 4;
    uint8_t ihdr[13];
    be32(ihdr, (uint32_t)rgb->w); be32(ihdr + 4, (uint32_t)rgb->h);
    ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    fwrite("\x89PNG\r\n\x1a\n", 1, 8, f);
    chunk(f, "IHDR", ihdr, 13);
    chunk(f, "IDAT", z, (size_t)(w - z));
    chunk(f, "IEND", NULL, 0);
    fclose(f);
    free(raw); free(z);
    SDL_DestroySurface(rgb);
}

static char *clipboard_mime(const char *mime)
{
    size_t n = 0;
    void *d = SDL_GetClipboardData(mime, &n);
    if (!d) return NULL;
    char *s = malloc(n + 1);
    memcpy(s, d, n); s[n] = 0;
    SDL_free(d);
    return s;
}

int main(void)
{
    setenv("SDL_VIDEODRIVER", "dummy", 1);
    setenv("SDL_RENDER_DRIVER", "software", 1);
    if (system("rm -rf build/gui-test && mkdir -p build/gui-test")) return 2;
    snprintf(vault_path, sizeof vault_path, "build/gui-test/passwords.vault");
    sec = mmap(NULL, sizeof *sec, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    gen = GEN_DEFAULT;
    if (view_init("Vault", "vault", GUI_VERSION) < 0) { printf("gui FAIL no window: %s\n", SDL_GetError()); return 1; }
    /* a report's long line wraps: after the last space that fits, else at the width, by characters, never nothing */
    CHECK(row_bytes("abc def ghi", 11, 5) == 4 && row_bytes("ghi", 3, 5) == 3, "wrap: after the space that fits");
    CHECK(row_bytes("abcdefgh", 8, 3) == 3, "wrap: a word wider than the row breaks at the width");
    CHECK(row_bytes("\xc3\xa9\xc3\xa9\xc3\xa9 \xc3\xa9\xc3\xa9", 12, 4) == 7, "wrap: counted in characters, not bytes");
    CHECK(row_bytes("abc", 3, 0) == 1, "wrap: a row too narrow still takes one character");
    SDL_SetWindowSize(win, 1400, 900);
    lock();
    CHECK(screen == LOCKED && creating, "no vault yet: the window offers to make one");
    shot("1-make");
    /* row 17: "Make one for me" fills the fields only on Use, never the clipboard, and makes nothing until Enter; after
       its time it is wiped, fields too, and only Resume shows, which makes a new one */
    char error[300] = "";
    SDL_SetClipboardText("clipboard before setup");
    press(SDLK_G, SDL_KMOD_CTRL);
    char first[200];
    snprintf(first, sizeof first, "%s", sec->made);
    size_t dashes = 0;
    for (const char *p = first; *p; p++) dashes += *p == '-';
    CHECK(strlen(first) >= 24 && dashes >= 7 && strstr(made_said, "about 109 bits") && !sec->password.len,
          "make one: 8 EFF words shown, the fields untouched: %s", first);
    render();
    shot("1-make-one");
    press(SDLK_T, SDL_KMOD_CTRL);
    CHECK(strlen(sec->made) == 20 && strcmp(sec->made, first), "make one: 20 characters instead");
    press(SDLK_T, SDL_KMOD_CTRL);
    CHECK(strlen(sec->made) >= 24 && strcmp(sec->made, first), "make one: words again, a new one");
    snprintf(first, sizeof first, "%s", sec->made);
    press(SDLK_U, SDL_KMOD_CTRL);
    CHECK(!strcmp(sec->password.text, first) && !strcmp(sec->again.text, first) && !unlocked && access(vault_path, F_OK),
          "make one: Use puts it in both fields and makes no vault");
    char *clip_now = SDL_GetClipboardText();
    CHECK(clip_now && !strcmp(clip_now, "clipboard before setup") && !clip_owned, "make one: the clipboard untouched: %s", clip_now ? clip_now : "(none)");
    SDL_free(clip_now);
    made_seconds = 1;
    SDL_Delay(1100);
    tick();
    render();
    shot("1-make-resume");
    CHECK(made_gone && !sec->made[0] && !made_said[0] && !sec->password.len && !sec->again.len && !strstr(sec->password.text, first) && !notice[0],
          "make one: after its time, wiped from the screen's state and both fields");
    bool trace = false;
    for (size_t i = 0; i + strlen(first) <= sizeof *sec; i++) trace = trace || !memcmp((char *)sec + i, first, strlen(first));
    CHECK(!trace, "make one: no trace of it in the screen's secrets");
    type("x");
    CHECK(!sec->password.len, "make one: while gone, nothing is typed into a field");
    made_seconds = MADE_SECONDS;
    press(SDLK_RETURN, 0);
    CHECK(!made_gone && strlen(sec->made) >= 24 && strcmp(sec->made, first) && !unlocked && access(vault_path, F_OK),
          "make one: Resume makes a new one, no vault");
    made_forget(false);
    type("pass one made up"); press(SDLK_TAB, 0); type("pass two made up"); press(SDLK_RETURN, 0);
    CHECK(!unlocked && strstr(notice, "differ"), "two different passwords are refused");
    field_clear(&sec->password); field_clear(&sec->again); on_again = false;
    press(SDLK_G, SDL_KMOD_CTRL);   /* the made one, through Use, then Enter: the vault is made with it */
    char used[200];
    snprintf(used, sizeof used, "%s", sec->made);
    press(SDLK_U, SDL_KMOD_CTRL);
    press(SDLK_RETURN, 0);
    Vault made_with;
    CHECK(unlocked && !sec->made[0] && vault_open(&made_with, vault_path, used, strlen(used), error, sizeof error),
          "make one: Use, then Enter, makes the vault with it, and it is gone from the screen: %s", error);
    if (made_with.doc) vault_close(&made_with);
    CHECK(unlocked && screen == MAIN && !access(vault_path, F_OK), "made and open: %s", notice);
    CHECK(setup_copy, "setup's last step: a copy elsewhere is offered");
    render();
    shot("0-setup-copy");
    press(SDLK_N, SDL_KMOD_CTRL);
    CHECK(setup_copy && screen == MAIN, "the copy step stays until answered");
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!setup_copy && strstr(notice, "Not now: F1, then C"), "Esc: not now, and how to save one later: %s", notice);

    /* a login through the editor: speed it up for the rest of the test with a small key memory */
    vault_change_password(&v, "pass one made up", 16, 64, error, sizeof error);
    press(SDLK_N, SDL_KMOD_CTRL);
    CHECK(screen == EDIT && editing, "Ctrl+N opens a new login");
    type("Example Bank"); press(SDLK_TAB, 0);
    type("Money"); press(SDLK_TAB, 0);
    type("saver@example.test"); press(SDLK_TAB, 0);
    type("p@ss w0rd!"); press(SDLK_TAB, 0);
    type("https://bank.example.test/login"); press(SDLK_RETURN, 0); type("https://alt.example.test"); press(SDLK_TAB, 0);
    type("JBSWY3DPEHPK3PXP"); press(SDLK_TAB, 0);
    type("line one"); press(SDLK_RETURN, 0); type("line two");
    shot("2-edit");
    press(SDLK_S, SDL_KMOD_CTRL);
    CHECK(screen == MAIN && shown_count == 1 && strstr(notice, "Saved"), "Ctrl+S saves: %s", notice);
    Json *it = shown[0];
    CHECK(!strcmp(item_password(it), "p@ss w0rd!") && !strcmp(vault_folder_name(&v, json_string(it, "folderId")), "Money") &&
          json_count(json_get(json_get(it, "login"), "uris")) == 2 && !strcmp(json_string(it, "notes"), "line one\nline two"),
          "every field kept: two addresses, a folder, notes on two lines");
    Vault check;
    CHECK(vault_open(&check, vault_path, "pass one made up", 16, error, sizeof error) && find_item(&check, "Example Bank", NULL), "on disk");
    vault_close(&check);

    shot("3-main");
    press(SDLK_RETURN, 0);
    char *text = SDL_GetClipboardText();
    char *hint = clipboard_mime("x-kde-passwordManagerHint");
    CHECK(text && !strcmp(text, "p@ss w0rd!") && clip_owned, "Enter copies the password");
    CHECK(hint && !strcmp(hint, "secret"), "the copy is marked secret for KDE's clipboard history (%s)", hint ? hint : "none");
    SDL_free(text); free(hint);
    clip_at -= 31000;
    tick();
    text = SDL_GetClipboardText();
    CHECK(!clip_owned && (!text || !*text), "the clipboard is cleared after 30 s");
    SDL_free(text);
    press(SDLK_T, SDL_KMOD_CTRL);
    text = SDL_GetClipboardText();
    CHECK(text && strlen(text) == 6 && strspn(text, "0123456789") == 6, "Ctrl+T copies the authenticator code");
    SDL_free(text);
    press(SDLK_R, SDL_KMOD_CTRL);
    shot("4-revealed");
    CHECK(reveal, "Ctrl+R shows the secrets");

    type("nothing like this");
    CHECK(shown_count == 0, "a search that matches nothing shows nothing");
    press(SDLK_ESCAPE, 0);
    CHECK(shown_count == 1 && !sec->search.len, "Esc clears the search");
    escape_key = (esc2){0};
    type("bank");
    CHECK(shown_count == 1, "the search finds by name");
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    type("alt.example");
    CHECK(shown_count == 1, "the search finds by address");
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};

    press(SDLK_DELETE, 0);
    CHECK(shown_count == 1 && confirm_delete, "Delete once asks again");
    press(SDLK_DELETE, 0);
    CHECK(shown_count == 0, "Delete twice moves it to the trash");
    press(SDLK_7, SDL_KMOD_CTRL);
    CHECK(filter == F_TRASH && shown_count == 1, "Ctrl+7 shows the trash");
    shot("5-trash");
    click_on(H_RESTORE, 0);
    press(SDLK_1, SDL_KMOD_CTRL);
    CHECK(shown_count == 1 && !item_trashed(shown[0]), "Restore brings it back");

    press(SDLK_G, SDL_KMOD_CTRL);
    CHECK(screen == GENERATOR && strlen(sec->gen) == 20, "Ctrl+G makes a password of 20");
    press(SDLK_W, 0);
    shot("6-generator");
    CHECK(gen.words == 5 && strchr(sec->gen, '-'), "w gives words");
    press(SDLK_Y, 0);
    CHECK(gen.words == 0 && gen.length == 20, "y puts the usual back");
    press(SDLK_RETURN, 0);
    text = SDL_GetClipboardText();
    CHECK(screen == MAIN && text && strlen(text) == 20, "Enter copies the new password");
    SDL_free(text);

    press(SDLK_F2, 0);
    press(SDLK_TAB, 0); press(SDLK_TAB, 0); press(SDLK_TAB, 0);
    press(SDLK_G, SDL_KMOD_CTRL);
    press(SDLK_RETURN, 0);
    CHECK(screen == EDIT && strlen(sec->edit[3].text) == 20, "in the editor, Ctrl+G then Enter puts a new password in the field");
    press(SDLK_F8, 0);
    CHECK(!strcmp(item_password(shown[0]), "p@ss w0rd!"), "F8 drops the change");

    /* the editor marks the item "ask again"; a new password keeps the old one in its history */
    press(SDLK_F2, 0);
    for (int i = 0; i < ef_count && ef[ef_focus].kind != K_REPROMPT; i++) press(SDLK_TAB, 0);
    press(SDLK_SPACE, 0);
    ef_focus = 3;
    field_set(&sec->edit[3], "n3w-p4ss");
    press(SDLK_S, SDL_KMOD_CTRL);
    Json *bank = shown[sel];
    CHECK(item_reprompt(bank) && !strcmp(item_password(bank), "n3w-p4ss") && json_count(json_get(bank, "passwordHistory")) == 1 &&
          !strcmp(json_string(json_get(bank, "passwordHistory")->child, "password"), "p@ss w0rd!"), "Ask again set; the old password kept");
    SDL_SetClipboardText("unchanged");
    press(SDLK_RETURN, 0);
    text = SDL_GetClipboardText();
    CHECK(asking && text && !strcmp(text, "unchanged"), "a marked item asks before copying");
    SDL_free(text);
    shot("8-ask-again");
    type("wrong"); press(SDLK_RETURN, 0);
    CHECK(asking && strstr(notice, "Wrong"), "a wrong answer copies nothing and asks on");
    type("pass one made up"); press(SDLK_RETURN, 0);
    text = SDL_GetClipboardText();
    CHECK(!asking && text && !strcmp(text, "n3w-p4ss") && verified == bank, "the right one copies");
    SDL_free(text);
    press(SDLK_R, SDL_KMOD_CTRL);
    CHECK(reveal && !asking, "then Ctrl+R shows without asking again");
    shot("9-history");
    press(SDLK_R, SDL_KMOD_CTRL);
    press(SDLK_7, SDL_KMOD_CTRL); tick(); press(SDLK_1, SDL_KMOD_CTRL); tick();
    press(SDLK_T, SDL_KMOD_CTRL);
    CHECK(asking, "chosen again, asked again");
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!asking, "Esc gives up asking");

    /* Help's self-test: T starts it off the window's thread; its report shows; Enter copies it, Esc closes it */
    press(SDLK_F1, 0);
    press(SDLK_T, 0);
    type("t");
    CHECK(st_shown && !help && !sec->search.len, "F1 then T opens the self-test; the T typed nowhere");
    for (int i = 0; st_thread && i < 600; i++) { SDL_Delay(100); tick(); }
    CHECK(!st_thread && st_out && json_int(st_out, "failed", 1) == 0 && json_int(st_out, "passed", 0) >= 23,
          "the self-test passes here: %s", st_out ? json_string(st_out, "report") : "no result");
    render();
    shot("10-selftest");
    press(SDLK_RETURN, 0);
    text = SDL_GetClipboardText();
    CHECK(text && strstr(text, "vault self-test") && strstr(text, "this device's vault") && !strstr(text, "Example Bank") &&
          !strstr(text, "pass one made up"), "Enter copies the report, nothing of the vault in it");
    SDL_free(text);
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!st_shown, "Esc closes the self-test");

    /* copies elsewhere: said before any copy; the save dialog's answer, as the dialog gives it, saves one and the banner
       goes; the open dialog's answer checks one; a cancelled dialog does nothing */
    Json *spare = vault_new_item(&v, ITEM_NOTE, "Spare note");
    CHECK(spare && save(), "copies: a second item");
    copies_banner();
    CHECK(strstr(banner, "no copy elsewhere yet"), "copies: none yet is said: %s", banner);
    if (system("mkdir -p build/gui-test/stick")) return 2;
    const char *stick[] = {"build/gui-test/stick/passwords.vault", NULL}, *none[] = {NULL};
    picked_file((void *)(intptr_t)PICK_SAVE, none, 0);
    tick();
    CHECK(access(stick[0], F_OK), "copies: a cancelled dialog writes nothing");
    picked_file((void *)(intptr_t)PICK_SAVE, stick, 0);
    tick();
    CHECK(!access(stick[0], F_OK) && strstr(notice, "A copy of save") && !strstr(banner, "Copies:"),
          "copies: the save dialog's answer saves one, and the banner goes: %s / %s", notice, banner);
    picked_file((void *)(intptr_t)PICK_CHECK, stick, 0);
    tick();
    CHECK(ck_shown && ck_opens && ck_report.data && strstr(ck_report.data, "the same"), "copies: the open dialog's answer checks one: %s",
          ck_report.data ? ck_report.data : "");
    render();
    shot("11-copycheck");
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!ck_shown, "Esc closes the copy check");
    CHECK(vault_purge(&v, spare) && save() && json_count(vault_items(&v)) == 1, "copies: the spare note deleted for good");
    picked_file((void *)(intptr_t)PICK_CHECK, stick, 0);
    tick();
    press(SDLK_RETURN, 0);
    CHECK(!ck_shown && strstr(notice, "Merged: 0 new"), "copies: Enter merges the copy, and an item deleted here for good stays gone: %s", notice);

    /* F1, then I: an export from the open dialog. A Bitwarden export protected by a file password (the client fixture
       when present locally, else our included protected-pbkdf2.json fixture in the public tree) asks for it in the
       asking box, again after a wrong one; Esc gives up; the right one imports and saves, and the result is shown whole */
    const bool has_bw_client = !access("test/bitwarden/bitwarden-password-protected.json", R_OK);
    const char *bw_file[] = {has_bw_client ? "test/bitwarden/bitwarden-password-protected.json" : "test/bitwarden/protected-pbkdf2.json", NULL};
    const char *bw_pass = has_bw_client ? "pass" : "correct horse battery";
    const char *bw_expect_item = has_bw_client ? "second cipher" : "Made-up Visa";
    const size_t bw_expect_new = has_bw_client ? 2 : 6;
    if (!access(bw_file[0], R_OK)) {
        const size_t before_import = json_count(vault_items(&v));
        char orig_id[128] = "";
        if (vault_items(&v)->child) snprintf(orig_id, sizeof orig_id, "%s", json_string(vault_items(&v)->child, "id") ? json_string(vault_items(&v)->child, "id") : "");
        picked_file((void *)(intptr_t)PICK_IMPORT, bw_file, 0);
        tick();
        CHECK(asking && pending_action == ASK_FILE && strstr(ask_why, "File password of this Bitwarden export"), "import: the file password is asked: %s", ask_why);
        render();
        shot("11a-import-file-password");
        type("wrong"); press(SDLK_RETURN, 0);
        CHECK(asking && strstr(ask_why, "Wrong file password") && !sec->reprompt.len && json_count(vault_items(&v)) == before_import,
              "import: a wrong file password asks again: %s", ask_why);
        press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
        CHECK(!asking && strstr(notice, "Nothing was imported"), "import: Esc gives up: %s", notice);
        picked_file((void *)(intptr_t)PICK_IMPORT, bw_file, 0);
        tick();
        type(bw_pass); press(SDLK_RETURN, 0);
        CHECK(!asking && im_shown && im_ok && strstr(im_text, "Imported ") && strstr(im_text, "behind its file password alone") && !notice[0] &&
              json_count(vault_items(&v)) == before_import + bw_expect_new, "import: the right file password imports it, the result shown whole: %s", im_text);
        render();
        shot("11b-imported");
        press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
        Vault reread;
        CHECK(!im_shown && vault_open(&reread, vault_path, "pass one made up", 16, error, sizeof error) && find_item(&reread, bw_expect_item, NULL),
              "import: Esc closes the result; the import is saved: %s", error);
        vault_close(&reread);
        /* purge every item added by the protected import while keeping our original Example Bank */
        Json *to_drop[16];
        size_t ndrop = 0;
        for (Json *cur = vault_items(&v)->child; cur && ndrop < 16; cur = cur->next) {
            const char *cid = json_string(cur, "id");
            if (!cid || strcmp(cid, orig_id)) to_drop[ndrop++] = cur;
        }
        for (size_t i = 0; i < ndrop; i++) vault_purge(&v, to_drop[i]);
        CHECK(save() && json_count(vault_items(&v)) == before_import, "import: the imported items deleted again, for the checks after");
    } else printf("SKIP import: no protected Bitwarden export fixture found\n");
    refresh();
    press(SDLK_F1, 0);
    render();
    shot("12-help");
    press(SDLK_F1, 0);

    press(SDLK_L, SDL_KMOD_CTRL);
    CHECK(screen == LOCKED && !unlocked && !sec->search.len, "Ctrl+L locks and forgets the search");
    shot("7-locked");
    type("wrong"); press(SDLK_RETURN, 0);
    CHECK(!unlocked && strstr(notice, "Wrong master password"), "a wrong password is told: %s", notice);
    type("pass one made up"); press(SDLK_RETURN, 0);
    CHECK(unlocked && shown_count == 1, "unlocks again");
    last_input -= (Uint64)16 * 60000;
    tick();
    CHECK(!unlocked && screen == LOCKED, "15 minutes without input locks it");

    /* growing waits after wrong secrets, on a clock moved here: 5 wrong in a row, then even the right
       password waits, its end shown on the local clock; after it the right one opens and the count ends */
    session_clocks(moved_wall, moved_boot);
    for (int i = 0; i < 5; i++) { type("wrong"); press(SDLK_RETURN, 0); }
    char end[16];
    time_t at = (time_t)moved_wall() + 30;
    struct tm tm;
    strftime(end, sizeof end, "%H:%M:%S", localtime_r(&at, &tm));
    CHECK(!unlocked && strstr(notice, "Wrong master password. Wrong 5 times. Next try at ") && strstr(notice, end),
          "wait: the 5th wrong starts 30 s, its end shown (%s): %s", end, notice);
    type("pass one made up"); press(SDLK_RETURN, 0);
    CHECK(!unlocked && strstr(notice, "Wrong 5 times. Next try at ") && strstr(notice, end) && !strstr(notice, "password"),
          "wait: the right password waits too: %s", notice);
    render();
    shot("7a-wait");
    moved += 30;
    type("pass one made up"); press(SDLK_RETURN, 0);
    char counter[4700];
    snprintf(counter, sizeof counter, "%s.wait", vault_path);
    struct stat st;
    CHECK(unlocked && stat(counter, &st), "wait: 30 s on, the right password opens and ends the count");
    session_clocks(NULL, NULL);
    press(SDLK_L, SDL_KMOD_CTRL);

    /* a recovery code: F1 then R makes one and shows it once; on the lock screen Ctrl+R takes it, then a new password */
    type("pass one made up"); press(SDLK_RETURN, 0);
    CHECK(unlocked, "unlocked for the code");
    press(SDLK_F1, 0);
    press(SDLK_R, 0);
    CHECK(asking && !code_shown, "recovery: F1 then R asks the master password first (V19)");
    render();
    shot("13a-code-asks-password");
    type("pass two"); press(SDLK_RETURN, 0);
    CHECK(asking && !code_shown && strstr(notice, "Wrong master password"), "recovery: a wrong master password makes no code: %s", notice);
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!asking && !code_shown, "recovery: Esc gives up asking");
    press(SDLK_F1, 0);
    press(SDLK_R, 0);
    type("pass one made up"); press(SDLK_RETURN, 0);
    CHECK(code_shown && strlen(sec->code_text) > VAULT_CODE_TEXT - 1 && !vault_has_code(&v), "recovery: F1 then R shows a code, not yet in force: %s", notice);
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!code_shown && !sec->code_text[0] && !vault_has_code(&v), "recovery: Esc makes no code and wipes the one shown: %s", notice);
    press(SDLK_F1, 0);
    press(SDLK_R, 0);
    type("pass one made up"); press(SDLK_RETURN, 0);
    char made[VAULT_CODE_TEXT];
    snprintf(made, sizeof made, "%.*s", VAULT_CODE_TEXT - 1, sec->code_text);
    const char *page[] = {"build/gui-test/page.txt", NULL};
    picked_file((void *)(intptr_t)PICK_SHEET, page, 0);
    tick();
    struct stat ps;
    FILE *pf = fopen(page[0], "r");
    char pagetext[VAULT_SHEET_TEXT] = "";
    size_t pn = pf ? fread(pagetext, 1, sizeof pagetext - 1, pf) : 0;
    if (pf) fclose(pf);
    pagetext[pn] = 0;
    CHECK(code_shown && strstr(pagetext, made) && strstr(pagetext, "passwords.vault") && !stat(page[0], &ps) && (ps.st_mode & 0777) == 0600 &&
          strstr(notice, "then delete the file"), "recovery: P saves the page to print (owner only), the code still shown: %s", notice);
    render();
    shot("13-recovery-code");
    press(SDLK_RETURN, 0);
    CHECK(!code_shown && !sec->code_text[0] && vault_has_code(&v), "recovery: Enter (written down) puts it in force: %s", notice);
    press(SDLK_L, SDL_KMOD_CTRL);
    press(SDLK_R, SDL_KMOD_CTRL);
    CHECK(recovering && screen == LOCKED, "recovery: Ctrl+R on the lock screen takes the code");
    type(made); press(SDLK_RETURN, 0);
    CHECK(unlocked && renewing && screen == LOCKED, "recovery: the code opens it and a new master password is asked: %s", notice);
    render();
    shot("14-new-master-password");
    type("pass two made up"); press(SDLK_TAB, 0); type("pass two made up"); press(SDLK_RETURN, 0);
    CHECK(unlocked && screen == MAIN && !renewing, "recovery: the new master password is set: %s", notice);
    press(SDLK_L, SDL_KMOD_CTRL);
    type("pass two made up"); press(SDLK_RETURN, 0);
    CHECK(unlocked, "recovery: the new password opens it: %s", notice);

    /* 0.8.1: offline Password Health Audit overlay (Ctrl+H), Format 4 PQ status badge + TOTP bar, lock clears clipboard, and lock-screen keyfile UX */
    Json *l1 = vault_new_item(&v, ITEM_LOGIN, "Leaked Account");
    json_set_string(&v.arena, json_get(l1, "login"), "username", "leak@example.test");
    json_set_string(&v.arena, json_get(l1, "login"), "password", "password1234");
    Json *r1 = vault_new_item(&v, ITEM_LOGIN, "Reused Mail");
    json_set_string(&v.arena, json_get(r1, "login"), "username", "mail@example.test");
    json_set_string(&v.arena, json_get(r1, "login"), "password", "SharedGuiPass-99!");
    Json *r2 = vault_new_item(&v, ITEM_LOGIN, "Reused Cloud");
    json_set_string(&v.arena, json_get(r2, "login"), "username", "cloud@example.test");
    json_set_string(&v.arena, json_get(r2, "login"), "password", "SharedGuiPass-99!");
    /* long >850-byte flagged login name must never overflow stack in refresh_audit() */
    char long_name[860];
    memset(long_name, 'A', 850);
    long_name[850] = 0;
    Json *lng = vault_new_item(&v, ITEM_LOGIN, long_name);
    json_set_string(&v.arena, json_get(lng, "login"), "username", "long@example.test");
    json_set_string(&v.arena, json_get(lng, "login"), "password", "short");
    CHECK(save(), "audit: saved test logins");
    refresh();
    CHECK(audit_report.data && strstr(audit_report.data, "long@example.test") && !strstr(audit_report.data, "short"),
          "audit: 850-byte flagged login handled without overflow or password leak");
    /* remove long item before taking clean UI screenshots */
    CHECK(vault_purge(&v, lng) && save(), "audit: removed long-name test item");
    refresh();
    /* select Example Bank (which has TOTP + Format 4 PQ recovery code active) and capture main screen screenshot */
    for (size_t i = 0; i < shown_count; i++) if (!strcmp(json_string(shown[i], "name"), "Example Bank")) { sel = i; break; }
    render();
    shot("17-main-pq-totp");
    /* capture underlying H_COPY_PASS rect on Reused Mail before opening audit modal to verify zero click-through & wheel block */
    for (size_t i = 0; i < shown_count; i++) if (!strcmp(json_string(shown[i], "name"), "Reused Mail")) { sel = i; break; }
    size_t sel_before = sel;
    render();
    float pass_x = -1, pass_y = -1;
    for (int i = 0; i < hit_count; i++)
        if (hits[i].action == H_COPY_PASS) { pass_x = hits[i].x + 2; pass_y = hits[i].y + 2; break; }
    CHECK(pass_x >= 0, "modal: located underlying H_COPY_PASS hit rect");
    SDL_ClearClipboardData(); clip_owned = false; wipe(sec->clip, sizeof sec->clip);
    press(SDLK_H, SDL_KMOD_CTRL);
    CHECK(audit_shown && audit_sum.leaked == 1 && audit_sum.reused == 2 && audit_sum.weak >= 1 &&
          audit_report.data && strstr(audit_report.data, "Leaked Account") && strstr(audit_report.data, "Reused Mail") &&
          !strstr(audit_report.data, "password1234") && !strstr(audit_report.data, "SharedGuiPass-99!"),
          "audit: Ctrl+H opens offline health report with zero password leaks");
    /* test click-through BEFORE and AFTER render() while modal is open */
    SDL_Event click_bg = {.button = {.type = SDL_EVENT_MOUSE_BUTTON_DOWN, .button = 1, .x = pass_x, .y = pass_y}};
    event(&click_bg);
    CHECK(!clip_owned && !sec->clip[0], "modal: click blocked before render while audit overlay open");
    render();
    shot("15-health-audit");
    CHECK(hit_count == 0, "modal: render clears background hits");
    event(&click_bg);
    CHECK(!clip_owned && !sec->clip[0], "modal: click blocked after render while audit overlay open");
    SDL_Event wheel_bg = {.wheel = {.type = SDL_EVENT_MOUSE_WHEEL, .y = -1}};
    event(&wheel_bg);
    CHECK(sel == sel_before && st_top > 0, "modal: mouse wheel scrolls report (st_top=%d) and leaves background sel unchanged", st_top);
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0};
    CHECK(!audit_shown, "audit: Esc closes health overlay");

    /* lock immediately clears owned clipboard secret and wipes sec->clip */
    for (size_t i = 0; i < shown_count; i++) if (!strcmp(json_string(shown[i], "name"), "Reused Mail")) { sel = i; break; }
    press(SDLK_RETURN, 0);
    text = SDL_GetClipboardText();
    CHECK(clip_owned && text && !strcmp(text, "SharedGuiPass-99!"), "lock-clip: copied password before lock");
    SDL_free(text);
    press(SDLK_L, SDL_KMOD_CTRL);
    text = SDL_GetClipboardText();
    CHECK(!clip_owned && (!text || !*text) && !sec->clip[0], "lock-clip: lock clears clipboard and wipes sec->clip");
    SDL_free(text);

    /* In-window Vault Secure Keyboard: OFF by default on desktop; Ctrl+B toggles; Shift/Symbols/Shuffle/Crockford/Del/Clear work;
       clicks unlock the vault with zero OS keyboard text events; also works inside the reprompt (asking) modal. */
    CHECK(!vkb_on, "vkb: off by default on desktop (system keyboard default)");
    press(SDLK_L, SDL_KMOD_CTRL);
    CHECK(screen == LOCKED && !unlocked, "vkb: locked before testing virtual keyboard");
    press(SDLK_B, SDL_KMOD_CTRL);
    CHECK(vkb_on && vkb_mode == VKB_QWERTY, "vkb: Ctrl+B opens Vault Secure Keyboard in QWERTY mode");
    render();
    shot("18-vault-keyboard");
    click_on(H_VKB_SHIFT, 0);
    CHECK(vkb_shift == VKB_SHIFT_ONCE, "vkb: Shift once enabled");
    click_on(H_VKB_CHAR, 'A');
    CHECK(!strcmp(sec->password.text, "A") && vkb_shift == VKB_SHIFT_OFF, "vkb: Shift click inserts uppercase and auto-releases");
    click_on(H_VKB_MODE, VKB_SYMBOLS);
    CHECK(vkb_mode == VKB_SYMBOLS, "vkb: Symbols page opens");
    click_on(H_VKB_CHAR, '!');
    CHECK(!strcmp(sec->password.text, "A!"), "vkb: Symbols key inserts punctuation");
    click_on(H_VKB_DEL, 0);
    CHECK(!strcmp(sec->password.text, "A"), "vkb: Del deletes one character");
    click_on(H_VKB_CLEAR, 0);
    CHECK(sec->password.len == 0, "vkb: Clear empties field");
    click_on(H_VKB_MODE, VKB_QWERTY);
    char pre_letters[27];
    memcpy(pre_letters, vkb_letters, 26); pre_letters[26] = 0;
    click_on(H_VKB_SHUFFLE, 0);
    CHECK(vkb_shuffled && memcmp(pre_letters, vkb_letters, 26) != 0, "vkb: Shuffle permutes key positions");
    render();
    shot("19-vault-keyboard-shuffled");
    click_on(H_VKB_SHUFFLE, 0);
    CHECK(!vkb_shuffled && memcmp(pre_letters, vkb_letters, 26) == 0, "vkb: disabling Shuffle restores standard QWERTY");
    /* Ctrl+R recovery mode switches virtual keyboard to Crockford Base32 (no I/L/O/U) and back */
    press(SDLK_R, SDL_KMOD_CTRL);
    CHECK(recovering && vkb_mode == VKB_CROCKFORD, "vkb: recovery mode selects Crockford Base32 layout");
    render();
    bool has_ambig = false;
    for (int i = 0; i < hit_count; i++)
        if (hits[i].action == H_VKB_CHAR && (hits[i].arg == 'I' || hits[i].arg == 'L' || hits[i].arg == 'O' || hits[i].arg == 'U')) has_ambig = true;
    CHECK(!has_ambig, "vkb: Crockford Base32 exposes no I/L/O/U keys");
    press(SDLK_R, SDL_KMOD_CTRL);
    CHECK(!recovering && vkb_mode == VKB_QWERTY, "vkb: leaving recovery mode restores QWERTY");
    /* Unlock strictly via mouse clicks on Vault Secure Keyboard (zero OS text events) */
    const char *vkb_pw = "pass two made up";
    for (const char *p = vkb_pw; *p; p++) click_on(H_VKB_CHAR, (unsigned char)*p);
    CHECK(!strcmp(sec->password.text, vkb_pw), "vkb: clicked password matches verbatim");
    click_on(H_VKB_DONE, 0);
    CHECK(unlocked && screen == MAIN, "vkb: mouse-only Vault Secure Keyboard unlocks the vault");
    /* Also works inside the ask-again modal while blocking background click-through */
    for (size_t i = 0; i < shown_count; i++) if (!strcmp(json_string(shown[i], "name"), "Example Bank")) { sel = i; break; }
    press(SDLK_RETURN, 0);
    CHECK(asking && vkb_on, "vkb: asking modal inherits Vault Secure Keyboard");
    for (const char *p = vkb_pw; *p; p++) click_on(H_VKB_CHAR, (unsigned char)*p);
    click_on(H_VKB_DONE, 0);
    CHECK(!asking && clip_owned, "vkb: clicking keys in asking modal verifies master password and copies secret");
    press(SDLK_L, SDL_KMOD_CTRL);
    click_on(H_VKB_TOGGLE, 0);
    CHECK(!vkb_on, "vkb: System toggle hides Vault Secure Keyboard and returns to system default");

    /* lock-screen keyfile UX: generate new keyfile (PICK_NEW_KEYFILE), create & unlock a keyfile-bound vault, Ctrl+X clears */
    snprintf(vault_path, sizeof vault_path, "build/gui-test/kf.vault");
    lock();
    CHECK(creating && screen == LOCKED, "keyfile-gui: fresh vault path enters create screen");
    const char *kf_new[] = {"build/gui-test/gui.key", NULL};
    picked_file((void *)(intptr_t)PICK_NEW_KEYFILE, kf_new, 0);
    tick();
    CHECK(!strcmp(keyfile_path, kf_new[0]) && !access(kf_new[0], R_OK), "keyfile-gui: PICK_NEW_KEYFILE creates and attaches keyfile");
    render();
    shot("16-keyfile-lock");
    type("gui keyfile master pw"); press(SDLK_TAB, 0); type("gui keyfile master pw"); press(SDLK_RETURN, 0);
    CHECK(unlocked && vault_has_keyfile(&v), "keyfile-gui: vault created with attached keyfile: %s", notice);
    vault_change_password_kf(&v, "gui keyfile master pw", 21, kf_new[0], 64, error, sizeof error);
    press(SDLK_ESCAPE, 0); escape_key = (esc2){0}; /* dismiss setup_copy */
    press(SDLK_L, SDL_KMOD_CTRL);
    press(SDLK_X, SDL_KMOD_CTRL);
    CHECK(!keyfile_path[0], "keyfile-gui: Ctrl+X clears keyfile");
    type("gui keyfile master pw"); press(SDLK_RETURN, 0);
    CHECK(!unlocked && strstr(notice, "requires its keyfile"), "keyfile-gui: refuses unlock without keyfile: %s", notice);
    picked_file((void *)(intptr_t)PICK_KEYFILE, kf_new, 0);
    tick();
    CHECK(!strcmp(keyfile_path, kf_new[0]), "keyfile-gui: PICK_KEYFILE attaches existing keyfile");
    type("gui keyfile master pw"); press(SDLK_RETURN, 0);
    CHECK(unlocked && vault_has_keyfile(&v), "keyfile-gui: unlocks with attached keyfile: %s", notice);
    press(SDLK_L, SDL_KMOD_CTRL);
    press(SDLK_ESCAPE, 0);
    press(SDLK_ESCAPE, 0);
    CHECK(!running, "Esc Esc closes");
    SDL_Quit();
    if (failures) { printf("gui FAIL %d of %d\n", failures, checks); return 1; }
    printf("gui PASS %d checks (screenshots in build/gui-shots)\n", checks);
    return 0;
}
