/* The Firefox extension in a real Firefox, headless, on a scratch profile, driven through Firefox's own remote protocol
   (Marionette): the native host connects, the popup unlocks the vault, logins fill on local pages shaped as real ones
   are (shadow roots, change-password forms, form-less sign-ins), sent forms are offered for saving and saved into the
   vault file, a login with re-prompt asks for the master password, and the vault locks. Outside traffic of this Firefox goes to a dead
   local proxy: nothing leaves the computer. foxtest FIREFOX EXTENSION VAULT_PROGRAM WORK_DIR; EXTENSION is the source
   folder (loaded for the session, unsigned) or Mozilla's signed .xpi (installed for good, so Firefox checks the signature). */
#include "tools.h"
#include "crypto.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const char *PW = "fox master password";
static int http_port;

/* ---- the pages: the shapes login pages take, each at http://127.0.0.1:PORT/NAME ---- */

#define SIGN_IN "<form method=post action=/done><input type=email name=u id=u><input type=password name=p id=p><button id=go>Sign in</button></form>"
static const char *const PAGES[][2] = {
    {"/login", "<!doctype html><title>Login</title>" SIGN_IN},
    {"/bank", "<!doctype html><title>Bank</title>" SIGN_IN},
    {"/first", "<!doctype html><title>User first</title><header><input type=text id=q name=q placeholder=Search></header>"
               "<form method=post action=/next><label>Email <input type=email id=u name=username autocomplete=username></label>"
               "<button id=go>Next</button></form>"},
    {"/shadow", "<!doctype html><title>Shadow</title><login-box></login-box><script>"
                "customElements.define('login-box', class extends HTMLElement { constructor() { super(); const r = this.attachShadow({mode:'open'});"
                "r.innerHTML = '<form><input type=email id=u><input type=password id=p><button>Sign in</button></form>'; } });</script>"},
    {"/frame", "<!doctype html><title>Frame</title><h1>Bank</h1><iframe id=f src=/login width=400 height=200></iframe>"},
    {"/change", "<!doctype html><title>Change</title><form method=post action=/done>"
                "<input type=text id=u name=username autocomplete=username value='tester@example.test'>"
                "<input type=password id=old name=current autocomplete=current-password>"
                "<input type=password id=new name=new autocomplete=new-password><input type=password id=confirm name=confirm autocomplete=new-password>"
                "<button id=go>Change password</button></form>"},
    {"/app", "<!doctype html><title>App</title><div id=app><input type=email id=u><input type=password id=p><button id=go type=button>Sign in</button></div>"
             "<script>document.getElementById('go').onclick = () => { document.getElementById('app').textContent = 'signed in'; };</script>"},
    {"/after", "<!doctype html><title>After</title><form method=post action=/done>"
               "<input type=password id=p name=password><input type=text id=u name=username><button id=go>Sign in</button></form>"},
};

/* the core's tests as WebAssembly, run in this Firefox through firefox/wasi.js (paths from the top folder) */
static const char *const FILES[][3] = {
    {"/wasm/test.html", "test/wasm.html", "text/html"},
    {"/wasm/worker.js", "test/wasm-worker.js", "text/javascript"},
    {"/wasm/wasi.js", "firefox/wasi.js", "text/javascript"},
    {"/wasm/vault_test.wasm", "build/vault_test.wasm", "application/wasm"},
    {"/wasm/match_cases.tsv", "test/match_cases.tsv", "text/plain"},
    {"/wasm/crypto_test.wasm", "build/crypto_test.wasm", "application/wasm"},
    {"/wasm/core.wasm", "firefox/core.wasm", "application/wasm"},
    {"/wasm/acvp/sha3-256.txt", "test/acvp/sha3-256.txt", "text/plain"},
    {"/wasm/acvp/sha3-512.txt", "test/acvp/sha3-512.txt", "text/plain"},
    {"/wasm/acvp/shake128.txt", "test/acvp/shake128.txt", "text/plain"},
    {"/wasm/acvp/shake256.txt", "test/acvp/shake256.txt", "text/plain"},
    {"/wasm/acvp/mlkem1024-keygen.txt", "test/acvp/mlkem1024-keygen.txt", "text/plain"},
    {"/wasm/acvp/mlkem1024-encaps.txt", "test/acvp/mlkem1024-encaps.txt", "text/plain"},
    {"/wasm/acvp/mlkem1024-decaps.txt", "test/acvp/mlkem1024-decaps.txt", "text/plain"},
    {"/wasm/acvp/mlkem1024-keycheck.txt", "test/acvp/mlkem1024-keycheck.txt", "text/plain"},
};

static bool send_file(int c, const char *req)
{
    for (size_t i = 0; i < sizeof FILES / sizeof *FILES; i++) {
        size_t l = strlen(FILES[i][0]);
        if (strncmp(req, "GET ", 4) || strncmp(req + 4, FILES[i][0], l) || req[4 + l] != ' ') continue;
        FILE *f = fopen(FILES[i][1], "rb");
        if (!f) return false;
        char *data = NULL;
        size_t size = 0;
        if (!fseek(f, 0, SEEK_END)) { long n = ftell(f); size = n > 0 ? (size_t)n : 0; rewind(f); }
        data = malloc(size + 1);
        size_t got = data ? fread(data, 1, size, f) : 0;
        fclose(f);
        char head[256];
        int h = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", FILES[i][2], got);
        if (send(c, head, (size_t)h, 0) < 0 || send(c, data, got, 0) < 0) {}
        free(data);
        return true;
    }
    return false;
}

static void *serve(void *arg)
{
    int server = *(int *)arg;
    for (;;) {
        int c = accept(server, NULL, NULL);
        if (c < 0) continue;
        char req[8192] = {0};
        ssize_t n = recv(c, req, sizeof req - 1, 0);
        (void)n;
        if (send_file(c, req)) { close(c); continue; }
        const char *body = "<!doctype html><title>Done</title>signed in";
        for (size_t i = 0; i < sizeof PAGES / sizeof *PAGES; i++) {
            size_t l = strlen(PAGES[i][0]);
            if (!strncmp(req, "GET ", 4) && !strncmp(req + 4, PAGES[i][0], l) && req[4 + l] == ' ') body = PAGES[i][1];
        }
        char head[256];
        int h = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(body));
        if (send(c, head, (size_t)h, 0) < 0 || send(c, body, strlen(body), 0) < 0) {}
        close(c);
    }
    return NULL;
}

/* ---- Marionette: "LENGTH:JSON" both ways; commands [0, id, name, params], replies [1, id, error, result] ---- */

static int mn;
static int msg_id = 1;

static char *mn_read(void)
{
    char len[32];
    size_t n = 0;
    while (n + 1 < sizeof len) {
        if (recv(mn, &len[n], 1, 0) != 1) return NULL;
        if (len[n] == ':') break;
        n++;
    }
    len[n] = 0;
    size_t size = strtoul(len, NULL, 10);
    char *data = malloc(size + 1);
    size_t got = 0;
    while (data && got < size) {
        ssize_t r = recv(mn, data + got, size - got, 0);
        if (r <= 0) { free(data); return NULL; }
        got += (size_t)r;
    }
    if (data) data[size] = 0;
    return data;
}

static Arena replies;

/* The result of a command, or NULL with the error printed. */
static Json *command(const char *name, const char *params)
{
    char head[64];
    Buf b = {0};
    snprintf(head, sizeof head, "[0,%d,\"", msg_id++);
    buf_str(&b, head); buf_str(&b, name); buf_str(&b, "\","); buf_str(&b, params); buf_str(&b, "]");
    char len[32];
    snprintf(len, sizeof len, "%zu:", b.size);
    if (send(mn, len, strlen(len), 0) < 0 || send(mn, b.data, b.size, 0) < 0) { buf_free(&b); return NULL; }
    buf_free(&b);
    char *text = mn_read();
    if (!text) return NULL;
    char error[200];
    Json *reply = json_parse(&replies, text, strlen(text), error, sizeof error);
    free(text);
    if (!reply || reply->type != J_ARRAY || json_count(reply) < 4) return NULL;
    Json *err = reply->child->next->next, *result = err->next;
    if (err->type != J_NULL) {
        Buf e = {0};
        json_write(err, &e, 0);
        printf("marionette %s: %.300s\n", name, e.data);
        buf_free(&e);
        return NULL;
    }
    return result;
}

static void quote(Buf *b, const char *s)
{
    Arena a = {0};
    json_write(json_new_string(&a, s), b, 0);
    arena_wipe(&a);
}

/* A script's value as text (JSON), or NULL. */
static char *run_script(const char *script)
{
    Buf p = {0};
    buf_str(&p, "{\"script\":");
    quote(&p, script);
    buf_str(&p, ",\"args\":[]}");
    Json *r = command("WebDriver:ExecuteScript", p.data);
    buf_free(&p);
    Json *value = r ? json_get(r, "value") : NULL;
    if (!value) return NULL;
    Buf out = {0};
    if (value->type == J_STRING) buf_add(&out, value->text, value->length); else json_write(value, &out, 0);
    return out.data ? out.data : strdup("");
}

/* Waits up to 15 s for a script to give "true". */
static bool wait_for(const char *script)
{
    for (int i = 0; i < 150; i++) {
        char *v = run_script(script);
        bool yes = v && !strcmp(v, "true");
        free(v);
        if (yes) return true;
        usleep(100000);
    }
    return false;
}

/* Up to 60 s: a key derivation of vault's own settings in WebAssembly (256 MiB, 3 passes) takes some seconds. */
static bool wait_long(const char *script) { return wait_for(script) || wait_for(script) || wait_for(script) || wait_for(script); }

static bool popup_says_long(const char *start)
{
    char script[400];
    snprintf(script, sizeof script, "const m = document.getElementById('message'); return !!m && m.textContent.startsWith('%s');", start);
    return wait_long(script);
}

static bool navigate(const char *url)
{
    Buf p = {0};
    buf_str(&p, "{\"url\":");
    quote(&p, url);
    buf_str(&p, "}");
    Json *r = command("WebDriver:Navigate", p.data);
    buf_free(&p);
    return r != NULL;
}

static bool switch_to(const char *handle)
{
    Buf p = {0};
    buf_str(&p, "{\"handle\":");
    quote(&p, handle);
    buf_str(&p, ",\"focus\":true}");
    Json *r = command("WebDriver:SwitchToWindow", p.data);
    buf_free(&p);
    return r != NULL;
}

/* Closes every tab but the page's (popups left open by an earlier step). */
static void close_others(const char *page_handle)
{
    char others[8][128];
    int n = 0;
    Json *hs = command("WebDriver:GetWindowHandles", "{}");
    Json *list = hs && hs->type == J_ARRAY ? hs : hs ? json_get(hs, "value") : NULL;
    for (Json *x = list ? list->child : NULL; x && n < 8; x = x->next)
        if (x->type == J_STRING && strcmp(x->text, page_handle)) snprintf(others[n++], sizeof others[0], "%s", x->text);
    for (int i = 0; i < n; i++) if (switch_to(others[i])) command("WebDriver:CloseWindow", "{}");
    switch_to(page_handle);
}

/* The popup page in a tab of its own, opened from Firefox's privileged side (WebDriver may not navigate to it). */
static bool open_popup(const char *page_handle, char *popup_handle, size_t size)
{
    close_others(page_handle);
    command("Marionette:SetContext", "{\"value\":\"chrome\"}");
    char *host = run_script("const host = WebExtensionPolicy.getByID('vault@jste.org').mozExtensionHostname; "
                            "const w = Services.wm.getMostRecentWindow('navigator:browser'); "
                            "const t = w.gBrowser.addTab('moz-extension://' + host + '/popup.html', "
                            "{triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal()}); "
                            "w.gBrowser.selectedTab = t; return host;");
    command("Marionette:SetContext", "{\"value\":\"content\"}");
    bool ok = host && *host;
    free(host);
    popup_handle[0] = 0;
    for (int i = 0; ok && i < 50 && !popup_handle[0]; i++) {
        Json *hs = command("WebDriver:GetWindowHandles", "{}");
        Json *list = hs && hs->type == J_ARRAY ? hs : hs ? json_get(hs, "value") : NULL;
        for (Json *x = list ? list->child : NULL; x; x = x->next)
            if (x->type == J_STRING && strcmp(x->text, page_handle)) snprintf(popup_handle, size, "%s", x->text);
        if (!popup_handle[0]) usleep(100000);
    }
    return ok && popup_handle[0] && switch_to(popup_handle);
}

static void run(const char *script) { free(run_script(script)); }

static bool open_page(const char *page_handle, const char *path)
{
    char url[256];
    snprintf(url, sizeof url, "http://127.0.0.1:%d%s", http_port, path);
    return switch_to(page_handle) && navigate(url);
}

/* In the popup: presses Fill on the login of that name. */
static bool press_fill(const char *name)
{
    char script[600];
    snprintf(script, sizeof script, "return [...document.querySelectorAll('.name')].some(e => e.textContent === '%s');", name);
    if (!wait_for(script)) return false;
    snprintf(script, sizeof script, "[...document.querySelectorAll('.row')].find(r => r.querySelector('.name').textContent === '%s')"
             ".querySelector('button').click(); return 'clicked';", name);
    run(script);
    return true;
}

/* Opens a page, the popup over it, and presses Fill on the named login; the popup is then the current tab. */
static bool fill_on(const char *page_handle, const char *path, const char *name, char *popup_handle, size_t size)
{
    return open_page(page_handle, path) && open_popup(page_handle, popup_handle, size) && press_fill(name);
}

/* In the popup: the master password typed into the box an item with re-prompt opens. */
static void answer_again(const char *password)
{
    char script[400];
    snprintf(script, sizeof script, "const i = document.querySelector('.save input[type=password]'); i.value = '%s'; "
             "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';", password);
    run(script);
}

static bool popup_says(const char *start)
{
    char script[400];
    snprintf(script, sizeof script, "const m = document.getElementById('message'); return !!m && m.textContent.startsWith('%s');", start);
    return wait_for(script);
}

/* After a sign-in: the popup offers to save it for that username, and Save is pressed. */
static bool save_offered(const char *page_handle, const char *user, char *popup_handle, size_t size)
{
    char script[400];
    snprintf(script, sizeof script, "const e = document.querySelector('.save'); return !!e && e.textContent.includes('%s');", user);
    if (!open_popup(page_handle, popup_handle, size) || !wait_for(script)) return false;
    run("[...document.querySelectorAll('.save button')].find(b => b.textContent === 'Save').click(); return 'clicked';");
    return true;
}

/* A file chosen for an <input type=file> of the current page, as a person picking it would. */
static bool choose_file(const char *selector, const char *file)
{
    Buf p = {0};
    buf_str(&p, "{\"using\":\"css selector\",\"value\":");
    quote(&p, selector);
    buf_str(&p, "}");
    Json *found = command("WebDriver:FindElement", p.data);
    buf_free(&p);
    Json *value = found ? json_get(found, "value") : NULL;
    const char *id = value ? json_string(value, "element-6066-11e4-a52e-4f735466cecf") : NULL;
    if (!id) return false;
    buf_str(&p, "{\"id\":");
    quote(&p, id);
    buf_str(&p, ",\"text\":");
    quote(&p, file);
    buf_str(&p, "}");
    Json *sent = command("WebDriver:ElementSendKeys", p.data);
    buf_free(&p);
    return sent != NULL;
}

static Json *number(Arena *a, const char *digits)
{
    Json *n = json_new(a, J_NUMBER);
    n->text = arena_strndup(a, digits, strlen(digits));
    n->length = strlen(digits);
    return n;
}

static void add_uri(Vault *v, Json *item, const char *match, const char *uri)
{
    Json *u = json_new(&v->arena, J_OBJECT);
    json_add(u, "match", match ? number(&v->arena, match) : json_new(&v->arena, J_NULL), &v->arena);
    json_add(u, "uri", json_new_string(&v->arena, uri), &v->arena);
    json_add(json_get(json_get(item, "login"), "uris"), NULL, u, &v->arena);
}

/* The vault file as it is now: the password of the item a query finds, and its newest older one. */
static bool vault_holds(const char *path, const char *query, const char *password, const char *older)
{
    Vault check;
    char error[400];
    if (!vault_open(&check, path, PW, strlen(PW), error, sizeof error)) { printf("vault: %s\n", error); return false; }
    Json *it = find_item(&check, query, NULL);
    Json *history = it ? json_get(it, "passwordHistory") : NULL;
    const char *last = history && history->child ? json_string(history->child, "password") : NULL;
    bool ok = it && item_password(it) && !strcmp(item_password(it), password) && (!older || (last && !strcmp(last, older)));
    vault_close(&check);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 5) { fprintf(stderr, "foxtest FIREFOX EXTENSION VAULT_PROGRAM WORK\n"); return 2; }
    const char *firefox = argv[1], *extension = argv[2], *program = argv[3], *work = argv[4];
    signal(SIGPIPE, SIG_IGN);
    char cmd[2000], path[1200], profile[1200], host_manifest[1200], backup[1300];

    /* the vault beside a copy of the program, as on a stick */
    snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s/vault-data' '%s/profile' && cp '%s' '%s/vault'", work, work, work, program, work);
    if (system(cmd)) return 2;
    snprintf(path, sizeof path, "%s/vault-data/passwords.vault", work);

    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    if (bind(server, (struct sockaddr *)&addr, sizeof addr) || listen(server, 16) || getsockname(server, (struct sockaddr *)&addr, &len)) return 2;
    http_port = ntohs(addr.sin_port);
    pthread_t thread;
    pthread_create(&thread, NULL, serve, &server);
    char login_url[128];
    snprintf(login_url, sizeof login_url, "http://127.0.0.1:%d/login", http_port);

    Vault v;
    char error[400];
    if (!vault_create(&v, path, PW, strlen(PW), error, sizeof error) || !vault_change_password(&v, PW, strlen(PW), 1024, error, sizeof error)) {
        printf("vault: %s\n", error); return 2;
    }
    Json *it = vault_new_item(&v, ITEM_LOGIN, "Local test site");
    json_set_string(&v.arena, json_get(it, "login"), "username", "tester@example.test");
    json_set_string(&v.arena, json_get(it, "login"), "password", "first-pass-1!");
    add_uri(&v, it, NULL, login_url);
    /* a login that asks for the master password again (Bitwarden's re-prompt), for one exact address */
    char bank_url[128];
    snprintf(bank_url, sizeof bank_url, "http://127.0.0.1:%d/bank", http_port);
    Json *bank = vault_new_item(&v, ITEM_LOGIN, "Bank (asks again)");
    json_set_string(&v.arena, json_get(bank, "login"), "username", "saver@example.test");
    json_set_string(&v.arena, json_get(bank, "login"), "password", "bank-pass-3%");
    json_set(&v.arena, bank, "reprompt", number(&v.arena, "1"));
    add_uri(&v, bank, "3", bank_url);
    vault_save(&v, error, sizeof error);
    vault_close(&v);

    /* Firefox finds the program through the native messaging folder in the home directory; anything already there is
       put back after */
    const char *home = getenv("HOME");
    snprintf(host_manifest, sizeof host_manifest, "%s/.mozilla/native-messaging-hosts/org.jste.vault.json", home);
    snprintf(backup, sizeof backup, "%s.before-foxtest", host_manifest);
    bool had = !access(host_manifest, F_OK);
    if (had) rename(host_manifest, backup);
    snprintf(cmd, sizeof cmd, "'%s/vault' firefox > /dev/null", work);
    if (system(cmd)) { printf("vault firefox failed\n"); return 2; }

    /* a scratch profile: Marionette on a free port, and every outside request to a dead proxy */
    int probe = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in pa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t pl = sizeof pa;
    bind(probe, (struct sockaddr *)&pa, sizeof pa);
    getsockname(probe, (struct sockaddr *)&pa, &pl);
    int mport = ntohs(pa.sin_port);
    close(probe);
    snprintf(profile, sizeof profile, "%s/profile", work);
    char userjs[1300];
    snprintf(userjs, sizeof userjs, "%s/user.js", profile);
    FILE *f = fopen(userjs, "w");
    fprintf(f, "user_pref(\"marionette.port\", %d);\n", mport);
    const char *prefs[] = {
        "network.proxy.type\", 1", "network.proxy.http\", \"127.0.0.1\"", "network.proxy.http_port\", 9",
        "network.proxy.ssl\", \"127.0.0.1\"", "network.proxy.ssl_port\", 9", "network.proxy.socks\", \"127.0.0.1\"",
        "network.proxy.socks_port\", 9", "network.proxy.share_proxy_settings\", true", "network.proxy.no_proxies_on\", \"127.0.0.1\"",
        "network.proxy.allow_hijacking_localhost\", false", "network.captive-portal-service.enabled\", false",
        "network.connectivity-service.enabled\", false", "network.dns.disablePrefetch\", true", "network.prefetch-next\", false",
        "network.http.speculative-parallel-limit\", 0", "browser.safebrowsing.malware.enabled\", false",
        "browser.safebrowsing.phishing.enabled\", false", "browser.safebrowsing.downloads.enabled\", false",
        "datareporting.policy.dataSubmissionEnabled\", false", "datareporting.healthreport.uploadEnabled\", false",
        "toolkit.telemetry.enabled\", false", "app.update.disabledForTesting\", true", "app.normandy.enabled\", false",
        "extensions.update.enabled\", false", "extensions.getAddons.cache.enabled\", false", "services.settings.server\", \"http://127.0.0.1:9/\"",
        "browser.shell.checkDefaultBrowser\", false", "browser.startup.homepage_override.mstone\", \"ignore\"",
        "browser.newtabpage.enabled\", false", "browser.startup.page\", 0", "dom.push.connection.enabled\", false",
        "media.gmp-manager.url\", \"http://127.0.0.1:9/\"", "geo.provider.network.url\", \"\"",
        "browser.region.network.url\", \"\"", "signon.rememberSignons\", false", "browser.download.folderList\", 2",
        "browser.download.useDownloadDir\", true", "browser.download.always_ask_before_handling_new_types\", false", NULL};
    for (const char **p = prefs; *p; p++) fprintf(f, "user_pref(\"%s);\n", *p);
    fclose(f);

    pid_t fox = fork();
    if (fox == 0) {
        setenv("MOZ_HEADLESS", "1", 1);
        setenv("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1", 1);
        setenv("MOZ_CRASHREPORTER_DISABLE", "1", 1);   /* its reporter would try to reach Mozilla */
        setenv("MOZ_CRASHREPORTER_NO_REPORT", "1", 1);
        setenv("MOZ_DISABLE_TELEMETRY", "1", 1);
        execl(firefox, firefox, "--headless", "--marionette", "--remote-allow-system-access", "--no-remote", "--profile", profile, "about:blank", (char *)NULL);
        _exit(127);
    }
    bool connected = false;
    for (int i = 0; i < 300 && !connected; i++) {
        mn = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in ma = {.sin_family = AF_INET, .sin_port = htons((uint16_t)mport), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        if (!connect(mn, (struct sockaddr *)&ma, sizeof ma)) connected = true;
        else { close(mn); usleep(100000); }
    }
    CHECK(connected, "Firefox's remote protocol answers");
    char *hello = connected ? mn_read() : NULL;
    free(hello);
    if (connected && command("WebDriver:NewSession", "{\"capabilities\":{\"alwaysMatch\":{\"acceptInsecureCerts\":true}}}")) {
        Buf p = {0};
        buf_str(&p, "{\"path\":");
        quote(&p, extension);
        size_t n = strlen(extension);
        bool packed = n > 4 && !strcmp(extension + n - 4, ".xpi");   /* the signed file: installed for good, signature checked */
        if (!packed) {   /* the core as WebAssembly (Firefox for Android's vault) passes its own tests in this Firefox */
            char url[160];
            snprintf(url, sizeof url, "http://127.0.0.1:%d/wasm/test.html", http_port);
            bool opened = navigate(url), done = false;
            for (int i = 0; opened && i < 8 && !done; i++) done = wait_for("return document.title === 'done';");   /* up to 2 minutes */
            char *out = run_script("return document.getElementById('out').textContent;");
            const char *pass = out ? strstr(out, "vault PASS") : NULL;
            CHECK(done && pass && strstr(out, "\nexit 0"), "the core as WebAssembly passes its tests in Firefox: %s", pass ? "" : out ? out : "no output");
            if (pass) printf("  WebAssembly in Firefox: %.*s\n", (int)strcspn(pass, "\n"), pass);
            const char *cpass = out ? strstr(out, "crypto PASS") : NULL;
            CHECK(done && cpass && strstr(out, "\ncrypto exit 0") && strstr(out, "core.wasm exports clean: 1"),
                  "the crypto vectors pass as WebAssembly in Firefox, and core.wasm exports only vault_* symbols: %s", cpass ? "" : out ? out : "no output");
            if (cpass) printf("  WebAssembly in Firefox: %.*s; core.wasm exports clean\n", (int)strcspn(cpass, "\n"), cpass);
            free(out);
        }
        buf_str(&p, packed ? ",\"temporary\":false}" : ",\"temporary\":true}");
        Json *installed = command("Addon:Install", p.data);
        buf_free(&p);
        CHECK(installed != NULL, packed ? "the signed extension installs for good (Firefox checks Mozilla's signature)" : "the extension installs (temporary, unsigned)");
        if (!installed) goto quit;   /* nothing after it can pass: no waiting out every check */

        CHECK(navigate(login_url), "the login page opens");
        Json *h = command("WebDriver:GetWindowHandle", "{}");
        char page_handle[128] = "";
        if (h && json_string(h, "value")) snprintf(page_handle, sizeof page_handle, "%s", json_string(h, "value"));

        char popup_handle[128] = "";
        CHECK(open_popup(page_handle, popup_handle, sizeof popup_handle), "the extension's popup opens in a tab");
        CHECK(wait_for("return location.protocol === 'moz-extension:' && document.body.textContent.includes('Vault is locked');"), "the popup asks for the master password (the host answered)");
        char *s = run_script("[...document.querySelectorAll('button')].find(b => b.textContent === 'Self-test').click(); return 'sent';");
        free(s);
        bool tested = wait_for("const h = document.getElementById('selftest-state'); return !!h && / passed, 0 failed$/.test(h.textContent);");
        s = tested ? NULL : run_script("const p = document.querySelector('pre.report'); return (p && p.textContent) || document.body.textContent;");
        CHECK(tested, "the popup's self-test passes, the clipboard included: %s", s ? s : "");
        free(s);
        s = run_script("[...document.querySelectorAll('button')].find(b => b.textContent === 'Close').click(); return 'sent';");
        free(s);
        CHECK(wait_for("return document.body.textContent.includes('Vault is locked');"), "Close goes back to the lock");
        s = run_script("const i = document.querySelector('input[type=password]'); i.value = 'wrong'; "
                             "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
        free(s);
        CHECK(wait_for("const m = document.getElementById('message'); return !!m && m.textContent.includes('Wrong master password');"),
              "a wrong password is told");
        s = run_script("const i = document.querySelector('input[type=password]'); i.value = 'fox master password'; "
                       "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
        free(s);
        CHECK(wait_for("return [...document.querySelectorAll('.name')].some(e => e.textContent === 'Local test site');"),
              "unlocked: the login for the page it was opened over is offered");
        press_fill("Local test site");
        switch_to(page_handle);
        CHECK(wait_for("return document.getElementById('u').value === 'tester@example.test' && document.getElementById('p').value === 'first-pass-1!';"),
              "Fill puts the username and password into the page");

        /* the person changes the password on the site and signs in: the extension offers to save the new one */
        run("document.getElementById('p').value = 'second-pass-2!'; document.getElementById('go').click(); return 'sent';");
        CHECK(wait_for("return document.body.textContent.includes('signed in');"), "the form is sent");
        CHECK(save_offered(page_handle, "tester@example.test", popup_handle, sizeof popup_handle), "a sent form is offered for saving");
        CHECK(popup_says("Updated Local test site"), "Save updates the existing login");
        CHECK(vault_holds(path, "Local test site", "second-pass-2!", "first-pass-1!"), "the vault file holds the new password, the old one in its history");

        /* where real pages put their fields: an open shadow root, the username after the password, a username-first
           page beside a search box, and a frame (not filled: the top frame only, on purpose) */
        fill_on(page_handle, "/shadow", "Local test site", popup_handle, sizeof popup_handle);
        switch_to(page_handle);
        CHECK(wait_for("const r = document.querySelector('login-box').shadowRoot; "
                       "return r.getElementById('u').value === 'tester@example.test' && r.getElementById('p').value === 'second-pass-2!';"),
              "a login inside an open shadow root fills");
        fill_on(page_handle, "/after", "Local test site", popup_handle, sizeof popup_handle);
        switch_to(page_handle);
        CHECK(wait_for("return document.getElementById('u').value === 'tester@example.test' && document.getElementById('p').value === 'second-pass-2!';"),
              "a user field after the password fills too");
        fill_on(page_handle, "/first", "Local test site", popup_handle, sizeof popup_handle);
        CHECK(popup_says("filled the username"), "a username-first page: the popup says only the username went in");
        switch_to(page_handle);
        CHECK(wait_for("return document.getElementById('u').value === 'tester@example.test' && document.getElementById('q').value === '';"),
              "the username goes into the username field, not the search box");
        fill_on(page_handle, "/frame", "Local test site", popup_handle, sizeof popup_handle);
        CHECK(popup_says("no login form here"), "a login inside a frame is not filled (the top frame only, on purpose)");
        switch_to(page_handle);
        char *framed = run_script("const d = document.getElementById('f').contentDocument; return d.getElementById('u').value + d.getElementById('p').value;");
        CHECK(framed && !*framed, "the frame's fields stay empty");
        free(framed);

        /* a password change form (current, new, confirm): the new password is offered, not the current one */
        open_page(page_handle, "/change");
        run("document.getElementById('old').value = 'second-pass-2!'; document.getElementById('new').value = 'brand-new-9#'; "
            "document.getElementById('confirm').value = 'brand-new-9#'; document.getElementById('go').click(); return 'sent';");
        CHECK(wait_for("return document.body.textContent.includes('signed in');"), "the change form is sent");
        CHECK(save_offered(page_handle, "tester@example.test", popup_handle, sizeof popup_handle), "a password change is offered for saving");
        CHECK(popup_says("Updated Local test site"), "Save updates the login");
        CHECK(vault_holds(path, "Local test site", "brand-new-9#", "second-pass-2!"), "the vault holds the new password from the change form");

        /* a sign-in with no form: a button's script reads the fields */
        open_page(page_handle, "/app");
        run("document.getElementById('u').value = 'new-user@example.test'; document.getElementById('p').value = 'spa-pass-7$'; "
            "document.getElementById('go').click(); return 'sent';");
        CHECK(wait_for("return document.body.textContent.includes('signed in');"), "the page's script signs in");
        CHECK(save_offered(page_handle, "new-user@example.test", popup_handle, sizeof popup_handle), "a sign-in with no form is offered for saving");
        CHECK(popup_says("Saved"), "Save adds a new login");
        CHECK(vault_holds(path, "new-user@example.test", "spa-pass-7$", NULL), "the vault holds the new login");

        /* re-prompt: the popup asks for the master password before filling, and before updating */
        fill_on(page_handle, "/bank", "Bank (asks again)", popup_handle, sizeof popup_handle);
        CHECK(wait_for("return !!document.querySelector('.save input[type=password]');"), "a login with re-prompt asks for the master password before filling");
        answer_again("not the password");
        CHECK(popup_says("Wrong master password"), "a wrong master password is told");
        switch_to(page_handle);
        char *bank_fields = run_script("return document.getElementById('u').value + document.getElementById('p').value;");
        CHECK(bank_fields && !*bank_fields, "and nothing fills");
        free(bank_fields);
        switch_to(popup_handle);
        press_fill("Bank (asks again)");
        CHECK(wait_for("return !!document.querySelector('.save input[type=password]');"), "Fill asks again");
        answer_again(PW);
        switch_to(page_handle);
        CHECK(wait_for("return document.getElementById('u').value === 'saver@example.test' && document.getElementById('p').value === 'bank-pass-3%';"),
              "the right master password fills it");
        run("document.getElementById('p').value = 'bank-pass-4^'; document.getElementById('go').click(); return 'sent';");
        CHECK(wait_for("return document.body.textContent.includes('signed in');"), "the bank form is sent");
        CHECK(save_offered(page_handle, "saver@example.test", popup_handle, sizeof popup_handle), "the bank's new password is offered for saving");
        CHECK(wait_for("return !!document.querySelector('.save input[type=password]');"), "updating a login with re-prompt asks for the master password");
        answer_again(PW);
        CHECK(popup_says("Updated Bank (asks again)"), "with it, Save updates the login");
        CHECK(vault_holds(path, "Bank (asks again)", "bank-pass-4^", "bank-pass-3%"), "the vault holds the bank's new password");

        /* A content script (here code run in the page's content-script context, where watch.js runs) may
           only report a sign-in; the popup's requests to the core are only the ones it makes. A tab that moves to
           another site while the popup is open gets nothing from Fill. */
        open_page(page_handle, "/login");
        open_popup(page_handle, popup_handle, sizeof popup_handle);
        char *said = run_script("return (async () => { const t = (await browser.tabs.query({})).find(t => /^http:/.test(t.url || '')); "
                                "const r = await browser.tabs.executeScript(t.id, { code: \"browser.runtime.sendMessage({ type: 'ask', "
                                "message: { cmd: 'search', query: '' } }).then(r => JSON.stringify(r))\" }); return r[0]; })();");
        CHECK(said && strstr(said, "refused") && !strstr(said, "Local test site"), "a content script's request for the logins is refused: %s", said ? said : "no answer");
        free(said);
        said = run_script("return (async () => { const s = await browser.runtime.sendMessage({ type: 'ask', message: { cmd: 'search', query: 'Local test site' } }); "
                          "return JSON.stringify(await browser.runtime.sendMessage({ type: 'ask', message: { cmd: 'fill', id: s.items[0].id } })); })();");
        CHECK(said && strstr(said, "refused") && !strstr(said, "password"), "the popup asks the core only what it makes: no password by a bare request: %s", said ? said : "no answer");
        free(said);
        CHECK(wait_for("return [...document.querySelectorAll('.name')].some(e => e.textContent === 'Local test site');"), "the popup over the login page lists its login");
        char moved[128];
        snprintf(moved, sizeof moved, "http://localhost:%d/login", http_port);
        switch_to(page_handle);
        CHECK(navigate(moved), "the page's tab moves to another site (localhost) with the popup open");
        switch_to(popup_handle);
        press_fill("Local test site");
        CHECK(popup_says("the page moved to another site"), "Fill after the tab moved says the page moved");
        switch_to(page_handle);
        char *moved_fields = run_script("return location.host.startsWith('localhost') ? document.getElementById('u').value + document.getElementById('p').value : 'not moved';");
        CHECK(moved_fields && !*moved_fields, "and the other site's fields stay empty: %s", moved_fields ? moved_fields : "no answer");
        free(moved_fields);
        switch_to(popup_handle);
        CHECK(wait_for("const b = document.getElementById('status-bar'); return !!b && b.textContent.includes('Format 4');"),
              "popup shows Format 4 status badge");
        run("document.getElementById('health-btn').click(); return 'clicked';");
        CHECK(wait_for("const p = document.getElementById('health-panel'); return !!p && !p.hidden && p.textContent.includes('need attention') && !p.textContent.includes('spa-pass-7$');"),
              "popup Health button opens offline audit panel with zero password leaks");
        run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Lock').click(); return 'clicked';");
        CHECK(wait_for("return location.protocol === 'moz-extension:' && document.body.textContent.includes('Vault is locked');"), "Lock locks: the popup asks again");

        /* The vault inside Firefox, as on Firefox for Android: a copy of the extension whose platform reads as Android
           (the test's own android.js, run ahead of the extension's scripts) replaces it; the vault file is brought in,
           unlocked, fills, takes a saved sign-in, and a copy of it comes out through Downloads. */
        if (!packed) {
            char android[1300], file[1400];
            snprintf(android, sizeof android, "%s/fx-android", work);
            char copy[6000];
            snprintf(copy, sizeof copy, "rm -rf '%s' '%s/downloads' && mkdir -p '%s/downloads' && cp -r '%s' '%s'", android, work, work, extension, android);
            bool copied = !system(copy);
            snprintf(file, sizeof file, "%s/android.js", android);
            FILE *a = copied ? fopen(file, "w") : NULL;
            if (a) {   /* Android's platform, and no keyboard shortcuts there: Firefox for Android has no commands API */
                fputs("browser.runtime.getPlatformInfo = async () => ({ os: \"android\", arch: \"aarch64\" });\n"
                      "try { delete browser.commands; } catch (e) {}\n"
                      "if (browser.commands) Object.defineProperty(browser, \"commands\", { value: undefined, configurable: true });\n"
                      "window.askCoreForTest = m => VaultCore.ask(m);   // the test reaches the core itself, past background.js\n"
                      "window.endWaitForTest = () => VaultCore.dropFile(VaultCore.PATH + \".wait\");   // a wait's file deleted\n", a);
                fclose(a);
            }
            snprintf(file, sizeof file, "%s/manifest.json", android);
            FILE *mf = fopen(file, "rb");
            char manifest[8192] = "";
            size_t got = mf ? fread(manifest, 1, sizeof manifest - 1, mf) : 0;
            if (mf) fclose(mf);
            manifest[got] = 0;
            char *at = strstr(manifest, "\"wasi.js\"");
            if (at && (mf = fopen(file, "wb"))) { fwrite(manifest, 1, (size_t)(at - manifest), mf); fputs("\"android.js\", ", mf); fputs(at, mf); fclose(mf); }
            command("Marionette:SetContext", "{\"value\":\"chrome\"}");
            char set[1700];
            snprintf(set, sizeof set, "Services.prefs.setStringPref('browser.download.dir', '%s/downloads'); return 'set';", work);
            run(set);
            command("Marionette:SetContext", "{\"value\":\"content\"}");
            command("Addon:Uninstall", "{\"id\":\"vault@jste.org\"}");
            Buf q = {0};
            buf_str(&q, "{\"path\":");
            quote(&q, android);
            buf_str(&q, ",\"temporary\":true}");
            Json *again = a && at ? command("Addon:Install", q.data) : NULL;
            buf_free(&q);
            CHECK(again != NULL, "as on Android: the extension, its platform read as Android, installs");
            open_page(page_handle, "/login");   /* a web page seen by the new copy, as a person browsing */
            CHECK(open_popup(page_handle, popup_handle, sizeof popup_handle) &&
                  wait_for("return document.body.textContent.includes('No vault in Firefox yet');"), "as on Android: no vault yet, make one or open a file");
            /* row 17: Make one for me shows the core's, Use fills the two fields and makes nothing, no clipboard call; after
               its time only Resume shows, nothing of it left; Resume makes a new one */
            run("window.clipUsed = 0; for (const f of ['writeText', 'write']) navigator.clipboard[f] = () => { window.clipUsed++; return Promise.resolve(); }; "
                "window.madeSeconds = 4; [...document.querySelectorAll('button')].find(b => b.textContent === 'Make one for me').click(); return 'clicked';");
            CHECK(wait_for("const m = document.getElementById('made'); return !!m && m.textContent.split('-').length >= 8 && m.textContent.length >= 24 && "
                           "document.getElementById('made-said').textContent.startsWith('about 109 bits');"), "as on Android: Make one for me shows 8 EFF words");
            char *first = run_script("return document.getElementById('made').textContent;");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Use this password').click(); return 'used';");
            CHECK(wait_for("const m = document.getElementById('made').textContent, p = document.querySelectorAll('input[type=password]'); "
                           "return p.length === 2 && p[0].value === m && p[1].value === m && document.body.textContent.includes('No vault in Firefox yet');"),
                  "as on Android: Use this password fills both fields and makes no vault");
            usleep(1500000);   /* a vault made by Use would be on its way by now */
            CHECK(wait_for("return document.body.textContent.includes('No vault in Firefox yet') && !document.body.textContent.includes('Making the vault');"),
                  "as on Android: Use this password fills both fields and makes no vault, a moment later too");
            CHECK(wait_for("return [...document.querySelectorAll('button')].map(b => b.textContent).join() === 'Resume' && "
                           "!document.querySelector('input[type=password]') && !document.getElementById('made');"),
                  "as on Android: after its time only Resume shows");
            char *after = run_script("return document.documentElement.outerHTML;");
            CHECK(first && strlen(first) >= 24 && after && !strstr(after, first),
                  "as on Android: nothing of it left on the popup");
            run("window.madeSeconds = 300; document.querySelector('button').click(); return 'resumed';");
            CHECK(wait_for("const m = document.getElementById('made'); return !!m && m.textContent.split('-').length >= 8 && m.textContent.length >= 24;"), "as on Android: Resume makes one");
            char *second = run_script("return document.getElementById('made').textContent;");
            CHECK(first && second && strcmp(first, second), "as on Android: Resume's is a new one");
            char *clip = run_script("return String(window.clipUsed);");
            CHECK(clip && !strcmp(clip, "0"), "as on Android: no clipboard call on the setup: %s", clip ? clip : "no answer");
            free(first); free(after); free(second); free(clip);
            CHECK(choose_file("#vault-file", path) && wait_for("return document.body.textContent.includes('Vault is locked');"),
                  "as on Android: the vault file is brought in and asks for its master password");
            run("const i = document.querySelector('input[type=password]'); i.value = 'fox master password'; "
                "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
            CHECK(wait_for("return [...document.querySelectorAll('.name')].some(e => e.textContent === 'Local test site');"),
                  "as on Android: unlocked in Firefox, the page's login is offered");
            char *core_key = run_script("return (async () => { const bg = await browser.runtime.getBackgroundPage(); "
                                        "return JSON.stringify(await bg.askCoreForTest({ cmd: 'key' })); })();");
            CHECK(core_key && strstr(core_key, "unknown cmd") && !strstr(core_key, "\"key\""),
                  "as on Android: the core inside Firefox gives no vault key, asked directly (the extension's own set): %s", core_key ? core_key : "no answer");
            free(core_key);
            CHECK(fill_on(page_handle, "/login", "Local test site", popup_handle, sizeof popup_handle), "as on Android: Fill is pressed");
            switch_to(page_handle);
            CHECK(wait_for("return document.getElementById('u').value === 'tester@example.test' && document.getElementById('p').value.length > 0;"),
                  "as on Android: Fill puts the login into the page");
            run("document.getElementById('p').value = 'android-pass-7&'; document.getElementById('go').click(); return 'sent';");
            CHECK(save_offered(page_handle, "tester@example.test", popup_handle, sizeof popup_handle) && popup_says("Updated Local test site"),
                  "as on Android: a sent form is offered and saved into the vault in Firefox");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Save a copy').click(); return 'clicked';");
            snprintf(file, sizeof file, "%s/downloads/passwords.vault", work);
            bool there = false;
            for (int i = 0; i < 100 && !there; i++) { there = !access(file, F_OK); if (!there) usleep(100000); }
            usleep(500000);   /* the download's last write */
            CHECK(there && vault_holds(file, "Local test site", "android-pass-7&", NULL),
                  "as on Android: Save a copy gives a vault file that holds the saved password");
            run("browser.runtime.reload(); return 'reloading';");   /* the extension restarts, as Android stops it */
            usleep(1500000);
            open_page(page_handle, "/login");
            CHECK(open_popup(page_handle, popup_handle, sizeof popup_handle) &&
                  wait_for("return document.body.textContent.includes('Vault is locked');"),
                  "as on Android: restarted, the extension still holds the vault (kept in its storage)");

            /* Growing waits in the vault inside Firefox: 5 wrong master passwords start a wait, its end shown on this
               computer's clock (the core there knows only UTC: the popup sends its zone); a restart keeps it; the right
               password waits too. Then its file is deleted (the reset THREATS.md names) for the rows after. */
            int told = 0;
            for (int i = 0; i < 5; i++) {
                run("document.getElementById('message').textContent = ''; const i = document.querySelector('input[type=password]'); i.value = 'not it'; "
                    "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
                told += popup_says_long("Wrong master password");
            }
            char *said = run_script("return document.getElementById('message').textContent;");
            CHECK(told == 5 && wait_for("const m = document.getElementById('message').textContent.match(/^Wrong master password\\. Wrong 5 times\\. Next try at (\\d\\d):(\\d\\d):(\\d\\d)$/); "
                                        "if (!m) return false; const d = new Date(), now = d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds(); "
                                        "const left = ((+m[1] * 3600 + +m[2] * 60 + +m[3] - now) % 86400 + 86400) % 86400; return left >= 15 && left <= 31;"),
                  "as on Android: the 5th wrong master password starts a 30 s wait, its end on the local clock: %s", said ? said : "");
            free(said);
            run("browser.runtime.reload(); return 'reloading';");
            usleep(1500000);
            open_page(page_handle, "/login");
            CHECK(open_popup(page_handle, popup_handle, sizeof popup_handle) && wait_for("return document.body.textContent.includes('Vault is locked');"),
                  "as on Android: restarted during the wait");
            run("const i = document.querySelector('input[type=password]'); i.value = 'fox master password'; "
                "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
            CHECK(popup_says_long("Wrong 5 times. Next try at "), "as on Android: the wait outlasts a restart, and the right password waits too");
            free(run_script("return (async () => { const bg = await browser.runtime.getBackgroundPage(); await bg.endWaitForTest(); return 'ended'; })();"));

            /* In the vault inside Firefox: the last copy said, a copy checked, a recovery code made
               after the master password (with its page to print), the vault opened by it and a new password set; a new
               vault offers a copy as setup's last step */
            run("const i = document.querySelector('input[type=password]'); i.value = 'fox master password'; "
                "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
            CHECK(wait_for("const c = document.getElementById('copies'); return !!c && c.textContent.includes('last copy');"),
                  "as on Android: the unlocked vault says when the last copy was saved (Save a copy recorded it)");
            CHECK(choose_file("#check-file", file) &&
                  wait_for("const t = document.getElementById('check-title'); return !!t && t.textContent.startsWith('The copy opens') && "
                           "document.querySelector('.report').textContent.includes('the same');"),
                  "as on Android: a kept copy is checked: it opens, and what it holds is compared");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Merge it into this vault').click(); return 'clicked';");
            CHECK(wait_for("const m = document.getElementById('message'); return !!m && m.textContent.startsWith('Merged: 0 new');"),
                  "as on Android: the checked copy merges back (restore), nothing new");
            /* a Bitwarden export protected by a file password (one a Bitwarden client made, test/bitwarden/SOURCE.txt), as
               Import's file picker hands it over: the file password is asked, again after a wrong one, then it imports */
#if __has_embed("bitwarden/bitwarden-password-protected.json")
            static const char bitwarden_export[] = {
#embed "bitwarden/bitwarden-password-protected.json"
                , 0};
#else
            static const char bitwarden_export[] = "";
#endif
            if (bitwarden_export[0]) {
                Buf imp = {0};
                buf_str(&imp, "importIn(new File([");
                quote(&imp, bitwarden_export);
                buf_str(&imp, "], 'bitwarden_export.json')); return 'started';");
                run(imp.data);
                buf_free(&imp);
                CHECK(wait_for("const b = document.querySelector('.save'); return !!b && b.textContent.includes('protected by a file password');"),
                      "as on Android: a protected Bitwarden export asks for its file password");
                run("const i = document.querySelector('.save input[type=password]'); i.value = 'not it'; "
                    "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
                CHECK(wait_long("const b = document.querySelector('.save'); return !!b && b.textContent.includes('Wrong file password');"),
                      "as on Android: a wrong file password asks again");
                run("const i = document.querySelector('.save input[type=password]'); i.value = 'pass'; "
                    "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
                CHECK(popup_says_long("Imported 2 new and 0 newer items and folders from the password-protected Bitwarden export"),
                      "as on Android: the right file password imports it");
            } else printf("SKIP as on Android: a protected Bitwarden export: test/bitwarden/bitwarden-password-protected.json is not here (GPL-3.0 test data: test/bitwarden/SOURCE.txt)\n");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Recovery code').click(); return 'clicked';");
            CHECK(wait_for("return !!document.querySelector('.save input[type=password]');"), "as on Android: a recovery code asks the master password first");
            run("const i = document.querySelector('.save input[type=password]'); i.value = 'not it'; "
                "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';");
            CHECK(popup_says_long("Wrong master password: no code made"), "as on Android: a wrong master password makes no code");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Recovery code').click(); return 'clicked';");
            wait_for("return !!document.querySelector('.save input[type=password]');");
            answer_again(PW);
            CHECK(wait_long("const c = document.getElementById('recovery-code'); return !!c && /^[0-9A-Z]{4}(-[0-9A-Z]{4}){13}$/.test(c.textContent) && "
                           "document.querySelector('.sheet').textContent.includes(c.textContent) && "
                           "document.querySelector('.sheet').textContent.includes('Where to keep it') && "
                           "getComputedStyle(document.querySelector('.sheet')).display === 'none';"),
                  "as on Android: the code is shown once, with its page to print (hidden on screen)");
            char *code = run_script("return document.getElementById('recovery-code').textContent;");
            char made[VAULT_CODE_TEXT] = "";
            if (code) { snprintf(made, sizeof made, "%.*s", VAULT_CODE_TEXT - 1, code); free(code); }
            run("[...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Written down or printed')).click(); return 'clicked';");
            CHECK(popup_says_long("The new recovery code is in force"), "as on Android: the code is put in force once written down or printed");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Lock').click(); return 'clicked';");
            wait_for("return document.body.textContent.includes('Vault is locked');");
            run("[...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Forgot it?')).click(); return 'clicked';");
            char typed[400];
            snprintf(typed, sizeof typed, "const i = document.getElementById('code'); i.value = '%s'; "
                     "i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); return 'sent';", made);
            if (wait_for("return !!document.getElementById('code');")) run(typed);
            CHECK(strlen(made) == VAULT_CODE_TEXT - 1 && wait_long("return document.body.textContent.includes('a new master password');"),
                  "as on Android: the recovery code opens the vault and a new master password is asked (%s)", made);
            run("const i = document.querySelectorAll('input[type=password]'); i[0].value = i[1].value = 'fox master password'; "
                "[...document.querySelectorAll('button')].find(b => b.textContent.startsWith('Set the new')).click(); return 'clicked';");
            CHECK(popup_says_long("The new master password opens the vault"), "as on Android: the new master password is set");

            /* a new vault: the copy is offered as setup's last step */
            command("Addon:Uninstall", "{\"id\":\"vault@jste.org\"}");
            buf_str(&q, "{\"path\":");
            quote(&q, android);
            buf_str(&q, ",\"temporary\":true}");
            again = command("Addon:Install", q.data);
            buf_free(&q);
            open_page(page_handle, "/login");
            CHECK(again && open_popup(page_handle, popup_handle, sizeof popup_handle) &&
                  wait_for("return document.body.textContent.includes('No vault in Firefox yet');"), "as on Android: installed again, no vault yet");
            run("const i = document.querySelectorAll('input[type=password]'); i[0].value = i[1].value = 'second fox vault'; "
                "[...document.querySelectorAll('button')].find(b => b.textContent === 'Make a new vault').click(); return 'clicked';");
            CHECK(wait_long("return document.body.textContent.includes('One more step: a copy away from this phone');"),
                  "as on Android: making a vault ends with a copy elsewhere offered");
            run("[...document.querySelectorAll('button')].find(b => b.textContent === 'Save a copy now').click(); return 'clicked';");
            CHECK(wait_for("const c = document.getElementById('copies'); return !!c && c.textContent.includes('last copy');"),
                  "as on Android: the copy offered at setup is saved and recorded");
        }
    quit:
        command("Marionette:Quit", "{\"flags\":[\"eForceQuit\"]}");
    }
    if (connected) close(mn);
    kill(fox, SIGTERM);
    for (int i = 0; i < 50 && waitpid(fox, NULL, WNOHANG) == 0; i++) usleep(100000);
    kill(fox, SIGKILL);
    waitpid(fox, NULL, 0);
    unlink(host_manifest);
    if (had) rename(backup, host_manifest);
    arena_wipe(&replies);
    if (failures) { printf("firefox FAIL %d of %d\n", failures, checks); return 1; }
    printf("firefox PASS %d checks (Firefox headless, scratch profile, outside traffic to a dead proxy)\n", checks);
    return 0;
}
