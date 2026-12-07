#include "tools.h"
#include "nfc.h"
#include "crypto.h"
#include "wordlist_eff.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* ---- passwords ---- */

const GenOptions GEN_DEFAULT = {.length = 20, .upper = true, .lower = true, .digits = true, .special = true,
                                .min_numbers = 1, .min_special = 1, .separator = '-', .capitalize = true, .number = true};

static void without(char *set, const char *drop)
{
    char *w = set;
    for (char *r = set; *r; r++) if (!strchr(drop, *r)) *w++ = *r;
    *w = 0;
}

static bool pick(const char *set, char *out)
{
    uint32_t i;
    if (!random_below((uint32_t)strlen(set), &i)) return false;
    *out = set[i];
    return true;
}

bool generate(const GenOptions *o, char *out, size_t size, double *bits)
{
    if (o->words > 0) {
        int words = o->words > 20 ? 20 : o->words;
        uint32_t with_number = 0, digit = 0;
        if (o->number && (!random_below((uint32_t)words, &with_number) || !random_below(10, &digit))) return false;
        size_t n = 0;
        for (int w = 0; w < words; w++) {
            uint32_t idx = 0;
            if (!random_below(EFF_WORD_COUNT, &idx)) { wipe(out, size); return false; }
            const char *word = eff_word_at(idx);
            size_t wl = strlen(word);
            size_t need = (w && o->separator ? 1 : 0) + wl + (o->number && (uint32_t)w == with_number ? 2 : 1);
            if (n + need > size) { wipe(out, size); return false; }
            if (w && o->separator) out[n++] = o->separator;
            for (size_t k = 0; k < wl; k++)
                out[n++] = (k == 0 && o->capitalize) ? (char)toupper((unsigned char)word[k]) : word[k];
            if (o->number && (uint32_t)w == with_number) out[n++] = (char)('0' + digit);
        }
        out[n] = 0;
        if (bits) *bits = words * log2((double)EFF_WORD_COUNT) + (o->number ? log2(10.0 * words) : 0);
        return true;
    }
    char upper[32] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", lower[32] = "abcdefghijklmnopqrstuvwxyz", digits[16] = "0123456789";
    const char *special = "!@#$%^&*";
    if (o->avoid_ambiguous) { without(upper, "IO"); without(lower, "l"); without(digits, "01"); }
    char all[100] = "";
    if (o->upper) strcat(all, upper);
    if (o->lower) strcat(all, lower);
    if (o->digits) strcat(all, digits);
    if (o->special) strcat(all, special);
    if (!*all) return false;
    int need_digits = o->digits ? (o->min_numbers > 1 ? o->min_numbers : 1) : 0;
    int need_special = o->special ? (o->min_special > 1 ? o->min_special : 1) : 0;
    int required = (o->upper ? 1 : 0) + (o->lower ? 1 : 0) + need_digits + need_special;
    int length = o->length < 5 ? 5 : o->length > 128 ? 128 : o->length;
    if (length < required) length = required > 128 ? 128 : required;
    if ((size_t)length >= size) return false;
    int n = 0;
    bool ok = true;
    if (o->upper) ok = ok && pick(upper, &out[n++]);
    if (o->lower) ok = ok && pick(lower, &out[n++]);
    for (int i = 0; i < need_digits && n < length; i++) ok = ok && pick(digits, &out[n++]);
    for (int i = 0; i < need_special && n < length; i++) ok = ok && pick(special, &out[n++]);
    while (ok && n < length) ok = pick(all, &out[n++]);
    for (int i = length - 1; ok && i > 0; i--) {   /* Fisher-Yates, so the required ones sit anywhere */
        uint32_t j;
        ok = random_below((uint32_t)i + 1, &j);
        if (!ok) break;
        char t = out[i]; out[i] = out[j]; out[j] = t;
    }
    out[length] = 0;
    if (!ok) { wipe(out, size); return false; }
    if (bits) *bits = length * log2((double)strlen(all));
    return true;
}

/* A time in plain words: "about 3 hours", "about 17 quadrillion years" (short-scale names; no exponents). */
static void time_said(double seconds, char *out, size_t size)
{
    static const char *const scale[] = {"", " thousand", " million", " billion", " trillion", " quadrillion", " quintillion",
                                        " sextillion", " septillion", " octillion", " nonillion", " decillion"};
    const double year = 365.25 * 86400;
    if (seconds < 60) { snprintf(out, size, "less than a minute"); return; }
    if (seconds < 3600) { snprintf(out, size, "about %.0f minutes", seconds / 60); return; }
    if (seconds < 86400) { snprintf(out, size, "about %.0f hours", seconds / 3600); return; }
    if (seconds < year) { snprintf(out, size, "about %.0f days", seconds / 86400); return; }
    double y = seconds / year;
    size_t k = 0;
    while (y >= 1000 && k + 1 < sizeof scale / sizeof *scale) { y /= 1000; k++; }
    if (y >= 1000) snprintf(out, size, "more than a thousand decillion years");
    else snprintf(out, size, "about %.0f%s years", y, scale[k]);
}

bool master_generate(bool characters, char *out, size_t size, double *bits, char *said, size_t said_size)
{
    GenOptions o = GEN_DEFAULT;
    if (characters) o.length = MASTER_CHARACTERS;
    else o.words = MASTER_WORDS;
    double b;
    if (!generate(&o, out, size, &b)) return false;
    char t[80];
    time_said(exp2(b - 1) / MASTER_CARD_GUESSES, t, sizeof t);   /* on average half the space */
    snprintf(said, said_size, "about %.0f bits: a single 4070-class graphics card would need %s on average to guess it "
             "(an ESTIMATE: %d guesses a second)", floor(b), t, MASTER_CARD_GUESSES);
    if (bits) *bits = b;
    return true;
}

/* ---- authenticator codes (RFC 4226, RFC 6238) ---- */

static size_t base32_decode(const char *s, uint8_t *out, size_t room)
{
    uint32_t acc = 0;
    int have = 0;
    size_t n = 0;
    for (; *s; s++) {
        char c = (char)toupper((unsigned char)*s);
        int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= '2' && c <= '7' ? c - '2' + 26 : -1;
        if (c == ' ' || c == '-' || c == '=') continue;
        if (v < 0) return 0;
        acc = acc << 5 | (uint32_t)v;
        have += 5;
        if (have >= 8) { if (n == room) return 0; out[n++] = (uint8_t)(acc >> (have - 8)); have -= 8; }
    }
    return n;
}

static void url_decode(const char *s, size_t n, char *out, size_t size)
{
    size_t w = 0;
    for (size_t i = 0; i < n && w + 1 < size; i++) {
        if (s[i] == '%' && i + 2 < n && isxdigit((unsigned char)s[i+1]) && isxdigit((unsigned char)s[i+2])) {
            char hex[3] = {s[i+1], s[i+2], 0};
            out[w++] = (char)strtol(hex, NULL, 16);
            i += 2;
        } else out[w++] = s[i] == '+' ? ' ' : s[i];
    }
    out[w] = 0;
}

bool totp_code(const char *secret, int64_t t, char *code, size_t size, int *seconds_left, int *period_out)
{
    if (!secret || !*secret) return false;
    char key32[512] = "", algorithm[16] = "SHA1";
    int digits = 6, period = 30;
    bool steam = false;
    if (!strncasecmp(secret, "steam://", 8)) { steam = true; snprintf(key32, sizeof key32, "%s", secret + 8); digits = 5; }
    else if (!strncasecmp(secret, "otpauth://", 10)) {
        if (strncasecmp(secret + 10, "totp/", 5)) return false;   /* counter-based codes need a counter we do not keep */
        const char *q = strchr(secret, '?');
        for (q = q ? q + 1 : NULL; q && *q;) {
            const char *amp = strchr(q, '&'), *end = amp ? amp : q + strlen(q), *eq = memchr(q, '=', (size_t)(end - q));
            if (eq) {
                char value[512];
                url_decode(eq + 1, (size_t)(end - eq - 1), value, sizeof value);
                size_t kn = (size_t)(eq - q);
                if (kn == 6 && !strncasecmp(q, "secret", 6)) snprintf(key32, sizeof key32, "%s", value);
                else if (kn == 9 && !strncasecmp(q, "algorithm", 9)) snprintf(algorithm, sizeof algorithm, "%.15s", value);
                else if (kn == 6 && !strncasecmp(q, "digits", 6)) digits = atoi(value);
                else if (kn == 6 && !strncasecmp(q, "period", 6)) period = atoi(value);
                else if (kn == 6 && !strncasecmp(q, "issuer", 6) && !strcasecmp(value, "steam")) steam = true;
                wipe(value, sizeof value);
            }
            q = amp ? amp + 1 : NULL;
        }
        if (steam) digits = 5;
    } else snprintf(key32, sizeof key32, "%s", secret);
    if (digits < 5 || digits > 10 || period < 1 || period > 3600) { wipe(key32, sizeof key32); return false; }
    uint8_t key[320], counter[8], mac[64];
    size_t key_size = base32_decode(key32, key, sizeof key);
    wipe(key32, sizeof key32);
    if (!key_size) return false;
    uint64_t c = (uint64_t)(t / period);
    for (int i = 7; i >= 0; i--) { counter[i] = (uint8_t)c; c >>= 8; }
    size_t mac_size;
    if (!strcasecmp(algorithm, "SHA256")) { hmac_sha256(key, key_size, counter, 8, mac); mac_size = 32; }
    else if (!strcasecmp(algorithm, "SHA512")) { hmac_sha512(key, key_size, counter, 8, mac); mac_size = 64; }
    else { hmac_sha1(key, key_size, counter, 8, mac); mac_size = 20; }
    int offset = mac[mac_size - 1] & 0x0f;
    uint32_t bin = (uint32_t)(mac[offset] & 0x7f) << 24 | (uint32_t)mac[offset+1] << 16 | (uint32_t)mac[offset+2] << 8 | mac[offset+3];
    wipe(key, sizeof key); wipe(mac, sizeof mac);
    if ((size_t)digits >= size) return false;
    if (steam) {
        static const char alphabet[] = "23456789BCDFGHJKMNPQRTVWXY";
        for (int i = 0; i < 5; i++) { code[i] = alphabet[bin % 26]; bin /= 26; }
        code[5] = 0;
    } else {
        uint64_t mod = 1;
        for (int i = 0; i < digits; i++) mod *= 10;
        snprintf(code, size, "%0*llu", digits, (unsigned long long)(bin % mod));
    }
    if (seconds_left) *seconds_left = period - (int)(((t % period) + period) % period);
    if (period_out) *period_out = period;
    return true;
}

/* ---- addresses ---- */

static const char *after_scheme(const char *uri)
{
    size_t n = strspn(uri, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.");
    return n && isalpha((unsigned char)uri[0]) && !strncmp(uri + n, "://", 3) ? uri + n + 3 : uri;
}

bool uri_host(const char *uri, char *host, size_t size)
{
    if (!uri) return false;
    const char *p = after_scheme(uri);
    const char *end = p + strcspn(p, "/?#\\");   /* a browser reads \ as / in a web address */
    for (const char *c = p; c < end; c++) if ((unsigned char)*c <= ' ' || *c == 0x7f) return false;
    for (const char *c = end; c > p; c--) if (c[-1] == '@') { p = c; break; }   /* the userinfo ends at the last @ */
    const char *stop;
    if (*p == '[') { stop = memchr(p, ']', (size_t)(end - p)); stop = stop ? stop + 1 : end; }
    else { stop = memchr(p, ':', (size_t)(end - p)); if (!stop) stop = end; }
    size_t n = (size_t)(stop - p);
    if (!n || n >= size) return false;
    for (size_t i = 0; i < n; i++) host[i] = (char)tolower((unsigned char)p[i]);
    host[n] = 0;
    if (n && host[n - 1] == '.') host[n - 1] = 0;   /* "example.com." is example.com */
    return host[0] != 0;
}

/* host[:port] with the scheme's default port dropped (https://a.test:443 is https://a.test) */
static void host_and_port(const char *uri, char *out, size_t size)
{
    const char *p = after_scheme(uri);
    bool https = p - uri == 8 && !strncasecmp(uri, "https", 5), http = p - uri == 7 && !strncasecmp(uri, "http", 4);
    const char *end = p + strcspn(p, "/?#\\");
    for (const char *c = end; c > p; c--) if (c[-1] == '@') { p = c; break; }
    size_t n = (size_t)(end - p) < size - 1 ? (size_t)(end - p) : size - 1;
    for (size_t i = 0; i < n; i++) out[i] = (char)tolower((unsigned char)p[i]);
    out[n] = 0;
    char *colon = strrchr(out, ':');
    if (colon && !strchr(colon, ']') && ((https && !strcmp(colon, ":443")) || (http && !strcmp(colon, ":80")))) *colon = 0;
}

/* host is domain, or under it ("a.b.example.com" under "example.com"; never "badexample.com") */
static bool under(const char *host, const char *domain)
{
    size_t h = strlen(host), d = strlen(domain);
    return h == d ? !strcmp(host, domain) : h > d && host[h - d - 1] == '.' && !strcmp(host + h - d, domain);
}

/* Pages where other people's content sits under a company's own name: a login for the company is not offered there
   (Bitwarden's DomainMatchBlacklist holds script.google.com; sites.google.com is the same kind of place). */
static const char *const BLOCKED[] = {"script.google.com", "sites.google.com"};

/* Domains one company owns, a login for one offered on the others (groups chosen here after Bitwarden's global equivalent
   domains: only companies whose one sign-in serves all of them). */
static const char *const EQUIVALENT[][8] = {
    {"google.com", "youtube.com", "gmail.com", NULL},
    {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "hotmail.com", "skype.com", NULL},
    {"apple.com", "icloud.com", NULL},
};

static int group_of(const char *host)
{
    for (size_t g = 0; g < sizeof EQUIVALENT / sizeof *EQUIVALENT; g++)
        for (const char *const *d = EQUIVALENT[g]; *d; d++) if (under(host, *d)) return (int)g;
    return -1;
}

/* The default rule without the Public Suffix List (it comes under a licence, MPL-2.0, so it is left out): a login matches its own host and the
   hosts under it, with a leading "www." dropped, and across a group of one company's domains. Never a sibling under
   a shared suffix (alice.github.io's login is not offered on bob.github.io). */
static bool same_site(const char *login_host, const char *page_host)
{
    const char *l = login_host;
    if (!strncmp(l, "www.", 4) && strchr(l + 4, '.')) l += 4;
    for (size_t i = 0; i < sizeof BLOCKED / sizeof *BLOCKED; i++)
        if (under(page_host, BLOCKED[i]) && !under(l, BLOCKED[i])) return false;
    if (under(page_host, l)) return true;
    int g = group_of(l);
    return g >= 0 && g == group_of(page_host);
}

/* Rule 4's regular expressions: JavaScript's syntax with flag i, matched in time linear in the page's length whatever
   the pattern (a Pike VM: every alternative is followed at once, nothing backtracks). What JavaScript refuses (a
   quantifier with nothing to repeat, a range out of order, an unclosed group) and what this does not take (lookaround,
   back-references, named groups, \u, \c and \p escapes, a program over RX_MAX instructions) matches nothing. Text is
   matched byte by byte, letters folded in ASCII. */
enum { RX_MAX = 65536, RX_NODES = 4096, RX_CLASSES = 2048, RX_DEPTH = 64 };   /* RX_MAX: steps once repetition is written out */
typedef enum { N_CLASS, N_BOL, N_EOL, N_WORDB, N_NWORDB, N_EMPTY, N_CAT, N_ALT, N_REPEAT } RxKind;
typedef struct { uint8_t kind; uint16_t cls; int a, b, min, max; } RxNode;   /* max -1: no bound */
typedef enum { I_CLASS, I_SPLIT, I_JMP, I_BOL, I_EOL, I_WORDB, I_NWORDB, I_MATCH } RxOp;
typedef struct { uint8_t op; uint16_t cls; int x, y; } RxInst;
typedef struct {
    RxNode node[RX_NODES];
    int nodes;
    uint8_t set[RX_CLASSES][32];
    int sets;
    RxInst prog[RX_MAX];
    int n, depth;
    long calls;   /* rx_gen's steps, counted: a repeat of a body that writes nothing still takes time */
    const char *p;
    bool bad;
} Rx;

static int rx_node(Rx *r, RxKind kind, int a, int b)
{
    if (r->nodes == RX_NODES) { r->bad = true; return 0; }
    r->node[r->nodes] = (RxNode){.kind = (uint8_t)kind, .a = a, .b = b};
    return r->nodes++;
}

static int rx_new_set(Rx *r)
{
    if (r->sets == RX_CLASSES) { r->bad = true; return 0; }
    memset(r->set[r->sets], 0, 32);
    return r->sets++;
}
static void rx_add(Rx *r, int s, int c)   /* c and, for a letter, its other case */
{
    r->set[s][c >> 3] |= (uint8_t)(1 << (c & 7));
    if (isalpha(c) && c < 128) {
        int o = islower(c) ? toupper(c) : tolower(c);
        r->set[s][o >> 3] |= (uint8_t)(1 << (o & 7));
    }
}
static void rx_add_named(Rx *r, int s, char e)   /* \d \w \s and their capitals */
{
    for (int c = 0; c < 256; c++) {
        bool in = e == 'd' || e == 'D' ? (c >= '0' && c <= '9')
                : e == 'w' || e == 'W' ? (c < 128 && (isalnum(c) || c == '_'))
                : (c == ' ' || (c >= '\t' && c <= '\r'));
        if (in != (e >= 'A' && e <= 'Z')) r->set[s][c >> 3] |= (uint8_t)(1 << (c & 7));
    }
}
static int rx_one_char(Rx *r, int c)
{
    int s = rx_new_set(r);
    rx_add(r, s, c);
    int n = rx_node(r, N_CLASS, 0, 0);
    r->node[n].cls = (uint16_t)s;
    return n;
}

static int rx_hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

/* An escape's character (after the backslash), or -1 when it is a class letter, an assertion or not taken. */
static int rx_escaped(Rx *r, bool in_class)
{
    char e = *r->p++;
    switch (e) {
    case 't': return '\t';
    case 'n': return '\n';
    case 'r': return '\r';
    case 'v': return '\v';
    case 'f': return '\f';
    case '0': if (*r->p >= '0' && *r->p <= '9') { r->bad = true; return -1; } return 0;
    case 'b': if (in_class) return '\b'; return -1;
    case 'x': {
        int h = rx_hexval(r->p[0]), l = h >= 0 ? rx_hexval(r->p[1]) : -1;
        if (l < 0) return 'x';   /* JavaScript reads a bad \x as the letter */
        r->p += 2;
        return h * 16 + l;
    }
    case 'u': case 'c': case 'p': case 'P': case 'k': r->bad = true; return -1;
    case '\0': r->bad = true; r->p--; return -1;
    default:
        if (e >= '1' && e <= '9') { r->bad = true; return -1; }   /* a back-reference */
        return (unsigned char)e;
    }
}

static bool rx_quantifier_at(const char *p, int *min, int *max, const char **end)   /* {n}, {n,}, {n,m} */
{
    if (*p != '{' || !isdigit((unsigned char)p[1])) return false;
    char *e;
    long a = strtol(p + 1, &e, 10), b = a;
    if (*e == ',') { if (isdigit((unsigned char)e[1])) b = strtol(e + 1, &e, 10); else { b = -1; e++; } }
    if (*e != '}') return false;
    if (a > RX_MAX || b > RX_MAX) { a = RX_MAX + 1; b = b < 0 ? -1 : RX_MAX + 1; }
    *min = (int)a;
    *max = (int)b;
    *end = e + 1;
    return true;
}

static int rx_alternation(Rx *r);

static int rx_class_atom(Rx *r)   /* after '[' */
{
    int s = rx_new_set(r);
    bool negate = *r->p == '^';
    if (negate) r->p++;
    while (!r->bad && *r->p && *r->p != ']') {
        int lo;
        if (*r->p == '\\') {
            r->p++;
            char e = *r->p;
            if (strchr("dDwWsS", e) && e) { r->p++; rx_add_named(r, s, e); continue; }
            lo = rx_escaped(r, true);
            if (lo < 0) { r->bad = true; break; }
        } else lo = (unsigned char)*r->p++;
        if (*r->p == '-' && r->p[1] && r->p[1] != ']') {
            r->p++;
            int hi;
            if (*r->p == '\\') {
                r->p++;
                if (strchr("dDwWsS", *r->p) && *r->p) { r->bad = true; break; }   /* a range to a class: refused here */
                hi = rx_escaped(r, true);
                if (hi < 0) { r->bad = true; break; }
            } else hi = (unsigned char)*r->p++;
            if (hi < lo) { r->bad = true; break; }   /* JavaScript: range out of order */
            for (int c = lo; c <= hi; c++) rx_add(r, s, c);
        } else rx_add(r, s, lo);
    }
    if (*r->p != ']') { r->bad = true; return 0; }
    r->p++;
    if (negate) for (int i = 0; i < 32; i++) r->set[s][i] = (uint8_t)~r->set[s][i];
    int n = rx_node(r, N_CLASS, 0, 0);
    r->node[n].cls = (uint16_t)s;
    return n;
}

static int rx_atom(Rx *r, bool *assertion)
{
    *assertion = false;
    char c = *r->p;
    int min, max;
    const char *end;
    if (c == '(') {
        if (++r->depth > RX_DEPTH) { r->bad = true; return 0; }
        r->p++;
        if (*r->p == '?') {
            if (r->p[1] != ':') { r->bad = true; return 0; }   /* lookaround, named groups */
            r->p += 2;
        }
        int inner = rx_alternation(r);
        if (*r->p != ')') { r->bad = true; return 0; }
        r->p++;
        r->depth--;
        return inner;
    }
    if (c == '[') { r->p++; return rx_class_atom(r); }
    if (c == '.') {
        r->p++;
        int s = rx_new_set(r);
        for (int i = 0; i < 256; i++) if (i != '\n' && i != '\r') r->set[s][i >> 3] |= (uint8_t)(1 << (i & 7));
        int n = rx_node(r, N_CLASS, 0, 0);
        r->node[n].cls = (uint16_t)s;
        return n;
    }
    if (c == '^') { r->p++; *assertion = true; return rx_node(r, N_BOL, 0, 0); }
    if (c == '$') { r->p++; *assertion = true; return rx_node(r, N_EOL, 0, 0); }
    if (c == '\\') {
        r->p++;
        char e = *r->p;
        if (e == 'b' || e == 'B') { r->p++; *assertion = true; return rx_node(r, e == 'b' ? N_WORDB : N_NWORDB, 0, 0); }
        if (e && strchr("dDwWsS", e)) {
            r->p++;
            int s = rx_new_set(r);
            rx_add_named(r, s, e);
            int n = rx_node(r, N_CLASS, 0, 0);
            r->node[n].cls = (uint16_t)s;
            return n;
        }
        int ch = rx_escaped(r, false);
        return ch < 0 ? (r->bad = true, 0) : rx_one_char(r, ch);
    }
    if (c == '*' || c == '+' || c == '?' || c == ')' || rx_quantifier_at(r->p, &min, &max, &end)) { r->bad = true; return 0; }
    r->p++;
    return rx_one_char(r, (unsigned char)c);
}

/* n without the empty step a group's sequence starts with */
static int rx_core(const Rx *r, int n)
{
    while (r->node[n].kind == N_CAT && r->node[r->node[n].a].kind == N_EMPTY) n = r->node[n].b;
    return n;
}

static int rx_sequence(Rx *r)
{
    int seq = rx_node(r, N_EMPTY, 0, 0);
    while (!r->bad && *r->p && *r->p != '|' && *r->p != ')') {
        bool assertion;
        int a = rx_atom(r, &assertion);
        if (r->bad) break;
        int min = -2, max = 0;
        const char *end;
        char q = *r->p;
        if (q == '*') { min = 0; max = -1; r->p++; }
        else if (q == '+') { min = 1; max = -1; r->p++; }
        else if (q == '?') { min = 0; max = 1; r->p++; }
        else if (rx_quantifier_at(r->p, &min, &max, &end)) { r->p = end; if (max >= 0 && max < min) { r->bad = true; break; } }
        if (min != -2) {
            if (assertion) { r->bad = true; break; }   /* JavaScript: nothing to repeat */
            if (*r->p == '?') r->p++;   /* lazy: the same pages match */
            if (*r->p == '*' || *r->p == '+' || *r->p == '?' || rx_quantifier_at(r->p, &(int){0}, &(int){0}, &end)) { r->bad = true; break; }
            if (min > RX_MAX || max > RX_MAX) { r->bad = true; break; }
            int core = rx_core(r, a);
            bool star = r->node[core].kind == N_REPEAT && r->node[core].min == 0 && r->node[core].max < 0;
            if (!star || max == 0) {   /* a star repeated is that star: (x*)+ and (x*){300} match what x* matches */
                int rep = rx_node(r, N_REPEAT, a, 0);
                r->node[rep].min = min;
                r->node[rep].max = max;
                a = rep;
            }
        }
        seq = rx_node(r, N_CAT, seq, a);
    }
    return seq;
}

static int rx_alternation(Rx *r)
{
    int left = rx_sequence(r);
    while (!r->bad && *r->p == '|') {
        r->p++;
        left = rx_node(r, N_ALT, left, rx_sequence(r));
    }
    return left;
}

static int rx_emit(Rx *r, RxOp op, int x, int y)
{
    if (r->n == RX_MAX) { r->bad = true; return 0; }
    r->prog[r->n] = (RxInst){.op = (uint8_t)op, .x = x, .y = y};
    return r->n++;
}

static void rx_gen(Rx *r, int n)
{
    if (r->bad) return;
    if (++r->calls > 4L * RX_MAX) { r->bad = true; return; }
    RxNode *d = &r->node[n];
    switch (d->kind) {
    case N_CLASS: { int i = rx_emit(r, I_CLASS, 0, 0); r->prog[i].cls = d->cls; return; }
    case N_BOL: rx_emit(r, I_BOL, 0, 0); return;
    case N_EOL: rx_emit(r, I_EOL, 0, 0); return;
    case N_WORDB: rx_emit(r, I_WORDB, 0, 0); return;
    case N_NWORDB: rx_emit(r, I_NWORDB, 0, 0); return;
    case N_EMPTY: return;
    case N_CAT: rx_gen(r, d->a); rx_gen(r, d->b); return;
    case N_ALT: {
        int split = rx_emit(r, I_SPLIT, 0, 0);
        r->prog[split].x = r->n;
        rx_gen(r, d->a);
        int jump = rx_emit(r, I_JMP, 0, 0);
        r->prog[split].y = r->n;
        rx_gen(r, d->b);
        r->prog[jump].x = r->n;
        return;
    }
    case N_REPEAT: {
        int a = d->a, min = d->min, max = d->max;
        if (min == 1 && max < 0) {   /* one or more, without a second copy: L: body; split L, out */
            int start = r->n;
            rx_gen(r, a);
            rx_emit(r, I_SPLIT, start, r->n + 1);
            return;
        }
        for (int i = 0; i < min && !r->bad; i++) rx_gen(r, a);
        if (max < 0) {   /* L: split body, out; body; jmp L */
            int split = rx_emit(r, I_SPLIT, 0, 0);
            r->prog[split].x = r->n;
            rx_gen(r, a);
            rx_emit(r, I_JMP, split, 0);
            r->prog[split].y = r->n;
        } else {   /* each optional copy: split body, out; the outs chained through y until the end is known */
            int chain = -1;
            for (int i = min; i < max && !r->bad; i++) {
                int split = rx_emit(r, I_SPLIT, 0, chain);
                r->prog[split].x = r->n;
                chain = split;
                rx_gen(r, a);
            }
            while (chain >= 0 && !r->bad) { int prev = r->prog[chain].y; r->prog[chain].y = r->n; chain = prev; }
        }
        return;
    }
    }
}

static bool rx_word(int c) { return c >= 0 && c < 128 && (isalnum(c) || c == '_'); }

/* The threads at pc for position i of s (n bytes), following jumps, splits and assertions; each pc once a position. */
static void rx_follow(const Rx *r, int pc, const unsigned char *s, size_t n, size_t i, int *list, int *count, unsigned *seen,
                   unsigned mark, int *stack)
{
    int top = 0;
    stack[top++] = pc;
    while (top) {
        pc = stack[--top];
        if (seen[pc] == mark) continue;
        seen[pc] = mark;
        const RxInst *in = &r->prog[pc];
        int before = i ? s[i - 1] : -1, after = i < n ? s[i] : -1;
        switch (in->op) {
        case I_JMP: stack[top++] = in->x; break;
        case I_SPLIT: stack[top++] = in->y; stack[top++] = in->x; break;
        case I_BOL: if (i == 0) stack[top++] = pc + 1; break;
        case I_EOL: if (i == n) stack[top++] = pc + 1; break;
        case I_WORDB: if (rx_word(before) != rx_word(after)) stack[top++] = pc + 1; break;
        case I_NWORDB: if (rx_word(before) == rx_word(after)) stack[top++] = pc + 1; break;
        default: list[(*count)++] = pc;
        }
    }
}

/* The pattern (JavaScript, flag i) found anywhere in text. */
static bool rx_reads(const char *pattern)   /* JavaScript's syntax, within RX_MAX steps */
{
    Rx *r = calloc(1, sizeof *r);
    if (!r) return false;
    r->p = pattern;
    int root = rx_alternation(r);
    if (*r->p) r->bad = true;
    rx_gen(r, root);
    bool reads = !r->bad;
    free(r);
    return reads;
}

static bool rx_search(const char *pattern, const char *text)
{
    Rx *r = calloc(1, sizeof *r);
    if (!r) return false;
    r->p = pattern;
    int root = rx_alternation(r);
    if (*r->p) r->bad = true;   /* an unopened ')' */
    rx_gen(r, root);
    rx_emit(r, I_MATCH, 0, 0);
    bool hit = false;
    int *base = r->bad ? NULL : malloc(sizeof(int) * (4 * (size_t)r->n + 1));
    unsigned *seen = base ? calloc((size_t)r->n, sizeof *seen) : NULL;
    if (seen) {
        /* now: the threads at position i (each pc once: marked with that position's mark); next: those for i + 1 */
        int *now = base, *next = base + r->n, *stack = base + 2 * r->n, nc = 0;
        const unsigned char *s = (const unsigned char *)text;
        size_t n = strlen(text);
        unsigned mark = 1;
        for (size_t i = 0; i <= n && !hit; i++) {
            rx_follow(r, 0, s, n, i, now, &nc, seen, mark, stack);   /* a match may start at any position */
            int nn = 0;
            for (int t = 0; t < nc && !hit; t++) {
                const RxInst *in = &r->prog[now[t]];
                if (in->op == I_MATCH) hit = true;
                else if (i < n && (r->set[in->cls][s[i] >> 3] & (1 << (s[i] & 7))))
                    rx_follow(r, now[t] + 1, s, n, i + 1, next, &nn, seen, mark + 1, stack);
            }
            int *swap = now; now = next; next = swap;
            nc = nn;
            mark++;
        }
        free(seen);
    }
    free(base);
    free(r);
    return hit;
}

bool uri_matches(const char *login, long match, const char *page)
{
    if (!login || !page || !*login) return false;
    /* An Android app is androidapp://its.package (Bitwarden's form): it matches that same app only, never a site, under
       every rule but "never" (an app may take any name, www.bank.com included). */
    bool app_login = !strncasecmp(login, "androidapp://", 13), app_page = !strncasecmp(page, "androidapp://", 13);
    if (app_login || app_page) return match != 5 && app_login && app_page && !strcmp(login + 13, page + 13);
    char a[512], b[512];
    /* a login kept for an https address is never offered on the plain-http page of its host: whoever sits on the network
       between serves that page (rules 2 and 3 compare the address whole; 4 is a pattern written for the login) */
    if ((match < 1 || match == 1 || match > 5) && !strncasecmp(login, "https://", 8) && !strncasecmp(page, "http://", 7)) return false;
    switch (match) {
    case 1:
        host_and_port(login, a, sizeof a); host_and_port(page, b, sizeof b);
        return *a && !strcmp(a, b);
    case 2: {   /* raw, case included, as Bitwarden compares; but a prefix that ends inside the host name or port needs
                   the page's to end there too (https://bank.com is not offered on https://bank.com.evil.test) */
        const size_t n = strlen(login);
        if (strncmp(page, login, n)) return false;
        const char *rest = after_scheme(login);
        if (rest[strcspn(rest, "/?#\\")]) return true;
        return strchr("/?#:\\", page[n]) != NULL;
    }
    case 3: return !strcmp(page, login);
    case 4: return rx_search(login, page);
    case 5: return false;
    default:
        if (!uri_host(login, a, sizeof a) || !uri_host(page, b, sizeof b)) return false;
        return same_site(a, b);
    }
}

bool uri_matches_every_page(const char *login, long match)
{
    static const char *const UNRELATED[] = {"", "https://a.invalid/", "http://192.0.2.7:8080/x?y=1#z", "androidapp://org.example.app",
                                            "about:blank"};
    if (match != 4 || !login || !*login) return false;
    for (size_t i = 0; i < sizeof UNRELATED / sizeof *UNRELATED; i++) if (!rx_search(login, UNRELATED[i])) return false;
    return true;
}

const char *item_address_warning(const Json *item)
{
    const Json *uris = json_get(json_get(item, "login"), "uris");
    for (const Json *u = uris && uris->type == J_ARRAY ? uris->child : NULL; u; u = u->next) {
        const char *uri = json_string(u, "uri");
        long match = json_int(u, "match", -1);
        if (uri_matches_every_page(uri, match)) return "an address rule here matches every page: vault would offer this login on any site";
        if (match == 4 && uri && *uri && !rx_reads(uri))
            return "an address rule here does not read (JavaScript would refuse it, or it is too large): vault offers this login nowhere";
    }
    return NULL;
}

int item_type(const Json *item) { return (int)json_int(item, "type", 0); }
bool item_reprompt(const Json *item) { return json_int(item, "reprompt", 0) == 1; }

void item_set_password(Vault *v, Json *item, const char *password)
{
    Json *login = json_get(item, "login");
    if (!login) return;
    Arena *a = &v->arena;
    const char *old = item_password(item);
    if (old && *old && strcmp(old, password ? password : "")) {
        Json *history = json_get(item, "passwordHistory");
        if (!history || history->type != J_ARRAY) history = json_set(a, item, "passwordHistory", json_new(a, J_ARRAY));
        Json *entry = json_new(a, J_OBJECT);
        char now[32];
        vault_now(now);
        json_add(entry, "lastUsedDate", json_new_string(a, now), a);
        json_add(entry, "password", json_new_string(a, old), a);
        entry->next = history->child;   /* newest first, as Bitwarden keeps them */
        history->child = entry;
        if (!history->last) history->last = entry;
        int n = 0;
        for (Json *c = history->child, *prev = NULL; c; prev = c, c = c->next)
            if (++n > 5) { prev->next = NULL; history->last = prev; break; }
        json_set_string(a, login, "passwordRevisionDate", now);
    }
    json_set_string(a, login, "password", password && *password ? password : NULL);
}
bool item_trashed(const Json *item) { const char *d = json_string(item, "deletedDate"); return d && *d; }
const char *item_username(const Json *item) { return json_string(json_get(item, "login"), "username"); }
const char *item_password(const Json *item) { return json_string(json_get(item, "login"), "password"); }
const char *item_totp(const Json *item) { return json_string(json_get(item, "login"), "totp"); }

const char *item_first_uri(const Json *item)
{
    Json *uris = json_get(json_get(item, "login"), "uris");
    return uris && uris->child ? json_string(uris->child, "uri") : NULL;
}

typedef struct { Json *item; int rank; } Ranked;

static int by_rank(const void *a, const void *b)
{
    const Ranked *x = a, *y = b;
    if (x->rank != y->rank) return y->rank - x->rank;
    const char *n = json_string(x->item, "name"), *m = json_string(y->item, "name");
    return strcasecmp(n ? n : "", m ? m : "");
}

size_t matching_logins(Vault *v, const char *page, Json **out, size_t max)
{
    Ranked found[256];
    size_t n = 0;
    char page_host[512] = "", host[512];
    uri_host(page, page_host, sizeof page_host);
    for (Json *it = vault_items(v)->child; it && n < 256; it = it->next) {
        if (item_type(it) != ITEM_LOGIN || item_trashed(it)) continue;
        Json *uris = json_get(json_get(it, "login"), "uris");
        int best = 0;
        for (Json *u = uris ? uris->child : NULL; u; u = u->next) {
            const char *uri = json_string(u, "uri");
            if (!uri_matches(uri, json_int(u, "match", -1), page)) continue;
            int rank = uri_host(uri, host, sizeof host) && !strcmp(host, page_host) ? 2 : 1;
            if (rank > best) best = rank;
        }
        if (best) found[n++] = (Ranked){it, best};
    }
    qsort(found, n, sizeof *found, by_rank);
    size_t k = n < max ? n : max;
    for (size_t i = 0; i < k; i++) out[i] = found[i].item;
    return n;
}

/* ---- search ---- */

static bool holds(const char *text, const char *word, size_t n)
{
    if (!text) return false;
    for (const char *p = text; *p; p++) if (!strncasecmp(p, word, n)) return true;
    return false;
}

bool item_matches(Vault *v, const Json *item, const char *query)
{
    const char *q = query;
    while (*q) {
        while (*q == ' ') q++;
        size_t n = strcspn(q, " ");
        if (!n) break;
        bool hit = holds(json_string(item, "name"), q, n) || holds(item_username(item), q, n) ||
                   holds(json_string(item, "notes"), q, n) || holds(vault_folder_name(v, json_string(item, "folderId")), q, n);
        Json *uris = json_get(json_get(item, "login"), "uris");
        for (Json *u = uris ? uris->child : NULL; u && !hit; u = u->next) hit = holds(json_string(u, "uri"), q, n);
        Json *card = json_get(item, "card");
        if (card && !hit) hit = holds(json_string(card, "brand"), q, n) || holds(json_string(card, "cardholderName"), q, n);
        Json *ident = json_get(item, "identity");
        if (ident && !hit)
            hit = holds(json_string(ident, "firstName"), q, n) || holds(json_string(ident, "lastName"), q, n) ||
                  holds(json_string(ident, "email"), q, n) || holds(json_string(ident, "company"), q, n) ||
                  holds(json_string(ident, "username"), q, n);
        Json *fields = json_get(item, "fields");
        for (Json *f = fields ? fields->child : NULL; f && !hit; f = f->next) {
            hit = holds(json_string(f, "name"), q, n);
            if (!hit && json_int(f, "type", 0) == 0 && !item_reprompt(item))
                hit = holds(json_string(f, "value"), q, n);
        }
        if (!hit) return false;
        q += n;
    }
    return true;
}

Json *find_item(Vault *v, const char *query, size_t *matches)
{
    Json *named = NULL, *matched = NULL;
    size_t names = 0, hits = 0;
    for (Json *it = vault_items(v)->child; it; it = it->next) {
        const char *id = json_string(it, "id"), *name = json_string(it, "name");
        if (id && !strcmp(id, query)) { if (matches) *matches = 1; return it; }
        if (item_trashed(it)) continue;
        if (name && !strcasecmp(name, query)) { named = it; names++; }
        if (item_matches(v, it, query)) { matched = it; hits++; }
    }
    if (names == 1) { if (matches) *matches = 1; return named; }
    if (matches) *matches = names ? names : hits;
    return !names && hits == 1 ? matched : NULL;
}

/* ---- import ---- */

static bool same_text(const char *a, const char *b) { return !strcmp(a ? a : "", b ? b : ""); }

static bool same_list(const Json *x, const Json *y, const char *const *keys)
{
    const Json *i = x ? x->child : NULL, *j = y ? y->child : NULL;
    for (; i && j; i = i->next, j = j->next)
        for (const char *const *k = keys; *k; k++) if (!same_text(json_string(i, *k), json_string(j, *k))) return false;
    return !i && !j;
}

/* Two items the same in everything a person typed: name, kind, folder, notes, favourite, user, password,
   authenticator key, every address and every field. Only such an exact copy is skipped on import. */
static bool same_item(const Json *x, const Json *y)
{
    static const char *const uri_keys[] = {"uri", NULL}, *const field_keys[] = {"name", "value", NULL};
    const Json *lx = json_get(x, "login"), *ly = json_get(y, "login");
    return item_type(x) == item_type(y) && same_text(json_string(x, "name"), json_string(y, "name")) &&
           same_text(json_string(x, "folderId"), json_string(y, "folderId")) && same_text(json_string(x, "notes"), json_string(y, "notes")) &&
           json_bool(x, "favorite") == json_bool(y, "favorite") && same_text(item_username(x), item_username(y)) &&
           same_text(item_password(x), item_password(y)) && same_text(item_totp(x), item_totp(y)) &&
           same_list(json_get(lx, "uris"), json_get(ly, "uris"), uri_keys) && same_list(json_get(x, "fields"), json_get(y, "fields"), field_keys);
}

static bool already_there(Vault *v, const Json *fresh)
{
    for (Json *it = vault_items(v)->child; it; it = it->next)
        if (it != fresh && !item_trashed(it) && same_item(it, fresh)) return true;
    return false;
}

static const char *folder_id(Vault *v, const char *name)
{
    if (!name || !*name) return NULL;
    for (Json *f = vault_folders(v)->child; f; f = f->next) {
        const char *n = json_string(f, "name");
        if (n && !strcmp(n, name)) return json_string(f, "id");
    }
    Json *f = vault_new_folder(v, name);
    return f ? json_string(f, "id") : NULL;
}

/* RFC 4180: quoted fields with "" inside, line breaks inside quotes, CRLF or LF. Rows of fields, in the arena. */
typedef struct { char **field; size_t count; } Row;

static Row *read_csv(Arena *a, const char *text, size_t length, size_t *rows, size_t *wide)
{
    size_t line = 1;
    *wide = 0;
    size_t room = 16;
    Row *out = malloc(room * sizeof *out);
    *rows = 0;
    const char *p = text, *end = text + length;
    if (length >= 3 && !memcmp(p, "\xef\xbb\xbf", 3)) p += 3;
    while (out && p < end) {
        char *fields[64];
        size_t count = 0;
        for (;;) {
            Buf f = {0};
            if (p < end && *p == '"') {
                p++;
                while (p < end) {
                    if (*p == '"') { if (p + 1 < end && p[1] == '"') { buf_add(&f, "\"", 1); p += 2; continue; } p++; break; }
                    buf_add(&f, p++, 1);
                }
                while (p < end && *p != ',' && *p != '\n' && *p != '\r') p++;   /* junk after a closing quote */
            } else {
                const char *s = p;
                while (p < end && *p != ',' && *p != '\n' && *p != '\r') p++;
                buf_add(&f, s, (size_t)(p - s));
            }
            if (count < 64) fields[count++] = arena_strndup(a, f.data ? f.data : "", f.size);
            else if (!*wide) *wide = line;   /* a field past 64 would be dropped without a word */
            buf_free(&f);
            if (p < end && *p == ',') { p++; continue; }
            if (p < end && *p == '\r') p++;
            if (p < end && *p == '\n') p++;
            line++;
            break;
        }
        if (count == 1 && !fields[0][0]) continue;   /* a blank line */
        if (*rows == room) { Row *more = realloc(out, (room *= 2) * sizeof *out); if (!more) { free(out); return NULL; } out = more; }
        out[*rows].field = arena_alloc(a, count * sizeof(char *));
        memcpy(out[*rows].field, fields, count * sizeof(char *));
        out[(*rows)++].count = count;
    }
    return out;
}

static int column(const Row *header, const char *const *names)
{
    for (const char *const *n = names; *n; n++)
        for (size_t i = 0; i < header->count; i++) {
            const char *h = header->field[i];
            while (*h == ' ') h++;
            if (!strcasecmp(h, *n)) return (int)i;
        }
    return -1;
}

static const char *cell(const Row *r, int c) { return c >= 0 && (size_t)c < r->count && r->field[c][0] ? r->field[c] : NULL; }

static bool import_csv(Vault *v, const char *text, size_t length, char *report, size_t size)
{
    Arena tmp = {0};
    size_t rows;
    size_t wide;
    Row *r = read_csv(&tmp, text, length, &rows, &wide);
    if (r && wide) {
        free(r);
        arena_wipe(&tmp);
        snprintf(report, size, "Not imported: line %zu has more than 64 columns, more than this reads. Nothing was changed", wide);
        return false;
    }
    if (!r || rows < 1) { free(r); arena_wipe(&tmp); snprintf(report, size, "Nothing to import: the file is empty"); return false; }
    static const char *const NAME[] = {"name", "title", "account", "item name", NULL};
    static const char *const URL[] = {"login_uri", "url", "uri", "website", "web site", "login url", "urls", NULL};
    static const char *const USER[] = {"login_username", "username", "user name", "login", "user", "email", NULL};
    static const char *const PASS[] = {"login_password", "password", NULL};
    static const char *const NOTES[] = {"notes", "note", "extra", "comments", "comment", NULL};
    static const char *const TOTP[] = {"login_totp", "totp", "otpauth", "otp", "one-time password", NULL};
    static const char *const FOLDER[] = {"folder", "group", "grouping", "category", NULL};
    static const char *const TYPE[] = {"type", NULL};
    static const char *const FIELDS[] = {"fields", NULL};
    static const char *const FAV[] = {"favorite", "fav", NULL};
    int cname = column(&r[0], NAME), curl = column(&r[0], URL), cuser = column(&r[0], USER), cpass = column(&r[0], PASS),
        cnotes = column(&r[0], NOTES), ctotp = column(&r[0], TOTP), cfolder = column(&r[0], FOLDER),
        ctype = column(&r[0], TYPE), cfields = column(&r[0], FIELDS), cfav = column(&r[0], FAV);
    if (cpass < 0 && cnotes < 0) {
        free(r); arena_wipe(&tmp);
        snprintf(report, size, "Not an export this knows: no password or notes column in the first line");
        return false;
    }
    size_t added = 0, skipped = 0;
    Buf skipped_names = {0};
    Arena *a = &v->arena;
    for (size_t i = 1; i < rows; i++) {
        const char *name = cell(&r[i], cname), *url = cell(&r[i], curl), *user = cell(&r[i], cuser),
                   *pass = cell(&r[i], cpass), *notes = cell(&r[i], cnotes), *totp = cell(&r[i], ctotp),
                   *type = cell(&r[i], ctype);
        char host[256];
        const char *first = NULL;
        if (url) { const char *u = url + strspn(url, "\n,"); size_t n = strcspn(u, "\n,"); if (n) first = arena_strndup(&tmp, u, n); }
        if (!name && first && uri_host(first, host, sizeof host)) name = host;
        if (!name) name = user ? user : "(no name)";
        bool note = type && !strcasecmp(type, "note");
        if (!note && !pass && !user && !url && !notes) continue;
        Json *it = vault_new_item(v, note ? ITEM_NOTE : ITEM_LOGIN, name);
        if (!it) break;
        if (notes) json_set_string(a, it, "notes", notes);
        const char *folder = folder_id(v, cell(&r[i], cfolder));
        if (folder) json_set_string(a, it, "folderId", folder);
        const char *fav = cell(&r[i], cfav);
        if (fav && (!strcmp(fav, "1") || !strcasecmp(fav, "true"))) json_set(a, it, "favorite", json_new(a, J_TRUE));
        const char *fields = cell(&r[i], cfields);
        for (const char *f = fields; f && *f;) {   /* Bitwarden CSV: "name: value" lines */
            size_t n = strcspn(f, "\n");
            const char *colon = memchr(f, ':', n);
            if (colon) {
                Json *field = json_new(a, J_OBJECT);
                char *k = arena_strndup(a, f, (size_t)(colon - f)), *val = arena_strndup(a, colon + 1 + (colon[1] == ' '), n - (size_t)(colon - f) - 1 - (colon[1] == ' '));
                json_add(field, "name", json_new_string(a, k), a);
                json_add(field, "value", json_new_string(a, val), a);
                Json *zero = json_new(a, J_NUMBER); zero->text = arena_strndup(a, "0", 1); zero->length = 1;
                json_add(field, "type", zero, a);
                json_add(json_get(it, "fields"), NULL, field, a);
            }
            f += n + (f[n] == '\n');
        }
        if (!note) {
            Json *login = json_get(it, "login");
            json_set_string(a, login, "username", user);
            json_set_string(a, login, "password", pass);
            json_set_string(a, login, "totp", totp);
            for (const char *u = url; u && *u;) {   /* several addresses: one a line, or comma-joined (1Password) */
                size_t n = strcspn(u, "\n,");
                if (n) {
                    char *one = arena_strndup(a, u, n);
                    Json *uri = json_new(a, J_OBJECT);
                    json_add(uri, "match", json_new(a, J_NULL), a);
                    json_add(uri, "uri", json_new_string(a, one), a);
                    json_add(json_get(login, "uris"), NULL, uri, a);
                }
                u += n + (u[n] != 0);
            }
        }
        if (already_there(v, it)) {   /* an exact copy of an item already here: name it, keep one */
            json_remove(vault_items(v), it);
            if (skipped++ < 4) { buf_str(&skipped_names, skipped > 1 ? ", " : ""); buf_str(&skipped_names, name); }
            continue;
        }
        added++;
    }
    free(r);
    arena_wipe(&tmp);
    snprintf(report, size, "Imported %zu item%s from CSV", added, added == 1 ? "" : "s");
    if (skipped)
        snprintf(report + strlen(report), size - strlen(report), "; %zu exact cop%s of items already here left out (%s%s)", skipped,
                 skipped == 1 ? "y" : "ies", skipped_names.data ? skipped_names.data : "", skipped > 4 ? ", ..." : "");
    buf_free(&skipped_names);
    return true;
}

/* Text another manager exported, as UTF-8: UTF-8 as it is, UTF-16 by its byte-order mark, anything else as
   Windows-1252 (what Excel and many Windows tools write: each byte one character). NULL when UTF-16 does not decode or
   memory runs out; *how names a conversion made. The copy is the caller's to wipe and free (3 x length + 4 bytes). */
static const uint16_t CP1252[32] = {0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160,
                                    0x2039, 0x152, 0x8d, 0x17d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013,
                                    0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178};
static char *as_utf8(const char *in, size_t n, size_t *out_n, const char **how)
{
    const unsigned char *s = (const unsigned char *)in;
    char *out = malloc(3 * n + 4);
    size_t w = 0;
    uint32_t c;
    *how = NULL;
    if (!out) return NULL;
    bool le = n >= 2 && s[0] == 0xff && s[1] == 0xfe, be = n >= 2 && s[0] == 0xfe && s[1] == 0xff;
    if (le || be) {
        *how = "UTF-16";
        bool good = n % 2 == 0;
        for (size_t i = 2; good && i + 1 < n; i += 2) {
            c = le ? (uint32_t)(s[i] | s[i + 1] << 8) : (uint32_t)(s[i] << 8 | s[i + 1]);
            if (c >= 0xd800 && c <= 0xdbff && i + 3 < n) {
                uint32_t low = le ? (uint32_t)(s[i + 2] | s[i + 3] << 8) : (uint32_t)(s[i + 2] << 8 | s[i + 3]);
                good = low >= 0xdc00 && low <= 0xdfff;
                c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
                i += 2;
            } else good = c < 0xd800 || c > 0xdfff;
            if (good) w += utf8_put(c, out + w);
        }
        if (!good) { wipe(out, 3 * n + 4); free(out); return NULL; }
    } else {
        size_t i = 0, k = 1;
        while (i < n && (k = utf8_get(s, n, i, &c))) i += k;
        if (i == n) { memcpy(out, in, n); w = n; }
        else {
            *how = "Windows-1252";
            for (i = 0; i < n; i++) w += utf8_put(s[i] < 0x80 || s[i] >= 0xa0 ? s[i] : CP1252[s[i] - 0x80], out + w);
        }
    }
    out[w] = 0;
    *out_n = w;
    return out;
}

static bool import_utf8(Vault *v, const char *text, size_t length, const char *password, bool *ask, bool opened,
                        char *report, size_t size);
bool import_text_password(Vault *v, const char *raw, size_t raw_length, const char *password, bool *ask, char *report, size_t size)
{
    if (ask) *ask = false;
    const char *how;
    size_t length;
    char *text = as_utf8(raw, raw_length, &length, &how);
    if (!text) { snprintf(report, size, "Not imported: the file is UTF-16 that does not decode, or memory ran out"); return false; }
    bool ok = import_utf8(v, text, length, password, ask, false, report, size);
    if (how) {
        size_t n = strlen(report);
        snprintf(report + n, size - n, " (read as %s: the file was not UTF-8)", how);
    }
    wipe(text, 3 * raw_length + 4);
    free(text);
    return ok;
}

bool import_text(Vault *v, const char *raw, size_t raw_length, char *report, size_t size)
{
    return import_text_password(v, raw, raw_length, NULL, NULL, report, size);
}

/* ---- Bitwarden's export protected by a file password ----
   As Bitwarden writes and reads it (in bitwarden/clients: libs/tools/export-vault-core
   base-vault-export.service.ts buildPasswordExport, libs/importer bitwarden-password-protected-importer.ts and
   password-protected-kdf-config.ts, libs/legacy-crypto default-key-generation.service.ts deriveVaultExportKey; and in
   bitwarden/sdk-internal: bitwarden-exporters encrypted_json.rs, bitwarden-crypto keys/kdf.rs, keys/utils.rs
   stretch_key, enc_string/symmetric.rs, aes256_cbc_hmac_sha256_ae.rs):
   {"encrypted": true, "passwordProtected": true, "salt": base64 of 16 random bytes, "kdfType": 0 (PBKDF2-SHA256) or 1
   (Argon2id), "kdfIterations", and for Argon2id "kdfMemory" (MiB) and "kdfParallelism", "encKeyValidation_DO_NOT_EDIT":
   a random UUID sealed, "data": the plain JSON export sealed}. The key: the KDF of the password (its UTF-8 bytes) with
   the salt's base64 TEXT as salt (Argon2id: the SHA-256 of that text; 32-byte output), stretched by HKDF-Expand-SHA-256
   into an AES-256 key (info "enc") and an HMAC key ("mac"). Sealed is "2.IV|DATA|MAC" in base64: AES-256-CBC with PKCS#7
   padding, HMAC-SHA-256 over IV || DATA, the MAC checked in constant time before anything is decrypted. The KDF settings
   are bounded as Bitwarden's importer bounds them before it derives anything (PBKDF2 5,000 to 2,000,000 iterations;
   Argon2id 2 to 10 passes, 16 to 1,024 MiB, 1 to 16 lanes): a changed file cannot make this computer hash for hours or
   ask it for terabytes. */

typedef struct { uint8_t *bytes; size_t size; uint8_t mac[32]; } Sealed;   /* bytes: the IV (16), then size bytes of data */

static int base64_value(char c)
{
    return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 :
           c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* RFC 4648 base64 with its padding, as Bitwarden writes it: false for anything else, or more than room bytes */
static bool unbase64(const char *s, size_t n, uint8_t *out, size_t room, size_t *size)
{
    size_t o = 0;
    if (n % 4) return false;
    for (size_t i = 0; i < n; i += 4) {
        int v[4], pad = 0;
        for (int j = 0; j < 4; j++) {
            if (s[i + j] == '=' && i + 4 == n && j >= 2) { v[j] = 0; pad++; continue; }
            if (pad || (v[j] = base64_value(s[i + j])) < 0) return false;
        }
        uint32_t w = (uint32_t)v[0] << 18 | (uint32_t)v[1] << 12 | (uint32_t)v[2] << 6 | (uint32_t)v[3];
        if (o + 3 - (size_t)pad > room) return false;
        out[o++] = (uint8_t)(w >> 16);
        if (pad < 2) out[o++] = (uint8_t)(w >> 8);
        if (pad < 1) out[o++] = (uint8_t)w;
    }
    *size = o;
    return true;
}

/* "2.IV|DATA|MAC": a 16-byte IV, data a whole number of AES blocks, a 32-byte MAC; false when it is not that */
static bool sealed_read(Arena *a, const char *s, Sealed *out)
{
    if (!s || strncmp(s, "2.", 2)) return false;
    const char *iv = s + 2, *data = strchr(iv, '|'), *mac = data ? strchr(data + 1, '|') : NULL;
    if (!data || !mac || strchr(mac + 1, '|')) return false;
    size_t n = (size_t)(mac - data - 1), got, iv_size, mac_size;
    out->bytes = arena_alloc(a, 16 + n / 4 * 3 + 3);
    return out->bytes && unbase64(iv, (size_t)(data - iv), out->bytes, 16, &iv_size) && iv_size == 16 &&
           unbase64(data + 1, n, out->bytes + 16, n / 4 * 3 + 3, &got) && got && got % 16 == 0 &&
           unbase64(mac + 1, strlen(mac + 1), out->mac, 32, &mac_size) && mac_size == 32 && (out->size = got, true);
}

/* The plain bytes of a sealed string, NUL after them, in the arena: 1; 0 when its MAC does not match (nothing is
   decrypted); -1 for padding that is not PKCS#7, or no memory */
static int sealed_open(Arena *a, const Sealed *s, const uint8_t key[64], char **plain, size_t *size)
{
    uint8_t mac[32];
    hmac_sha256(key + 32, 32, s->bytes, 16 + s->size, mac);
    const bool authentic = equal_secret(mac, s->mac, 32);
    wipe(mac, sizeof mac);
    if (!authentic) return 0;
    uint8_t *p = arena_alloc(a, s->size + 1);
    if (!p || !aes256_cbc_decrypt(key, s->bytes, s->bytes + 16, s->size, p)) return -1;
    const uint8_t pad = p[s->size - 1];
    bool padded = pad >= 1 && pad <= 16;
    for (size_t i = 1; padded && i <= pad; i++) padded = p[s->size - i] == pad;
    if (!padded) return -1;
    *size = s->size - pad;
    p[*size] = 0;
    *plain = (char *)p;
    return 1;
}

/* Bitwarden's key from the file password: KDF, then the "enc" and "mac" halves. False only when memory runs out. */
static bool bitwarden_key(const char *password, size_t n, const char *salt, long type, long passes, long mib, long lanes, uint8_t key[64])
{
    uint8_t master[32], salt_hash[32];
    bool ok = true;
    if (type == 0) pbkdf2_sha256(password, n, salt, strlen(salt), (uint32_t)passes, master, 32);
    else {
        sha256(salt, strlen(salt), salt_hash);
        ok = argon2id(password, n, salt_hash, 32, NULL, 0, NULL, 0, (uint32_t)mib * 1024, (uint32_t)passes, (uint32_t)lanes, master, 32);
    }
    if (ok) ok = hkdf_sha256_expand(master, 32, "enc", 3, key, 32) && hkdf_sha256_expand(master, 32, "mac", 3, key + 32, 32);
    wipe(master, sizeof master);
    return ok;
}

static bool import_protected(Vault *v, const Json *doc, const char *password, bool *ask, char *report, size_t size)
{
    const char *salt = json_string(doc, "salt");
    const Json *kind = json_get(doc, "kdfType");
    const long type = json_int(doc, "kdfType", -1), passes = json_int(doc, "kdfIterations", -1);
    const long mib = json_int(doc, "kdfMemory", -1), lanes = json_int(doc, "kdfParallelism", -1);
    if (!salt || !*salt) {
        snprintf(report, size, "Not imported: this encrypted Bitwarden export has no \"salt\": it was changed or cut short. Export again");
        return false;
    }
    if (!kind || kind->type != J_NUMBER || (type != 0 && type != 1)) {
        snprintf(report, size, "Not imported: this export's key derivation (kdfType %.20s) is not one Bitwarden uses (0 PBKDF2-SHA256, "
                 "1 Argon2id)", kind && kind->text ? kind->text : kind ? "not a number" : "missing");
        return false;
    }
    if (type == 0 && (passes < 5000 || passes > 2000000)) {
        snprintf(report, size, "Not imported: this export's key settings (PBKDF2-SHA256, kdfIterations %ld) are outside what Bitwarden "
                 "makes and reads (5,000 to 2,000,000 iterations): the file was changed. Export again", passes);
        return false;
    }
    if (type == 1 && (passes < 2 || passes > 10 || mib < 16 || mib > 1024 || lanes < 1 || lanes > 16)) {
        snprintf(report, size, "Not imported: this export's key settings (Argon2id, kdfIterations %ld, kdfMemory %ld MiB, kdfParallelism "
                 "%ld) are outside what Bitwarden makes and reads (2 to 10, 16 to 1,024 MiB, 1 to 16): the file was changed. "
                 "Export again", passes, mib, lanes);
        return false;
    }
    Arena tmp = {0};
    Sealed check, data;
    if (!sealed_read(&tmp, json_string(doc, "encKeyValidation_DO_NOT_EDIT"), &check) || !sealed_read(&tmp, json_string(doc, "data"), &data)) {
        snprintf(report, size, "Not imported: this export's encrypted parts do not read (cut short or changed). Export again");
        arena_wipe(&tmp);
        return false;
    }
    if (!password || !*password) {
        if (ask) *ask = true;
        snprintf(report, size, "This Bitwarden export is protected by a file password: type the password chosen when it was exported");
        arena_wipe(&tmp);
        return false;
    }
    /* the password as typed, then (when it is not ASCII) its NFC and NFD forms: Bitwarden keys the bytes its own field
       gave, which another keyboard may compose differently */
    const size_t n = strlen(password);
    const char *form[3] = {password, NULL, NULL};
    size_t form_size[3] = {n, 0, 0};
    bool ascii = true;
    for (size_t i = 0; i < n; i++) ascii = ascii && !(password[i] & 0x80);
    char *composed = ascii ? NULL : arena_alloc(&tmp, 3 * n + 4), *decomposed = ascii ? NULL : arena_alloc(&tmp, 3 * n + 4);
    if (composed && nfc(password, n, composed, &form_size[1]) && (form_size[1] != n || memcmp(composed, password, n))) form[1] = composed;
    if (decomposed && nfd(password, n, decomposed, &form_size[2]) && (form_size[2] != n || memcmp(decomposed, password, n)) &&
        !(form[1] && form_size[2] == form_size[1] && !memcmp(decomposed, composed, form_size[1])))
        form[2] = decomposed;
    uint8_t key[64];
    char *plain = NULL;
    size_t plain_size = 0;
    int opened = 0;
    for (int f = 0; f < 3 && opened != 1; f++) {
        if (!form[f]) continue;
        if (!bitwarden_key(form[f], form_size[f], salt, type, passes, mib, lanes, key)) {
            snprintf(report, size, "Not imported: this export's key settings need %ld MiB of memory, more than this device gave", mib);
            wipe(key, sizeof key);
            arena_wipe(&tmp);
            return false;
        }
        opened = sealed_open(&tmp, &check, key, &plain, &plain_size);
    }
    if (opened != 1) {
        if (opened == 0 && ask) *ask = true;
        snprintf(report, size, opened == 0 ? "Wrong file password: nothing was imported" :
                 "Not imported: this export's password check does not read (changed or damaged). Export again");
        wipe(key, sizeof key);
        arena_wipe(&tmp);
        return false;
    }
    opened = sealed_open(&tmp, &data, key, &plain, &plain_size);
    wipe(key, sizeof key);
    bool ok = false;
    if (opened != 1)
        snprintf(report, size, "Not imported: the file password is right, but the export's contents do not match their check "
                 "(changed or damaged after Bitwarden wrote them). Export again");
    else ok = import_utf8(v, plain, plain_size, NULL, NULL, true, report, size);
    arena_wipe(&tmp);
    return ok;
}

/* What every Bitwarden JSON export leaves out, and what of it this does not keep: said with each such import */
static void bitwarden_left_out(const Json *doc, char *report, size_t size)
{
    const Json *collections = json_get(doc, "collections");
    const size_t kept_out = collections && collections->type == J_ARRAY ? json_count(collections) : 0;
    size_t n = strlen(report);
    snprintf(report + n, size - n, ". Not in a Bitwarden .json export: attachments, Sends, Bitwarden's trash, and items an "
             "organization owns (those come only in the organization's own export)");
    if (kept_out) {
        n = strlen(report);
        snprintf(report + n, size - n, "; %zu collection%s not kept (vault has none; %s items are)", kept_out, kept_out == 1 ? "" : "s",
                 kept_out == 1 ? "its" : "their");
    }
}

static bool import_utf8(Vault *v, const char *text, size_t length, const char *password, bool *ask, bool opened,
                        char *report, size_t size)
{
    size_t i = 0;
    if (length >= 3 && !memcmp(text, "\xef\xbb\xbf", 3)) i = 3;
    while (i < length && isspace((unsigned char)text[i])) i++;
    if (i < length && text[i] == '{') {
        Arena tmp = {0};
        char error[200];
        Json *doc = json_parse(&tmp, text, length, error, sizeof error);
        if (!doc) {
            snprintf(report, size, opened ? "Not imported: the export opened with its file password, but what it holds is not JSON this "
                     "can read: %s" : "Not JSON this can read: %s", error);
            arena_wipe(&tmp);
            return false;
        }
        if (json_bool(doc, "encrypted")) {
            bool ok = false;
            if (opened) snprintf(report, size, "Not imported: the export opened with its file password, but holds another encrypted export");
            else if (json_bool(doc, "passwordProtected")) ok = import_protected(v, doc, password, ask, report, size);
            else snprintf(report, size, "This Bitwarden export is locked to the Bitwarden account that made it (export type \"Account "
                          "restricted\"): only that account opens it. In Bitwarden, export again choosing \".json (Encrypted)\" and "
                          "\"Password protected\" (on a phone \".json (Password protected)\"), then import that file here with its "
                          "file password");
            arena_wipe(&tmp);
            return ok;
        }
        if (!json_get(doc, "items")) { snprintf(report, size, "Not a Bitwarden export: it has no items"); arena_wipe(&tmp); return false; }
        size_t added, updated, conflicts, everywhere = 0, unread = 0;
        const Json *items = json_get(doc, "items");
        for (const Json *it = items && items->type == J_ARRAY ? items->child : NULL; it; it = it->next) {
            const char *w = item_address_warning(it);
            everywhere += w && strstr(w, "every page");
            unread += w && strstr(w, "does not read");
        }
        Json *own = json_get(doc, "vault");   /* a vault's own record (its purges) comes only from a copy of it, never an import */
        if (own) json_remove(doc, own);
        bool ok = vault_merge(v, doc, &added, &updated, &conflicts);
        snprintf(report, size, "Imported %zu new and %zu newer items and folders from the %sBitwarden export%s", added, updated,
                 opened ? "password-protected " : "",
                 conflicts ? "; logins edited on both sides kept both versions (the older as a conflict copy)" : "");
        if (everywhere) {
            size_t n = strlen(report);
            snprintf(report + n, size - n, "; %zu login%s an address rule that matches every page: vault would offer %s on any site",
                     everywhere, everywhere == 1 ? " has" : "s have", everywhere == 1 ? "it" : "them");
        }
        if (unread) {
            size_t n = strlen(report);
            snprintf(report + n, size - n, "; %zu login%s an address rule that does not read: vault offers %s nowhere", unread,
                     unread == 1 ? " has" : "s have", unread == 1 ? "it" : "them");
        }
        bitwarden_left_out(doc, report, size);
        arena_wipe(&tmp);
        return ok;
    }
    if (opened) { snprintf(report, size, "Not imported: the export opened with its file password, but what it holds is not JSON"); return false; }
    return import_csv(v, text, length, report, size);
}

bool import_file_password(Vault *v, const char *path, const char *password, bool *ask, char *report, size_t size)
{
    if (ask) *ask = false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);   /* read into memory that is wiped: no stdio buffer keeps the export */
    if (fd < 0) { snprintf(report, size, "Could not open %s: %s", path, strerror(errno)); return false; }
    Buf b = {0};
    char chunk[65536];
    bool read_ok = true;
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { read_ok = false; break; }
        if (n == 0) break;
        buf_add(&b, chunk, (size_t)n);
    }
    close(fd);
    wipe(chunk, sizeof chunk);
    if (!read_ok || b.failed) { buf_free(&b); snprintf(report, size, "Could not read %s", path); return false; }
    bool ok = import_text_password(v, b.data ? b.data : "", b.size, password, ask, report, size);
    buf_free(&b);
    return ok;
}

bool import_file(Vault *v, const char *path, char *report, size_t size) { return import_file_password(v, path, NULL, NULL, report, size); }

/* The real place path names, a file there or not: its folder resolved, its name kept (a link resolved too). */
static void real_place(const char *path, char *out, size_t size)
{
    char folder[4200], real[4200];
    vault_real_path(path, out, size);
    if (strcmp(out, path)) return;
    const char *slash = strrchr(path, '/');
    snprintf(folder, sizeof folder, "%.*s", slash ? (int)(slash - path) : 1, slash ? (slash == path ? "/" : path) : ".");
#ifndef __wasi__
    if (realpath(folder, real)) snprintf(out, size, "%s/%s", strcmp(real, "/") ? real : "", slash ? slash + 1 : path);
#else
    (void)real;
#endif
}

bool export_json(Vault *v, const char *path, char *error, size_t size)
{
    char at[4700], own[4720], vp[4700];
    real_place(path, at, sizeof at);
    real_place(v->path, vp, sizeof vp);
    snprintf(own, sizeof own, "%s.backups/", vp);
    const size_t k = strlen(vp);
    if (!strcmp(at, vp) || !strncmp(at, own, strlen(own)) ||
        (!strncmp(at, vp, k) && (!strcmp(at + k, ".copies") || !strcmp(at + k, ".lock") || !strncmp(at + k, ".new-", 5)))) {
        snprintf(error, size, "Not exported: %s is the vault itself, its backups or its records; choose another file", path);
        return false;
    }
    Json *settings = json_get(v->doc, "vault");
    if (settings) json_remove(v->doc, settings);   /* ours alone: left out of a Bitwarden export */
    Buf b = {0};
    json_write(v->doc, &b, 2);
    buf_add(&b, "\n", 1);
    if (settings) json_add(v->doc, "vault", settings, &v->arena);
    char fresh[4200];
    vault_fresh_name(path, fresh, sizeof fresh);
    unlink(fresh);   /* made new, never through a file or link left there (its mode, or someone else's file) */
    int fd = b.failed ? -1 : open(fresh, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool ok = fd >= 0;
    for (size_t done = 0; ok && done < b.size;) {
        ssize_t n = write(fd, b.data + done, b.size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) ok = false; else done += (size_t)n;
    }
    if (fd >= 0 && fsync(fd)) ok = false;
    if (fd >= 0 && close(fd)) ok = false;
    if (ok && rename(fresh, path)) ok = false;
    if (!ok) { snprintf(error, size, "Could not write %s: %s", path, strerror(errno)); unlink(fresh); }
    buf_free(&b);
    return ok;
}
