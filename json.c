#include "json.h"
#include "crypto.h"
#include <stdio.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#elif !defined(__wasi__)
#include <sys/mman.h>
#endif

/* ---- the arena: chunks of locked memory left out of core dumps, wiped whole ---- */

struct ArenaChunk { ArenaChunk *next; size_t size, used; };
enum { CHUNK = 1 << 20 };

static void *map_locked(size_t size)
{
#ifdef _WIN32
    void *p = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) VirtualLock(p, size);   /* best effort: the working-set limit may refuse it */
    return p;
#elif defined(__wasi__)
    return calloc(1, size);   /* WebAssembly: one linear memory, nothing to lock and no core dump; wiped when freed */
#else
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    mlock(p, size);   /* best effort: RLIMIT_MEMLOCK may refuse it; the memory is still wiped and left out of dumps */
#ifdef MADV_DONTDUMP
    madvise(p, size, MADV_DONTDUMP);
#endif
#ifdef MADV_WIPEONFORK
    madvise(p, size, MADV_WIPEONFORK);   /* a forked child gets zeros here, not the keys and contents */
#endif
    return p;
#endif
}

static void unmap(void *p, size_t size)
{
    wipe(p, size);
#ifdef _WIN32
    VirtualUnlock(p, size);
    VirtualFree(p, 0, MEM_RELEASE);
#elif defined(__wasi__)
    free(p);
#else
    munlock(p, size);
    munmap(p, size);
#endif
}

void *arena_alloc(Arena *a, size_t size)
{
    size = (size + 15) & ~(size_t)15;
    if (size == 0) size = 16;
    ArenaChunk *c = a->head;
    size_t header = (sizeof *c + 15) & ~(size_t)15;
    if (!c || c->size - c->used < size) {
        size_t want = header + size > CHUNK ? (header + size + 4095) & ~(size_t)4095 : CHUNK;
        ArenaChunk *n = map_locked(want);
        if (!n) return NULL;
        n->size = want; n->used = header; n->next = a->head;
        a->head = c = n;
        a->total += want;
    }
    void *p = (char *)c + c->used;
    c->used += size;
    return p;   /* fresh mappings are zero, and nothing is handed out twice */
}

char *arena_strndup(Arena *a, const char *s, size_t n)
{
    char *p = arena_alloc(a, n + 1);
    if (p) { if (n) memcpy(p, s, n); p[n] = 0; }
    return p;
}

static size_t page_round(size_t size)
{
    if (!size) return 4096;
    return (size + 4095) & ~(size_t)4095;
}

void *secret_alloc(size_t size) { return map_locked(page_round(size)); }

void secret_free(void *p, size_t size)
{
    if (!p) return;
    unmap(p, page_round(size));
}

void arena_wipe(Arena *a)
{
    while (a->head) {
        ArenaChunk *c = a->head;
        a->head = c->next;
        unmap(c, c->size);
    }
    a->total = 0;
}

/* ---- Buf ---- */

void buf_add(Buf *b, const void *data, size_t size)
{
    if (b->failed) return;
    if (b->size + size + 1 > b->room) {
        size_t room = b->room ? b->room : (b->secret ? 4096 : 256);
        while (room < b->size + size + 1) room *= 2;
        char *more = b->secret ? secret_alloc(room) : malloc(room);
        if (!more) { b->failed = true; return; }
        if (b->data) {
            memcpy(more, b->data, b->size);
            if (b->secret) secret_free(b->data, b->room);
            else { wipe(b->data, b->room); free(b->data); }
        }
        b->data = more; b->room = room;
    }
    if (size) memcpy(b->data + b->size, data, size);
    b->size += size;
    b->data[b->size] = 0;
}

void buf_str(Buf *b, const char *s) { buf_add(b, s, strlen(s)); }

void buf_free(Buf *b)
{
    if (b->data) {
        if (b->secret) secret_free(b->data, b->room);
        else { wipe(b->data, b->room); free(b->data); }
    }
    *b = (Buf){0};
}

/* ---- parsing ---- */

typedef struct { Arena *a; const char *p, *start, *end; char *error; size_t error_size; int depth; } Parser;

static bool fail(Parser *ps, const char *what)
{
    if (ps->error && ps->error_size && !ps->error[0]) {
        /* where: line and column, counted from the start */
        size_t line = 1, col = 1;
        for (const char *q = ps->start; q < ps->p && q < ps->end; q++) { if (*q == '\n') { line++; col = 1; } else col++; }
        snprintf(ps->error, ps->error_size, "%s at line %zu, column %zu", what, line, col);
    }
    return false;
}

static void space(Parser *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) ps->p++;
}

static int hex4(const char *p)
{
    int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
        else return -1;
    }
    return v;
}

static size_t put_utf8(char *out, uint32_t c)
{
    if (c < 0x80) { out[0] = (char)c; return 1; }
    if (c < 0x800) { out[0] = (char)(0xc0 | c >> 6); out[1] = (char)(0x80 | (c & 0x3f)); return 2; }
    if (c < 0x10000) { out[0] = (char)(0xe0 | c >> 12); out[1] = (char)(0x80 | (c >> 6 & 0x3f)); out[2] = (char)(0x80 | (c & 0x3f)); return 3; }
    out[0] = (char)(0xf0 | c >> 18); out[1] = (char)(0x80 | (c >> 12 & 0x3f)); out[2] = (char)(0x80 | (c >> 6 & 0x3f));
    out[3] = (char)(0x80 | (c & 0x3f));
    return 4;
}

/* The length of the UTF-8 character at p (0 when it is not one: overlong, surrogate, past U+10FFFF or cut short). */
static size_t utf8_char(const unsigned char *p, const unsigned char *end)
{
    unsigned c = p[0];
    if (c < 0x80) return 1;
    size_t n = c >= 0xf0 && c <= 0xf4 ? 4 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xc2 && c < 0xe0 ? 2 : 0;
    if (!n || p + n > end) return 0;
    for (size_t i = 1; i < n; i++) if ((p[i] & 0xc0) != 0x80) return 0;
    if (n == 3 && ((c == 0xe0 && p[1] < 0xa0) || (c == 0xed && p[1] >= 0xa0))) return 0;
    if (n == 4 && ((c == 0xf0 && p[1] < 0x90) || (c == 0xf4 && p[1] >= 0x90))) return 0;
    return n;
}

static bool string(Parser *ps, char **out, size_t *length)
{
    ps->p++;   /* the opening quote */
    size_t room = 0;
    for (const char *q = ps->p; q < ps->end && *q != '"'; q++) { room++; if (*q == '\\' && q + 1 < ps->end) q++; }
    char *s = arena_alloc(ps->a, room * 4 + 1), *w = s;   /* an escape never grows past four bytes */
    if (!s) return fail(ps, "out of memory");
    while (ps->p < ps->end && *ps->p != '"') {
        unsigned char c = (unsigned char)*ps->p;
        if (c < 0x20) return fail(ps, "a control character inside a string");
        if (c != '\\') {
            size_t n = utf8_char((const unsigned char *)ps->p, (const unsigned char *)ps->end);
            if (!n) return fail(ps, "text that is not UTF-8");
            memcpy(w, ps->p, n); w += n; ps->p += n;
            continue;
        }
        if (ps->p + 1 >= ps->end) return fail(ps, "an unfinished escape");
        char e = ps->p[1];
        ps->p += 2;
        switch (e) {
        case '"': *w++ = '"'; break;
        case '\\': *w++ = '\\'; break;
        case '/': *w++ = '/'; break;
        case 'b': *w++ = '\b'; break;
        case 'f': *w++ = '\f'; break;
        case 'n': *w++ = '\n'; break;
        case 'r': *w++ = '\r'; break;
        case 't': *w++ = '\t'; break;
        case 'u': {
            int u = ps->end - ps->p >= 4 ? hex4(ps->p) : -1;
            if (u < 0) return fail(ps, "a bad \\u escape");
            ps->p += 4;
            uint32_t code = (uint32_t)u;
            if (code >= 0xd800 && code < 0xdc00) {
                int low = ps->end - ps->p >= 6 && ps->p[0] == '\\' && ps->p[1] == 'u' ? hex4(ps->p + 2) : -1;
                if (low < 0xdc00 || low > 0xdfff) return fail(ps, "a lone surrogate");
                ps->p += 6;
                code = 0x10000 + ((code - 0xd800) << 10) + ((uint32_t)low - 0xdc00);
            } else if (code >= 0xdc00 && code < 0xe000) return fail(ps, "a lone surrogate");
            w += put_utf8(w, code);
            break;
        }
        default: return fail(ps, "an unknown escape");
        }
    }
    if (ps->p >= ps->end) return fail(ps, "an unfinished string");
    ps->p++;
    *w = 0;
    *out = s;
    *length = (size_t)(w - s);
    return true;
}

static bool number(Parser *ps, Json *j)
{
    const char *s = ps->p;
    if (ps->p < ps->end && *ps->p == '-') ps->p++;
    if (ps->p < ps->end && *ps->p == '0') ps->p++;
    else if (ps->p < ps->end && *ps->p >= '1' && *ps->p <= '9') while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    else return fail(ps, "a bad number");
    if (ps->p < ps->end && *ps->p == '.') {
        ps->p++;
        if (!(ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')) return fail(ps, "a bad number");
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-')) ps->p++;
        if (!(ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')) return fail(ps, "a bad number");
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    j->length = (size_t)(ps->p - s);
    j->text = arena_strndup(ps->a, s, j->length);
    return j->text ? true : fail(ps, "out of memory");
}

static bool word(Parser *ps, const char *w)
{
    size_t n = strlen(w);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, w, n)) return fail(ps, "an unknown word");
    ps->p += n;
    return true;
}

static Json *value(Parser *ps)
{
    space(ps);
    if (ps->p >= ps->end) { fail(ps, "the text ends early"); return NULL; }
    if (++ps->depth > 128) { fail(ps, "nesting deeper than 128"); return NULL; }
    Json *j = arena_alloc(ps->a, sizeof *j);
    if (!j) { fail(ps, "out of memory"); return NULL; }
    bool ok = true;
    switch (*ps->p) {
    case 'n': j->type = J_NULL; ok = word(ps, "null"); break;
    case 't': j->type = J_TRUE; ok = word(ps, "true"); break;
    case 'f': j->type = J_FALSE; ok = word(ps, "false"); break;
    case '"': j->type = J_STRING; ok = string(ps, &j->text, &j->length); break;
    case '[': case '{': {
        bool object = *ps->p == '{';
        j->type = object ? J_OBJECT : J_ARRAY;
        ps->p++;
        space(ps);
        if (ps->p < ps->end && *ps->p == (object ? '}' : ']')) { ps->p++; break; }
        for (;;) {
            char *key = NULL;
            size_t key_length;
            if (object) {
                space(ps);
                if (ps->p >= ps->end || *ps->p != '"') { ok = fail(ps, "a member name was expected"); break; }
                if (!(ok = string(ps, &key, &key_length))) break;
                if (memchr(key, 0, key_length)) { ok = fail(ps, "a member name holding \\u0000"); break; }
                space(ps);
                if (ps->p >= ps->end || *ps->p != ':') { ok = fail(ps, "a colon was expected"); break; }
                ps->p++;
            }
            Json *child = value(ps);
            if (!child) { ok = false; break; }
            child->key = key;
            Json *same = NULL, *before = NULL;
            for (Json *c = object ? j->child : NULL, *prev = NULL; c && !same; prev = c, c = c->next)
                if (!strcmp(c->key, key)) { same = c; before = prev; }
            if (same) {   /* a name given twice: the last value, where the first stood (JavaScript, so Bitwarden, reads it so) */
                child->next = same->next;
                if (before) before->next = child; else j->child = child;
                if (j->last == same) j->last = child;
            } else {
                if (j->last) j->last->next = child; else j->child = child;
                j->last = child;
            }
            space(ps);
            if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
            if (ps->p < ps->end && *ps->p == (object ? '}' : ']')) { ps->p++; break; }
            ok = fail(ps, object ? "a comma or } was expected" : "a comma or ] was expected");
            break;
        }
        break;
    }
    default:
        if (*ps->p == '-' || (*ps->p >= '0' && *ps->p <= '9')) { j->type = J_NUMBER; ok = number(ps, j); }
        else ok = fail(ps, "an unexpected character");
    }
    ps->depth--;
    return ok ? j : NULL;
}

Json *json_parse(Arena *a, const char *text, size_t size, char *error, size_t error_size)
{
    if (error && error_size) error[0] = 0;
    Parser ps = {.a = a, .p = text, .start = text, .end = text + size, .error = error, .error_size = error_size};
    if (size >= 3 && !memcmp(text, "\xef\xbb\xbf", 3)) ps.p += 3;   /* a byte order mark some tools write */
    Json *j = value(&ps);
    if (!j) return NULL;
    space(&ps);
    if (ps.p != ps.end) { fail(&ps, "more text after the end"); return NULL; }
    return j;
}

/* ---- writing ---- */

static void write_string(Buf *b, const char *s, size_t n)
{
    buf_add(b, "\"", 1);
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *esc = NULL;
        char u[8];
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c == '\b') esc = "\\b";
        else if (c == '\f') esc = "\\f";
        else if (c < 0x20) { snprintf(u, sizeof u, "\\u%04x", c); esc = u; }
        if (!esc) { run++; continue; }
        buf_add(b, s + i - run, run);
        run = 0;
        buf_str(b, esc);
    }
    buf_add(b, s + n - run, run);
    buf_add(b, "\"", 1);
}

static void newline(Buf *b, int indent, int depth)
{
    if (!indent) return;
    buf_add(b, "\n", 1);
    for (int i = 0; i < indent * depth; i++) buf_add(b, " ", 1);
}

static void write_value(const Json *j, Buf *b, int indent, int depth)
{
    switch (j->type) {
    case J_NULL: buf_str(b, "null"); break;
    case J_TRUE: buf_str(b, "true"); break;
    case J_FALSE: buf_str(b, "false"); break;
    case J_NUMBER: buf_add(b, j->text, j->length); break;
    case J_STRING: write_string(b, j->text ? j->text : "", j->text ? j->length : 0); break;
    case J_ARRAY: case J_OBJECT: {
        bool object = j->type == J_OBJECT;
        buf_add(b, object ? "{" : "[", 1);
        for (const Json *c = j->child; c; c = c->next) {
            newline(b, indent, depth + 1);
            if (object) {
                write_string(b, c->key ? c->key : "", c->key ? strlen(c->key) : 0);
                buf_str(b, indent ? ": " : ":");
            }
            write_value(c, b, indent, depth + 1);
            if (c->next) buf_add(b, ",", 1);
        }
        if (j->child) newline(b, indent, depth);
        buf_add(b, object ? "}" : "]", 1);
        break;
    }
    }
}

void json_write(const Json *j, Buf *out, int indent) { write_value(j, out, indent, 0); }

/* ---- access and editing ---- */

Json *json_get(const Json *o, const char *key)
{
    if (!o || o->type != J_OBJECT) return NULL;
    for (Json *c = o->child; c; c = c->next) if (c->key && !strcmp(c->key, key)) return c;
    return NULL;
}

const char *json_string(const Json *o, const char *key)
{
    Json *v = json_get(o, key);
    return v && v->type == J_STRING ? v->text : NULL;
}

bool json_bool(const Json *o, const char *key)
{
    Json *v = json_get(o, key);
    return v && v->type == J_TRUE;
}

long json_int(const Json *o, const char *key, long missing)
{
    Json *v = json_get(o, key);
    if (!v || v->type != J_NUMBER) return missing;
    char *end;
    errno = 0;
    long n = strtol(v->text, &end, 10);
    if (!*end) return errno == ERANGE ? missing : n;   /* past long (32 bits in WebAssembly): missing, never LONG_MAX */
    double d = strtod(v->text, &end);   /* 1.0 or 1e0 is 1, as JavaScript (so Bitwarden) reads it */
    return !*end && d > -9e15 && d < 9e15 && d >= (double)LONG_MIN && d <= (double)LONG_MAX && d == (double)(long)d ? (long)d : missing;
}

Json *json_new(Arena *a, JsonType type)
{
    Json *j = arena_alloc(a, sizeof *j);
    if (j) j->type = type;
    return j;
}

Json *json_new_string(Arena *a, const char *s)
{
    Json *j = json_new(a, J_STRING);
    if (!j) return NULL;
    j->length = strlen(s);
    j->text = arena_strndup(a, s, j->length);
    return j->text ? j : NULL;
}

Json *json_add(Json *parent, const char *key, Json *child, Arena *a)
{
    if (!parent || !child) return NULL;
    child->next = NULL;
    child->key = key ? arena_strndup(a, key, strlen(key)) : NULL;
    if (key && !child->key) return NULL;
    if (parent->last) parent->last->next = child; else parent->child = child;
    parent->last = child;
    return child;
}

bool json_remove(Json *parent, const Json *child)
{
    Json *prev = NULL;
    for (Json *c = parent->child; c; prev = c, c = c->next)
        if (c == child) {
            if (prev) prev->next = c->next; else parent->child = c->next;
            if (parent->last == c) parent->last = prev;
            return true;
        }
    return false;
}

Json *json_set(Arena *a, Json *o, const char *key, Json *value)
{
    if (!o || o->type != J_OBJECT) return NULL;
    Json *prev = NULL;
    for (Json *c = o->child; c; prev = c, c = c->next) {
        if (!c->key || strcmp(c->key, key)) continue;
        if (!value) { json_remove(o, c); return NULL; }
        value->key = c->key;
        value->next = c->next;
        if (prev) prev->next = value; else o->child = value;
        if (o->last == c) o->last = value;
        return value;
    }
    return value ? json_add(o, key, value, a) : NULL;
}

Json *json_set_string(Arena *a, Json *o, const char *key, const char *value)
{
    return json_set(a, o, key, value ? json_new_string(a, value) : json_new(a, J_NULL));
}

Json *json_copy(Arena *a, const Json *j)
{
    Json *c = json_new(a, j->type);
    if (!c) return NULL;
    if (j->text) {
        c->length = j->length;
        if (!(c->text = arena_strndup(a, j->text, j->length))) return NULL;
    }
    for (const Json *k = j->child; k; k = k->next) {
        Json *copy = json_copy(a, k);
        if (!copy || !json_add(c, k->key, copy, a)) return NULL;
    }
    return c;
}

size_t json_count(const Json *array)
{
    size_t n = 0;
    if (array) for (const Json *c = array->child; c; c = c->next) n++;
    return n;
}

static bool text_ok(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s, *end = p + n;
    for (size_t k; p < end; p += k) if (!(k = utf8_char(p, end))) return false;
    return true;
}

static bool number_ok(const char *s, size_t n)   /* -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? */
{
    size_t i = 0;
    if (i < n && s[i] == '-') i++;
    if (i < n && s[i] == '0') i++;
    else if (i < n && s[i] >= '1' && s[i] <= '9') while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    else return false;
    if (i < n && s[i] == '.') { size_t d = ++i; while (i < n && s[i] >= '0' && s[i] <= '9') i++; if (i == d) return false; }
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < n && (s[i] == '+' || s[i] == '-')) i++;
        size_t d = i;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
        if (i == d) return false;
    }
    return i == n;
}

const Json *json_unreadable(const Json *j)
{
    if (!j) return NULL;
    if (j->key && !text_ok(j->key, strlen(j->key))) return j;
    if (j->type == J_STRING && !text_ok(j->text ? j->text : "", j->text ? j->length : 0)) return j;
    if (j->type == J_NUMBER && !number_ok(j->text ? j->text : "", j->text ? strlen(j->text) : 0)) return j;
    for (const Json *c = j->child; c; c = c->next) {
        const Json *bad = json_unreadable(c);
        if (bad) return bad;
    }
    return NULL;
}

bool json_equal(const Json *a, const Json *b, const char *const *skip)
{
    if (!a || !b) return a == b;
    if (a->type != b->type) return false;
    if (a->type == J_STRING || a->type == J_NUMBER) return a->length == b->length && !memcmp(a->text, b->text, a->length);
    if (a->type == J_ARRAY) {
        const Json *x = a->child, *y = b->child;
        for (; x && y; x = x->next, y = y->next) if (!json_equal(x, y, NULL)) return false;
        return !x && !y;
    }
    if (a->type != J_OBJECT) return true;
    size_t na = 0, nb = 0;
    for (const Json *x = a->child; x; x = x->next) {
        bool skipped = false;
        for (const char *const *s = skip; s && *s && !skipped; s++) skipped = !strcmp(x->key, *s);
        if (skipped) continue;
        na++;
        if (!json_equal(x, json_get(b, x->key), NULL)) return false;
    }
    for (const Json *y = b->child; y; y = y->next) {
        bool skipped = false;
        for (const char *const *s = skip; s && *s && !skipped; s++) skipped = !strcmp(y->key, *s);
        if (!skipped) nb++;
    }
    return na == nb;
}
