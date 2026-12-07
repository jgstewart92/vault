#ifndef VAULT_JSON_H
#define VAULT_JSON_H

/* JSON (RFC 8259) for the vault's contents: every byte of a parsed document lives in an Arena of locked, never-dumped
   memory that is wiped as a whole, so no secret is left behind in freed heap. Members keep their order and numbers
   keep their text, so a document read and written again is the same document. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ArenaChunk ArenaChunk;
typedef struct { ArenaChunk *head; size_t total; } Arena;
void *arena_alloc(Arena *a, size_t size);   /* zeroed; NULL when memory runs out */
char *arena_strndup(Arena *a, const char *s, size_t n);
void arena_wipe(Arena *a);                  /* wipes and returns every chunk */
void *secret_alloc(size_t size);            /* page-locked, non-dumpable, wipe-on-fork; zeroed */
void secret_free(void *p, size_t size);     /* wipes, unlocks and unmaps */

typedef enum { J_NULL, J_FALSE, J_TRUE, J_NUMBER, J_STRING, J_ARRAY, J_OBJECT } JsonType;
typedef struct Json Json;
struct Json {
    JsonType type;
    char *key;        /* the member name, inside an object */
    char *text;       /* a string (UTF-8, NUL-terminated, may hold \u0000 within length) or a number's text */
    size_t length;
    Json *child, *last, *next;
};

/* Bytes that grow in place and are wiped whenever they move or are freed. Set secret=true for page-locked,
   non-dumpable backing (used for plaintext vault JSON during seal()). */
typedef struct { char *data; size_t size, room; bool failed, secret; } Buf;
void buf_add(Buf *b, const void *data, size_t size);
void buf_str(Buf *b, const char *s);
void buf_free(Buf *b);

Json *json_parse(Arena *a, const char *text, size_t size, char *error, size_t error_size);
/* indent 0: compact; else that many spaces a level (Bitwarden's export uses 2). */
void json_write(const Json *j, Buf *out, int indent);

Json *json_get(const Json *object, const char *key);
const char *json_string(const Json *object, const char *key);   /* NULL when absent or not a string */
bool json_bool(const Json *object, const char *key);
long json_int(const Json *object, const char *key, long missing);
Json *json_new(Arena *a, JsonType type);
Json *json_new_string(Arena *a, const char *s);
Json *json_add(Json *parent, const char *key, Json *child, Arena *a);   /* appends; key NULL in an array */
Json *json_set(Arena *a, Json *object, const char *key, Json *value);   /* replaces or appends; value NULL removes */
Json *json_set_string(Arena *a, Json *object, const char *key, const char *value);   /* value NULL sets null */
bool json_remove(Json *parent, const Json *child);
Json *json_copy(Arena *a, const Json *j);
size_t json_count(const Json *array);
/* The same value: objects member by member in any order, the top level's members named in skip (NULL-ended) left out. */
bool json_equal(const Json *a, const Json *b, const char *const *skip);
/* The first string, member name or number under j that json_parse would refuse (text that is not UTF-8, a number not in
   JSON's form), else NULL: a document without one reads back as json_write wrote it. */
const Json *json_unreadable(const Json *j);

#endif
