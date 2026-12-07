/* palette_check FILE...: an app's colours come from the generated palette (palette.h, GUI 4.0.0), never
   from a number written in its sources. Fails on every six-digit hex literal (0xRRGGBB, a colour's form) in the files,
   except between the lines "palette exception: WHY" and "end palette exception" (colours that are data, such as a
   terminal's xterm table, each one said why) and on a line that says "not a colour" (a mask). Prints each stray one with
   its file and line. Also the forms other languages write a colour in: #RGB, #RRGGBB and #AARRGGBB (CSS, Android's
   XML) and, in a .java or .kt file only, 0xAARRGGBB (an Android colour int; in C eight digits are a mask). Used by the programs on ctg's view, vault among them. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* pure ISO C23 full-line reader: never splits a hex token on long lines */
static char *read_line(FILE *f, char **buf, size_t *cap, int *oom)
{
    size_t n = 0;
    int ch;
    if (!*buf) { *cap = 4096; *buf = malloc(*cap); if (!*buf) { *oom = 1; return NULL; } }
    while ((ch = fgetc(f)) != EOF) {
        if (n + 2 > *cap) {
            size_t nc = *cap * 2;
            char *nb = realloc(*buf, nc);
            if (!nb) { *oom = 1; return NULL; }
            *buf = nb; *cap = nc;
        }
        (*buf)[n++] = (char)ch;
        if (ch == '\n') break;
    }
    if (n == 0) return NULL;
    (*buf)[n] = 0;
    return *buf;
}

static int stray(const char *path, int *lines)
{
    const char *dot = strrchr(path, '.');
    const bool argb = dot && (!strcmp(dot, ".java") || !strcmp(dot, ".kt"));
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    int n = 0, bad = 0, in_exc = 0, oom = 0;
    if (!f) { printf("palette FAIL cannot read %s\n", path); return 1; }
    while (read_line(f, &line, &cap, &oom)) {
        n++;
        if (strstr(line, "end palette exception")) { in_exc = 0; continue; }
        if (strstr(line, "palette exception:")) { in_exc = 1; continue; }
        if (in_exc || strstr(line, "not a colour")) continue;
        for (const char *p = line; (p = strchr(p, '0')); p++) {
            if ((p[1] != 'x' && p[1] != 'X') || (p > line && (isalnum((unsigned char)p[-1]) || p[-1] == '_'))) continue;
            int k = 0;
            while (isxdigit((unsigned char)p[2 + k])) k++;
            if (k == 6 || (k == 8 && argb)) { printf("palette FAIL %s:%d: %.*s is a colour written in the source, not a palette role\n", path, n, k + 2, p); bad++; }
        }
        /* #RGB, #RRGGBB, #AARRGGBB: a whole word (not "&#", an entity, nor part of a longer name such as #define) */
        for (const char *p = line; (p = strchr(p, '#')); p++) {
            if (p > line && (isalnum((unsigned char)p[-1]) || p[-1] == '&' || p[-1] == '_')) continue;
            int k = 0;
            while (isxdigit((unsigned char)p[1 + k])) k++;
            if (isalnum((unsigned char)p[1 + k]) || p[1 + k] == '_' || p[1 + k] == '-') continue;
            if (k == 3 || k == 6 || k == 8) {
                printf("palette FAIL %s:%d: %.*s is a colour written in the source, not a palette role\n", path, n, k + 1, p);
                bad++;
            }
        }
    }
    free(line);
    fclose(f);
    if (oom) { printf("palette FAIL %s: out of memory\n", path); bad++; }
    if (in_exc) { printf("palette FAIL %s: a palette exception is not ended\n", path); bad++; }
    *lines += n;
    return bad;
}

int main(int argc, char **argv)
{
    int bad = 0, lines = 0;
    if (argc < 2) { fprintf(stderr, "usage: palette_check FILE...\n"); return 2; }
    for (int i = 1; i < argc; i++) bad += stray(argv[i], &lines);
    if (bad) { printf("palette FAIL %d colours written in the sources (%d files, %d lines)\n", bad, argc - 1, lines); return 1; }
    printf("palette PASS no colour written in the sources outside the marked exceptions (%d files, %d lines)\n", argc - 1, lines);
    return 0;
}
