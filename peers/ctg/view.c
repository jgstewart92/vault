#define _POSIX_C_SOURCE 200809L
#include "view.h"
#ifndef __ANDROID__
#include "launchwindow.h"   /* the desktop's choice of a screen; Android has one, and nothing to ask */
#endif
#ifndef __ANDROID__
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_SYNTHESIS_H
#include <fontconfig/fontconfig.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FONT_PT 11.0f

SDL_Window *win;
SDL_Renderer *ren;
int cw, lh, th, asc, fpx;
int out_w, out_h, area_y;
int dirty = 1;

#ifndef __ANDROID__
static FT_Library ft;
static FT_Face face[2];
static FT_Face sans[2];             /* Noto Sans at 10 and 9 pt (UI_BODY, UI_SMALL); NULL when fontconfig gives none */
static int sans_asc[2];
static int fake_bold;              /* fontconfig gave no bold face: embolden the regular one */

/* the font file and face index fontconfig picks for NAME, the path malloc'd; NULL if it picks none */
static char *font_file(const char *name, int *index)
{
    FcPattern *p = FcNameParse((const FcChar8 *)name), *m = NULL;
    FcChar8 *file;
    FcResult r;
    char *path = NULL;
    if (!p || !FcConfigSubstitute(NULL, p, FcMatchPattern)) goto out;
    FcDefaultSubstitute(p);
    m = FcFontMatch(NULL, p, &r);
    if (m && FcPatternGetString(m, FC_FILE, 0, &file) == FcResultMatch) {
        path = strdup((const char *)file);
        if (FcPatternGetInteger(m, FC_INDEX, 0, index) != FcResultMatch) *index = 0;
    }
out:
    if (m) FcPatternDestroy(m);
    if (p) FcPatternDestroy(p);
    return path;
}
#endif

/* glyph atlas: white glyphs, coloured at draw time; keyed by code point and weight */
#define ATLAS 2048
#define GSLOTS 8192
typedef struct { Uint32 key; int x, y, w, h, bx, by, ok, adv; } Glyph;
static Glyph gl[GSLOTS];
static SDL_Texture *atlas;
static int ax, ay, arow;

static void atlas_reset(void)
{
    memset(gl, 0, sizeof gl);
    ax = ay = arow = 0;
}

/* characters the monospace font lacks (CJK, symbols): the face fontconfig picks for them, kept open; colour fonts
   are left out, since the atlas holds coverage only */
#ifndef __ANDROID__
#define NFB 8
static FT_Face fb[NFB];
static char *fb_path[NFB];
static int nfb;
static Uint32 miss[64];
static int nmiss;

static FT_Face face_for(Uint32 cp, int bold)
{
    FT_Face f = face[bold && !fake_bold ? 1 : 0];
    FcPattern *p, *m;
    FcCharSet *cs;
    FcResult r;
    FcChar8 *file;
    int i, idx = 0;
    if (cp < 0x80 || FT_Get_Char_Index(f, cp)) return f;
    for (i = 0; i < nfb; i++)
        if (FT_Get_Char_Index(fb[i], cp)) return fb[i];
    for (i = 0; i < nmiss; i++)
        if (miss[i] == cp) return f;
    p = FcNameParse((const FcChar8 *)"monospace");
    cs = FcCharSetCreate();
    if (!p || !cs) goto none;
    FcCharSetAddChar(cs, cp);
    FcPatternAddCharSet(p, FC_CHARSET, cs);
    FcPatternAddBool(p, FC_COLOR, FcFalse);
    FcConfigSubstitute(NULL, p, FcMatchPattern);
    FcDefaultSubstitute(p);
    m = FcFontMatch(NULL, p, &r);
    if (m && FcPatternGetString(m, FC_FILE, 0, &file) == FcResultMatch) {
        FT_Face nf;
        if (FcPatternGetInteger(m, FC_INDEX, 0, &idx) != FcResultMatch) idx = 0;
        for (i = 0; i < nfb; i++)
            if (!strcmp(fb_path[i], (const char *)file)) break;
        if (i == nfb && nfb < NFB && !FT_New_Face(ft, (const char *)file, idx, &nf)) {
            if (FT_IS_SCALABLE(nf) && !FT_Set_Pixel_Sizes(nf, 0, (FT_UInt)fpx) && FT_Get_Char_Index(nf, cp)) {
                fb[nfb] = nf;
                fb_path[nfb++] = strdup((const char *)file);
                FcPatternDestroy(m);
                FcCharSetDestroy(cs);
                FcPatternDestroy(p);
                return nf;
            }
            FT_Done_Face(nf);
        }
    }
    if (m) FcPatternDestroy(m);
none:
    if (cs) FcCharSetDestroy(cs);
    if (p) FcPatternDestroy(p);
    miss[nmiss++ % 64] = cp;
    if (nmiss > 64) nmiss = 64;
    return f;
}

/* style 0: the monospace face (bold or not); 1 + size: Noto Sans at that size */
static Glyph *glyph_in(Uint32 cp, int bold, int style)
{
    Uint32 key = cp | (bold ? 0x80000000u : 0) | (Uint32)style << 29;
    unsigned h = (key * 2654435761u) % GSLOTS;
    FT_Face f = style && sans[style - 1] && FT_Get_Char_Index(sans[style - 1], cp) ? sans[style - 1] : face_for(cp, bold);
    FT_GlyphSlot s;
    unsigned char *px;
    int i, j;
    while (gl[h].ok && gl[h].key != key) h = (h + 1) % GSLOTS;
    if (gl[h].ok) return &gl[h];
    if (FT_Load_Char(f, cp, FT_LOAD_TARGET_LIGHT)) return NULL;
    const int adv = (int)(f->glyph->advance.x >> 6);
    if (bold && f != face[1]) FT_GlyphSlot_Embolden(f->glyph);
    if (FT_Render_Glyph(f->glyph, FT_RENDER_MODE_LIGHT)) return NULL;
    s = f->glyph;
    if (ax + (int)s->bitmap.width + 1 > ATLAS) { ax = 0; ay += arow + 1; arow = 0; }
    if (ay + (int)s->bitmap.rows + 1 > ATLAS) { atlas_reset(); return glyph_in(cp, bold, style); }
    Glyph *g = &gl[h];
    g->key = key; g->ok = 1; g->adv = adv;
    g->x = ax; g->y = ay; g->w = (int)s->bitmap.width; g->h = (int)s->bitmap.rows;
    g->bx = s->bitmap_left; g->by = s->bitmap_top;
    if (g->w && g->h) {
        px = malloc((size_t)g->w * g->h * 4);
        if (!px) return NULL;
        for (j = 0; j < g->h; j++)
            for (i = 0; i < g->w; i++) {
                unsigned char a = s->bitmap.buffer[j * s->bitmap.pitch + i];
                unsigned char *p = px + (j * g->w + i) * 4;
                p[0] = p[1] = p[2] = 255; p[3] = a;
            }
        SDL_UpdateTexture(atlas, &(SDL_Rect){g->x, g->y, g->w, g->h}, px, g->w * 4);
        free(px);
    }
    ax += g->w + 1;
    if (g->h > arow) arow = g->h;
    return g;
}
static Glyph *glyph(Uint32 cp, int bold) { return glyph_in(cp, bold, 0); }

int view_set_font(void)
{
    float sc = SDL_GetWindowDisplayScale(win);
    int px = (int)(FONT_PT * 96.0f / 72.0f * (sc > 0 ? sc : 1) + 0.5f), i;
    if (px == fpx) return 0;
    fpx = px;
    for (i = 0; i < 2; i++)   /* Noto Sans: 10 pt body, 9 pt secondary (GUI 3 rule 3) */
        if (sans[i] && !FT_Set_Pixel_Sizes(sans[i], 0, (FT_UInt)((i ? 9.0f : 10.0f) * 96.0f / 72.0f * (sc > 0 ? sc : 1) + 0.5f)))
            sans_asc[i] = (int)(sans[i]->size->metrics.ascender >> 6);
    for (i = 0; i < 2; i++)
        if (face[i] && FT_Set_Pixel_Sizes(face[i], 0, (FT_UInt)px)) return -1;
    for (i = 0; i < nfb; i++) FT_Set_Pixel_Sizes(fb[i], 0, (FT_UInt)px);
    cw = (int)(face[0]->size->metrics.max_advance >> 6);
    if (!FT_Load_Char(face[0], 'M', FT_LOAD_DEFAULT)) cw = (int)(face[0]->glyph->advance.x >> 6);
    asc = (int)(face[0]->size->metrics.ascender >> 6);
    th = (int)(face[0]->size->metrics.height >> 6);
    lh = th + 2;
    atlas_reset();
    return 0;
}
#else
/* Android has no fontconfig: the app's Java side draws each glyph with the bundled monospace font (the platform
   falls back to its own fonts for characters that face lacks). android_glue.c implements these two. */
int view_android_font(int px, int *advance, int *ascent, int *height);
unsigned char *view_android_glyph(Uint32 cp, int bold, int *w, int *h, int *bx, int *by);   /* alpha, malloc'd */
#define FONT_DP 11.0f   /* phone text in density-independent pixels: the desktop's 11 pt read at arm's length is too big */

static Glyph *glyph(Uint32 cp, int bold)
{
    Uint32 key = cp | (bold ? 0x80000000u : 0);
    unsigned h = (key * 2654435761u) % GSLOTS;
    int w, ht, bx, by, i, j;
    while (gl[h].ok && gl[h].key != key) h = (h + 1) % GSLOTS;
    if (gl[h].ok) return &gl[h];
    unsigned char *a = view_android_glyph(cp, bold, &w, &ht, &bx, &by);
    if (!a && (w || ht)) return NULL;
    if (ax + w + 1 > ATLAS) { ax = 0; ay += arow + 1; arow = 0; }
    if (ay + ht + 1 > ATLAS) { free(a); atlas_reset(); return glyph(cp, bold); }
    Glyph *g = &gl[h];
    g->key = key; g->ok = 1;
    g->x = ax; g->y = ay; g->w = w; g->h = ht; g->bx = bx; g->by = by;
    if (w && ht) {
        unsigned char *px = malloc((size_t)w * (size_t)ht * 4);
        if (!px) { free(a); g->ok = 0; return NULL; }
        for (j = 0; j < ht; j++)
            for (i = 0; i < w; i++) {
                unsigned char *p = px + ((size_t)j * (size_t)w + (size_t)i) * 4;
                p[0] = p[1] = p[2] = 255; p[3] = a[(size_t)j * (size_t)w + (size_t)i];
            }
        SDL_UpdateTexture(atlas, &(SDL_Rect){g->x, g->y, w, ht}, px, w * 4);
        free(px);
    }
    free(a);
    ax += w + 1;
    if (ht > arow) arow = ht;
    return g;
}

int view_set_font(void)
{
    float sc = SDL_GetWindowDisplayScale(win);
    int px = (int)(FONT_DP * (sc > 0 ? sc : 1) + 0.5f);
    if (px == fpx) return 0;
    if (view_android_font(px, &cw, &asc, &th)) return -1;
    fpx = px;
    lh = th + 2;
    atlas_reset();
    return 0;
}
#endif

float view_density(void) { return SDL_GetWindowPixelDensity(win); }

static int view_setup(const char *title);

int view_init(const char *title, const char *app_id, const char *version)
{
    SDL_SetAppMetadata(title, version, app_id);
    if (!SDL_Init(SDL_INIT_VIDEO)) { fprintf(stderr, "%s: %s\n", title, SDL_GetError()); return -1; }
#ifdef __ANDROID__
    win = SDL_CreateWindow(title, 1400, 900, SDL_WINDOW_RESIZABLE | SDL_WINDOW_HIGH_PIXEL_DENSITY);
#else
    win = launch_window(title, 1400, 900, SDL_WINDOW_RESIZABLE | SDL_WINDOW_HIGH_PIXEL_DENSITY);
#endif
    if (!win) { fprintf(stderr, "%s: %s\n", title, SDL_GetError()); return -1; }
    ren = SDL_CreateRenderer(win, NULL);
    if (!ren) { fprintf(stderr, "%s: %s\n", title, SDL_GetError()); return -1; }
    SDL_SetRenderVSync(ren, 1);
    return view_setup(title);
}

/* a window its host shows (a picture viewer, say): the parts draw with a software renderer into the host's
   surface s, which the host composites over its pictures; win stays the host's window (scale, dialogs, fullscreen) */
int view_init_surface(SDL_Window *w, SDL_Surface *s, const char *title)
{
    win = w;
    ren = SDL_CreateSoftwareRenderer(s);
    if (!ren) { fprintf(stderr, "%s: %s\n", title, SDL_GetError()); return -1; }
    return view_setup(title);
}

/* the fonts and the glyph atlas, on ren */
static int view_setup(const char *title)
{
#ifndef __ANDROID__
    static const char *names[2] = {"monospace", "monospace:bold"};
    char *path[2];
    int idx[2] = {0, 0}, i;
    if (FT_Init_FreeType(&ft)) return -1;
    for (i = 0; i < 2; i++) path[i] = font_file(names[i], &idx[i]);
    if (!path[0] || FT_New_Face(ft, path[0], idx[0], &face[0])) {
        fprintf(stderr, "%s: cannot load the monospace font (%s)\n", title, path[0] ? path[0] : "fontconfig found none");
        return -1;
    }
    fake_bold = !path[1] || (!strcmp(path[0], path[1]) && idx[0] == idx[1]) || FT_New_Face(ft, path[1], idx[1], &face[1]);
    if (fake_bold) face[1] = NULL;
    free(path[0]); free(path[1]);
    {   /* the interface face; without it draw_ui falls back to the monospace face */
        int si = 0; char *sp = font_file("sans-serif", &si);
        for (i = 0; i < 2 && sp; i++) if (FT_New_Face(ft, sp, si, &sans[i])) sans[i] = NULL;
        free(sp);
    }
#endif
    atlas = SDL_CreateTexture(ren, SDL_PIXELFORMAT_RGBA32, SDL_TEXTUREACCESS_STATIC, ATLAS, ATLAS);
    if (!atlas) { fprintf(stderr, "%s: %s\n", title, SDL_GetError()); return -1; }
    SDL_SetTextureBlendMode(atlas, SDL_BLENDMODE_BLEND);
    view_set_font();
    SDL_GetCurrentRenderOutputSize(ren, &out_w, &out_h);
    return 0;
}

void fill(Uint32 rgb, float x, float y, float w, float h)
{
    SDL_SetRenderDrawColor(ren, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255, 255);
    SDL_RenderFillRect(ren, &(SDL_FRect){x, y, w, h});
}

/* a rounded rectangle, its corners antialiased */
void fill_round(Uint32 rgb, int x, int y, int w, int h, int r)
{
    int i;
    if (r * 2 > h) r = h / 2;
    if (r * 2 > w) r = w / 2;
    fill(rgb, (float)x, (float)(y + r), (float)w, (float)(h - 2 * r));
    for (i = 0; i < r; i++) {
        float d = (float)r - (float)i - 0.5f, in = (float)r - SDL_sqrtf((float)(r * r) - d * d);
        int k = (int)in, y0 = y + i, y1 = y + h - 1 - i;
        fill(rgb, (float)(x + k + 1), (float)y0, (float)(w - 2 * k - 2), 1);
        fill(rgb, (float)(x + k + 1), (float)y1, (float)(w - 2 * k - 2), 1);
        SDL_SetRenderDrawBlendMode(ren, SDL_BLENDMODE_BLEND);
        SDL_SetRenderDrawColor(ren, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255, (Uint8)((1.0f - (in - (float)k)) * 255.0f));
        SDL_RenderPoint(ren, (float)(x + k), (float)y0);
        SDL_RenderPoint(ren, (float)(x + w - 1 - k), (float)y0);
        SDL_RenderPoint(ren, (float)(x + k), (float)y1);
        SDL_RenderPoint(ren, (float)(x + w - 1 - k), (float)y1);
        SDL_SetRenderDrawBlendMode(ren, SDL_BLENDMODE_NONE);
    }
}

void draw_cp(Uint32 cp, Uint32 rgb, int x, int y, int bold)
{
    Glyph *g = glyph(cp, bold);
    if (!g || !g->w) return;
    SDL_SetTextureColorMod(atlas, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255);
    SDL_RenderTexture(ren, atlas, &(SDL_FRect){(float)g->x, (float)g->y, (float)g->w, (float)g->h},
                      &(SDL_FRect){(float)(x + g->bx), (float)(y + asc - g->by), (float)g->w, (float)g->h});
}

/* decode one UTF-8 code point at b[i..e); returns its length */
size_t utf8(const unsigned char *b, size_t i, size_t e, Uint32 *cp)
{
    unsigned c = b[i];
    size_t n = c < 0x80 ? 1 : c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1, k;
    if (i + n > e) n = 1;
    *cp = n == 1 ? (c < 0x80 ? c : 0xfffd) : c & (0x3f >> (n - 1));
    for (k = 1; k < n; k++) {
        if ((b[i + k] & 0xc0) != 0x80) { *cp = 0xfffd; return 1; }
        *cp = (*cp << 6) | (b[i + k] & 0x3f);
    }
    return n;
}

size_t utf8_cells(const char *s)
{
    size_t i = 0, n = strlen(s), c = 0;
    Uint32 cp;
    while (i < n) { i += utf8((const unsigned char *)s, i, n, &cp); c++; }
    return c;
}

int text_w(const char *s) { return (int)utf8_cells(s) * cw; }

#ifndef __ANDROID__
static int ui_style(int size) { return size == UI_SMALL ? 2 : 1; }
int ui_w(const char *s, int size)
{
    size_t i = 0, n = strlen(s); int w = 0; Uint32 cp;
    while (i < n) { i += utf8((const unsigned char *)s, i, n, &cp); Glyph *g = glyph_in(cp, 0, ui_style(size)); w += g ? g->adv : cw; }
    return w;
}
static void ui_cp(Uint32 cp, Uint32 rgb, int x, int y, int size, int *adv)
{
    const int st = ui_style(size);
    Glyph *g = glyph_in(cp, 0, st);
    *adv = g ? g->adv : cw;
    if (!g || !g->w) return;
    const int a = sans[st - 1] ? sans_asc[st - 1] : asc, top = y + (lh - (sans[st - 1] ? (int)(sans[st - 1]->size->metrics.height >> 6) : th)) / 2;
    SDL_SetTextureColorMod(atlas, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255);
    SDL_RenderTexture(ren, atlas, &(SDL_FRect){(float)g->x, (float)g->y, (float)g->w, (float)g->h},
                      &(SDL_FRect){(float)(x + g->bx), (float)(top + a - g->by), (float)g->w, (float)g->h});
}
void draw_ui(const char *s, Uint32 rgb, int x, int y, int size)
{
    size_t i = 0, n = strlen(s); Uint32 cp; int adv;
    while (i < n) { i += utf8((const unsigned char *)s, i, n, &cp); ui_cp(cp, rgb, x, y, size, &adv); x += adv; }
}
void draw_ui_fit(const char *s, Uint32 rgb, int x, int y, int max_w, int size)
{
    if (ui_w(s, size) <= max_w) { draw_ui(s, rgb, x, y, size); return; }
    const int ew = ui_w("\xe2\x80\xa6", size);
    size_t i = 0, n = strlen(s); Uint32 cp; int w = 0, adv;
    while (i < n) {
        const size_t k = utf8((const unsigned char *)s, i, n, &cp);
        Glyph *g = glyph_in(cp, 0, ui_style(size));
        if (w + (g ? g->adv : cw) + ew > max_w) break;
        ui_cp(cp, rgb, x + w, y, size, &adv); w += adv; i += k;
    }
    draw_ui("\xe2\x80\xa6", rgb, x + w, y, size);
}
#else
int ui_w(const char *s, int size) { (void)size; return text_w(s); }
void draw_ui(const char *s, Uint32 rgb, int x, int y, int size) { (void)size; draw_str(s, rgb, x, y); }
void draw_ui_fit(const char *s, Uint32 rgb, int x, int y, int max_w, int size) { (void)size; draw_fit(s, rgb, x, y, max_w / cw); }
#endif

void draw_str(const char *s, Uint32 rgb, int x, int y)
{
    size_t i = 0, n = strlen(s);
    Uint32 cp;
    while (i < n) {
        i += utf8((const unsigned char *)s, i, n, &cp);
        draw_cp(cp, rgb, x, y, 0);
        x += cw;
    }
}

/* s in at most cells columns, cut with an ellipsis */
void draw_fit(const char *s, Uint32 rgb, int x, int y, int cells)
{
    size_t i = 0, n = strlen(s), total = utf8_cells(s);
    int c = 0;
    Uint32 cp;
    for (i = 0; i < n && c < cells; c++) {
        i += utf8((const unsigned char *)s, i, n, &cp);
        draw_cp(total > (size_t)cells && c == cells - 1 ? 0x2026 : cp, rgb, x + c * cw, y, 0);
    }
}
