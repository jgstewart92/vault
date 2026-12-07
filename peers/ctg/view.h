/* view: what the parts of ctg share, the window and its drawing. The window, the renderer, a monospace font from
   fontconfig (regular and bold), a glyph atlas, and fills. Each part (editor, CLI, TUI host, GUI menu) draws in the
   area below the tab row: x from 0, y from area_y, to out_w x out_h. */
#ifndef CTG_VIEW_H
#define CTG_VIEW_H
#include <SDL3/SDL.h>
#include <stddef.h>
#include "palette.h"   /* from UI (on every reader's include path): the generated GUI palette */

extern SDL_Window *win;
extern SDL_Renderer *ren;
extern int cw, lh, th, asc, fpx;   /* cell width, editor line height, terminal row height, ascent, font pixel size */
extern int out_w, out_h, area_y;   /* window pixels; the top of the parts' area */
extern int dirty;                  /* something changed: draw a frame */

/* the GUI roles (GUI 4.0.0), 0xRRGGBB, taken from palette.h: never a copied value here */
enum { G_BG = GUI_BACKGROUND, G_RECESSED = GUI_RECESSED, G_SURFACE = GUI_SURFACE, G_ELEVATED = GUI_ELEVATED,
       G_HOVER = GUI_HOVER, G_SEP = GUI_SEPARATOR, G_BOUNDARY = GUI_BOUNDARY, G_TEXT = GUI_TEXT, G_SECONDARY = GUI_SECONDARY,
       G_HEADING = GUI_HEADING, G_READING = GUI_READING, G_STRUCTURE = GUI_STRUCTURE, G_LINK = GUI_LINK,
       G_FOCUS = GUI_FOCUS, G_SUCCESS = GUI_SUCCESS, G_WARNING = GUI_WARNING, G_ERROR = GUI_ERROR,
       G_INFO_FILL = GUI_INFORMATION_FILL, G_SUCCESS_FILL = GUI_SUCCESS_FILL, G_WARNING_FILL = GUI_WARNING_FILL,
       G_ERROR_FILL = GUI_ERROR_FILL };
/* derived, not a palette role: selected text (ctg's editor and terminals), focus blue at 60 % over the ground, so the
   selection stands 3:1 against the ground and text on it keeps 4.5:1 (ctg's test/palette_check.sh measures both) */
#define G_MIX(a, b, p) ((((a) >> 16 & 255u) * (p) + ((b) >> 16 & 255u) * (100u - (p))) / 100u << 16 | \
                        (((a) >> 8 & 255u) * (p) + ((b) >> 8 & 255u) * (100u - (p))) / 100u << 8 | \
                        (((a) & 255u) * (p) + ((b) & 255u) * (100u - (p))) / 100u)
enum { G_SELECT = G_MIX(GUI_FOCUS, GUI_BACKGROUND, 60u) };

int view_init(const char *title, const char *app_id, const char *version);
int view_init_surface(SDL_Window *w, SDL_Surface *s, const char *title);   /* drawn into s by a software renderer; the host shows it */
void view_quit(void);
int view_set_font(void);
float view_density(void);
void fill(Uint32 rgb, float x, float y, float w, float h);
void fill_round(Uint32 rgb, int x, int y, int w, int h, int r);
void draw_cp(Uint32 cp, Uint32 rgb, int x, int y, int bold);
void draw_str(const char *s, Uint32 rgb, int x, int y);
void draw_fit(const char *s, Uint32 rgb, int x, int y, int cells);
int text_w(const char *s);
/* interface text in Noto Sans (fontconfig "sans-serif"; GUI 3 rule 3), body 10 pt or secondary 9 pt; y is the line's top
   as for draw_str. Widths are pixels (the face is proportional). On Android these are the monospace calls. */
enum { UI_BODY, UI_SMALL };
void draw_ui(const char *s, Uint32 rgb, int x, int y, int size);
void draw_ui_fit(const char *s, Uint32 rgb, int x, int y, int max_w, int size);   /* cut with an ellipsis to max_w pixels */
int ui_w(const char *s, int size);
size_t utf8(const unsigned char *b, size_t i, size_t e, Uint32 *cp);
size_t utf8_cells(const char *s);

#endif
