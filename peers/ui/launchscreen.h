/* launchscreen.h: where an app opened by a mouse click should open (GUI 3.3.0 rule 1a): the screen of the window that
   was active at the click, from the `activescreen` tool (KWin's active output). Header only, plain C, no SDL.
   Under `testscreen` (TEST_SCREEN_X/_Y/_W/_H set) it returns the test screen, so callers need no check of their own.
   Use with SDL3:  int x, y, w, h;  if (launchscreen(&x, &y, &w, &h, 0, 0) == 0)
                       display = SDL_GetDisplayForPoint(&(SDL_Point){ x + w / 2, y + h / 2 });
   Returns 0 and fills what is asked, or -1 (no KWin, no tool): keep your own default then. */
#ifndef LAUNCHSCREEN_H
#define LAUNCHSCREEN_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
FILE *popen(const char *, const char *); /* POSIX; declared here so -std=c23 without _GNU_SOURCE builds */
int pclose(FILE *);
static inline int launchscreen(int *x, int *y, int *w, int *h, char *name, size_t namesz)
{
    const char *tx = getenv("TEST_SCREEN_X"), *ty = getenv("TEST_SCREEN_Y"), *tw = getenv("TEST_SCREEN_W"), *th = getenv("TEST_SCREEN_H");
    if (tx && *tx && ty && *ty && tw && *tw && th && *th) {   /* under testscreen: its screen wins, so callers need no check of their own */
        int a = atoi(tx), b = atoi(ty), c2 = atoi(tw), d = atoi(th);
        if (c2 > 0 && d > 0) {
            if (x) *x = a;
            if (y) *y = b;
            if (w) *w = c2;
            if (h) *h = d;
            if (name && namesz) { const char *tn = getenv("TEST_SCREEN"); snprintf(name, namesz, "%s", tn ? tn : "test"); }
            return 0;
        }
    }
    FILE *p = popen("activescreen 2>/dev/null", "r");
    if (!p) return -1;
    char c[64] = "";
    int ax, ay, aw, ah, n = fscanf(p, "%63s %d %d %d %d", c, &ax, &ay, &aw, &ah);
    if (pclose(p) != 0 || n != 5 || aw <= 0 || ah <= 0) return -1;
    if (x) *x = ax;
    if (y) *y = ay;
    if (w) *w = aw;
    if (h) *h = ah;
    if (name && namesz) snprintf(name, namesz, "%s", c);
    return 0;
}
#endif
