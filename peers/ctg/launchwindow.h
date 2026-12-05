/* launchwindow.h: the screen a new window opens on (GUI 3.3.0 rule 1a), for SDL3 programs (ctg's view.c).
   Under testscreen the test screen (TEST_SCREEN_NAME, or TEST_SCREEN_X and _Y), else the screen that was active at the
   mouse click (`activescreen`, through launchscreen.h), else 0: SDL's own choice. Header only. */
#ifndef APPS_LAUNCHWINDOW_H
#define APPS_LAUNCHWINDOW_H
#include <SDL3/SDL.h>
#include <stdlib.h>
#include "launchscreen.h"

static SDL_DisplayID launch_display(void)
{
    const char *tn = getenv("TEST_SCREEN_NAME"), *tx = getenv("TEST_SCREEN_X"), *ty = getenv("TEST_SCREEN_Y");
    int n = 0, x, y, w = 2, h = 2;
    if ((tn && *tn) || (tx && *tx && ty && *ty)) {
        SDL_DisplayID *ids = SDL_GetDisplays(&n), found = 0;
        for (int i = 0; ids && i < n && !found; i++) {
            const char *name = SDL_GetDisplayName(ids[i]);
            SDL_Rect r;
            if ((tn && *tn && name && SDL_strcasestr(name, tn)) ||
                (tx && *tx && ty && *ty && SDL_GetDisplayBounds(ids[i], &r) && r.x == atoi(tx) && r.y == atoi(ty))) found = ids[i];
        }
        SDL_free(ids);
        if (found) return found;
    }
    if (launchscreen(&x, &y, &w, &h, 0, 0)) return 0;
    return SDL_GetDisplayForPoint(&(SDL_Point){x + w/2, y + h/2});
}

/* SDL_CreateWindow with the window centred on that screen. */
static SDL_Window *launch_window(const char *title, int w, int h, SDL_WindowFlags flags)
{
    SDL_DisplayID on = launch_display();
    SDL_PropertiesID p = SDL_CreateProperties();
    SDL_SetStringProperty(p, SDL_PROP_WINDOW_CREATE_TITLE_STRING, title);
    SDL_SetNumberProperty(p, SDL_PROP_WINDOW_CREATE_WIDTH_NUMBER, w);
    SDL_SetNumberProperty(p, SDL_PROP_WINDOW_CREATE_HEIGHT_NUMBER, h);
    SDL_SetNumberProperty(p, SDL_PROP_WINDOW_CREATE_FLAGS_NUMBER, (Sint64)flags);
    if (on) {
        SDL_SetNumberProperty(p, SDL_PROP_WINDOW_CREATE_X_NUMBER, SDL_WINDOWPOS_CENTERED_DISPLAY(on));
        SDL_SetNumberProperty(p, SDL_PROP_WINDOW_CREATE_Y_NUMBER, SDL_WINDOWPOS_CENTERED_DISPLAY(on));
    }
    SDL_Window *win = SDL_CreateWindowWithProperties(p);
    SDL_DestroyProperties(p);
    return win;
}
#endif
