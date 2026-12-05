/* esc2.h: a double Escape closes the app, full screen or not, when its window has the focus. Header-only C23, no
   toolkit.
   Call esc2_press on every Escape key-down the focused window receives, and esc2_other on every other key-down.
   esc2_press returns true on the second Escape within ESC2_MS of the first: then quit through the app's own quit path.
   A held key's repeats never count, and another key between the two starts it over. */
#ifndef ESC2_H
#define ESC2_H
#include <stdbool.h>
#include <stdint.h>

#define ESC2_MS 500

typedef struct { uint64_t last_ms; bool armed; } esc2;

static inline bool esc2_press(esc2 *s, uint64_t now_ms, bool repeat) {
  if (repeat) return false;
  if (s->armed && now_ms - s->last_ms <= ESC2_MS) { s->armed = false; return true; }
  s->armed = true;
  s->last_ms = now_ms;
  return false;
}

static inline void esc2_other(esc2 *s) { s->armed = false; }

#endif
