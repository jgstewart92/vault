/* Generated from the palette (GUI 4.0.0). Do not edit: change the palette and regenerate. */
#ifndef GUI_PALETTE_H
#define GUI_PALETTE_H
#include <math.h>
#include <stdint.h>
#define GUI_STANDARD "GUI 4.0.0"
#define GUI_BACKGROUND 0x000000u
#define GUI_RECESSED 0x000000u
#define GUI_SURFACE 0x101010u
#define GUI_ELEVATED 0x1A1A1Au
#define GUI_HOVER 0x262626u
#define GUI_SEPARATOR 0x333333u
#define GUI_BOUNDARY 0x7A7A7Au
#define GUI_TEXT 0xDFDFDFu
#define GUI_SECONDARY 0xAFAFAFu
#define GUI_HEADING 0xF0E442u
#define GUI_READING 0x05B496u
#define GUI_STRUCTURE 0x3278CDu
#define GUI_LINK 0xACD5FDu
#define GUI_FOCUS 0x339CFFu
#define GUI_SUCCESS 0x05B496u
#define GUI_WARNING 0xFFC387u
#define GUI_ERROR 0xE66E55u
#define GUI_INFORMATION_FILL 0x3278CDu
#define GUI_SUCCESS_FILL 0x46B982u
#define GUI_WARNING_FILL 0xFFAF32u
#define GUI_ERROR_FILL 0xFA3C3Cu
static inline void gui_rgb8(uint32_t c, uint8_t *r, uint8_t *g, uint8_t *b) { *r = c >> 16 & 255; *g = c >> 8 & 255; *b = c & 255; }
static inline float gui_s2l(float v) { return v <= 0.04045f ? v / 12.92f : powf((v + 0.055f) / 1.055f, 2.4f); }
static inline void gui_lin(uint32_t c, float *r, float *g, float *b) { *r = gui_s2l((c >> 16 & 255) / 255.f); *g = gui_s2l((c >> 8 & 255) / 255.f); *b = gui_s2l((c & 255) / 255.f); }
#endif
