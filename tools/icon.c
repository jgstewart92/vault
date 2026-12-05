/* icon: the App Store and home-screen image (1024 x 1024, RGB, no alpha as Apple asks), the padlock of the Android
   icon (android/res/drawable/icon.xml) drawn with 4 x 4 samples a pixel. Usage: icon OUT.png */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

enum { SIZE = 1024, SAMPLES = 4 };

static void put32(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

static int chunk(FILE *f, const char *type, const unsigned char *data, unsigned n)
{
    unsigned char head[8];
    put32(head, n);
    memcpy(head + 4, type, 4);
    unsigned long crc = crc32(0, head + 4, 4);
    crc = crc32(crc, data, n);
    unsigned char tail[4];
    put32(tail, (unsigned)crc);
    return fwrite(head, 1, 8, f) == 8 && (!n || fwrite(data, 1, n, f) == n) && fwrite(tail, 1, 4, f) == 4;
}

/* the color at a point of the 48-unit drawing */
static unsigned colour(double x, double y)
{
    const unsigned background = 0x181818, text = 0xDFDFDF, focus = 0x339CFF;
    if (x >= 22 && x <= 26 && y >= 28 && y <= 36) return background;   /* the keyhole */
    if (x >= 11 && x <= 37 && y >= 22 && y <= 41) return focus;        /* the body */
    double r = hypot(x - 24, y - 16);                                  /* the shackle: an arch of width 4 */
    if (y <= 16 && fabs(r - 8) <= 2) return text;
    if (y > 16 && y <= 22 && (fabs(x - 16) <= 2 || fabs(x - 32) <= 2)) return text;
    return background;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: icon OUT.png\n"); return 2; }
    size_t row = 1 + 3 * SIZE;
    unsigned char *raw = calloc(row, SIZE);
    if (!raw) return 1;
    for (int y = 0; y < SIZE; y++) {
        raw[(size_t)y * row] = 0;   /* filter: none */
        for (int x = 0; x < SIZE; x++) {
            double sum[3] = {0, 0, 0};
            for (int sy = 0; sy < SAMPLES; sy++)
                for (int sx = 0; sx < SAMPLES; sx++) {
                    unsigned c = colour((x + (sx + 0.5) / SAMPLES) * 48.0 / SIZE, (y + (sy + 0.5) / SAMPLES) * 48.0 / SIZE);
                    sum[0] += c >> 16; sum[1] += (c >> 8) & 255; sum[2] += c & 255;
                }
            for (int k = 0; k < 3; k++) raw[(size_t)y * row + 1 + 3 * (size_t)x + (size_t)k] = (unsigned char)lround(sum[k] / (SAMPLES * SAMPLES));
        }
    }
    uLongf packed_size = compressBound((uLong)(row * SIZE));
    unsigned char *packed = malloc(packed_size);
    if (!packed || compress2(packed, &packed_size, raw, (uLong)(row * SIZE), 9) != Z_OK) return 1;
    unsigned char header[13];
    put32(header, SIZE);
    put32(header + 4, SIZE);
    header[8] = 8; header[9] = 2; header[10] = 0; header[11] = 0; header[12] = 0;   /* 8-bit RGB */
    FILE *f = fopen(argv[1], "wb");
    int ok = f && fwrite("\x89PNG\r\n\x1a\n", 1, 8, f) == 8 && chunk(f, "IHDR", header, 13) &&
             chunk(f, "IDAT", packed, (unsigned)packed_size) && chunk(f, "IEND", NULL, 0);
    if (f && fclose(f)) ok = 0;
    free(raw);
    free(packed);
    if (!ok) { fprintf(stderr, "icon: could not write %s\n", argv[1]); return 1; }
    return 0;
}
