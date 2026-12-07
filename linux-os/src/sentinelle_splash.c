/* sn-splash : écran de démarrage de Sentinelle OS, dessiné directement dans le framebuffer (/dev/fb0).
 * Lancé par l'initramfs dès que /dev existe ; s'arrête sur SIGTERM (envoyé par PID 1 juste avant le bureau).
 * Dessine : fond sombre, logo à quatre carrés, nom du système, anneau de points animé. Sans bibliothèque graphique.
 */
#include <fcntl.h>
#include <linux/fb.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop;
static void on_term(int s) { (void)s; stop = 1; }

struct screen {
    uint8_t *mem;
    uint32_t w, h, stride, bpp;
    struct fb_var_screeninfo v;
};

static uint32_t pack(const struct screen *s, uint8_t r, uint8_t g, uint8_t b)
{
    return ((uint32_t)r << s->v.red.offset) | ((uint32_t)g << s->v.green.offset) | ((uint32_t)b << s->v.blue.offset);
}

static void put(const struct screen *s, int x, int y, uint32_t px)
{
    if (x < 0 || y < 0 || (uint32_t)x >= s->w || (uint32_t)y >= s->h) return;
    uint8_t *p = s->mem + (size_t)y * s->stride + (size_t)x * (s->bpp / 8);
    if (s->bpp == 32) *(uint32_t *)p = px;
    else if (s->bpp == 16) *(uint16_t *)p = (uint16_t)px;
    else { p[0] = px & 255; p[1] = (px >> 8) & 255; p[2] = (px >> 16) & 255; }
}

static void rect(const struct screen *s, int x, int y, int w, int h, uint32_t px)
{
    for (int j = 0; j < h; j++)
        for (int i = 0; i < w; i++) put(s, x + i, y + j, px);
}

static void disc(const struct screen *s, int cx, int cy, int r, uint8_t level)
{
    uint32_t px = pack(s, level, level, level);
    for (int j = -r; j <= r; j++)
        for (int i = -r; i <= r; i++)
            if (i * i + j * j <= r * r) put(s, cx + i, cy + j, px);
}

/* police 5x7 : seulement les lettres du nom « SENTINELLE OS » */
static const struct { char c; uint8_t rows[7]; } FONT[] = {
    {'S', {0x0E, 0x11, 0x10, 0x0E, 0x01, 0x11, 0x0E}}, {'E', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F}},
    {'N', {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11}}, {'T', {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}},
    {'I', {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}}, {'L', {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F}},
    {'O', {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
};

static int text_width(const char *t, int scale) { return (int)strlen(t) * 6 * scale - scale; }

static void text(const struct screen *s, int x, int y, const char *t, int scale, uint32_t px)
{
    for (; *t; t++, x += 6 * scale) {
        for (size_t k = 0; k < sizeof FONT / sizeof FONT[0]; k++) {
            if (FONT[k].c != *t) continue;
            for (int r = 0; r < 7; r++)
                for (int c = 0; c < 5; c++)
                    if (FONT[k].rows[r] & (0x10 >> c)) rect(s, x + c * scale, y + r * scale, scale, scale, px);
        }
    }
}

static void logo(const struct screen *s, int cx, int cy, int size)
{
    int gap = size / 14, cell = (size - gap) / 2, x0 = cx - size / 2, y0 = cy - size / 2;
    uint32_t blue = pack(s, 0x2b, 0x8c, 0xf0);
    for (int j = 0; j < 2; j++)
        for (int i = 0; i < 2; i++) rect(s, x0 + i * (cell + gap), y0 + j * (cell + gap), cell, cell, blue);
}

int main(void)
{
    struct screen s = {0};
    int fd = -1;
    for (int tries = 0; tries < 40 && fd < 0; tries++) {
        fd = open("/dev/fb0", O_RDWR);
        if (fd < 0) { struct timespec t = {0, 100000000}; nanosleep(&t, NULL); }
    }
    if (fd < 0) { perror("sn-splash: open /dev/fb0"); return 1; }
    struct fb_fix_screeninfo fix;
    if (ioctl(fd, FBIOGET_VSCREENINFO, &s.v) < 0 || ioctl(fd, FBIOGET_FSCREENINFO, &fix) < 0) { perror("sn-splash: ioctl"); return 1; }
    s.w = s.v.xres; s.h = s.v.yres; s.bpp = s.v.bits_per_pixel; s.stride = fix.line_length;
    fprintf(stderr, "sn-splash: %ux%u %ubpp\n", s.w, s.h, s.bpp);
    if (s.bpp != 32 && s.bpp != 24 && s.bpp != 16) return 1;
    s.mem = mmap(NULL, (size_t)s.stride * s.v.yres_virtual, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (s.mem == MAP_FAILED) { perror("sn-splash: mmap"); return 1; }

    struct sigaction sa = {0};
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    int tty = open("/dev/tty0", O_WRONLY);
    if (tty >= 0) { const char hide[] = "\033[?25l\033[9;0]"; if (write(tty, hide, sizeof hide - 1)) {} }

    rect(&s, 0, 0, (int)s.w, (int)s.h, pack(&s, 6, 8, 14));
    int cx = (int)s.w / 2, cy = (int)s.h / 2;
    int logo_size = (int)s.h / 6;
    logo(&s, cx, cy - (int)s.h / 10, logo_size);
    int scale = (int)s.h / 160 + 1;
    const char *name = "SENTINELLE OS";
    text(&s, cx - text_width(name, scale) / 2, cy + (int)s.h / 22, name, scale, pack(&s, 235, 240, 250));

    int ring_y = cy + (int)s.h / 4, radius = (int)s.h / 36, dot = radius / 4 + 1;
    int bar_w = (int)s.h / 2, bar_h = (int)s.h / 120 + 2, bar_x = cx - bar_w / 2, bar_y = ring_y + radius + dot + (int)s.h / 30;
    int percent = 0;
    for (unsigned frame = 0; !stop; frame++) {
        rect(&s, cx - radius - dot - 2, ring_y - radius - dot - 2, 2 * (radius + dot + 2), 2 * (radius + dot + 2), pack(&s, 6, 8, 14));
        for (int k = 0; k < 8; k++) {
            double a = (double)k * M_PI / 4.0 - M_PI / 2.0;
            int age = (int)((frame + 8 - (unsigned)k) % 8);
            uint8_t level = (uint8_t)(255 - age * 28);
            disc(&s, cx + (int)(radius * cos(a)), ring_y + (int)(radius * sin(a)), dot, level);
        }
        /* barre de progression : l'initramfs écrit un pourcentage (0-100) dans /progress à chaque étape */
        FILE *pf = fopen("/progress", "r");
        if (pf) { int v; if (fscanf(pf, "%d", &v) == 1 && v >= 0 && v <= 100) percent = v; fclose(pf); }
        rect(&s, bar_x, bar_y, bar_w, bar_h, pack(&s, 27, 34, 51));
        rect(&s, bar_x, bar_y, bar_w * percent / 100, bar_h, pack(&s, 0x2b, 0x8c, 0xf0));
        struct timespec t = {0, 110000000};
        nanosleep(&t, NULL);
    }
    return 0;
}
