/* Durable regressions for the opt-in scanline renderer (integration copy of genrecomp at 81b03ae).
 * Uses GenPlusGX's real line renderer and CRAM colour path. The platform presenter is a recorder.
 *   G1 visible CRAM split: backdrop changes between lines 80 and 81 -> presented rows 0-80 colour A, rows 81+ colour B.
 *   G2 deferred presentation across frame wrap: capture frame A, draw frame B lines, deliver -> A is presented.
 *   G3 live viewport changed after capture -> presented frame unchanged; viewport and status untouched.
 *   G4 shorter capture after taller: 320x192 after 320x224 with a marked bottom -> no stale rows (padding).
 *   G5 newest complete capture wins when two captures precede delivery.
 *   N1 negative control for mixed frames: a deliberately mixed buffer must be flagged.
 *   N2 negative control for stale rows: a buffer with the previous frame's bottom rows must be flagged.
 *   N3 negative control: the live buffer read at delivery (what a live-reading presenter would show) must be flagged in
 * G2. Exit 0 = all pass. */
#include "shared.h"
#include "vdp_render.h"
#include "vdp_ctrl.h"
#include "genrecomp/genrecomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ---- platform recorder (replaces the SDL presenter) ---- */
#define MAXREC 16
static uint8_t rec[MAXREC][GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
static int rec_n;
void platform_present_frame(const uint8_t *fb)
{
    if (rec_n < MAXREC)
        memcpy(rec[rec_n], fb, sizeof rec[0]);
    rec_n++;
}
void platform_frame_sync(void)
{
}
bool platform_init(const char *t, int s)
{
    (void)t;
    (void)s;
    return true;
}
void platform_queue_audio(const int16_t *s, int n)
{
    (void)s;
    (void)n;
}
bool platform_poll_events(void)
{
    return true;
}
void platform_shutdown(void)
{
}
bool platform_is_headless(void)
{
    return true;
}
uint16_t platform_scripted_buttons(void)
{
    return 0;
}
long platform_frame_number(void)
{
    return 0;
}
int platform_parse_args(int argc, char **argv)
{
    (void)argv;
    return argc;
}
void recomp_input_update(void)
{
}

/* ---- colours: packed 9-bit CRAM values as GenPlusGX stores them ---- */
#define CRAM_A 0x0000u /* black, as the guest writes it (data port value) */
#define CRAM_B 0x0E0Eu /* magenta, as the split ROM writes it (data port value) */
#define PIX_A 0xFF000000u
#define PIX_B 0xFFEE00EEu

static uint32_t live[720 * 576];
static int fails, checks;
#define CHECK(c, msg)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        checks++;                                                                                                      \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fails++;                                                                                                   \
            printf("  FAIL: %s\n", msg);                                                                               \
        }                                                                                                              \
        else                                                                                                           \
            printf("  pass: %s\n", msg);                                                                               \
    } while (0)

static uint32_t px(const uint8_t *fb, int stride_bytes, int x, int y)
{
    uint32_t v;
    memcpy(&v, fb + (size_t)y * stride_bytes + (size_t)x * 4, 4);
    return v;
}

/* Frame check: every row y < rows must be colour rowc(y), columns 0..319. Returns mismatched pixel count. */
static int frame_mismatch(const uint8_t *fb, int stride, int rows, uint32_t (*rowc)(int))
{
    int bad = 0;
    for (int y = 0; y < rows; y++)
    {
        uint32_t want = rowc(y);
        for (int x = 0; x < 320; x++)
            if (px(fb, stride, x, y) != want)
                bad++;
    }
    return bad;
}
static uint32_t colA(int y)
{
    (void)y;
    return PIX_A;
}
static uint32_t colB(int y)
{
    (void)y;
    return PIX_B;
}
static uint32_t colSplit80(int y)
{
    return y <= 80 ? PIX_A : PIX_B;
}

/* CRAM write through the VDP ports, as the guest does: address 0 (backdrop), then the data word. */
static void cram0_write(uint16_t value)
{
    vdp_68k_ctrl_w(0xC000);
    vdp_68k_ctrl_w(0x0000);
    vdp_68k_data_w(value);
}
static void setup(void)
{
    static int inited = 0;
    memset(live, 0, sizeof live);
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8 *)live;
    if (!inited)
    {
        system_hw = SYSTEM_MD; /* Mega Drive: CRAM colour rules (set by system_init in the real path) */
        render_init();         /* GenPlusGX colour and pixel tables */
        vdp_init();
        vdp_reset();
        inited = 1;
    }
    /* Mode registers through the VDP control-port handler, as the guest writes them: this selects the renderer. */
    vdp_68k_ctrl_w(0x8004);
    vdp_68k_ctrl_w(0x8144);
    vdp_68k_ctrl_w(0x8230);
    vdp_68k_ctrl_w(0x8407);
    vdp_68k_ctrl_w(0x8538);
    vdp_68k_ctrl_w(0x8700);
    vdp_68k_ctrl_w(0x8B00);
    vdp_68k_ctrl_w(0x8C81);
    vdp_68k_ctrl_w(0x8F02);
    vdp_68k_ctrl_w(0x9001);
    bitmap.viewport.x = 0;
    bitmap.viewport.y = 0;
    bitmap.viewport.w = 320;
    bitmap.viewport.h = 224; /* after VDP reset */
    rec_n = 0;
    genrecomp_set_line_render(1);
    cram0_write(CRAM_A);
}
/* Draw one frame's active lines the way the bus does: each line entered, with an optional backdrop change before a
 * line. */
static void draw_frame(int change_before, int change_line, uint32_t cram)
{
    for (int line = 0; line < 224; line++)
    {
        if (line == change_line)
            cram0_write((uint16_t)cram);
        genrecomp_line_entered(line);
    }
    (void)change_before;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("== G1 visible CRAM split (backdrop A -> B between lines 80 and 81)\n");
    setup();
    /* frame drawn live: backdrop A up to line 80, B from line 81 */
    draw_frame(0, 81, CRAM_B);  /* backdrop changes before line 81 is entered */
    genrecomp_capture_vblank(); /* VBlank entry: completed frame */
    genrecomp_end_frame();
    CHECK(rec_n >= 1, "G1: a frame was presented");
    const uint8_t *f = rec[rec_n - 1];
    int bad = frame_mismatch(f, GEN_RENDER_WIDTH * 4, 224, colSplit80);
    CHECK(bad == 0, "G1: rows 0-80 colour A and rows 81-223 colour B (exact)");
    CHECK(px(f, GEN_RENDER_WIDTH * 4, 100, 80) == PIX_A && px(f, GEN_RENDER_WIDTH * 4, 100, 81) == PIX_B,
          "G1: first changed row is 81");

    printf("== G2 deferred presentation across frame wrap\n");
    setup();
    draw_frame(0, -1, CRAM_A);  /* frame A: all rows colour A */
    genrecomp_capture_vblank(); /* capture A at VBlank entry */
    cram0_write(CRAM_B);        /* next frame's lines are drawn into the live buffer */
    for (int line = 0; line < 224; line++)
        genrecomp_line_entered(line);
    genrecomp_end_frame(); /* deferred delivery happens here, after the wrap */
    CHECK(rec_n >= 1, "G2: presented");
    f = rec[rec_n - 1];
    CHECK(frame_mismatch(f, GEN_RENDER_WIDTH * 4, 224, colA) == 0,
          "G2: presented frame is the captured frame A (all rows)");
    /* N3: a live-reading presenter would show the live buffer, which is frame B here */
    int live_bad = frame_mismatch((const uint8_t *)live, 720 * 4, 224, colA);
    CHECK(live_bad > 0,
          "N3 control: the live buffer at delivery differs from A (the detector catches a live-reading presenter)");

    printf("== G3 live viewport changed after capture\n");
    setup();
    draw_frame(0, -1, CRAM_A);
    genrecomp_capture_vblank();
    bitmap.viewport.w = 256;
    bitmap.viewport.h = 0;
    reg[12] = 0x00; /* live state changed after capture */
    uint8_t reg1_before = reg[1];
    uint16_t status_before = status;
    genrecomp_end_frame();
    f = rec[rec_n - 1];
    CHECK(frame_mismatch(f, GEN_RENDER_WIDTH * 4, 224, colA) == 0,
          "G3: presented frame is the capture, unaffected by the live change");
    CHECK(bitmap.viewport.w == 256 && bitmap.viewport.h == 0 && reg[12] == 0x00,
          "G3: presenter did not modify the live viewport or registers");
    CHECK(reg[1] == reg1_before && status == status_before, "G3: presenter did not modify VDP status");

    printf("== G4 shorter capture after a taller one (stale rows)\n");
    setup();
    draw_frame(0, -1, CRAM_A);
    for (int y = 192; y < 224; y++)
        for (int x = 0; x < 320; x++)
            live[y * 720 + x] = PIX_B; /* distinctive bottom rows */
    genrecomp_capture_vblank();
    genrecomp_end_frame(); /* the tall frame is presented first */
    CHECK(px(rec[rec_n - 1], GEN_RENDER_WIDTH * 4, 5, 200) == PIX_B,
          "G4: tall frame's bottom rows are presented (marker visible)");
    setup();
    bitmap.viewport.h = 192;
    for (int y = 0; y < 192; y++)
        for (int x = 0; x < 320; x++)
            live[y * 720 + x] = PIX_A;
    genrecomp_capture_vblank();
    genrecomp_end_frame();
    f = rec[rec_n - 1];
    CHECK(frame_mismatch(f, GEN_RENDER_WIDTH * 4, 192, colA) == 0, "G4: rows 0-191 are the 320x192 frame");
    int stale = 0;
    for (int y = 192; y < 224; y++)
        for (int x = 0; x < 320; x++)
            if (px(f, GEN_RENDER_WIDTH * 4, x, y) != 0)
                stale++;
    CHECK(stale == 0, "G4: rows 192-223 are padded (zero), no stale marker rows");

    printf("== G5 newest complete capture wins\n");
    setup();
    draw_frame(0, -1, CRAM_A);
    genrecomp_capture_vblank(); /* capture A */
    cram0_write(CRAM_B);
    for (int line = 0; line < 224; line++)
        genrecomp_line_entered(line);
    genrecomp_capture_vblank(); /* capture B replaces A before delivery */
    genrecomp_end_frame();
    CHECK(frame_mismatch(rec[rec_n - 1], GEN_RENDER_WIDTH * 4, 224, colB) == 0,
          "G5: presented frame is the newest capture B");

    printf("== N1 negative control: mixed frame must be flagged\n");
    static uint8_t mixed[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
    for (int y = 0; y < 224; y++)
        for (int x = 0; x < 320; x++)
        {
            uint32_t v = (y < 23) ? PIX_B : PIX_A;
            memcpy(mixed + (size_t)y * GEN_RENDER_WIDTH * 4 + (size_t)x * 4, &v, 4);
        }
    CHECK(frame_mismatch(mixed, GEN_RENDER_WIDTH * 4, 224, colA) > 0,
          "N1 control: a mixed frame (rows 0-22 from the next frame) is flagged");

    printf("== N2 negative control: stale bottom rows must be flagged\n");
    static uint8_t stalebuf[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
    memcpy(stalebuf, rec[rec_n - 1], sizeof stalebuf); /* a buffer with the previous frame's bottom rows left in */
    for (int y = 192; y < 224; y++)
        for (int x = 0; x < 320; x++)
        {
            uint32_t v = PIX_B;
            memcpy(stalebuf + (size_t)y * GEN_RENDER_WIDTH * 4 + (size_t)x * 4, &v, 4);
        }
    int stale_n = 0;
    for (int y = 192; y < 224; y++)
        for (int x = 0; x < 320; x++)
            if (px(stalebuf, GEN_RENDER_WIDTH * 4, x, y) != 0)
                stale_n++;
    CHECK(stale_n > 0, "N2 control: a buffer with stale bottom rows is flagged by the padding check");

    printf("\n%d of %d checks failed\n", fails, checks);
    return fails ? 1 : 0;
}
