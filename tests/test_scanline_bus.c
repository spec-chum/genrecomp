/* Bus-driven scanline regression (CTest: scanline_bus).
 * Drives the real bus: every access ticks the clock, runs line accounting (line entry renders the line), and
 * the VBlank callback is delivered only at the instruction boundary (bus_insn_begin / bus_insn_end).
 *   B1  VBlank A is entered inside a live interval: capture happens, delivery is deferred.
 *   B2  the interval continues across the frame wrap; the CRAM backdrop changes to B through the bus (VDP port
 *       accesses routed by the memory map); lines of the next frame are drawn with B, so the live buffer is mixed.
 *   B3  bus_insn_end delivers the VBlank callback; the presented frame is exactly the captured frame A.
 *   B4  shutdown invalidates the snapshot: no old frame is presented afterwards.
 *   B5  re-init and a ROM-load attempt invalidate the snapshot: no old frame is presented before a new capture.
 *   B6  a new capture after an invalidation is presented.
 * Exit 0 = all pass. */
#include "shared.h"
#include "vdp_ctrl.h"
#include "vdp_render.h"
#include "genrecomp/genrecomp.h"
#include "genrecomp/bus.h"
#include "genrecomp/platform.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* ---- platform recorder ---- */
static uint8_t presented[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
static int presents;
void platform_present_frame(const uint8_t *fb)
{
    memcpy(presented, fb, sizeof presented);
    presents++;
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

#define PIX_A 0xFF000000u
#define PIX_B 0xFFEE00EEu
#define PIX_D 0xFF123456u
#define PIX_E 0xFF00AA55u

static uint32_t live[720 * 576];
static int fails, checks, delivered;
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

/* VDP port handlers for the memory map (region C0): the data and control ports go to GenPlusGX's own handlers. */
static unsigned h_r16(unsigned a)
{
    (void)a;
    return 0;
}
static void h_w16(unsigned a, unsigned v)
{
    if (a & 4)
        vdp_68k_ctrl_w(v);
    else
        vdp_68k_data_w(v);
}

static void vblank_cb(void)
{
    delivered++;
    genrecomp_end_frame();
}

static uint32_t pix(const uint8_t *fb, int stride, int x, int y)
{
    uint32_t v;
    memcpy(&v, fb + (size_t)y * stride + (size_t)x * 4, 4);
    return v;
}
static int presented_all(uint32_t c, int rows)
{
    for (int y = 0; y < rows; y++)
        for (int x = 0; x < 320; x++)
            if (pix(presented, GEN_RENDER_WIDTH * 4, x, y) != c)
                return 0;
    return 1;
}
static void viewport_setup(void)
{
    bitmap.viewport.x = 0;
    bitmap.viewport.y = 0;
    bitmap.viewport.w = 320;
    bitmap.viewport.h = 224;
}
/* Bus reads of the VDP status port: each access ticks the clock by one 16-bit beat and runs line accounting. */
/* Wrap bookkeeping: the state immediately before and after the most recent frame wrap (v_counter decreased). */
typedef struct
{
    unsigned v, cycles, vdp;
    int lpf;
} line_state;
static line_state st_before_wrap, st_after_wrap;
static int wraps_seen;
static void snap(line_state *s)
{
    s->v = v_counter;
    s->cycles = (unsigned)m68k.cycles;
    s->vdp = (unsigned)mcycles_vdp;
    s->lpf = lines_per_frame;
}
static void until_line(int v)
{
    long n = 0;
    line_state prev, cur;
    snap(&prev);
    while (v_counter != v)
    {
        bus_read16(0xC00004);
        snap(&cur);
        if (cur.v < prev.v)
        {
            st_before_wrap = prev;
            st_after_wrap = cur;
            wraps_seen++;
        }
        prev = cur;
        if (++n > 5000000)
        {
            printf("  diag: bounded wait for line %d failed after %ld reads\n", v, n);
            printf("  diag: now    v_counter=%u cycles=%u vdp=%u lines_per_frame=%d\n", cur.v, cur.cycles, cur.vdp,
                   cur.lpf);
            printf("  diag: before last wrap v_counter=%u cycles=%u vdp=%u lines_per_frame=%d\n", st_before_wrap.v,
                   st_before_wrap.cycles, st_before_wrap.vdp, st_before_wrap.lpf);
            printf("  diag: after  last wrap v_counter=%u cycles=%u vdp=%u lines_per_frame=%d (wraps seen %d)\n",
                   st_after_wrap.v, st_after_wrap.cycles, st_after_wrap.vdp, st_after_wrap.lpf, wraps_seen);
            exit(3);
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("== setup: real bus, VDP through its ports, line mode on, delivery through the instruction boundary\n");
    genrecomp_init("bus-test", 4);
    system_hw = SYSTEM_MD;
    bitmap.data = (uint8 *)live;
    render_init();
    /* The audio flush (audio_update) runs through the existing bus_with_audio_probe.c seam: the real bus is compiled
     * there, and its frame-end flush is counted instead of mixing a sound core (see that file). */
    system_init(); /* VDP and bus state, as the ROM-load path does */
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
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8 *)live;
    viewport_setup();
    m68k.memory_map[0xC0].base = NULL;
    m68k.memory_map[0xC0].read16 = h_r16;
    m68k.memory_map[0xC0].write16 = h_w16;
    bus_insn_reset();
    bus_set_vblank_callback(vblank_cb);
    genrecomp_set_line_render(1);
    vdp_68k_ctrl_w(0xC000);
    vdp_68k_ctrl_w(0x0000);
    vdp_68k_data_w(0x0000); /* backdrop A (black) */

    printf("== B1-B3: live interval across VBlank A and the frame wrap, backdrop changed through the bus\n");
    /* Draw one complete frame A outside the interval so every row of the capture is drawn with backdrop A. */
    until_line(1);
    until_line(0);
    presents = 0;
    delivered = 0;
    bus_insn_begin(0x200);
    until_line(224); /* VBlank A entered inside the interval: capture, delivery deferred */
    CHECK(delivered == 0, "B1: VBlank callback is deferred while the instruction interval is live");
    until_line(10); /* frame wrap inside the interval; frame B lines 0-9 drawn with A */
    bus_write16(0xC00004, 0xC000);
    bus_write16(0xC00004, 0x0000);
    bus_write16(0xC00000, 0x0E0E); /* backdrop B via the bus */
    until_line(100);               /* frame B lines 10-99 drawn with B */
    CHECK(pix((uint8_t *)live, 720 * 4, 50, 5) == PIX_A && pix((uint8_t *)live, 720 * 4, 50, 50) == PIX_B,
          "B2: the live buffer is mixed at delivery time (rows 0-9 A, rows 10-99 B) across the wrap");
    CHECK(delivered == 0 && presents == 0, "B2: nothing presented or delivered while the interval is live");
    bus_insn_end(0x202, 0); /* instruction boundary: queued VBlank callback delivered now */
    CHECK(delivered == 1, "B3: the deferred VBlank callback is delivered at the instruction boundary");
    CHECK(presents == 1 && presented_all(PIX_A, 224),
          "B3: presentation is exactly the captured frame A, not the mixed live buffer");

    printf("== B4: shutdown invalidates the snapshot\n");
    genrecomp_shutdown();
    int before = presents;
    genrecomp_end_frame();
    CHECK(presents == before, "B4: no old frame presented after shutdown");

    printf("== B5-B6: re-init, ROM-load attempt, and new captures\n");
    genrecomp_init("bus-test", 4);
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8 *)live;
    viewport_setup();
    genrecomp_set_line_render(1);
    for (int y = 0; y < 224; y++)
        for (int x = 0; x < 320; x++)
            live[y * 720 + x] = PIX_D;
    genrecomp_capture_vblank();
    genrecomp_end_frame();
    CHECK(presents == before + 1 && presented_all(PIX_D, 224), "B6: a new capture D is presented");
    CHECK(!genrecomp_load_rom("/nonexistent/no-such-rom.md"), "B5: the ROM-load attempt fails as expected");
    before = presents;
    genrecomp_end_frame();
    CHECK(presents == before, "B5: no old frame presented after a ROM-load attempt (before any new capture)");
    for (int y = 0; y < 224; y++)
        for (int x = 0; x < 320; x++)
            live[y * 720 + x] = PIX_E;
    genrecomp_capture_vblank();
    genrecomp_end_frame();
    CHECK(presents == before + 1 && presented_all(PIX_E, 224),
          "B6: after the invalidation, the next capture E is presented");

    printf("\n%d of %d checks failed\n", fails, checks);
    return fails ? 1 : 0;
}
