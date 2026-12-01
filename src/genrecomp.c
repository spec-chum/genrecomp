/*
 * genrecomp core lifecycle — init, frame, shutdown.
 *
 * This is the glue that ties Genesis Plus GX hardware, the recomp
 * CPU state, and the SDL2 platform layer together.
 */

#include "genrecomp/genrecomp.h"
#include "genrecomp/bus.h"

/* GenPlusGX headers */
#include "shared.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Defined in osd.c */
extern void genrecomp_config_default(void);

/* Pixel buffer for VDP output (720x576x4 — GenPlusGX's max render size) */
#define GPGX_BITMAP_WIDTH 720
#define GPGX_BITMAP_HEIGHT 576
static uint32_t s_bitmap_data[GPGX_BITMAP_WIDTH * GPGX_BITMAP_HEIGHT];

#define AUDIO_SAMPLE_RATE 44100

static bool s_initialized = false;

static void presentation_invalidate(void); /* defined with the presentation snapshot below */

bool genrecomp_init(const char *window_title, int scale)
{
    if (s_initialized)
        return true;

    /* Set up GenPlusGX config defaults */
    genrecomp_config_default();

    /* Initialize bitmap structure — GenPlusGX renders into this */
    memset(&bitmap, 0, sizeof(bitmap));
    bitmap.width = GPGX_BITMAP_WIDTH;
    bitmap.height = GPGX_BITMAP_HEIGHT;
    bitmap.pitch = GPGX_BITMAP_WIDTH * 4; /* 32bpp RGBX */
    bitmap.data = (uint8 *)s_bitmap_data;

    /* Initialize function dispatch table */
    func_table_init();

    /* Initialize SDL2 platform */
    if (!platform_init(window_title, scale))
    {
        fprintf(stderr, "genrecomp: failed to initialize platform\n");
        return false;
    }

    s_initialized = true;
    printf("genrecomp: initialized (Genesis Plus GX backend)\n");
    return true;
}

bool genrecomp_load_rom(const char *path)
{
    if (!s_initialized)
        return false;
    presentation_invalidate(); /* a load attempt starts a new epoch, even if it fails */

    /* GenPlusGX's load_rom expects a mutable char* */
    char pathbuf[MAXPATHLEN];
    strncpy(pathbuf, path, sizeof(pathbuf) - 1);
    pathbuf[sizeof(pathbuf) - 1] = '\0';

    /* Load ROM via GenPlusGX (calls our load_archive in osd.c) */
    if (!load_rom(pathbuf))
    {
        fprintf(stderr, "genrecomp: GenPlusGX rejected the ROM: %s\n", path);
        return false;
    }

    /* Initialize audio subsystem */
    audio_init(AUDIO_SAMPLE_RATE, 0);

    /* Two gamepads. Must precede system_init(): its io_init() binds the
     * port handlers from input.system, and without it both ports stay on
     * dummy handlers that never report a button. */
    input.system[0] = SYSTEM_GAMEPAD;
    input.system[1] = SYSTEM_GAMEPAD;

    /* Initialize all hardware subsystems */
    system_init();

    /* Hard reset everything */
    system_reset();
    bus_insn_reset();
    const char *vdp_timing = getenv("GENRECOMP_VDP_TIMING");
    if (vdp_timing && !strcmp(vdp_timing, "1"))
    {
        bus_set_dma_line_timing(true);
        bus_set_fifo_timing(true);
    }

    const char *dma_slots = getenv("GENRECOMP_DMA_SLOTS");
    if (dma_slots && !strcmp(dma_slots, "1"))
    {
        if (bus_set_dma_slot_timing(true))
            bus_set_fifo_timing(true);
        else
            fprintf(stderr, "genrecomp: GENRECOMP_DMA_SLOTS requires -DGENRECOMP_BUILD_DMA_SLOTS=ON\n");
    }

    const char *fifo_visibility = getenv("GENRECOMP_FIFO_VISIBILITY");
    if (fifo_visibility && !strcmp(fifo_visibility, "1") && !bus_set_fifo_visibility(true))
        fprintf(stderr, "genrecomp: GENRECOMP_FIFO_VISIBILITY requires -DGENRECOMP_BUILD_DMA_SLOTS=ON\n");

    /* Re-point bitmap after reset */
    bitmap.data = (uint8 *)s_bitmap_data;

    /* The backend reset has already fetched and charged both vectors. Reuse them so
     * the recomp and interpreter begin executing at the same reset clock. */
    recomp_m68k_reset_from_vectors(m68k_get_reg(M68K_REG_SP), m68k_get_reg(M68K_REG_PC));
    bus_sync_reset_clock();
    bus_timing_trace_open();

    printf("genrecomp: ROM loaded — \"%s\"\n", rominfo.international);
    printf("genrecomp: System: %s | Region: %s\n", rominfo.consoletype, rominfo.country);
    printf("genrecomp: PC=$%06X SP=$%08X\n", g_m68k.pc, g_m68k.ssp);

    return true;
}

bool genrecomp_begin_frame(void)
{
    /* Poll SDL events */
    if (!platform_poll_events())
    {
        return false;
    }

    /* Update input and feed into GenPlusGX's input system */
    recomp_input_update();

    return true;
}

/* ---- Opt-in per-line rendering (default off) ----
 * Line mode draws each active line when the bus clock enters it. VBlank entry copies the completed rows into one
 * snapshot, padded to the fixed 320x224 upload, before any deferred delivery. The presenter uses only that snapshot. */
static int s_line_render = 0;
static int s_snap_valid = 0;
static uint8_t s_snap_buf[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];

void genrecomp_set_line_render(int enable)
{
    s_line_render = enable != 0;
}

/* A new presentation epoch (ROM load attempt or shutdown): the captured frame of the previous epoch must not be
 * presented. */
static void presentation_invalidate(void)
{
    s_snap_valid = 0;
}

void genrecomp_line_entered(int line)
{
    if (!s_line_render || !bitmap.data)
        return;
    if (line < 0 || line >= bitmap.viewport.h)
        return; /* blanking lines are not drawn */
    int vp_w = bitmap.viewport.w;
    if (!((reg[1] & 0x44) && vp_w > 0 && vp_w <= 320))
        return;
    uint16_t saved_v = v_counter;
    v_counter = line;
    if (line == 0 && (reg[1] & 0x40))
        parse_satb(-1);
    render_line(line);
    v_counter = saved_v;
}

void genrecomp_capture_vblank(void)
{
    if (!s_line_render || !bitmap.data)
        return;
    int vp_w = bitmap.viewport.w, vp_h = bitmap.viewport.h;
    if (vp_w <= 0 || vp_h <= 0)
        return;
    int copy_w = (vp_w > GEN_RENDER_WIDTH) ? GEN_RENDER_WIDTH : vp_w;
    int copy_h = (vp_h > GEN_RENDER_HEIGHT) ? GEN_RENDER_HEIGHT : vp_h;
    uint8_t *fb = bitmap.data + (bitmap.viewport.y * bitmap.pitch) + (bitmap.viewport.x * 4);
    memset(s_snap_buf, 0, sizeof(s_snap_buf)); /* pad every uncaptured pixel */
    for (int y = 0; y < copy_h; y++)
        memcpy(s_snap_buf + y * GEN_RENDER_WIDTH * 4, fb + y * bitmap.pitch, copy_w * 4);
    s_snap_valid = 1; /* newest complete capture wins */
}

void genrecomp_end_frame(void)
{
    if (s_line_render)
    {
        /* Line mode: present the capture only. No live viewport read or write, no VDP status write. */
        if (s_snap_valid)
            platform_present_frame(s_snap_buf);
        platform_frame_sync();
        return;
    }
    /*
     * Run a full frame of VDP rendering.
     *
     * In normal GenPlusGX, system_frame_gen() interleaves M68K/Z80
     * execution with per-scanline VDP rendering. Since our M68K is
     * replaced by recompiled code, we just render all scanlines after
     * the recompiled frame code has finished updating VDP state.
     */
    int active_lines = bitmap.viewport.h;

    /* GPGX defers an H32/H40 switch made mid-display to the next frame
     * boundary inside system_frame_gen(), which never runs here. We draw
     * the whole frame at once, so take the width the registers say now. */
    if (reg[1] & 0x04)
        bitmap.viewport.w = (reg[12] & 0x01) ? 320 : 256;

    /* Guard: skip rendering if VDP isn't initialized yet */
    if (active_lines <= 0 || active_lines > 240 || !bitmap.data)
        return;

    /* Save and restore v_counter so rendering doesn't disturb
     * the cycle simulation's scanline tracking */
    uint16_t saved_v = v_counter;

    /* Render active display lines.
     * Guard against uninitialized VDP state:
     * - Mode 5 must be set (reg[1] bit 2)
     * - Display must be enabled (reg[1] bit 6)
     * - Viewport width must be valid */
    int vp_w = bitmap.viewport.w;
    if ((reg[1] & 0x44) && vp_w > 0 && vp_w <= 320)
    {
        if (reg[1] & 0x40)
            parse_satb(-1);
        for (int line = 0; line < active_lines; line++)
        {
            v_counter = line;
            render_line(line);
        }
    }

    /* Restore v_counter */
    v_counter = saved_v;

    /* Signal VBlank */
    status |= 0x08; /* VBlank flag */

    /* Audio is mixed at the end of each simulated frame in bus.c */

    /* Present: copy the viewport into a compact 320x224 buffer */
    int vp_h = bitmap.viewport.h;
    if (vp_w <= 0 || vp_h <= 0)
    {
        platform_frame_sync();
        return;
    }

    uint8_t *fb_start = bitmap.data + (bitmap.viewport.y * bitmap.pitch) + (bitmap.viewport.x * 4);
    static uint8_t s_present_buf[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];

    int copy_w = (vp_w > GEN_RENDER_WIDTH) ? GEN_RENDER_WIDTH : vp_w;
    int copy_h = (vp_h > GEN_RENDER_HEIGHT) ? GEN_RENDER_HEIGHT : vp_h;

    /* H32 is narrower than the buffer: don't leave the last H40 frame's
     * right-hand columns on screen */
    if (copy_w < GEN_RENDER_WIDTH)
        memset(s_present_buf, 0, sizeof(s_present_buf));

    for (int y = 0; y < copy_h; y++)
    {
        memcpy(s_present_buf + y * GEN_RENDER_WIDTH * 4, fb_start + y * bitmap.pitch, copy_w * 4);
    }

    platform_present_frame(s_present_buf);

    /* Frame sync */
    platform_frame_sync();
}

void genrecomp_trigger_vblank(void)
{
    /* Set VDP VBlank flag */
    status |= 0x08;
    vint_pending = 1;

    /* Trigger level 6 interrupt on the recomp CPU */
    /* (recompiled code checks this and calls the VBlank handler) */
}

const uint8_t *genrecomp_get_framebuffer(void)
{
    return bitmap.data;
}

void genrecomp_shutdown(void)
{
    if (!s_initialized)
        return;
    presentation_invalidate();

    platform_shutdown();
    audio_shutdown();

    s_initialized = false;
    printf("genrecomp: shutdown complete\n");
}

void genrecomp_vblank_irq(void)
{
    /* The VDP raises level 6 at VBlank only if register 1's IE0 is set */
    if (reg[1] & 0x20)
        recomp_m68k_interrupt(6);
}
