/*
 * Active display height. The VDP resets to the Mode 4 default of 192 lines; selecting Mode 5 (224 lines) only flags a
 * pending viewport change, and Genesis Plus GX applies it when the next frame starts (system_frame_gen). The recompiled
 * runtime never runs that function, so it must apply the change at its own frame boundary (the rebase in
 * bus_account_lines) or rendering and VBlank would stay at 192 lines for the whole run.
 *
 * Uses the PRODUCTION bus clock (src/bus.c, via bus_with_audio_probe.c), the PRODUCTION frame presenter
 * (src/genrecomp.c, via genrecomp_with_present_probe.c) and the real GPGX VDP/renderer with a synthetic scene:
 * every visible cell of plane A is a solid non-black tile, so a row reaches presentation if and only if it was rendered
 * and copied. The scanline clock is stepped one line at a time so the VBlank callback sees the exact line.
 * No ROM, no window, no DMA, no claim about 240-line presentation or interlace.
 */
#include <genrecomp/bus.h>
#include <genrecomp/func_table.h>
#include <genrecomp/genrecomp.h>
#include <genrecomp/m68k.h>
#include "shared.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL %s:%d: %s (%s)\n", __FILE__, __LINE__, #c, stage);                                            \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

extern void genrecomp_config_default(void);
extern uint8_t g_present_copy[];
extern unsigned g_present_calls;

static const char *stage = "";
static uint32_t s_bitmap[720 * 576];
static uint8_t s_ram[0x10000], s_low[0x10000];

/* memory handlers so a bus access advances the production clock (as test_bus_timing does) */
static unsigned h_r16(unsigned a)
{
    return (unsigned)(((a >> 16) == 0xFF ? s_ram : s_low)[a & 0xFFFF]) << 8;
}
static void h_w16(unsigned a, unsigned v)
{
    (void)a;
    (void)v;
}
static unsigned h_r8(unsigned a)
{
    (void)a;
    return 0;
}
static void h_w8(unsigned a, unsigned v)
{
    (void)a;
    (void)v;
}
static void install(unsigned region)
{
    cpu_memory_map *m = &m68k.memory_map[region];
    m->base = NULL;
    m->read8 = h_r8;
    m->read16 = h_r16;
    m->write8 = h_w8;
    m->write16 = h_w16;
}

/* ---- observers ---- */
#define MAX_VB 8
static unsigned vb_line[MAX_VB], vb_height[MAX_VB], vb_rows_lit[MAX_VB], vb_last_lit_row[MAX_VB], vb_count;
static void vblank_cb(void)
{
    CHECK(vb_count < MAX_VB);
    vb_line[vb_count] = v_counter; /* the scanline the clock reached when VBlank was delivered */
    vb_height[vb_count] = (unsigned)bitmap.viewport.h;
    unsigned before = g_present_calls;
    genrecomp_end_frame(); /* production render + copy + present, exactly as a host calls it */
    CHECK(g_present_calls == before + 1);
    unsigned lit = 0, last = 0;
    for (unsigned y = 0; y < GEN_RENDER_HEIGHT; y++)
    {
        unsigned row = 0;
        for (unsigned x = 0; x < GEN_RENDER_WIDTH; x++)
        {
            const uint8_t *p = &g_present_copy[(y * GEN_RENDER_WIDTH + x) * 4];
            if (p[0] | p[1] | p[2])
                row++;
        }
        if (row == GEN_RENDER_WIDTH)
        {
            lit++;
            last = y;
        } /* a fully drawn row: every pixel non-black */
    }
    vb_rows_lit[vb_count] = lit;
    vb_last_lit_row[vb_count] = last;
    vb_count++;
}

static void vdp_reg(unsigned r, unsigned v)
{
    vdp_68k_ctrl_w(0x8000 | (r << 8) | v);
}

/* Plane A (64x32 cells at $C000) = tile 1, a solid colour-1 tile, palette entry 1 non-black. */
static void build_scene(void)
{
    vdp_reg(0, 0x04);  /* reg0: no HINT, no 9-bit palette (bit 2 needed for Mode 5 colours) */
    vdp_reg(1, 0x44);  /* reg1: display on, Mode 5, 224-line mode (bit 3 clear) */
    vdp_reg(2, 0x30);  /* plane A nametable $C000 */
    vdp_reg(4, 0x07);  /* plane B nametable $E000 */
    vdp_reg(11, 0x00); /* full-screen scroll */
    vdp_reg(12, 0x81); /* H40 (320 wide), no interlace */
    vdp_reg(15, 0x02); /* auto-increment 2 */
    vdp_reg(16, 0x01); /* 64x32 cells */
    /* tile 1 pattern at VRAM $20: 8 rows x 4 bytes of colour index 1 */
    vdp_68k_ctrl_w(0x4020);
    vdp_68k_ctrl_w(0x0000);
    for (int i = 0; i < 16; i++)
        vdp_68k_data_w(0x1111);
    /* nametable A at $C000: 64x32 entries, all tile 1 palette 0 */
    vdp_68k_ctrl_w(0x4000);
    vdp_68k_ctrl_w(0x0003);
    for (int i = 0; i < 64 * 32; i++)
        vdp_68k_data_w(0x0001);
    /* CRAM entry 1 */
    vdp_68k_ctrl_w(0xC002);
    vdp_68k_ctrl_w(0x0000);
    vdp_68k_data_w(0x00E0);
}

/* Run the production scanline clock for exactly one line, then deliver anything it queued. */
static void step_line(void)
{
    m68k.cycles = mcycles_vdp + MCYCLES_PER_LINE - 1;
    (void)bus_read16(0xFF0000);
}

int main(void)
{
    genrecomp_config_default();
    memset(&bitmap, 0, sizeof bitmap);
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8 *)s_bitmap;
    system_hw = SYSTEM_MD;
    vdp_pal = 0;
    lines_per_frame = 262;
    vdp_init();
    render_init();
    render_reset();
    vdp_reset();
    memset(&g_m68k, 0, sizeof g_m68k);
    func_table_init();
    install(0x00);
    install(0xFF);
    m68k_set_sr(0x2000);
    bus_set_vblank_callback(vblank_cb);
    status &= ~0x08;
    v_counter = 0;
    mcycles_vdp = 0;
    m68k.cycles = 0;

    stage = "reset default";
    CHECK(bitmap.viewport.h == 192); /* Mode 4 default before the game selects anything */

    stage = "select Mode 5";
    build_scene();
    status &= ~0x0F;
    v_counter = 0;
    mcycles_vdp = 0;
    m68k.cycles = 0;
    CHECK((reg[1] & 0x04) && !(reg[1] & 0x08)); /* Mode 5, 224-line */
    CHECK(bitmap.viewport.changed & 2);         /* the register write only flagged a pending change */
    CHECK(bitmap.viewport.h == 192);            /* ... and nothing applies it mid-frame, as in GPGX */

    /* Frame 0: the pending change must NOT apply before the frame ends (GPGX applies it when the next frame starts). */
    stage = "frame 0";
    for (unsigned line = 0; line < lines_per_frame && vb_count < 1; line++)
        step_line();
    CHECK(vb_count == 1);
    CHECK(vb_line[0] == 192 && vb_height[0] == 192);           /* frame 0 still uses the old height for both */
    CHECK(vb_rows_lit[0] == 192 && vb_last_lit_row[0] == 191); /* rows 192..223 are not rendered in this frame */
    for (unsigned line = v_counter; line < lines_per_frame; line++)
        step_line(); /* finish frame 0 */
    stage = "after the frame boundary";
    CHECK(v_counter == 0);
    CHECK(bitmap.viewport.h == 224);       /* the register-selected height is now live */
    CHECK(!(bitmap.viewport.changed & 2)); /* pending flag consumed */
    CHECK(bitmap.viewport.oh == 224 && (bitmap.viewport.changed & 1));

    /* Frame 1: rendering and VBlank scheduling both use 224. */
    stage = "frame 1";
    for (unsigned line = 0; line < lines_per_frame && vb_count < 2; line++)
        step_line();
    CHECK(vb_count == 2);
    CHECK(vb_line[1] == 224);                                  /* VBlank at line 224, not 192 */
    CHECK(vb_height[1] == 224);                                /* the renderer saw the same value the scheduler used */
    CHECK(vb_rows_lit[1] == 224 && vb_last_lit_row[1] == 223); /* rows 192..223 reached presentation, fully drawn */
    for (unsigned line = v_counter; line < lines_per_frame; line++)
        step_line(); /* finish frame 1 */

    /* Frame 2: stable, exactly one VBlank per frame, still at 224. */
    stage = "frame 2";
    for (unsigned line = 0; line < lines_per_frame && vb_count < 3; line++)
        step_line();
    CHECK(vb_count == 3 && vb_line[2] == 224 && vb_rows_lit[2] == 224);

    printf("test_viewport_height: ok (VBlank lines %u,%u,%u; rows lit %u,%u,%u)\n", vb_line[0], vb_line[1], vb_line[2],
           vb_rows_lit[0], vb_rows_lit[1], vb_rows_lit[2]);
    return 0;
}
