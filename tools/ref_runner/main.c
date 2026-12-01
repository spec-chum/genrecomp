/*
 * genrecomp reference runner: plays a ROM on Genesis Plus GX's own 68K
 * interpreter, with the same flags as a recomp (--headless, --record,
 * --frames, --press, --ram-dump). It is the ground truth a recomp is
 * compared against: record both, or dump RAM from both and diff, and the
 * first frame they disagree on is where the recompiled code went wrong.
 *
 *   genrecomp_ref --headless --frames 1800 --ram-dump ref:60 rom.gen
 *
 * GENRECOMP_TIMING_TRACE / GENRECOMP_TIMING_TRACE_LIMIT write the opt-in timing trace (side "ref", see
 * genrecomp/timing_trace.h) from GPGX's own interpreter hooks: the execute/read/write cpu_hook (HOOK_CPU,
 * compiled into the 68K core only) and, on GNU-ld toolchains, link-time wrappers around the IRQ line and
 * acknowledge functions. No vendored file is modified and nothing is installed unless the trace is enabled.
 */

#include <genrecomp/genrecomp.h>
#include <genrecomp/platform.h>
#include <genrecomp/input.h>
#include <genrecomp/timing_trace.h>
#include <stdio.h>
#include <string.h>

#include "shared.h"

/* Frame lengths rebased so far: system_frame_gen() subtracts mcycles_vdp from m68k.cycles at its end and only
 * clears mcycles_vdp at the start of the next frame, so it still holds the frame length when it returns. */
static int64_t s_ref_tick_base;

static void ref_trace_clock(timing_trace_clock_t *now)
{
    now->tick = s_ref_tick_base + m68k.cycles;
    now->line = v_counter;
    now->hclk = (int32_t)(m68k.cycles - (int32_t)mcycles_vdp);
}

/* Musashi reports a long access as one hook; the bus saw two word beats at the same clock. */
static void ref_trace_access(bool write, int width, unsigned int address, unsigned int value)
{
    uint32_t addr = address & 0xFFFFFF;
    if (width == 1)
    {
        timing_trace_bus(write ? TIMING_TRACE_W8 : TIMING_TRACE_R8, addr, value & 0xFF);
        return;
    }
    timing_trace_bus_t kind = write ? TIMING_TRACE_W16 : TIMING_TRACE_R16;
    if (width == 2)
    {
        timing_trace_bus(kind, addr, value & 0xFFFF);
        return;
    }
    timing_trace_bus(kind, addr, (value >> 16) & 0xFFFF);
    timing_trace_bus(kind, (addr + 2) & 0xFFFFFF, value & 0xFFFF);
}

static void ref_cpu_hook(hook_type_t type, int width, unsigned int address, unsigned int value)
{
    if (!g_timing_trace_on)
        return;
    if (type == HOOK_M68K_E)
    {
        timing_trace_instruction(address, 0, NULL);
        // GPGX charges this after the opcode fetch, just before executing it. The hook is before the
        // fetch: for ordinary ROM/RAM instruction memory its threshold is unchanged by the fetch.
        if (m68k.cycles >= m68k.refresh_cycles)
            timing_trace_wait(2 * 7, "refresh");
    }
    else if (type == HOOK_M68K_R)
        ref_trace_access(false, width, address, value);
    else if (type == HOOK_M68K_W)
        ref_trace_access(true, width, address, value);
}

#ifdef GENRECOMP_REF_IRQ_WRAP
/* -Wl,--wrap: every call GPGX's VDP and frame loop make into the 68K core's IRQ line and acknowledge functions
 * lands here first. The wrappers only observe; the real function always runs with the same argument. */
void __real_m68k_set_irq(unsigned int int_level);
void __real_m68k_update_irq(unsigned int mask);
void __real_m68k_set_irq_delay(unsigned int int_level);
int __real_vdp_68k_irq_ack(int int_level);

static int s_delay_depth;
static bool s_delay_pending; /* m68k_set_irq_delay has not yet reported its level change */
static unsigned s_delay_prev;

static void ref_irq_changed(unsigned prev, const char *src)
{
    unsigned level = m68k.int_level >> 8;
    if (s_delay_pending)
        s_delay_prev = level;
    if (level == prev || !g_timing_trace_on)
        return;
    if (level)
        timing_trace_irq(TIMING_TRACE_IRQ_ASSERT, (uint8_t)level, src);
    else
        timing_trace_irq(TIMING_TRACE_IRQ_CLEAR, (uint8_t)prev, src);
}

/* m68k_set_irq_delay sets the level and checks interrupts inside one call; report the level before an
 * acknowledge it causes, at the clock it was set. */
static void ref_delay_flush(void)
{
    if (!s_delay_pending || (m68k.int_level >> 8) == s_delay_prev)
        return;
    unsigned prev = s_delay_prev;
    s_delay_pending = false;
    ref_irq_changed(prev, "m68k_set_irq_delay");
}

void __wrap_m68k_set_irq(unsigned int int_level)
{
    unsigned prev = m68k.int_level >> 8;
    __real_m68k_set_irq(int_level);
    ref_irq_changed(prev, "m68k_set_irq");
}

void __wrap_m68k_update_irq(unsigned int mask)
{
    unsigned prev = m68k.int_level >> 8;
    __real_m68k_update_irq(mask);
    ref_irq_changed(prev, "m68k_update_irq");
}

void __wrap_m68k_set_irq_delay(unsigned int int_level)
{
    if (s_delay_depth == 0)
    {
        /* Outer call (GPGX's irq_latency clear): unless the current instruction is a MOVE.L, GPGX charges its
         * cycles and runs ONE more instruction from m68k.pc without the execute hook. Record that boundary
         * from the same state GPGX uses. A nested call only re-checks interrupts. */
        if (g_timing_trace_on && (m68k.ir & 0xF000) != 0x2000)
            timing_trace_instruction(m68k.pc, m68k_cycles(), "irq_delay");
        s_delay_pending = true;
        s_delay_prev = m68k.int_level >> 8;
    }
    s_delay_depth++;
    __real_m68k_set_irq_delay(int_level);
    s_delay_depth--;
    if (s_delay_depth == 0)
    {
        ref_delay_flush();
        s_delay_pending = false;
    }
}

int __wrap_vdp_68k_irq_ack(int int_level)
{
    ref_delay_flush();
    if (g_timing_trace_on)
        timing_trace_irq(TIMING_TRACE_IRQ_ACCEPT, (uint8_t)int_level, NULL);
    return __real_vdp_68k_irq_ack(int_level);
}

#define REF_TRACE_UNAVAILABLE "\"vblank\",\"vblank_deliver\",\"fifo_commit\",\"z80_dma_wait\""
#else
#define REF_TRACE_UNAVAILABLE                                                                                          \
    "\"vblank\",\"vblank_deliver\",\"irq_assert\",\"irq_clear\",\"irq_accept\",\"fifo_commit\",\"z80_dma_wait\""
#endif

int main(int argc, char *argv[])
{
    argc = platform_parse_args(argc, argv);
    if (argc < 2)
    {
        fprintf(stderr, "usage: genrecomp_ref [--headless] [--record out.mp4] "
                        "[--frames N] [--press F:BTN[:LEN]] [--ram-dump DIR:EVERY] rom.gen\n");
        return 1;
    }
    if (!genrecomp_init("genrecomp reference", 3))
        return 1;

    /* Not genrecomp_load_rom: that stubs Z80 bus control for recompiled
     * code, and the reference must run the untouched hardware. */
    char path[MAXPATHLEN];
    strncpy(path, argv[1], sizeof(path) - 1);
    path[sizeof(path) - 1] = 0;
    if (!load_rom(path))
    {
        fprintf(stderr, "ref: cannot load %s\n", argv[1]);
        return 1;
    }
    audio_init(44100, 0);
    input.system[0] = SYSTEM_GAMEPAD; /* before system_init: io_init binds ports */
    input.system[1] = SYSTEM_GAMEPAD;
    system_init();
    system_reset();
    if (timing_trace_open("ref", ref_trace_clock, REF_TRACE_UNAVAILABLE))
        cpu_hook = ref_cpu_hook; /* after reset, matching the runtime side */

    static uint8_t present[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT * 4];
    static int16_t audio[4096];
    for (;;)
    {
        if (!platform_poll_events())
            break;
        recomp_input_update();
        system_frame_gen(0);
        s_ref_tick_base += mcycles_vdp;
        audio_update(audio);

        memset(present, 0, sizeof(present));
        int w = bitmap.viewport.w < GEN_RENDER_WIDTH ? bitmap.viewport.w : GEN_RENDER_WIDTH;
        int h = bitmap.viewport.h < GEN_RENDER_HEIGHT ? bitmap.viewport.h : GEN_RENDER_HEIGHT;
        const uint8_t *src = bitmap.data + bitmap.viewport.y * bitmap.pitch + bitmap.viewport.x * 4;
        for (int y = 0; y < h; y++)
            memcpy(present + y * GEN_RENDER_WIDTH * 4, src + y * bitmap.pitch, (size_t)w * 4);
        platform_present_frame(present);
        platform_frame_sync();
    }
    genrecomp_shutdown();
    return 0;
}
