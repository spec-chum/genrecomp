/*
 * Memory bus — routes recompiled code memory accesses to Genesis Plus GX
 * hardware (VDP, sound, Z80, I/O, cartridge, RAM).
 *
 * Your recompiled code calls bus_read8/bus_write8 with a 24-bit M68K
 * address. We route it through GenPlusGX's memory map system, which
 * dispatches to the correct hardware component (VDP, I/O, Z80, etc.).
 *
 * For ROM/RAM regions with direct base pointers, we read/write directly.
 * For I/O-mapped regions (VDP, sound, etc.), we call the handler functions.
 */

#include "genrecomp/bus.h"
#include "genrecomp/m68k.h"
#include "genrecomp/address_error.h"
#include "genrecomp/platform.h"
#include "genrecomp/timing_trace.h"

/* GenPlusGX headers */
#include "shared.h"
#ifdef GENRECOMP_GPGX_DMA_SLOTS
#include "gpgx_vdp_slots.h"
#include "vdp_dma_slots.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include "genrecomp/func_table.h"

/* ================================================================
 * Cycle simulation for I/O-mapped hardware
 *
 * GenPlusGX's VDP, I/O, and other hardware handlers use m68k.cycles
 * to determine timing (e.g. VDP V/H counter reads). Since recompiled
 * code doesn't execute the M68K interpreter, we simulate cycle
 * advancement on each bus access. This keeps hardware counters
 * (especially the VDP HV counter) progressing naturally.
 *
 * MCYCLES_PER_LINE is 3420 master clocks per scanline.
 * A typical M68K memory access takes ~4 cycles = ~28 master clocks.
 *
 * We also advance v_counter when enough cycles have accumulated for
 * a full scanline, since GPGX's vdp_hvc_r() only looks 1 line ahead.
 * ================================================================ */
#define BUS_CYCLES_PER_ACCESS 28
#define BUS_MCYCLES_PER_CPU_CYCLE 7u /* 68000 clock = master clock / 7 */

static bus_vblank_callback_t s_vblank_cb = NULL;
/* Two separate guards. s_in_tick: the scanline/frame accounting loop is running (hardware only: Z80,
 * VDP flags, audio flush, clock rebase; it never runs guest code and is never re-entered).
 * s_delivering: the bus clock is delivering a queued VBlank callback or pending IRQ to the guest. Bus accesses
 * made by that guest code still advance the hardware clock (the accounting loop runs on every access), but the
 * clock will not START another callback or IRQ delivery meanwhile. This guards clock-driven delivery only: an
 * explicit recomp_m68k_interrupt() call made by guest or callback code is not intercepted by s_delivering and keeps
 * its legacy behaviour (an untimed callback delivers IRQ6 itself, as genrecomp_vblank_irq() does). It is queued,
 * however, inside a g_m68k_bus_critical section (see m68k.c). */
static bool s_in_tick = false;
static bool s_delivering = false;
/* A VBlank crossed that the guest has not seen yet: it could not be delivered at the crossing (vector-3
 * critical section, live timed-instruction interval, or a callback/IRQ already running). Coalesced, not
 * counted: any number of crossings while blocked produce ONE callback, delivered at the first bus tick (or
 * timed-instruction boundary) at which delivery is allowed again. */
static bool s_vblank_deferred;
/* GPGX's own latch makes an IE1 write call its interpreter IRQ path. The
 * recompiled CPU owns this latch and checks IE1 at its delivery boundaries. */
static bool s_hint_pending;

static void bus_deliver_deferred(void);

void bus_set_vblank_callback(bus_vblank_callback_t cb)
{
    s_vblank_cb = cb;
    g_m68k_deliver_boundary = bus_deliver_deferred;
}

static uint32_t s_last_addr; /* previous access, for the warning below */

/* Opt-in instruction interval (bus_insn_begin/end, see bus.h). While live, the clock and scanline
 * accounting run exactly as before, but the VBlank callback and pending-IRQ delivery are queued
 * until the interval closes. Unused, none of this is reachable and behaviour is unchanged. */
static bool s_insn_draining;
static uint32_t s_boundary_pc;

/* The bus clock may start a guest delivery only outside the accounting loop and only when none of these hold. */
static bool bus_can_deliver(void)
{
    return !s_delivering && !g_m68k_bus_critical && !g_m68k.insn_live && !g_m68k.insn_defer && !g_m68k.irq_deferred &&
           !s_insn_draining;
}

/* Keep the VDP latch separate from the CPU's highest queued request. IE1 gates the
 * asserted level even after an underflow, and acknowledging a higher level leaves HInt pending. */
static bool bus_hint_asserted(void)
{
    return s_hint_pending && (reg[0] & 0x10);
}

static uint8_t bus_pending_irq(void)
{
    uint8_t level = g_m68k_irq_pending;
    if (level < 4 && bus_hint_asserted())
        return 4;
    return level;
}

/* HInt became visible to the CPU (latch set while IE1 is on, or IE1 turned on over a set latch). */
static void bus_trace_hint(bool was_asserted, const char *src)
{
    if (g_timing_trace_on && !was_asserted && bus_hint_asserted())
        timing_trace_irq(TIMING_TRACE_IRQ_ASSERT, 4, src);
}

static void bus_take_irq(uint8_t level)
{
    if (level == 4 && (reg[0] & 0x10))
        s_hint_pending = false;
    uint32_t pc = g_timing_trace_on ? timing_trace_pc() : 0;
    recomp_m68k_deliver_irq(level);
    if (g_timing_trace_on)
        timing_trace_restore_pc(pc);
}

static void bus_invoke_vblank(void)
{
    uint32_t pc = g_timing_trace_on ? timing_trace_pc() : 0;
    if (g_timing_trace_on)
        timing_trace_vblank(true);
    s_vblank_cb();
    if (g_timing_trace_on)
        timing_trace_restore_pc(pc);
}

/* The unwind barrier keeps vector-3 unwinds from crossing the clock. */
static void bus_deliver_vblank(void)
{
    if (!s_vblank_deferred || !s_vblank_cb || !bus_can_deliver())
        return;
    s_vblank_deferred = false;
    s_delivering = true;
    int unwind_floor = func_table_barrier_enter();
    M68kInsnMeta insn = g_m68k.insn; /* callback may run guest code mid-instruction */
    bus_invoke_vblank();
    g_m68k.insn = insn;
    func_table_barrier_leave(unwind_floor);
    s_delivering = false;
}

static void bus_deliver_clock_irq(uint8_t level)
{
    if (!recomp_m68k_irq_eligible(level) || !bus_can_deliver())
        return;
    s_delivering = true;
    int unwind_floor = func_table_barrier_enter();
    bus_take_irq(level);
    func_table_barrier_leave(unwind_floor);
    s_delivering = false;
}

static void bus_refresh_delivery_pending(void)
{
    uint8_t level = bus_pending_irq();
    g_m68k.deliver_on_unmask = level != 0 ? bus_deliver_deferred : NULL;
    g_m68k.deliver_boundary = (s_vblank_deferred || recomp_m68k_irq_eligible(level)) ? bus_deliver_deferred : NULL;
}

/* Instruction-completion delivery for default (non-timed) generated code: runs the deferred
 * VBlank callback (keeping legacy immediate IRQ6 behaviour) and any pending eligible IRQ. */
static void bus_deliver_deferred(void)
{
    if (s_in_tick || !bus_can_deliver())
        return;
    bus_deliver_vblank();
    uint8_t level = bus_pending_irq();
    if (recomp_m68k_irq_eligible(level))
        bus_deliver_clock_irq(level);
    bus_refresh_delivery_pending();
}

/* Apply a pending display-mode change at the frame boundary, as system_frame_gen() does at the top of every frame.
 * The VDP register writes only flag it (bitmap.viewport.changed & 2); the active height, width and Y offset take
 * effect on the NEXT frame, so this runs where the frame counters are rebased, never mid-frame. The recomp never runs
 * system_frame_gen(), so without this the viewport stays at the reset default (Mode 4, 192 lines) for the whole run:
 * genrecomp_end_frame() renders and presents only that many lines and the VBlank line below is wrong.
 * Rendering (genrecomp_end_frame) and VBlank scheduling (bus_account_lines) both read bitmap.viewport.h, so they
 * always agree. Same derivation as GPGX (system.c): the height comes from the registers, not from a constant here.
 * Interlace (reg 12 bits 1-2) is not handled: that stays with the interpreter's frame loop, which is not run. */
static void bus_apply_pending_viewport(void)
{
    if (!(bitmap.viewport.changed & 2))
        return;
    bitmap.viewport.changed &= ~2;
    if (reg[1] & 0x04)
    { /* Mode 5 */
        if (reg[1] & 0x08)
        { /* 240 active lines */
            bitmap.viewport.h = 240;
            bitmap.viewport.y = (config.overscan & 1) * 24 * vdp_pal;
        }
        else
        { /* 224 active lines */
            bitmap.viewport.h = 224;
            bitmap.viewport.y = (config.overscan & 1) * (8 + (24 * vdp_pal));
        }
    }
    else
    { /* Mode 4: 192 active lines */
        bitmap.viewport.h = 192;
        bitmap.viewport.y = (config.overscan & 1) * 24 * (vdp_pal + 1);
    }
    bitmap.viewport.w = 256 + ((reg[12] & 0x01) << 6);
    if (bitmap.viewport.h != bitmap.viewport.oh)
    {
        bitmap.viewport.oh = bitmap.viewport.h;
        bitmap.viewport.changed |= 1;
    }
}

/* Advance the scanline clock whenever a full line of cycles has accumulated, mirroring system_frame_gen():
 * the Z80 runs to the end of each line (so its sound driver consumes the 68K's commands and plays), VBlank
 * raises the Z80 interrupt and queues the recomp's VBlank callback, and at the end of the frame the sound chips
 * are mixed (audio_update) and every counter is rebased to the new frame. Runs on EVERY bus clock advance,
 * including those made by guest code inside a callback, so m68k.cycles never runs more than a line ahead of
 * mcycles_vdp and the FM/PSG buffers are flushed once per frame. */
void genrecomp_capture_vblank(void);   /* genrecomp.c: opt-in line mode */
void genrecomp_line_entered(int line); /* genrecomp.c: opt-in line mode */

/* GPGX's Mode 5 frame loop clocks the counter on active lines, checks for
 * a final underflow at VBlank entry, and reloads on the last blanking line. */
static void bus_account_hint(int line, int vblank_line)
{
    bool was_asserted = g_timing_trace_on && bus_hint_asserted();
    if (line == lines_per_frame - 1)
    {
        h_counter = reg[10];
    }
    else if (line < vblank_line)
    {
        if (h_counter == 0)
        {
            h_counter = reg[10];
            s_hint_pending = true;
        }
        else
        {
            h_counter--;
        }
    }
    else if (line == vblank_line && h_counter == 0)
    {
        s_hint_pending = true;
    }
    bus_trace_hint(was_asserted, "hint_latch");
}

/* ================================================================
 * Opt-in line-batched VDP DMA (bus_set_dma_line_timing, see bus.h)
 *
 * vdp_dma_update() measures an active-line batch from mcycles_vdp, but a
 * VBlank batch as (lines_per_frame - height - 1) lines minus an absolute
 * cycle count: system_frame_gen() starts its frame at VBlank entry. The recomp
 * frame starts at line 0, and GPGX also treats the last blanking line as an
 * ordinary single line.
 *
 * Three calls are bracketed to present that view: a control port write, the data
 * port write that starts an armed VRAM fill, and the accounting loop's own
 * vdp_dma_update(). Invariants of the bracket:
 *  - m68k.cycles >= mcycles_vdp >= origin, so both shift exactly. The origin is
 *    non-zero only while the accounting loop's VBlank bit is set.
 *  - Z80.cycles, dma_endCycles and the FIFO stamps may be older than the origin.
 *    GPGX compares them unsigned, so they read as 0 inside, never wrapped, and
 *    get their original value back unless the call wrote them.
 *  - None of them runs the Z80. Only the fill-start write can write a FIFO stamp,
 *    which is then kept (translated back), like a new dma_endCycles.
 * Other data port writes are deliberately not bracketed.
 *
 * A 68K-bus DMA stalls the CPU here. Fill and copy do not: the CPU keeps running,
 * the accounting loop moves one batch per line and GPGX's status read clears the
 * busy flag once the last batch's time has passed.
 * ================================================================ */
static bool s_dma_line_timing;
static bool s_fifo_timing;
#ifdef GENRECOMP_GPGX_DMA_SLOTS
static bool s_dma_slot_timing;
static bool s_fifo_visibility;
#endif

bool bus_set_fifo_visibility(bool enabled)
{
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (!enabled)
        genrecomp_gpgx_fifo_flush();
    s_fifo_visibility = enabled;
    if (enabled)
        s_fifo_timing = true;
    return true;
#else
    return !enabled;
#endif
}

bool bus_set_dma_slot_timing(bool enabled)
{
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    s_dma_slot_timing = enabled;
    if (enabled)
        s_dma_line_timing = true;
    else
        vdp_dma_slots_reset();
    return true;
#else
    return !enabled;
#endif
}

void bus_set_fifo_timing(bool enabled)
{
    s_fifo_timing = enabled;
}

void bus_set_dma_line_timing(bool enabled)
{
    s_dma_line_timing = enabled;
    if (!enabled)
        bus_set_dma_slot_timing(false);
}

#define BUS_DMA_NOT_STARTED 0xFFFFFFFFu /* dma_endCycles of a fill waiting for its data write */

typedef struct
{
    uint32_t origin;                 /* subtracted from the timestamps during the call */
    uint32_t z80, dma_end, fifo[4];  /* original values */
    uint32_t z80_seen, dma_end_seen; /* values presented to GPGX */
    uint32_t fifo_seen[4];
    uint16_t vblank; /* VBlank status bit to restore */
} bus_dma_frame_t;

static uint32_t bus_dma_stamp(uint32_t stamp, uint32_t origin)
{
    return stamp > origin ? stamp - origin : 0;
}

static bus_dma_frame_t bus_dma_frame_enter(void)
{
    bus_dma_frame_t frame = {.vblank = (uint16_t)(status & 0x08)};
    if (v_counter == lines_per_frame - 1)
        status &= ~0x08;
    else if (frame.vblank)
        frame.origin = mcycles_vdp - (uint32_t)(v_counter - bitmap.viewport.h) * MCYCLES_PER_LINE;
    m68k.cycles -= frame.origin;
    mcycles_vdp -= frame.origin;
    frame.z80 = Z80.cycles;
    Z80.cycles = frame.z80_seen = bus_dma_stamp(frame.z80, frame.origin);
    frame.dma_end = dma_endCycles;
    frame.dma_end_seen =
        frame.dma_end == BUS_DMA_NOT_STARTED ? frame.dma_end : bus_dma_stamp(frame.dma_end, frame.origin);
    dma_endCycles = frame.dma_end_seen;
    for (int i = 0; i < 4; i++)
    {
        frame.fifo[i] = fifo_cycles[i];
        fifo_cycles[i] = frame.fifo_seen[i] = bus_dma_stamp(frame.fifo[i], frame.origin);
    }
    return frame;
}

static void bus_dma_frame_leave(const bus_dma_frame_t *frame)
{
    m68k.cycles += frame->origin;
    mcycles_vdp += frame->origin;
    Z80.cycles = Z80.cycles == frame->z80_seen ? frame->z80 : Z80.cycles + frame->origin;
    if (dma_endCycles == frame->dma_end_seen)
        dma_endCycles = frame->dma_end;
    else if (dma_endCycles != BUS_DMA_NOT_STARTED)
        dma_endCycles += frame->origin;
    for (int i = 0; i < 4; i++)
        fifo_cycles[i] = fifo_cycles[i] == frame->fifo_seen[i] ? frame->fifo[i] : fifo_cycles[i] + frame->origin;
    status = (status & ~0x08) | frame->vblank;
}

static bool bus_dma_fill_armed(void)
{
    return dma_type == 2 && dma_endCycles == BUS_DMA_NOT_STARTED;
}

/* The data port write that starts an armed fill; call inside the DMA clock view.
 *
 * GPGX begins the fill two access slots after the write. If that lands beyond the current batch (end
 * of line, or of the VBlank batch), possibly after a FIFO stall, vdp_dma_update() computes a negative
 * budget which wraps unsigned and moves the whole fill at once. In that case let this write move a
 * single byte and leave the rest, still busy, to the next line batch. */
static void bus_dma_fill_start(uint32_t addr, unsigned value, void (*write)(unsigned, unsigned))
{
    static const uint8_t rates[2][2] = {{16, 18}, {166, 204}}; /* GPGX dma_timing[blanking][H40] */
    bool blanking = (status & 0x08) || !(reg[1] & 0x40);
    uint32_t start = m68k.cycles;
    if (!blanking)
    { /* a full FIFO delays the write to the oldest entry's slot, as in vdp_68k_data_w_m5() */
        uint32_t oldest = fifo_cycles[0];
        for (int i = 1; i < 4; i++)
            if (fifo_cycles[i] < oldest)
                oldest = fifo_cycles[i];
        if (start < oldest)
            start = (oldest + 6) / 7 * 7;
    }
    uint32_t limit = (status & 0x08) ? (uint32_t)(lines_per_frame - bitmap.viewport.h - 1) * MCYCLES_PER_LINE
                                     : mcycles_vdp + MCYCLES_PER_LINE;
    uint32_t length = reg[19] | (uint32_t)reg[20] << 8;
    if (!length)
        length = 0x10000;
    if (length == 1 || start + 2 * (MCYCLES_PER_LINE / rates[blanking][reg[12] & 1]) <= limit)
    {
        write(addr, value);
        return;
    }

    uint8_t length_low = reg[19], length_high = reg[20];
    reg[19] = 1;
    reg[20] = 0;
    write(addr, value);
    if (bus_dma_fill_armed())
    { /* the write did not start the fill after all */
        reg[19] = length_low;
        reg[20] = length_high;
        return;
    }
    dma_length = length - 1; /* GPGX already advanced the source registers past the first byte */
    reg[19] = (uint8_t)dma_length;
    reg[20] = (uint8_t)(dma_length >> 8);
    dma_endCycles = limit;
}

/* The per-line vdp_dma_update() calls of system_frame_gen(): VBlank entry (one batch for
 * the blanking period), the last blanking line, and every active line. */
static void bus_dma_line(int vblank_line)
{
    if (!s_dma_line_timing || !dma_length)
        return;
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (s_dma_slot_timing && vdp_dma_slots_pending())
        return;
#endif
    if ((status & 0x08) && v_counter != vblank_line && v_counter != lines_per_frame - 1)
        return; /* covered by an earlier batch of this blanking period */
    bus_dma_frame_t frame = bus_dma_frame_enter();
    vdp_dma_update(mcycles_vdp);
    bus_dma_frame_leave(&frame);
}

/* Master clocks of every frame rebased so far: tick = s_tick_base + m68k.cycles stays monotonic for the trace. */
static int64_t s_tick_base;

static void bus_account_lines(void)
{
    s_in_tick = true;
    while ((m68k.cycles - mcycles_vdp) >= MCYCLES_PER_LINE)
    {
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        if (s_fifo_visibility)
            genrecomp_gpgx_fifo_service(mcycles_vdp + MCYCLES_PER_LINE);
        if (s_dma_slot_timing)
        {
            vdp_dma_slots_service(MCYCLES_PER_LINE);
            vdp_dma_slots_next_line();
        }
#endif
        mcycles_vdp += MCYCLES_PER_LINE;
        v_counter++;

        int vblank_line = bitmap.viewport.h > 0 ? bitmap.viewport.h : 224;
        bool vblank_now = (v_counter == vblank_line);
        if (vblank_now)
        {
            status |= 0x08;
            Z80.irq_state = ASSERT_LINE;
            if (g_timing_trace_on)
                timing_trace_vblank(false);
        }

        if (zstate == 1)
            z80_run(mcycles_vdp);
        else
            Z80.cycles = mcycles_vdp;
        Z80.irq_state = CLEAR_LINE;

        if (vblank_now)
            genrecomp_capture_vblank(); /* line mode: capture before any deferred delivery */
        if (vblank_now && s_vblank_cb)
            s_vblank_deferred = true; /* delivered by bus_deliver_queued */

        if (v_counter >= lines_per_frame)
        {
            static int16_t s_samples[4096];
            int n = audio_update(s_samples);
            if (n > 0)
                platform_queue_audio(s_samples, n);
            v_counter = 0;
            status &= ~0x08;
            /* Rebase like system_frame_gen. The FIFO timestamps matter:
             * a full FIFO stalls the CPU by setting m68k.cycles to one,
             * and a stale one from last frame jumps hundreds of lines. */
            input_end_frame(mcycles_vdp);
            s_tick_base += mcycles_vdp;
#ifdef GENRECOMP_GPGX_DMA_SLOTS
            genrecomp_gpgx_z80_dma_rebase(mcycles_vdp);
            if (s_fifo_visibility)
                genrecomp_gpgx_fifo_rebase(mcycles_vdp);
            else
#endif
                fifo_cycles[0] = fifo_cycles[1] = fifo_cycles[2] = fifo_cycles[3] = 0;
            m68k.cycles -= mcycles_vdp;
            Z80.cycles -= mcycles_vdp;
            mcycles_vdp = 0;
            if (!(s_dma_line_timing && bus_dma_fill_armed()))
                dma_endCycles = 0;        /* opted in, an armed fill stays armed and busy across frames */
            bus_apply_pending_viewport(); /* new frame: pending display change takes effect (see above) */
            vblank_line = bitmap.viewport.h > 0 ? bitmap.viewport.h : 224;
        }
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        if (s_dma_slot_timing)
            vdp_dma_slots_publish_window();
#endif
        bus_dma_line(vblank_line);         /* opt-in; before the line is rendered, as in GPGX */
        genrecomp_line_entered(v_counter); /* the clock has entered this line */
        bus_account_hint(v_counter, vblank_line);
    }
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (s_fifo_visibility)
        genrecomp_gpgx_fifo_service(m68k.cycles);
    if (s_dma_slot_timing)
        vdp_dma_slots_service((unsigned)m68k.cycles - mcycles_vdp);
#endif
    s_in_tick = false;
}

static void bus_clock(unsigned mclk, bool is_access)
{
    /* GPGX handlers may move m68k.cycles backwards: an access to an
     * unmapped area "locks up" the CPU by setting it to m68k.cycle_end,
     * which is 0 because m68k_run() never runs. Unsigned, that makes
     * (cycles - mcycles_vdp) huge and the line loop below races through
     * thousands of frames inside one access. Time never runs backwards. */
    if (m68k.cycles < mcycles_vdp)
    {
        static int s_warned = 0;
        if (s_warned++ < 8)
            fprintf(stderr,
                    "bus: cycle counter went backwards (last access $%06X) -- "
                    "unmapped access?\n",
                    s_last_addr);
        m68k.cycles = mcycles_vdp;
    }
    m68k.cycles += mclk;

    if (is_access)
    {
        /* Sync GPGX internal PC with recomp PC.
         * Some GPGX handlers (e.g. Z80 BUSACK) read m68k.pc for
         * "prefetched bus data" on unused bits. Keep them in sync. */
        m68k.pc = g_m68k.pc;

        /* Auto-clear DMA busy flag.
         * By default a DMA completes inside the write that triggers it, so
         * clear the busy bit in the VDP status register so games don't
         * spin-wait forever. With line timing on, GPGX's status read owns it. */
        if (!s_dma_line_timing)
            status &= ~0x0002;
    }

    /* The accounting loop is not re-entrant, and nothing it runs can reach the bus. */
    if (s_in_tick)
        return;
    if (!g_m68k_deliver_boundary)
        g_m68k_deliver_boundary = bus_deliver_deferred;

    bus_deliver_vblank(); /* deferred from an earlier tick */
    uint8_t level = bus_pending_irq();
    if (level != 4 || !bus_hint_asserted() || m68k.cycles - mcycles_vdp < MCYCLES_PER_LINE)
        bus_deliver_clock_irq(level);

    bool line_due = m68k.cycles - mcycles_vdp >= MCYCLES_PER_LINE;
    bus_account_lines();
    bool hint = line_due && bus_hint_asserted();
    bus_deliver_vblank(); /* an immediate level 6 wins over HInt on this crossing */
    if (hint && bus_hint_asserted() && bus_pending_irq() == 4)
        bus_deliver_clock_irq(4);
    bus_refresh_delivery_pending();
}

static void bus_tick_cycles(void)
{
    bus_clock(BUS_CYCLES_PER_ACCESS, true);
}

void bus_sync_reset_clock(void)
{
    bus_clock(0, false);
}

/* ================================================================
 * Opt-in instruction intervals (runtime pilot; nothing emits these yet)
 * ================================================================ */
static _Noreturn void insn_fatal(const char *reason)
{
    fprintf(stderr, "genrecomp: bus_insn: %s (boundary PC $%08X)\n", reason, s_boundary_pc);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

/* Safe boundary: run the queued VBlank callback, then take a pending, unmasked IRQ (the SR
 * mask is re-read, so the callback's own request is seen). Skipped inside a vector-3 critical
 * section (stays queued) and never recursive. Bracketed by an unwind barrier like the tick. */
static void bus_insn_drain(void)
{
    if (s_in_tick || !bus_can_deliver())
        return;
    s_insn_draining = true;
    int unwind_floor = func_table_barrier_enter();
    M68kInsnMeta insn = g_m68k.insn;
    uint32_t pc = s_boundary_pc;
    if (s_vblank_deferred)
    {
        s_vblank_deferred = false;
        if (s_vblank_cb)
        {
            g_m68k.irq_deferred = true;
            bus_invoke_vblank();
            g_m68k.irq_deferred = false;
        }
    }
    s_boundary_pc = pc;
    uint8_t level = bus_pending_irq();
    if (recomp_m68k_irq_eligible(level))
        bus_take_irq(level);
    s_boundary_pc = pc;
    g_m68k.insn = insn;
    func_table_barrier_leave(unwind_floor);
    s_insn_draining = false;
    bus_refresh_delivery_pending();
}

void bus_insn_begin(uint32_t logical_pc)
{
    if (g_m68k.insn_live)
        insn_fatal("bus_insn_begin inside a live interval");
    s_boundary_pc = logical_pc;
    bus_insn_drain();           /* an IRQ eligible at entry is taken here */
    s_boundary_pc = logical_pc; /* handlers/callbacks may have run timed code */
    g_m68k.insn_live = true;
}

void bus_insn_advance(unsigned cpu_cycles)
{
    if (!g_m68k.insn_live)
        insn_fatal("bus_insn_advance without a live interval");
    if (cpu_cycles)
        bus_clock(cpu_cycles * BUS_MCYCLES_PER_CPU_CYCLE, false);
}

void bus_insn_end(uint32_t next_logical_pc, unsigned extra_cpu_cycles)
{
    if (!g_m68k.insn_live)
        insn_fatal("bus_insn_end without a live interval");
    if (extra_cpu_cycles)
        bus_clock(extra_cpu_cycles * BUS_MCYCLES_PER_CPU_CYCLE, false);
    g_m68k.insn_live = false;
    s_boundary_pc = next_logical_pc;
    bus_insn_drain();
}

bool bus_insn_active(void)
{
    return g_m68k.insn_live;
}
uint32_t bus_insn_boundary_pc(void)
{
    return s_boundary_pc;
}
void bus_insn_reset(void)
{
    g_m68k.insn_live = g_m68k.insn_defer = g_m68k.irq_deferred = false;
    g_m68k.deliver_boundary = g_m68k.deliver_on_unmask = NULL;
    s_insn_draining = s_vblank_deferred = s_hint_pending = false;
    g_m68k_deliver_boundary = bus_deliver_deferred;
    s_boundary_pc = 0;
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    vdp_dma_slots_reset();
    genrecomp_gpgx_fifo_reset();
    genrecomp_gpgx_z80_dma_reset();
#endif
}

/* ================================================================
 * Opt-in timing trace (timing_trace.h): clock provider and IRQ observer
 * ================================================================ */
static void bus_trace_clock(timing_trace_clock_t *now)
{
    now->tick = s_tick_base + m68k.cycles;
    now->line = v_counter;
    now->hclk = (int32_t)(m68k.cycles - (int32_t)mcycles_vdp);
}

static void bus_trace_irq(m68k_irq_trace_t kind, uint8_t level)
{
    if (kind == M68K_IRQ_TRACE_ACCEPT)
        timing_trace_irq(TIMING_TRACE_IRQ_ACCEPT, level, NULL);
    else
        timing_trace_irq(TIMING_TRACE_IRQ_ASSERT, level, "request");
}

#ifdef GENRECOMP_GPGX_DMA_SLOTS
static void bus_trace_fifo_commit(unsigned cycles, unsigned code, unsigned address, unsigned value)
{
    timing_trace_fifo_commit(s_tick_base + cycles, code, address, value);
}

static void bus_trace_z80_dma_wait(unsigned start, unsigned until)
{
    timing_trace_z80_dma_wait(s_tick_base + start, s_tick_base + until);
}
#endif

void bus_timing_trace_open(void)
{
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    const char *unavailable = "\"irq_clear\"";
#else
    const char *unavailable = "\"irq_clear\",\"fifo_commit\",\"z80_dma_wait\"";
#endif
    if (timing_trace_open("runtime", bus_trace_clock, unavailable))
    {
        g_m68k_irq_trace = bus_trace_irq;
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        genrecomp_gpgx_fifo_observer = bus_trace_fifo_commit;
        genrecomp_gpgx_z80_dma_observer = bus_trace_z80_dma_wait;
#endif
    }
}

/* ================================================================
 * Instant VDP DMA
 *
 * GPGX spreads a DMA over scanlines: vdp_dma_update() does one line's
 * worth and system_frame_gen() does the rest. Recompiled code never runs
 * system_frame_gen, so a large DMA would stay pending forever, and while
 * a 68K-bus DMA is pending GPGX latches (and here, loses) further control
 * port writes, wedging the VDP. So after any VDP write we run the DMA to
 * completion, as if it happened between two instructions. This is the default.
 * With bus_set_dma_line_timing() the line scheduler owns fill and copy, and this
 * only remains as a backstop for 68K-bus transfers.
 * ================================================================ */
static void bus_finish_dma(void)
{
    if (!dma_length || (s_dma_line_timing && dma_type >= 2))
        return;
    unsigned int saved_cycles = m68k.cycles;
    uint16 saved_vblank = status & 0x08;
    status |= 0x08; /* blanking rate: largest chunk per call */
    for (int guard = 0; dma_length && guard < 64; guard++)
        vdp_dma_update(0);
    status = (status & ~0x0A) | saved_vblank;
    m68k.cycles = saved_cycles; /* 68K-bus DMA stalls the CPU; we don't */
}

/* One write into a VDP region. Opted in, a control port write runs in the DMA clock view and
 * the CPU stays frozen here while the accounting loop advances the lines a 68K-bus DMA takes.
 * No guest code runs meanwhile; VBlank/HInt raised on those lines stay queued for delivery.
 * A VRAM copy (control port) or fill (data port) only starts here and the CPU carries on.
 * Not opted in, every DMA is completed instantly. */
static void bus_vdp_write(uint32_t addr, unsigned value, void (*write)(unsigned, unsigned))
{
    bool hint_was = g_timing_trace_on && bus_hint_asserted();
    unsigned port = addr & 0xE700FC;
    bool timed = s_dma_line_timing && port == 0xC00004;
    bool fill = s_dma_line_timing && port == 0xC00000 && bus_dma_fill_armed();
    bool observe_fifo = (s_fifo_timing || g_timing_trace_on) && port == 0xC00000;
    int before = m68k.cycles;
    if (timed || fill)
    {
        bus_dma_frame_t frame = bus_dma_frame_enter();
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        bool slot_hook = s_dma_slot_timing && (!fill || genrecomp_gpgx_dma_vram_supported(true));
        if (slot_hook)
        {
            vdp_dma_slots_port_begin();
            write(addr, value);
            vdp_dma_slots_port_end();
        }
        else
#endif
            if (fill)
            bus_dma_fill_start(addr, value, write);
        else
            write(addr, value);
        bus_dma_frame_leave(&frame);
    }
    else
    {
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        genrecomp_gpgx_fifo_port = s_fifo_visibility && port == 0xC00000;
#endif
        write(addr, value);
#ifdef GENRECOMP_GPGX_DMA_SLOTS
        genrecomp_gpgx_fifo_port = false;
#endif
    }
    bus_trace_hint(hint_was, "hint_ie1");
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (!s_in_tick && timed && s_dma_slot_timing && vdp_dma_slots_stalling())
    {
        int64_t start = s_tick_base + before;
        genrecomp_gpgx_z80_dma_start(before);
        do
        {
            uint32_t next = mcycles_vdp + vdp_dma_slots_next_phase();
            if ((uint32_t)m68k.cycles < next)
                m68k.cycles = next;
            bus_account_lines();
        } while (vdp_dma_slots_stalling());
        if (g_timing_trace_on)
            timing_trace_wait((unsigned)(s_tick_base + m68k.cycles - start), "vdp_dma68k");
    }
#endif
    bool fifo_wait = observe_fifo && m68k.cycles > before;
    if (fifo_wait && g_timing_trace_on)
        timing_trace_wait((unsigned)(m68k.cycles - before), "vdp_fifo");
    if (!s_in_tick && (timed || (s_fifo_timing && fifo_wait)) && m68k.cycles >= 0 &&
        (uint32_t)m68k.cycles >= mcycles_vdp && (uint32_t)m68k.cycles - mcycles_vdp >= MCYCLES_PER_LINE)
        bus_account_lines();
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    else if (s_fifo_visibility && fifo_wait && m68k.cycles >= 0)
        genrecomp_gpgx_fifo_service(m68k.cycles);
#endif
    bus_finish_dma();
    bus_refresh_delivery_pending();
}

/* ================================================================
 * Write watchpoint: GENRECOMP_WATCH=FFFEDE (hex, 24-bit) logs every write
 * that touches that byte, with the shadow call stack. For "who overwrote
 * this" questions, e.g. a return address found zeroed at RTS.
 * ================================================================ */
static void bus_watch(uint32_t addr, int size, uint32_t val)
{
    static int s_init;
    static uint32_t s_watch;
    if (!s_init)
    {
        const char *w = getenv("GENRECOMP_WATCH");
        s_watch = w ? (uint32_t)strtoul(w, NULL, 16) & 0xFFFFFF : 0xFFFFFFFF;
        s_init = 1;
    }
    if (s_watch - addr < (uint32_t)size)
    {
        fprintf(stderr, "watch: write%d $%06X = $%X, ", size * 8, addr, val);
        func_table_dump_stack(stderr);
    }
}

/* ================================================================
 * Flat 24-bit address space reads
 *
 * GenPlusGX's memory_map[256] divides the 24-bit space into 256
 * x 64KB regions. Each region has either a base pointer (for ROM/RAM)
 * or read8/read16 handler functions (for I/O-mapped hardware).
 * ================================================================ */

uint8_t bus_read8(uint32_t addr)
{
    addr &= 0xFFFFFF;
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    uint8_t value = 0xFF;
    if (map->read8)
        value = (uint8_t)map->read8(addr);
    else if (map->base)
        value = READ_BYTE(map->base, addr & 0xFFFF);
    if (g_timing_trace_on)
        timing_trace_bus(TIMING_TRACE_R8, addr, value);
    return value;
}

uint16_t bus_read16(uint32_t addr)
{
    addr &= 0xFFFFFF;
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    uint16_t value = 0xFFFF;
    if (map->read16)
        value = (uint16_t)map->read16(addr);
    else if (map->base)
        value = *(uint16 *)(map->base + (addr & 0xFFFF));
    if (g_timing_trace_on)
        timing_trace_bus(TIMING_TRACE_R16, addr, value);
    return value;
}

uint32_t bus_read32(uint32_t addr)
{
    uint16_t hi = bus_read16(addr);
    uint16_t lo = bus_read16(addr + 2);
    return ((uint32_t)hi << 16) | lo;
}

/* ================================================================
 * Flat 24-bit address space writes
 * ================================================================ */

void bus_write8(uint32_t addr, uint8_t val)
{
    addr &= 0xFFFFFF;
    bus_watch(addr, 1, val);
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];
    if (g_timing_trace_on)
        timing_trace_bus(TIMING_TRACE_W8, addr, val);

    if (map->write8)
    {
        if (region >= 0xC0 && region <= 0xDF)
            bus_vdp_write(addr, val, map->write8);
        else
            map->write8(addr, val);
        return;
    }
    if (map->base)
    {
        WRITE_BYTE(map->base, addr & 0xFFFF, val);
    }
}

void bus_write16(uint32_t addr, uint16_t val)
{
    addr &= 0xFFFFFF;
    bus_watch(addr, 2, val);
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];
    if (g_timing_trace_on)
        timing_trace_bus(TIMING_TRACE_W16, addr, val);

    if (map->write16)
    {
        if (region >= 0xC0 && region <= 0xDF)
            bus_vdp_write(addr, val, map->write16);
        else
            map->write16(addr, val);
        return;
    }
    if (map->base)
    {
        *(uint16 *)(map->base + (addr & 0xFFFF)) = val;
    }
}

void bus_write32(uint32_t addr, uint32_t val)
{
    bus_write16(addr, (uint16_t)(val >> 16));
    bus_write16(addr + 2, (uint16_t)(val & 0xFFFF));
}

/* ================================================================
 * Direct RAM access (bypass memory map for speed)
 *
 * GenPlusGX stores M68K work RAM in the global `work_ram[0x10000]`.
 * These functions access it directly for stack/local operations.
 * ================================================================ */

uint8_t bus_ram_read8(uint16_t offset)
{
    return READ_BYTE(work_ram, offset);
}

void bus_ram_write8(uint16_t offset, uint8_t val)
{
    WRITE_BYTE(work_ram, offset, val);
}

void bus_verify_ram_code(const char *name, uint32_t ram_addr, uint32_t rom_source, const uint8_t *expected,
                         uint32_t length)
{
    for (uint32_t i = 0; i < length; i++)
    {
        uint8_t live = bus_ram_read8((uint16_t)((ram_addr + i) & 0xFFFF));
        if (live == expected[i])
            continue;
        fprintf(stderr,
                "genrecomp: fatal RAM code mismatch: %s at $%06X: expected %02X (ROM source $%06X), "
                "live %02X\n",
                name, (ram_addr + i) & 0xFFFFFF, expected[i], rom_source + i, live);
        fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X\n", g_m68k.pc, g_m68k.a[7], m68k_get_sr());
        func_table_dump_stack(stderr);
        fflush(stderr);
        exit(EXIT_FAILURE);
    }
}

uint16_t bus_ram_read16(uint16_t offset)
{
    return *(uint16 *)(work_ram + offset);
}

void bus_ram_write16(uint16_t offset, uint16_t val)
{
    *(uint16 *)(work_ram + offset) = val;
}

uint32_t bus_ram_read32(uint16_t offset)
{
    return ((uint32_t)bus_ram_read16(offset) << 16) | bus_ram_read16(offset + 2);
}

void bus_ram_write32(uint16_t offset, uint32_t val)
{
    bus_ram_write16(offset, (uint16_t)(val >> 16));
    bus_ram_write16(offset + 2, (uint16_t)(val & 0xFFFF));
}

void bus_dump_state(FILE *f)
{
    /* Layout: work RAM 64K | VDP regs 32 | CRAM 128 | VSRAM 128 | VRAM 64K.
     * RAM is in GPGX's native (LSB_FIRST byte-swapped) order. */
    fwrite(work_ram, 1, 0x10000, f);
    fwrite(reg, 1, 0x20, f);
    fwrite(cram, 1, 0x80, f);
    fwrite(vsram, 1, 0x80, f);
    fwrite(vram, 1, 0x10000, f);
}

uint8_t *bus_get_ram(void)
{
    return work_ram;
}

const uint8_t *bus_get_rom(uint32_t *size_out)
{
    /* ROM is mapped starting at region 0x00 of the memory map */
    if (size_out)
    {
        *size_out = rominfo.romend + 1;
    }
    if (m68k.memory_map[0].base)
    {
        return m68k.memory_map[0].base;
    }
    return NULL;
}
