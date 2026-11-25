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

/* GenPlusGX headers */
#include "shared.h"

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
#define BUS_MCYCLES_PER_CPU_CYCLE 7u  /* 68000 clock = master clock / 7 */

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

void bus_set_vblank_callback(bus_vblank_callback_t cb) {
    s_vblank_cb = cb;
}

static uint32_t s_last_addr;  /* previous access, for the warning below */

/* Opt-in instruction interval (bus_insn_begin/end, see bus.h). While live, the clock and scanline
 * accounting run exactly as before, but the VBlank callback and pending-IRQ delivery are queued
 * until the interval closes. Unused, none of this is reachable and behaviour is unchanged. */
static bool s_insn_draining;
static uint32_t s_boundary_pc;

/* The bus clock may start a guest delivery only outside the accounting loop and only when none of these hold. */
static bool bus_can_deliver(void) {
    return !s_delivering && !g_m68k_bus_critical && !g_m68k.insn_live && !s_insn_draining;
}

/* Clock-driven delivery: a queued VBlank callback, then (with_irq) a pending unmasked IRQ. The SR mask is
 * re-read after the callback so its own request is seen. The unwind barrier keeps vector-3 unwinds from
 * crossing the clock. Not reached for an explicit recomp_m68k_interrupt() call. */
static void bus_deliver_queued(bool with_irq) {
    if (s_delivering) return;
    if (s_vblank_deferred && s_vblank_cb && bus_can_deliver()) {
        s_vblank_deferred = false;
        s_delivering = true;
        int unwind_floor = func_table_barrier_enter();
        M68kInsnMeta insn = g_m68k.insn; /* callback may run guest code mid-instruction */
        s_vblank_cb();
        g_m68k.insn = insn;
        func_table_barrier_leave(unwind_floor);
        s_delivering = false;
    }
    /* g_m68k_bus_critical: a half-built/popped exception frame; the request stays pending. */
    if (with_irq && g_m68k_irq_pending > g_m68k.int_mask && bus_can_deliver()) {
        s_delivering = true;
        int unwind_floor = func_table_barrier_enter();
        recomp_m68k_interrupt(g_m68k_irq_pending);
        func_table_barrier_leave(unwind_floor);
        s_delivering = false;
    }
}

/* Apply a pending display-mode change at the frame boundary, as system_frame_gen() does at the top of every frame.
 * The VDP register writes only flag it (bitmap.viewport.changed & 2); the active height, width and Y offset take
 * effect on the NEXT frame, so this runs where the frame counters are rebased, never mid-frame. The recomp never runs
 * system_frame_gen(), so without this the viewport stays at the reset default (Mode 4, 192 lines) for the whole run:
 * genrecomp_end_frame() renders and presents only that many lines and the VBlank line below is wrong.
 * Rendering (genrecomp_end_frame) and VBlank scheduling (bus_account_lines) both read bitmap.viewport.h, so they
 * always agree. Same derivation as GPGX (system.c): the height comes from the registers, not from a constant here.
 * Interlace (reg 12 bits 1-2) is not handled: that stays with the interpreter's frame loop, which is not run. */
static void bus_apply_pending_viewport(void) {
    if (!(bitmap.viewport.changed & 2)) return;
    bitmap.viewport.changed &= ~2;
    if (reg[1] & 0x04) {                       /* Mode 5 */
        if (reg[1] & 0x08) {                   /* 240 active lines */
            bitmap.viewport.h = 240;
            bitmap.viewport.y = (config.overscan & 1) * 24 * vdp_pal;
        } else {                               /* 224 active lines */
            bitmap.viewport.h = 224;
            bitmap.viewport.y = (config.overscan & 1) * (8 + (24 * vdp_pal));
        }
    } else {                                   /* Mode 4: 192 active lines */
        bitmap.viewport.h = 192;
        bitmap.viewport.y = (config.overscan & 1) * 24 * (vdp_pal + 1);
    }
    bitmap.viewport.w = 256 + ((reg[12] & 0x01) << 6);
    if (bitmap.viewport.h != bitmap.viewport.oh) {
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

static void bus_account_lines(void) {
    s_in_tick = true;
    while ((m68k.cycles - mcycles_vdp) >= MCYCLES_PER_LINE) {
        mcycles_vdp += MCYCLES_PER_LINE;
        v_counter++;

        int vblank_line = bitmap.viewport.h > 0 ? bitmap.viewport.h : 224;
        bool vblank_now = (v_counter == vblank_line);
        if (vblank_now) {
            status |= 0x08;
            Z80.irq_state = ASSERT_LINE;
        }

        if (zstate == 1) z80_run(mcycles_vdp);
        else Z80.cycles = mcycles_vdp;
        Z80.irq_state = CLEAR_LINE;

        if (vblank_now) genrecomp_capture_vblank();              /* line mode: capture before any deferred delivery */
        if (vblank_now && s_vblank_cb) s_vblank_deferred = true;  /* delivered by bus_deliver_queued */

        if (v_counter >= lines_per_frame) {
            static int16_t s_samples[4096];
            int n = audio_update(s_samples);
            if (n > 0) platform_queue_audio(s_samples, n);
            v_counter = 0;
            status &= ~0x08;
            /* Rebase like system_frame_gen. The FIFO timestamps matter:
             * a full FIFO stalls the CPU by setting m68k.cycles to one,
             * and a stale one from last frame jumps hundreds of lines. */
            input_end_frame(mcycles_vdp);
            m68k.cycles -= mcycles_vdp;
            Z80.cycles -= mcycles_vdp;
            mcycles_vdp = 0;
            dma_endCycles = 0;
            fifo_cycles[0] = fifo_cycles[1] = fifo_cycles[2] = fifo_cycles[3] = 0;
            bus_apply_pending_viewport();   /* new frame: pending display change takes effect (see above) */
        }
        genrecomp_line_entered(v_counter);                 /* the clock has entered this line */
    }
    s_in_tick = false;
}

static void bus_clock(unsigned mclk, bool is_access) {
    /* GPGX handlers may move m68k.cycles backwards: an access to an
     * unmapped area "locks up" the CPU by setting it to m68k.cycle_end,
     * which is 0 because m68k_run() never runs. Unsigned, that makes
     * (cycles - mcycles_vdp) huge and the line loop below races through
     * thousands of frames inside one access. Time never runs backwards. */
    if (m68k.cycles < mcycles_vdp) {
        static int s_warned = 0;
        if (s_warned++ < 8)
            fprintf(stderr, "bus: cycle counter went backwards (last access $%06X) -- "
                            "unmapped access?\n", s_last_addr);
        m68k.cycles = mcycles_vdp;
    }
    m68k.cycles += mclk;

    if (is_access) {
        /* Sync GPGX internal PC with recomp PC.
         * Some GPGX handlers (e.g. Z80 BUSACK) read m68k.pc for
         * "prefetched bus data" on unused bits. Keep them in sync. */
        m68k.pc = g_m68k.pc;

        /* Auto-clear DMA busy flag.
         * In recompiled code, VDP DMA is triggered by register writes but
         * never "processed" by the emulator's DMA engine. Clear the DMA busy
         * bit in the VDP status register so games don't spin-wait forever.
         * DMA effectively completes instantly in recompiled code. */
        status &= ~0x0002;
    }

    /* The accounting loop is not re-entrant, and nothing it runs can reach the bus. */
    if (s_in_tick) return;

    bus_deliver_queued(true);   /* events left pending by an earlier tick (VBlank deferral, masked IRQ) */
    bus_account_lines();
    bus_deliver_queued(false);  /* a VBlank this very tick crossed */
}

static void bus_tick_cycles(void) {
    bus_clock(BUS_CYCLES_PER_ACCESS, true);
}

/* ================================================================
 * Opt-in instruction intervals (runtime pilot; nothing emits these yet)
 * ================================================================ */
static _Noreturn void insn_fatal(const char *reason) {
    fprintf(stderr, "genrecomp: bus_insn: %s (boundary PC $%08X)\n", reason, s_boundary_pc);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

/* Safe boundary: run the queued VBlank callback, then take a pending, unmasked IRQ (the SR
 * mask is re-read, so the callback's own request is seen). Skipped inside a vector-3 critical
 * section (stays queued) and never recursive. Bracketed by an unwind barrier like the tick. */
static void bus_insn_drain(void) {
    if (s_insn_draining || s_in_tick || s_delivering || g_m68k_bus_critical) return;
    s_insn_draining = true;
    int unwind_floor = func_table_barrier_enter();
    M68kInsnMeta insn = g_m68k.insn;
    uint32_t pc = s_boundary_pc;
    if (s_vblank_deferred) {
        s_vblank_deferred = false;
        if (s_vblank_cb) {
            g_m68k.irq_deferred = true;
            s_vblank_cb();
            g_m68k.irq_deferred = false;
        }
    }
    s_boundary_pc = pc;
    if (g_m68k_irq_pending > g_m68k.int_mask || g_m68k_irq_pending == 7)
        recomp_m68k_interrupt(g_m68k_irq_pending);
    s_boundary_pc = pc;
    g_m68k.insn = insn;
    func_table_barrier_leave(unwind_floor);
    s_insn_draining = false;
}

void bus_insn_begin(uint32_t logical_pc) {
    if (g_m68k.insn_live) insn_fatal("bus_insn_begin inside a live interval");
    s_boundary_pc = logical_pc;
    bus_insn_drain();           /* an IRQ eligible at entry is taken here */
    s_boundary_pc = logical_pc; /* handlers/callbacks may have run timed code */
    g_m68k.insn_live = true;
}

void bus_insn_end(uint32_t next_logical_pc, unsigned extra_cpu_cycles) {
    if (!g_m68k.insn_live) insn_fatal("bus_insn_end without a live interval");
    if (extra_cpu_cycles) bus_clock(extra_cpu_cycles * BUS_MCYCLES_PER_CPU_CYCLE, false);
    g_m68k.insn_live = false;
    s_boundary_pc = next_logical_pc;
    bus_insn_drain();
}

bool bus_insn_active(void) { return g_m68k.insn_live; }
uint32_t bus_insn_boundary_pc(void) { return s_boundary_pc; }
void bus_insn_reset(void) {
    g_m68k.insn_live = g_m68k.irq_deferred = false;
    s_insn_draining = s_vblank_deferred = false;
    s_boundary_pc = 0;
}

/* ================================================================
 * Instant VDP DMA
 *
 * GPGX spreads a DMA over scanlines: vdp_dma_update() does one line's
 * worth and system_frame_gen() does the rest. Recompiled code never runs
 * system_frame_gen, so a large DMA would stay pending forever, and while
 * a 68K-bus DMA is pending GPGX latches (and here, loses) further control
 * port writes, wedging the VDP. So after any VDP write we run the DMA to
 * completion, as if it happened between two instructions. Timing-exact
 * DMA (mid-frame raster effects fed by DMA) is out of scope.
 * ================================================================ */
static void bus_finish_dma(void) {
    if (!dma_length) return;
    unsigned int saved_cycles = m68k.cycles;
    uint16 saved_vblank = status & 0x08;
    status |= 0x08;  /* blanking rate: largest chunk per call */
    for (int guard = 0; dma_length && guard < 64; guard++)
        vdp_dma_update(0);
    status = (status & ~0x0A) | saved_vblank;
    m68k.cycles = saved_cycles;  /* 68K-bus DMA stalls the CPU; we don't */
}

/* ================================================================
 * Write watchpoint: GENRECOMP_WATCH=FFFEDE (hex, 24-bit) logs every write
 * that touches that byte, with the shadow call stack. For "who overwrote
 * this" questions, e.g. a return address found zeroed at RTS.
 * ================================================================ */
static void bus_watch(uint32_t addr, int size, uint32_t val) {
    static int s_init;
    static uint32_t s_watch;
    if (!s_init) {
        const char *w = getenv("GENRECOMP_WATCH");
        s_watch = w ? (uint32_t)strtoul(w, NULL, 16) & 0xFFFFFF : 0xFFFFFFFF;
        s_init = 1;
    }
    if (s_watch - addr < (uint32_t)size) {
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

uint8_t bus_read8(uint32_t addr) {
    addr &= 0xFFFFFF;
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    if (map->read8) {
        return (uint8_t)map->read8(addr);
    }
    if (map->base) {
        return READ_BYTE(map->base, addr & 0xFFFF);
    }
    return 0xFF;
}

uint16_t bus_read16(uint32_t addr) {
    addr &= 0xFFFFFF;
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    if (map->read16) {
        return (uint16_t)map->read16(addr);
    }
    if (map->base) {
        return *(uint16 *)(map->base + (addr & 0xFFFF));
    }
    return 0xFFFF;
}

uint32_t bus_read32(uint32_t addr) {
    uint16_t hi = bus_read16(addr);
    uint16_t lo = bus_read16(addr + 2);
    return ((uint32_t)hi << 16) | lo;
}

/* ================================================================
 * Flat 24-bit address space writes
 * ================================================================ */

void bus_write8(uint32_t addr, uint8_t val) {
    addr &= 0xFFFFFF;
    bus_watch(addr, 1, val);
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    if (map->write8) {
        map->write8(addr, val);
        if (region >= 0xC0 && region <= 0xDF) bus_finish_dma();
        return;
    }
    if (map->base) {
        WRITE_BYTE(map->base, addr & 0xFFFF, val);
    }
}

void bus_write16(uint32_t addr, uint16_t val) {
    addr &= 0xFFFFFF;
    bus_watch(addr, 2, val);
    bus_tick_cycles();
    s_last_addr = addr;
    unsigned int region = (addr >> 16) & 0xFF;
    cpu_memory_map *map = &m68k.memory_map[region];

    if (map->write16) {
        map->write16(addr, val);
        if (region >= 0xC0 && region <= 0xDF) bus_finish_dma();
        return;
    }
    if (map->base) {
        *(uint16 *)(map->base + (addr & 0xFFFF)) = val;
    }
}

void bus_write32(uint32_t addr, uint32_t val) {
    bus_write16(addr, (uint16_t)(val >> 16));
    bus_write16(addr + 2, (uint16_t)(val & 0xFFFF));
}

/* ================================================================
 * Direct RAM access (bypass memory map for speed)
 *
 * GenPlusGX stores M68K work RAM in the global `work_ram[0x10000]`.
 * These functions access it directly for stack/local operations.
 * ================================================================ */

uint8_t bus_ram_read8(uint16_t offset) {
    return READ_BYTE(work_ram, offset);
}

void bus_ram_write8(uint16_t offset, uint8_t val) {
    WRITE_BYTE(work_ram, offset, val);
}

void bus_verify_ram_code(const char *name, uint32_t ram_addr, uint32_t rom_source,
                         const uint8_t *expected, uint32_t length) {
    for (uint32_t i = 0; i < length; i++) {
        uint8_t live = bus_ram_read8((uint16_t)((ram_addr + i) & 0xFFFF));
        if (live == expected[i]) continue;
        fprintf(stderr, "genrecomp: fatal RAM code mismatch: %s at $%06X: expected %02X (ROM source $%06X), "
                "live %02X\n", name, (ram_addr + i) & 0xFFFFFF, expected[i], rom_source + i, live);
        fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X\n", g_m68k.pc, g_m68k.a[7], m68k_get_sr());
        func_table_dump_stack(stderr);
        fflush(stderr);
        exit(EXIT_FAILURE);
    }
}

uint16_t bus_ram_read16(uint16_t offset) {
    return *(uint16 *)(work_ram + offset);
}

void bus_ram_write16(uint16_t offset, uint16_t val) {
    *(uint16 *)(work_ram + offset) = val;
}

uint32_t bus_ram_read32(uint16_t offset) {
    return ((uint32_t)bus_ram_read16(offset) << 16) | bus_ram_read16(offset + 2);
}

void bus_ram_write32(uint16_t offset, uint32_t val) {
    bus_ram_write16(offset, (uint16_t)(val >> 16));
    bus_ram_write16(offset + 2, (uint16_t)(val & 0xFFFF));
}

void bus_dump_state(FILE *f) {
    /* Layout: work RAM 64K | VDP regs 32 | CRAM 128 | VSRAM 128 | VRAM 64K.
     * RAM is in GPGX's native (LSB_FIRST byte-swapped) order. */
    fwrite(work_ram, 1, 0x10000, f);
    fwrite(reg, 1, 0x20, f);
    fwrite(cram, 1, 0x80, f);
    fwrite(vsram, 1, 0x80, f);
    fwrite(vram, 1, 0x10000, f);
}

uint8_t *bus_get_ram(void) {
    return work_ram;
}

const uint8_t *bus_get_rom(uint32_t *size_out) {
    /* ROM is mapped starting at region 0x00 of the memory map */
    if (size_out) {
        *size_out = rominfo.romend + 1;
    }
    if (m68k.memory_map[0].base) {
        return m68k.memory_map[0].base;
    }
    return NULL;
}
