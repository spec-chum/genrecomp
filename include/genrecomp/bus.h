#ifndef GENRECOMP_BUS_H
#define GENRECOMP_BUS_H

/*
 * Memory bus — the bridge between your recompiled code and real Genesis hardware.
 *
 * When your recompiled function does:
 *   MOVE.W D0, $C00004    (write to VDP control port)
 *
 * It becomes:
 *   bus_write16(0xC00004, (uint16_t)g_m68k.d[0]);
 *
 * That write goes through Genesis Plus GX's full memory bus to the real
 * VDP, which updates state exactly like the original hardware would.
 *
 * The Genesis M68K has a flat 24-bit address space:
 *   $000000-$3FFFFF  ROM (up to 4MB)
 *   $A00000-$A0FFFF  Z80 address space
 *   $A10000-$A1001F  I/O ports (controllers, etc.)
 *   $A11100-$A11101  Z80 bus request
 *   $A11200-$A11201  Z80 reset
 *   $C00000-$C00003  VDP data port
 *   $C00004-$C00007  VDP control port
 *   $C00008-$C0000F  VDP HV counter
 *   $C00011          PSG output
 *   $FF0000-$FFFFFF  M68K RAM (64KB, mirrored)
 */

#include <stdint.h>
#include <stdbool.h>

/* Accept full 32-bit effective addresses; each byte/word bus beat selects
 * only A23-A0. Longs are two word beats and wrap at the 24-bit boundary.
 * This does not truncate address registers or implement alignment faults.
 * Values are big-endian, like real hardware. */
uint8_t bus_read8(uint32_t addr);
uint16_t bus_read16(uint32_t addr);
uint32_t bus_read32(uint32_t addr);
void bus_write8(uint32_t addr, uint8_t val);
void bus_write16(uint32_t addr, uint16_t val);
void bus_write32(uint32_t addr, uint32_t val);

/* Bring the line clock up to the backend's reset time without charging a guest access. */
void bus_sync_reset_clock(void);

/* Direct M68K RAM access (faster than bus routing for stack/local operations) */
/* Offset is 0x0000-0xFFFF within the 64KB RAM */
uint8_t bus_ram_read8(uint16_t offset);
void bus_ram_write8(uint16_t offset, uint8_t val);
uint16_t bus_ram_read16(uint16_t offset);
void bus_ram_write16(uint16_t offset, uint16_t val);
uint32_t bus_ram_read32(uint16_t offset);
void bus_ram_write32(uint16_t offset, uint32_t val);

/* Guard emitted at the entry of statically declared RAM code (title config "ram_code"). Compares the
 * live work-RAM bytes at ram_addr (raw logical address, only A15-A0 select work RAM) with the immutable
 * ROM source bytes the translation was made from. It reads work RAM directly: no bus clock, no guest
 * cycles, no VBlank/IRQ delivery. On the first difference it prints the address, expected and live bytes
 * plus guest context to stderr and exits with EXIT_FAILURE, before the routine has any side effect. */
void bus_verify_ram_code(const char *name, uint32_t ram_addr, uint32_t rom_source, const uint8_t *expected,
                         uint32_t length);

/* Get pointer to M68K RAM (64KB) for bulk access */
uint8_t *bus_get_ram(void);

/* Write RAM + VDP state snapshot (see bus.c for layout) */
#include <stdio.h>
void bus_dump_state(FILE *f);

/* Get pointer to ROM data */
const uint8_t *bus_get_rom(uint32_t *size_out);

/* VBlank callback — called automatically when bus cycle simulation
 * crosses the VBlank boundary (scanline reaches active display height).
 * This allows VBlank-driven code (counters, interrupt handlers) to
 * execute during tight polling loops in recompiled code.
 * The callback is deferred (once, at the first bus tick afterwards) while a 68000 address-error
 * frame is being built or popped; see address_error.h (g_m68k_bus_critical).
 * Bus accesses made inside the callback keep advancing scanlines, the Z80 and the frame/audio flush; a
 * VBlank that crosses while the callback (or a clock-driven IRQ delivery) is still running is queued and
 * coalesced into one callback after it returns. The bus clock never starts a callback or IRQ delivery while
 * another is running. An explicit recomp_m68k_interrupt() call made by the callback itself is unaffected. */
typedef void (*bus_vblank_callback_t)(void);
void bus_set_vblank_callback(bus_vblank_callback_t cb);

/* ---- Opt-in line-batched VDP DMA (default off) ----
 *
 * Off: every VDP DMA completes inside the write that triggers it and the DMA busy status bit is cleared on every
 * bus access (unchanged).
 *
 * On: DMA follows Genesis Plus GX's frame-loop schedule.
 *  - From the 68000 bus (ROM, work RAM or I/O area to VRAM/CRAM/VSRAM): the control port write that starts it does
 *    not return until the transfer's time has passed on the bus clock. Scanlines, the Z80, audio, HInt/VBlank
 *    latches and line rendering advance meanwhile, and the resulting callback/IRQ is delivered afterwards under the
 *    usual rules (several VBlanks during one very long transfer coalesce into one callback).
 *  - VRAM fill (started by the data port write after its command) and VRAM copy (started by the control port write):
 *    the write does not wait for the DMA and the guest keeps running. Later batches move as the bus clock enters
 *    lines, so progress needs bus accesses or instruction-interval time. The DMA busy bit stays set from the fill
 *    command or copy start until a status read at or after the end of the last batch.
 * Works with and without instruction intervals.
 *
 * Granularity is GPGX's line batches, not real VDP access slots: each batch's data is written at the start of the
 * batch (so up to a line, or most of VBlank, earlier than on hardware) and the CPU stall or busy bit lasts to its
 * computed end. An active, forced-blank or last blanking line is one batch; the rest of VBlank is a single batch,
 * so there is no line-by-line progress within it. A fill started too late in a batch for GPGX's start delay moves
 * one byte at once and the rest from the next batch. Not modelled: CPU/FIFO contention with a running fill or copy.
 * As in GPGX, port and DMA register writes made while one is running are not arbitrated (they can redirect or
 * replace it), so guests should poll the busy bit. DMA started by the Z80 is not covered. FIFO behaviour is
 * otherwise untouched.
 *
 * A configuration setting: kept across bus_insn_reset(). Do not change it from inside a bus handler. */
void bus_set_dma_line_timing(bool enabled);

/* Experimental VDP slot model for standard 68K-source DMA and VRAM fill/copy.
 * Enabling also selects line timing
 * for other DMA kinds. Returns false if this build lacks the slot adapter. */
bool bus_set_dma_slot_timing(bool enabled);

/* Opt in to accounting for any line crossings before a stalled 68K VDP data write returns.
 * GPGX computes the FIFO stall in both modes. Default: false, catch up at the next bus tick. */
void bus_set_fifo_timing(bool enabled);

/* Delay supported active-display Mode 5 writes until their FIFO slot. */
bool bus_set_fifo_visibility(bool enabled);

/* ---- Opt-in instruction intervals (runtime pilot; legacy behaviour when unused) ----
 *
 * Without these calls every data beat advances the clock by 28 master clocks and may run the
 * VBlank callback / take a pending IRQ immediately, mid-instruction (unchanged).
 *
 *   bus_insn_begin(pc);      boundary: queued work (VBlank callback, then a pending unmasked IRQ)
 *                            is delivered HERE, so an IRQ eligible at entry is taken before the
 *                            instruction; then the interval is live.
 *   bus_insn_advance(n);     charge n CPU cycles while the interval is live (e.g. before a data beat).
 *   ... data beats ...       still 28 master clocks each and full scanline/VDP/Z80/audio
 *                            accounting, but the VBlank callback, pending-IRQ delivery and
 *                            recomp_m68k_interrupt() requests are queued, not run.
 *   bus_insn_end(next, n);   charges n EXTRA CPU cycles (x7 master clocks; the caller subtracts
 *                            earlier advance calls and beats, e.g. MOVE.L (An),(An): 20 - 4*4 = 4),
 *                            closes the interval and delivers queued work at this boundary.
 *
 * pc values are full logical PCs. bus_insn_boundary_pc() is the PC of the boundary being
 * entered/crossed (the instruction start between begin and end, the next instruction after end);
 * callbacks and handlers can read it. IRQ delivery itself (recomp_m68k_interrupt: full-context
 * save, no frame on the guest stack) is unchanged. Call end only after results, flags and the
 * resume PC are architecturally complete, and before any tail jump. Intervals do not nest;
 * a nested begin or an end without begin is fatal. A vector-3 fault aborts the live interval
 * without charging its extra cycles or delivering queued events. Completed bus beats still count.
 * After exception entry, the next safe bus tick or opted-in boundary can deliver queued work.
 * Not modelled: instruction fetch/prefetch beats or replay of lower generic IRQ requests. The VDP HInt
 * has its own latch and survives higher levels. */
void bus_insn_begin(uint32_t logical_pc);
void bus_insn_advance(unsigned cpu_cycles);
void bus_insn_end(uint32_t next_logical_pc, unsigned extra_cpu_cycles);
bool bus_insn_active(void);
uint32_t bus_insn_boundary_pc(void);
void bus_insn_reset(void); /* clear instruction intervals and latched bus events at reset */

/* Open the opt-in timing trace for the runtime side (environment, see timing_trace.h) and attach the bus
 * clock and IRQ observer. genrecomp_load_rom() calls it after reset; off and free unless configured. */
void bus_timing_trace_open(void);

#endif /* GENRECOMP_BUS_H */
