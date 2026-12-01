#ifndef GENRECOMP_TIMING_TRACE_H
#define GENRECOMP_TIMING_TRACE_H

/*
 * Opt-in bounded timing trace (JSON Lines), shared by the runtime and the reference runner.
 *
 * Observation only: it never changes the bus clock, IRQ delivery or any scheduling decision, and reads
 * no hardware register through a side-effecting path. Default off. Enabled by the environment:
 *
 *   GENRECOMP_TIMING_TRACE=path         output file (truncated). Unset or empty: off.
 *   GENRECOMP_TIMING_TRACE_LIMIT=N      maximum event records, decimal 1..1000000000, default 1000000.
 *
 * An unopenable path, an invalid limit or a failed write is fatal (stderr, EXIT_FAILURE). Reaching the
 * limit is not fatal: the trace ends with an explicit trace_end record (reason "limit"), one stderr notice
 * is printed and the program keeps running untraced. A normal process exit writes trace_end with reason
 * "exit". A trace without trace_end was cut short (crash or abort).
 *
 * Schema 1. One JSON object per line, integers in decimal, keys in this order:
 *   event  string, see below
 *   tick   master clocks since reset, monotonic across frame rebases (int64)
 *   pc     logical PC of the most recent insn record (0 before the first)
 *   line   VDP line counter (v_counter) at the tick
 *   hclk   master clocks into that line (m68k.cycles - mcycles_vdp; 3420 per line)
 * then per event:
 *   trace_begin     schema, side ("runtime" | "ref"), limit, unavailable (array of event names this side
 *                   never produces)
 *   insn            [src] instruction boundary; src is present only for derived records ("irq_delay")
 *   r8 r16 w8 w16   addr (A23-A0), value; one record per CPU data beat as the device handler saw it
 *                   (a long access is two r16/w16 records)
 *   irq_assert      level, src  an interrupt request becomes visible at this tick
 *   irq_clear       level, src  the request at level is withdrawn (ref only)
 *   irq_accept      level       the CPU takes the interrupt (before the vector fetch)
 *   z80_dma_wait    start_tick, until_tick  Z80 banked request and DMA-window deadline (runtime)
 *   fifo_commit     slot_tick, code, addr, value  deferred FIFO word; tick is the observation time
 *   cpu_wait        mclk, src   derived GPGX "refresh" wait at fetch (ref), or "vdp_fifo"/"vdp_dma68k" at wait end
 * (runtime) vblank          VDP VBlank flag set at the VBlank line crossing (runtime only) vblank_deliver  the runtime
 * VBlank callback starts running (runtime only) trace_end       reason ("limit" | "exit"), events (records written,
 * excluding begin/end)
 *
 * The tick of a bus record is the clock the device handler observed: the runtime charges each beat before
 * the handler runs; the interpreter charges cycles at instruction end, so its beats share a tick. Ticks are
 * per side (each counts from its own reset); compare raster phase with line/hclk.
 */

#include <stdbool.h>
#include <stdint.h>

/* Generator seam: call at every translated instruction boundary with the instruction's logical PC, after
 * any bus_insn_begin() (whose boundary delivery belongs to the previous boundary) and before its first
 * bus beat. A no-op unless tracing is enabled. Standalone and GPGX-free, so test harnesses can link
 * src/timing_trace.c directly. */
void genrecomp_timing_trace_instruction(uint32_t logical_pc);

typedef struct
{
    int64_t tick;
    int32_t line;
    int32_t hclk;
} timing_trace_clock_t;

typedef void (*timing_trace_clock_fn_t)(timing_trace_clock_t *now);

typedef enum
{
    TIMING_TRACE_R8,
    TIMING_TRACE_R16,
    TIMING_TRACE_W8,
    TIMING_TRACE_W16
} timing_trace_bus_t;

typedef enum
{
    TIMING_TRACE_IRQ_ASSERT,
    TIMING_TRACE_IRQ_CLEAR,
    TIMING_TRACE_IRQ_ACCEPT
} timing_trace_irq_t;

/* Hot-path gate: true only while a trace is open and below its limit. */
extern bool g_timing_trace_on;

/* Read the environment and open the trace for this side. The first call decides; later calls are no-ops.
 * unavailable is a JSON array body (e.g. "\"vblank\",\"irq_clear\""), may be empty. Returns g_timing_trace_on. */
bool timing_trace_open(const char *side, timing_trace_clock_fn_t clock, const char *unavailable);

/* Same, with explicit settings (tests). path NULL or empty: off. */
bool timing_trace_open_with(const char *side, timing_trace_clock_fn_t clock, const char *unavailable, const char *path,
                            uint64_t limit);

/* Decimal 1..1000000000 with no sign, space or suffix. */
bool timing_trace_parse_limit(const char *text, uint64_t *limit);

/* Write trace_end (reason "exit") and close. Registered with atexit by open. */
void timing_trace_close(void);

/* src is a short constant literal; NULL omits it. extra_clocks offsets the tick of a derived record. */
void timing_trace_instruction(uint32_t logical_pc, int64_t extra_clocks, const char *src);
/* Save and restore PC attribution around nested guest activity without recording a synthetic instruction. */
uint32_t timing_trace_pc(void);
void timing_trace_restore_pc(uint32_t pc);
void timing_trace_bus(timing_trace_bus_t kind, uint32_t addr, uint32_t value);
void timing_trace_irq(timing_trace_irq_t kind, uint8_t level, const char *src);
void timing_trace_vblank(bool deliver);
void timing_trace_wait(unsigned clocks, const char *src);
void timing_trace_fifo_commit(int64_t slot_tick, unsigned code, unsigned addr, unsigned value);
void timing_trace_z80_dma_wait(int64_t start_tick, int64_t until_tick);

#endif /* GENRECOMP_TIMING_TRACE_H */
