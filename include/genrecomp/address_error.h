#ifndef GENRECOMP_ADDRESS_ERROR_H
#define GENRECOMP_ADDRESS_ERROR_H

/*
 * 68000 address-error (vector 3) runtime, stage 2: checked word/long accessors,
 * the per-instruction metadata seam, vector-3 delivery and the RTE seam.
 *
 * Generated code uses this for the forms in the support matrix of
 * docs/recompiler.md: before an access that can fault it calls
 * m68k_insn_meta_phys() and then either uses these accessors or tests the address
 * and calls m68k_address_error() itself. Every other access still goes through
 * bus_read16/32 and bus_write16/32 (raw bus stays the backend/host interface: it
 * keeps accepting odd addresses, as do func_table_jsr() and func_table_rts()
 * when called by hand-written code).
 *
 * An odd word/long access is rejected BEFORE the backend and before the bus
 * clock tick, then delivers vector 3 through the raw bus:
 *
 *   final A7 (= SSP - 14)
 *     +0  word  SSW   (opcode & $FFE0) | R/W (bit 4, 1 = read) | FC (bits 2:0)
 *     +2  long  full raw 32-bit fault address
 *     +6  word  opcode of the faulting instruction
 *     +8  word  SR before the exception
 *     +10 long  stacked PC (raw logical, supplied by the metadata seam)
 *
 * FC is the old supervisor state and the access space: data 1/5, program 2/6.
 * The SSW composition follows local SingleStepTests (upper bits = opcode bits
 * 15:5, I/N clear); it is not copied from any emulator.
 * Then S is set (banks switch), T is cleared, the interrupt mask is kept, and the
 * innermost dispatch frame is re-entered at the raw vector-3 target. Nothing
 * after the faulting access in the interrupted generated function runs.
 *
 * Return: the handler skips the extra 8 bytes (68000 RTE pops only SR+PC) and ends
 * with the RTE seam (generated code supplies checked fetch metadata):
 *  - in the activation that owns a pending vector-3 frame it validates (supervisor,
 *    A7 == frame base + 8), pops SR+PC, sets the SSP/USP banks and resumes the SAME
 *    dispatch frame at the raw popped PC, which needs a registered entry (its upper
 *    byte becomes the logical PC bias); the frame's expected guest return is untouched;
 *  - otherwise it follows the activation anchors of func_table.h. Consuming the running
 *    activation's own anchor returns to its C caller without reading memory: func_table_call
 *    and the legacy interrupt adapters at exactly the entry A7, a synchronous exception
 *    handler at or above its frame (the adapter pops at the current A7);
 *  - every other RTE reads SR and PC from the stack. If it consumes an older activation's
 *    anchor it unwinds to it; if the PC is the running JSR/BSR activation's expected return
 *    it returns to that caller with the popped SR; otherwise it pops SR+PC, saves SSP before
 *    SR can select USP, and continues at the PC in the same activation;
 *  - fatal: outside dispatch; in user mode or with an odd stack on a path that pops; an
 *    unregistered even continuation (or an odd continuation on a raw call); a frame overlapping
 *    a frameless anchor; an unwind across
 *    host/adapter C code or a pending vector-3 frame; and a pending vector-3 frame returned by
 *    any activation but its owner.
 *
 * Lifecycle: the unwind marks the innermost dispatch activation as owning the
 * frame until its RTE. That activation returning to its caller first (handler
 * abandoned by RTS/fall-through) terminates with a dispatch diagnostic; nothing is
 * ever discarded or ordered by stack address, so aliased, wrapped or switched
 * stacks are fine. At most 32 frames may be pending at once.
 *
 * Fail-closed (stderr diagnostic, EXIT_FAILURE): odd SSP is rejected before
 * any frame writes; an odd vector-3 target is rejected after stacking. An
 * unavailable unwind frame or invalid RTE also terminates.
 * A fault in the handler body is an ordinary new vector-3 exception.
 *
 * Not claimed: the order of the five frame writes relative to hardware (they go
 * through the raw bus in the listed order, which is unverified against real bus
 * order), instruction-fetch bus timing, adapter-return faults, or bus errors.
 */

#include <stdint.h>
#include <stdbool.h>
#include "genrecomp/bus.h"
#include "genrecomp/m68k.h"

/* Set (or update, per access: the stacked PC depends on the EA) the metadata. It is
 * part of g_m68k, so an interrupt taken between two accesses of one instruction
 * restores it; reset clears it. */
static inline void m68k_insn_meta(uint32_t raw_logical_stacked_pc, uint16_t opcode)
{
    g_m68k.insn.stacked_pc = raw_logical_stacked_pc;
    g_m68k.insn.opcode = opcode;
}
/* Same, from a translated (physical) PC: adds the current logical-PC bias. */
uint32_t func_table_logical_pc(uint32_t physical);
static inline void m68k_insn_meta_phys(uint32_t physical_stacked_pc, uint16_t opcode)
{
    m68k_insn_meta(func_table_logical_pc(physical_stacked_pc), opcode);
}

/* Slow path; does not return. read: access direction; program: program space FC. */
_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space);

static inline uint16_t m68k_read16(uint32_t a)
{
    if (a & 1u)
        m68k_address_error(a, true, false);
    return bus_read16(a);
}
static inline uint32_t m68k_read32(uint32_t a)
{
    if (a & 1u)
        m68k_address_error(a, true, false);
    return bus_read32(a);
}
static inline void m68k_write16(uint32_t a, uint16_t v)
{
    if (a & 1u)
        m68k_address_error(a, false, false);
    bus_write16(a, v);
}
static inline void m68k_write32(uint32_t a, uint32_t v)
{
    if (a & 1u)
        m68k_address_error(a, false, false);
    bus_write32(a, v);
}
/* Program-space operand reads (PC-relative EAs): FC 2/6. */
static inline uint16_t m68k_read16_program(uint32_t a)
{
    if (a & 1u)
        m68k_address_error(a, true, true);
    return bus_read16(a);
}
static inline uint32_t m68k_read32_program(uint32_t a)
{
    if (a & 1u)
        m68k_address_error(a, true, true);
    return bus_read32(a);
}

/* Word and longword accessors with An side effects, for generated EA modes (An)+ and -(An).
 *
 * Fault rules (the An seen by the vector-3 handler, supervisor and user mode alike):
 *
 *   helper                  An at the fault    aligned path
 *   m68k_read16_postinc     unchanged          An += 2 after the read
 *   m68k_read32_postinc     unchanged          An += 4 after the read
 *   m68k_write16_postinc    unchanged          An += 2 after the write
 *   m68k_write32_postinc    unchanged          An += 4 after the write
 *   m68k_read16_predec      An - 2             An -= 2 before the read
 *   m68k_read32_predec      An - 4             An -= 4 before the read
 *   m68k_write16_predec     An - 2             An -= 2 before the write
 *   m68k_write32_predec     An - 4             An -= 4 before the write
 *
 * Evidence, strongest first. MC68000UM and M68000PRM do not specify the register update of an
 * aborted cycle. A direct physical capture of the exact instruction on a Mega Drive 68000 has
 * not been made here and would give definitive confirmation.
 *  1. WinUAE cycle-exact MC68000, validated on a physical Amiga 500 with Toni Wilen's cputester:
 *     a (An)+ address error leaves An unchanged (including MOVE.W, DIVS.W, DIVU.W, ASL.W, ADD.W,
 *     CLR.W, MOVE SR and CMPM.W). A bus error does increment An; bus errors are not modelled.
 *  2. SingleStepTests, generated by MAME's microcoded 68000 rather than captured from silicon:
 *     agrees for long (An)+ reads and all (An)+ writes, but expects An + 2 on a faulting word
 *     (An)+ read. That expectation is deliberately not followed, and
 *     tools/validation/check_address_error.py reports it separately.
 *
 * -(An) has decremented An when it faults and reports the decremented address (SingleStepTests).
 * m68k_write32_predec writes the high word first at An-4. It is the PEA push (WinUAE: A7 is
 * already A7-4 at the fault). It is NOT used for MOVE.L <ea>,-(An), which writes the low word
 * first, faults at An-2 and leaves An unchanged (SingleStepTests and WinUAE; emitted by
 * generate.py), nor for LINK, which restores A7 (WinUAE). */
static inline uint16_t m68k_read16_postinc(unsigned n)
{
    uint32_t a = g_m68k.a[n];
    uint16_t v = m68k_read16(a);
    g_m68k.a[n] = a + 2u;
    return v;
}
static inline uint16_t m68k_read16_predec(unsigned n)
{
    g_m68k.a[n] -= 2u;
    return m68k_read16(g_m68k.a[n]);
}
static inline uint32_t m68k_read32_postinc(unsigned n)
{
    uint32_t a = g_m68k.a[n];
    uint32_t v = m68k_read32(a);
    g_m68k.a[n] = a + 4u;
    return v;
}
static inline uint32_t m68k_read32_predec(unsigned n)
{
    g_m68k.a[n] -= 4u;
    return m68k_read32(g_m68k.a[n]);
}
static inline void m68k_write16_postinc(unsigned n, uint16_t v)
{
    uint32_t a = g_m68k.a[n];
    m68k_write16(a, v);
    g_m68k.a[n] = a + 2u;
}
static inline void m68k_write16_predec(unsigned n, uint16_t v)
{
    g_m68k.a[n] -= 2u;
    m68k_write16(g_m68k.a[n], v);
}
static inline void m68k_write32_postinc(unsigned n, uint32_t v)
{
    uint32_t a = g_m68k.a[n];
    m68k_write32(a, v);
    g_m68k.a[n] = a + 4u;
}
static inline void m68k_write32_predec(unsigned n, uint32_t v)
{
    g_m68k.a[n] -= 4u;
    m68k_write32(g_m68k.a[n], v);
}

/* The RTE seam; generated code: { m68k_rte(); return; } */
void m68k_rte(void);
void m68k_rte_checked(uint32_t stacked_pc);

/* Bus critical section: non-zero while a vector-3 frame is built or popped. bus.c defers the
 * VBlank callback while it is set (scanline/VDP/Z80/audio accounting is NOT deferred) and calls it
 * once, at the first bus tick after the section, once ownership/SR/A7/PC bias are consistent. A
 * deferral is coalesced to one call. If execution makes no further bus access,
 * the callback remains pending. */
extern unsigned g_m68k_bus_critical;

/* Discard pending vector-3 records (test/reset use). */
void m68k_address_error_reset(void);

#endif /* GENRECOMP_ADDRESS_ERROR_H */
