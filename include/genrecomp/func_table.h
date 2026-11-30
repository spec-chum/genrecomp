#ifndef GENRECOMP_FUNC_TABLE_H
#define GENRECOMP_FUNC_TABLE_H

/*
 * Recompiled function dispatch table.
 *
 * Register your recompiled C functions at their original M68K 24-bit
 * addresses, then call them by address. All APIs use the low 24 bits as
 * the entry key: upper-byte aliases share one registration, including zero.
 * Bit 0 is preserved; this is not an odd-address exception implementation.
 * CPU registers, A7 arithmetic and pushed return words stay full 32-bit.
 * All functions use g_m68k and bus_read/bus_write for memory access.
 */

#include <stdint.h>
#include <stdbool.h>

/* All recompiled functions: no args, no return, use globals */
typedef void (*gen_func_t)(void);

/* Invalid registration, dispatch misses, unresolved RTS continuations and
 * call-depth exhaustion print target/register/stack diagnostics and terminate
 * with EXIT_FAILURE. Call functions retain bool for source compatibility;
 * they return true on success, never false on a dispatch failure.
 * lookup() remains a nonfatal probe and returns NULL for an unknown address. */
void func_table_init(void);

/* Logical PC context. Dispatch keys are the low 24 bits, but a function entered
 * at raw address $AB000300 runs with a logical PC of $AB...: its PC-relative
 * effective addresses and BSR/JSR return words must be raw 32-bit values.
 * Generated code translates at physical addresses and calls this to convert a
 * physical constant into the current logical one (physical + bias, wrapping at
 * 32 bits). The bias is raw_entry - canonical_entry for every call, tail and
 * redirected-RTS target and is restored for the caller on normal return.
 * Relative branches pass func_table_logical_pc(target), keeping the context;
 * absolute and register-derived targets pass their raw value, replacing it. */
uint32_t func_table_logical_pc(uint32_t physical);
/* Replace the current logical PC context (an absolute/computed jump inside one
 * generated function, before its goto). Dispatch targets set it themselves. */
void func_table_set_logical_pc(uint32_t raw);
void func_table_register(uint32_t m68k_addr, gen_func_t func);
gen_func_t func_table_lookup(uint32_t m68k_addr);

/* ---- Activations and return ownership ----
 * Every dispatched activation has at most one return anchor: a stack slot (24-bit bus address plus
 * supervisor/user bank). Only the pop that consumes an anchor returns that activation to its C caller.
 * Every other RTS/RTR/RTE is a guest transfer: it continues at the popped PC in the current activation and
 * is fatal if that PC has no registered entry. A nested subroutine that consumes an older activation's
 * anchor unwinds to it, but never across host or adapter C code or a pending vector-3 frame.
 *
 * Host call of a routine that returns to the host. Its anchor is the A7 at entry: an RTS/RTR whose PC slot
 * is that address returns (A7 + 4, popped word discarded), as does an RTE with A7 equal to it (A7 and SR
 * untouched). A pop that merely overlaps the anchor is fatal. */
bool func_table_call(uint32_t m68k_addr);
/* Reset/top-level activation that never returns: every RTS/RTR/RTE without a JSR/BSR frame follows the
 * popped words; returning to the host is fatal. */
_Noreturn void func_table_enter(uint32_t m68k_addr);
/* Runtime-internal: the legacy interrupt/exception adapters in m68k.c. Only an RTE exactly at the entry A7
 * returns. An RTS popping at or above it, or an RTE overlapping it, is fatal. */
void func_table_call_interrupt(uint32_t m68k_addr);
/* Runtime-internal: synchronous exception entry, with the frame already stacked at A7. Must finish via an RTE
 * at or above that frame; an RTS popping at or above it is fatal. */
void func_table_call_exception(uint32_t target);
/* Unused by the runtime (the RTE functions below record the RTE); kept for source compatibility. */
void func_table_note_exception_rte(void);
/* Runtime-internal RTE ownership, used only by m68k_rte() in an activation owning no vector-3 frame, with
 * g_m68k still in its pre-RTE state:
 *   anchor_claimed(): A7 is the entry anchor of a frameless activation younger than the newest vector-3 owner.
 *   begin():   by A7 alone. ADAPTER = return to the adapter/host without reading the frame; POP = read SR/PC.
 *   resolve(): before A7/SR change. Returns the target activation, or -1 for a transfer in this one;
 *              *pop = the RTE itself pops SR/PC. Fatal if the RTE cannot be performed.
 *   apply():   after the pop and the critical section. Tail, inline return, or unwind (may not return). */
enum
{
    FUNC_TABLE_RTE_ADAPTER,
    FUNC_TABLE_RTE_POP
};
bool func_table_rte_anchor_claimed(void);
int func_table_rte_begin(void);
int func_table_rte_resolve(uint32_t sp, uint32_t raw_pc, bool checked_fetch, bool *pop);
void func_table_rte_apply(int target, uint32_t raw_pc);

/* Tail jump: record the target and return from the current recompiled
 * function; the enclosing func_table_call() runs it without growing the
 * C stack. Generated code: { func_table_tail(0x1234); return; } */
void func_table_tail(uint32_t m68k_addr);

/* JSR/BSR: push the return address on the 68K stack and call. The frame
 * remembers it, so func_table_rts() can tell a normal return from code that
 * returns somewhere it arranged itself (PEA + BRA, push + JMP). */
bool func_table_jsr(uint32_t m68k_addr, uint32_t ret);

/* RTS (and RTR, after generated code has popped CCR): pop the return address. In
 * a JSR/BSR activation, a word other than the one its JSR pushed is continued at
 * (as a tail jump) instead of returning; activations without a JSR/BSR frame, and
 * pops of an older activation's anchor, follow the ownership rules above.
 * Hand-written callers can use the raw variant. Generated instructions pass
 * fetch-fault metadata so a popped odd guest PC raises vector 3. */
void func_table_rts(void);
void func_table_rts_checked(uint32_t stacked_pc, uint16_t opcode);

/* Opt-in timed variants (generator flag --instrument-call-timing). They bracket the complete
 * instruction with bus_insn_begin(insn_pc) / bus_insn_end(...) around the two stack beats and
 * charge only `extra` further CPU cycles (instruction total minus 2 x 4). JSR/BSR close after the
 * return longword is pushed and before the callee runs (boundary PC = raw target); RTS closes
 * after the longword is popped and A7 updated, before inline resume or redirected dispatch
 * (boundary PC = the raw popped word). Behaviour and fatal diagnostics match the untimed forms. */
bool func_table_jsr_timed(uint32_t m68k_addr, uint32_t ret, uint32_t insn_pc, unsigned extra);
void func_table_rts_timed(uint32_t insn_pc, unsigned extra);
void func_table_rts_timed_checked(uint32_t insn_pc, unsigned extra);

/* func_table_call with a known return address (used by func_table_jsr) */
bool func_table_call_expecting(uint32_t m68k_addr, uint32_t ret);

/* ---- Address-error unwinding support (see address_error.h) ----
 * Each dispatch frame owns a setjmp target valid only while it runs.
 * func_table_unwind_to_dispatch() abandons the faulting generated function
 * (its C frame only), re-enters the INNERMOST frame on raw_target as a tail
 * jump, and keeps that frame's expected-return bookkeeping, so the guest
 * caller above it still returns normally. It never crosses a barrier. */
bool func_table_can_unwind(void);
_Noreturn void func_table_unwind_to_dispatch(uint32_t raw_target);
/* Ownership: the unwind marks the innermost frame as owning one pending vector-3
 * frame. That activation may not return to its caller until it releases it (the
 * RTE seam); returning earlier terminates with the dispatch diagnostic. */
enum
{
    FUNC_TABLE_FRAME_NONE,
    FUNC_TABLE_FRAME_OWNER, /* owns a pending vector-3 frame */
    FUNC_TABLE_FRAME_ENTRY, /* no JSR/BSR frame: host, reset, IRQ, exception */
    FUNC_TABLE_FRAME_SUBROUTINE
}; /* entered by JSR/BSR */
int func_table_frame_kind(void);
bool func_table_release_owner(void); /* false if the innermost frame owns none */
/* C code that calls into guest code from the middle of a bus access (bus clock,
 * interrupt delivery) brackets itself with a barrier: frames entered earlier
 * are then not unwind targets. Returns the previous floor for _leave(). Every
 * activation without a JSR/BSR frame brackets itself the same way. */
int func_table_barrier_enter(void);
void func_table_barrier_leave(int previous);
/* Continue the current frame at raw (like a tail jump) but terminate with the
 * standard dispatch diagnostic if no entry is registered for it. */
void func_table_tail_checked(uint32_t raw, const char *reason);

/* Print the shadow call stack (outermost first). Called from a VBlank
 * callback it shows where the game's main thread is blocked. */
#include <stdio.h>
void func_table_dump_stack(FILE *f);

#endif /* GENRECOMP_FUNC_TABLE_H */
