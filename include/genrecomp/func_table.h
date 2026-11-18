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
void        func_table_init(void);

/* Logical PC context. Dispatch keys are the low 24 bits, but a function entered
 * at raw address $AB000300 runs with a logical PC of $AB...: its PC-relative
 * effective addresses and BSR/JSR return words must be raw 32-bit values.
 * Generated code translates at physical addresses and calls this to convert a
 * physical constant into the current logical one (physical + bias, wrapping at
 * 32 bits). The bias is raw_entry - canonical_entry for every call, tail and
 * redirected-RTS target and is restored for the caller on normal return.
 * Relative branches pass func_table_logical_pc(target), keeping the context;
 * absolute and register-derived targets pass their raw value, replacing it. */
uint32_t    func_table_logical_pc(uint32_t physical);
/* Replace the current logical PC context (an absolute/computed jump inside one
 * generated function, before its goto). Dispatch targets set it themselves. */
void        func_table_set_logical_pc(uint32_t raw);
void        func_table_register(uint32_t m68k_addr, gen_func_t func);
gen_func_t  func_table_lookup(uint32_t m68k_addr);
bool        func_table_call(uint32_t m68k_addr);

/* Tail jump: record the target and return from the current recompiled
 * function; the enclosing func_table_call() runs it without growing the
 * C stack. Generated code: { func_table_tail(0x1234); return; } */
void        func_table_tail(uint32_t m68k_addr);

/* JSR/BSR: push the return address on the 68K stack and call. The frame
 * remembers it, so func_table_rts() can tell a normal return from code that
 * returns somewhere it arranged itself (PEA + BRA, push + JMP). */
bool        func_table_jsr(uint32_t m68k_addr, uint32_t ret);

/* RTS: pop the return address; if it isn't the one this frame's JSR pushed,
 * continue there (as a tail jump) instead of returning. Generated code:
 * { func_table_rts(); return; } */
void        func_table_rts(void);

/* func_table_call with a known return address (used by func_table_jsr) */
bool        func_table_call_expecting(uint32_t m68k_addr, uint32_t ret);

/* Print the shadow call stack (outermost first). Called from a VBlank
 * callback it shows where the game's main thread is blocked. */
#include <stdio.h>
void        func_table_dump_stack(FILE *f);

#endif /* GENRECOMP_FUNC_TABLE_H */
