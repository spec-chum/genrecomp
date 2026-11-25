/*
 * Recompiled function dispatch table.
 * Hash table mapping 24-bit M68K addresses to native C function pointers.
 */

#include "genrecomp/func_table.h"
#include "genrecomp/m68k.h"
#include "genrecomp/bus.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>

#define FUNC_TABLE_SIZE  4096  /* Must be power of 2 */
#define CALL_STACK_SIZE 512

/* The 68000 has 32-bit architectural addresses but only A23-A0 reach the bus,
 * so upper-byte aliases name the same entry. Keys are canonicalised here; CPU
 * registers and pushed return words are never masked. Bit 0 is significant. */
#define ADDR_MASK 0xFFFFFFu
static uint32_t canon(uint32_t addr) { return addr & ADDR_MASK; }

typedef struct FuncEntry {
    uint32_t    m68k_addr;
    gen_func_t  func;
    bool        occupied;
} FuncEntry;

static FuncEntry s_table[FUNC_TABLE_SIZE];
static int s_call_depth;
static uint32_t s_stack[CALL_STACK_SIZE];
static uint32_t s_expect[CALL_STACK_SIZE];
static bool s_has_return[CALL_STACK_SIZE];
static uint8_t s_exception_rte[CALL_STACK_SIZE]; /* 0 ordinary, 1 awaiting RTE, 2 consumed */
static uint32_t s_expect_raw[CALL_STACK_SIZE];   /* Raw return word the caller pushed. */
static uint32_t s_caller_bias[CALL_STACK_SIZE];  /* Caller's bias when it called. */
/* A normal RTS may pop another alias of the same physical return. The caller's
 * inline C continuation was translated in its own coordinates, so it resumes at
 * caller_bias + (popped_raw - expected_raw) (mod 2^32): an exact return restores
 * the caller's bias exactly, and an alias shifts it by the difference. */
static uint32_t s_return_bias[CALL_STACK_SIZE];
static bool s_return_bias_set[CALL_STACK_SIZE];
static uint32_t s_tail;      /* Raw (uncanonicalised) tail target. */
/* Logical PC minus physical (translated) PC for the running function. Only
 * A23-A0 select code, so it is the upper byte of the raw entry address
 * (raw - canon(raw)); PC-relative constants add it with 32-bit wraparound. */
static uint32_t s_pc_bias;
static bool s_tail_pending;  /* Address zero is a target, not a sentinel. */
/* Guest stack slot holding each JSR/BSR frame's pushed return word: the canonical A7 at callee entry, right after
 * the push. A word popped from this slot is that frame's return, whatever else happens to equal its value. */
static uint32_t s_ret_sp[CALL_STACK_SIZE];
/* Frame whose dispatch_call must return to its caller now: a guest RTS popped that frame's own return word while
 * younger frames were still running (LEA 4(A7),A7 ; RTS). -1 when none. */
static int s_unwind_to = -1;

/* Address-error unwinding. Every dispatch frame owns a jmp_buf that lives in
 * dispatch_call's own C frame; s_jb[f] is non-NULL exactly while that activation
 * is running. Only the innermost frame is ever a target, so the C stack between
 * the raise and the target holds nothing but the faulting generated function
 * (earlier guest callers sit below the target and are untouched). */
static jmp_buf *s_jb[CALL_STACK_SIZE];
/* Vector-3 frames whose handler runs in this activation and has not yet executed its
 * RTE. An activation must not return to its caller while this is non-zero. */
static uint32_t s_owner[CALL_STACK_SIZE];
/* Frames with index < s_barrier_floor were entered before an unwind barrier
 * (bus clock / interrupt delivery C code) and must not be unwound across it. */
static int s_barrier_floor;

void func_table_dump_stack(FILE *f) {
    fprintf(f, "call stack (%d):", s_call_depth);
    for (int i = 0; i < s_call_depth; i++) fprintf(f, " $%06X", s_stack[i]);
    fprintf(f, "\n");
}

static _Noreturn void dispatch_fail(const char *reason, uint32_t target) {
    target = canon(target);
    fprintf(stderr, "genrecomp: fatal dispatch error: %s at $%06X\n", reason, target);
    /* The context PC is not maintained at every generated instruction. */
    fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X\n",
            g_m68k.pc, g_m68k.a[7], m68k_get_sr());
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "D%d=$%08X A%d=$%08X%s", i, g_m68k.d[i], i, g_m68k.a[i],
                i == 7 ? "\n" : "  ");
    func_table_dump_stack(stderr);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

void func_table_init(void) {
    memset(s_table, 0, sizeof(s_table));
    memset(s_stack, 0, sizeof(s_stack));
    memset(s_expect, 0, sizeof(s_expect));
    memset(s_has_return, 0, sizeof(s_has_return));
    memset(s_expect_raw, 0, sizeof(s_expect_raw));
    memset(s_caller_bias, 0, sizeof(s_caller_bias));
    memset(s_return_bias, 0, sizeof(s_return_bias));
    memset(s_return_bias_set, 0, sizeof(s_return_bias_set));
    memset(s_ret_sp, 0, sizeof(s_ret_sp));
    s_unwind_to = -1;
    s_call_depth = 0;
    s_tail = 0;
    s_tail_pending = false;
    s_pc_bias = 0;
    memset(s_jb, 0, sizeof(s_jb));
    memset(s_owner, 0, sizeof(s_owner));
    s_barrier_floor = 0;
}

bool func_table_can_unwind(void) {
    return s_call_depth > 0 && s_call_depth - 1 >= s_barrier_floor && s_jb[s_call_depth - 1];
}

int func_table_frame_kind(void) {
    int d = s_call_depth - 1;
    if (d < 0) return FUNC_TABLE_FRAME_NONE;
    if (s_owner[d]) return FUNC_TABLE_FRAME_OWNER;
    return s_has_return[d] ? FUNC_TABLE_FRAME_SUBROUTINE : FUNC_TABLE_FRAME_ENTRY;
}

bool func_table_release_owner(void) {
    int d = s_call_depth - 1;
    if (d < 0 || !s_owner[d]) return false;
    s_owner[d]--;
    return true;
}

int func_table_barrier_enter(void) {
    int previous = s_barrier_floor;
    s_barrier_floor = s_call_depth;
    return previous;
}

void func_table_barrier_leave(int previous) {
    s_barrier_floor = previous;
}

void func_table_tail_checked(uint32_t raw, const char *reason) {
    if (!func_table_lookup(raw)) dispatch_fail(reason, raw);
    func_table_tail(raw);
}

_Noreturn void func_table_unwind_to_dispatch(uint32_t raw_target) {
    if (!func_table_can_unwind()) dispatch_fail("unwind outside an owned dispatch frame", raw_target);
    func_table_tail(raw_target);
    s_owner[s_call_depth - 1]++;
    longjmp(*s_jb[s_call_depth - 1], 1);
}

uint32_t func_table_logical_pc(uint32_t physical) {
    return physical + s_pc_bias;
}

void func_table_set_logical_pc(uint32_t raw) {
    s_pc_bias = raw - canon(raw);
}

static uint32_t hash_addr(uint32_t addr) {
    addr = ((addr >> 16) ^ addr) * 0x45D9F3B;
    addr = ((addr >> 16) ^ addr) * 0x45D9F3B;
    addr = (addr >> 16) ^ addr;
    return addr & (FUNC_TABLE_SIZE - 1);
}

void func_table_register(uint32_t m68k_addr, gen_func_t func) {
    m68k_addr = canon(m68k_addr);
    if (!func) dispatch_fail("null function registration", m68k_addr);
    uint32_t idx = hash_addr(m68k_addr);
    for (uint32_t i = 0; i < FUNC_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & (FUNC_TABLE_SIZE - 1);
        if (!s_table[slot].occupied || s_table[slot].m68k_addr == m68k_addr) {
            s_table[slot].m68k_addr = m68k_addr;
            s_table[slot].func = func;
            s_table[slot].occupied = true;
            return;
        }
    }
    dispatch_fail("function table full", m68k_addr);
}

gen_func_t func_table_lookup(uint32_t m68k_addr) {
    m68k_addr = canon(m68k_addr);
    uint32_t idx = hash_addr(m68k_addr);
    for (uint32_t i = 0; i < FUNC_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & (FUNC_TABLE_SIZE - 1);
        if (!s_table[slot].occupied) return NULL;
        if (s_table[slot].m68k_addr == m68k_addr) return s_table[slot].func;
    }
    return NULL;
}

void func_table_tail(uint32_t m68k_addr) {
    s_tail = m68k_addr;
    s_tail_pending = true;
}

bool func_table_jsr(uint32_t m68k_addr, uint32_t ret) {
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], ret);
    return func_table_call_expecting(m68k_addr, ret);
}

/* Opt-in timed JSR/BSR (--instrument-call-timing). The interval spans the complete push (A7
 * update plus both stack beats) and closes BEFORE the callee's dispatch frame exists, so a queued
 * VBlank callback or IRQ sees the finished push, the callee entry as the resume PC and no callee
 * code executed. `extra` is the instruction total minus the two 4-cycle stack beats. The
 * boundary PC is the raw (uncanonicalised, 32-bit) target. */
bool func_table_jsr_timed(uint32_t m68k_addr, uint32_t ret, uint32_t insn_pc, unsigned extra) {
    bus_insn_begin(insn_pc);
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], ret);
    bus_insn_end(m68k_addr, extra);
    return func_table_call_expecting(m68k_addr, ret);
}

static void rts_pop(bool timed, uint32_t insn_pc, unsigned extra) {
    /* RTS follows a rewritten/pushed continuation, never an invented C
     * return when the requested continuation has no translated entry. */
    if (timed) bus_insn_begin(insn_pc);
    uint32_t popped_slot = canon(g_m68k.a[7]);
    uint32_t raw = bus_read32(g_m68k.a[7]);
    uint32_t r = canon(raw);
    g_m68k.a[7] += 4;
    int d = s_call_depth - 1;
    bool has_frame = d >= 0 && s_has_return[d];
    bool redirect = has_frame && r != s_expect[d];

    /* RTS to an OLDER frame. The guest dropped younger frames' return words (LEA 4(A7),A7 ; RTS), so the word it
     * pops is the return word of a frame k below the one whose C code is running. That frame, not the running one,
     * must return to its caller, and nothing between may resume. It is recognised by slot AND value: the popped
     * slot is k's recorded return slot and the word is k's expected return. A pushed continuation (PEA/RTS) sits in
     * a new slot, a rewritten or aliased word of the running frame sits in its own slot, and a same-valued word in
     * another slot is never k's: none of those match, so they keep the redirect/inline paths below. Only searched
     * when the word did not come from the running frame's own slot, so an ordinary return costs one comparison. */
    int unwind_to = -1;
    if (d >= 0 && (!has_frame || popped_slot != s_ret_sp[d])) {
        int natural = d;                     /* the frame an ordinary C return would resume */
        while (natural >= 0 && !s_has_return[natural]) natural--;
        for (int k = d; k >= 0; k--) {
            if (!s_has_return[k] || s_ret_sp[k] != popped_slot) continue;
            if (r == s_expect[k] && k < natural) unwind_to = k;
            break;                           /* a slot has one owner; a value mismatch is an ordinary redirect */
        }
    }
    if (unwind_to >= 0) {
        /* Found, so it must be performed or refused: never fall back to a tail redirect, which would silently run
         * a registered entry for the same address while the skipped frames stay live. */
        if (unwind_to < s_barrier_floor) dispatch_fail("RTS would unwind across a native barrier", r);
        for (int f = unwind_to; f <= d; f++)
            if (s_owner[f]) dispatch_fail("RTS would unwind across a pending vector-3 frame", r);
    } else if (redirect && !func_table_lookup(r)) {
        dispatch_fail("unresolved RTS continuation", r);
    }
    /* Timed: close after the full longword is popped and A7 updated, and BEFORE touching any
     * dispatch state. The boundary's queued work may run guest code through dispatch_call, which
     * rewrites s_tail/s_tail_pending; the continuation decision is applied only afterwards. The
     * boundary PC is the popped word, the logical PC of the resume in every case. */
    if (timed) bus_insn_end(raw, extra);
    if (unwind_to >= 0) {
        /* Applied only now, after any timed boundary has drained its queued work (which may run nested guest
         * code and rewrite s_tail). Frame `unwind_to` returns to ITS caller exactly once, at the inline continuation,
         * with the caller's bias shifted for an alias; the younger frames and its own generated function are
         * discarded by longjmp, so the skipped callers never resume and dispatch depth drops back. */
        s_return_bias[unwind_to] = s_caller_bias[unwind_to] + (raw - s_expect_raw[unwind_to]);
        s_return_bias_set[unwind_to] = true;
        for (int f = unwind_to + 1; f <= d; f++) s_jb[f] = NULL;
        s_call_depth = unwind_to + 1;
        s_tail_pending = false;
        s_unwind_to = unwind_to;
        longjmp(*s_jb[unwind_to], 1);
    }
    if (redirect) {
        func_table_tail(raw); /* The popped word is the new logical PC. */
    } else if (has_frame) {
        /* Same physical return: resume inline at the popped logical PC. */
        s_return_bias[d] = s_caller_bias[d] + (raw - s_expect_raw[d]);
        s_return_bias_set[d] = true;
    }
}

void func_table_rts(void) { rts_pop(false, 0, 0); }
void func_table_rts_timed(uint32_t insn_pc, unsigned extra) { rts_pop(true, insn_pc, extra); }

static bool dispatch_call(uint32_t raw_addr, uint32_t ret, bool has_return, bool exception) {
    uint32_t caller_bias = s_pc_bias;
    if (s_call_depth >= CALL_STACK_SIZE) dispatch_fail("call depth limit exceeded", canon(raw_addr));
    int frame = s_call_depth++;
    s_stack[frame] = canon(raw_addr);
    s_expect[frame] = canon(ret);
    s_expect_raw[frame] = ret;
    s_caller_bias[frame] = caller_bias;
    s_has_return[frame] = has_return;
    s_exception_rte[frame] = exception ? 1 : 0;
    s_ret_sp[frame] = has_return ? canon(g_m68k.a[7]) : 0;
    s_return_bias_set[frame] = false;
    s_owner[frame] = 0;

    /* `next` is modified after setjmp and read after longjmp, so it is volatile;
     * every other local is assigned before setjmp and never changed. */
    volatile uint32_t next = raw_addr;
    volatile bool unwound = false;
    jmp_buf jb;
    s_jb[frame] = &jb;
    if (setjmp(jb)) {
        if (s_unwind_to == frame) {
            /* A guest RTS returned from this frame to its caller from inside a younger frame. */
            s_unwind_to = -1;
            unwound = true;
        } else {
            /* Address error raised inside the generated function: the raiser left
             * the handler entry in s_tail. Re-enter the loop on it in this frame. */
            next = s_tail;
        }
    }

    /* Tail jumps run in the same frame rather than growing the C stack. */
    for (; !unwound;) {
        uint32_t raw = next;
        uint32_t m68k_addr = canon(raw);
        s_tail_pending = false;
        gen_func_t fn = func_table_lookup(m68k_addr);
        if (!fn) dispatch_fail("no function", m68k_addr);
        s_stack[frame] = m68k_addr;
        s_pc_bias = raw - m68k_addr;
        fn();
        if (!s_tail_pending) break;
        next = s_tail;
    }
    if (s_owner[frame]) dispatch_fail("vector-3 handler activation returned without RTE", s_stack[frame]);
    if (s_exception_rte[frame] == 1)
        dispatch_fail("synchronous exception handler returned without RTE", s_stack[frame]);
    s_jb[frame] = NULL;

    /* Normal return: the popped word's logical PC if RTS supplied one, else the
     * caller's own context (RTE, falling off a function, func_table_call). */
    s_pc_bias = s_return_bias_set[frame] ? s_return_bias[frame] : s_caller_bias[frame];
    s_call_depth--;
    return true;
}

bool func_table_call(uint32_t m68k_addr) {
    return dispatch_call(m68k_addr, 0, false, false);
}

bool func_table_call_expecting(uint32_t m68k_addr, uint32_t ret) {
    return dispatch_call(m68k_addr, ret, true, false);
}

void func_table_call_exception(uint32_t target) {
    int previous = func_table_barrier_enter();
    dispatch_call(target, 0, false, true);
    func_table_barrier_leave(previous);
}

void func_table_note_exception_rte(void) {
    int frame = s_call_depth - 1;
    if (frame >= 0 && s_exception_rte[frame] == 1) s_exception_rte[frame] = 2;
}
