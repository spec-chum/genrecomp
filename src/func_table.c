/*
 * Recompiled function dispatch table.
 * Hash table mapping 24-bit M68K addresses to native C function pointers.
 */

#include "genrecomp/func_table.h"
#include "genrecomp/address_error.h"
#include "genrecomp/m68k.h"
#include "genrecomp/bus.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>

#define FUNC_TABLE_SIZE 4096 /* Must be power of 2 */
#define CALL_STACK_SIZE 512

/* The 68000 has 32-bit architectural addresses but only A23-A0 reach the bus,
 * so upper-byte aliases name the same entry. Keys are canonicalised here; CPU
 * registers and pushed return words are never masked. Bit 0 is significant. */
#define ADDR_MASK 0xFFFFFFu
static uint32_t canon(uint32_t addr)
{
    return addr & ADDR_MASK;
}

typedef struct FuncEntry
{
    uint32_t m68k_addr;
    gen_func_t func;
    bool occupied;
} FuncEntry;

static FuncEntry s_table[FUNC_TABLE_SIZE];
static int s_call_depth;
static uint32_t s_stack[CALL_STACK_SIZE];
static uint32_t s_expect[CALL_STACK_SIZE];
static uint8_t s_exception_rte[CALL_STACK_SIZE]; /* 0 ordinary, 1 awaiting RTE, 2 consumed */
static uint32_t s_expect_raw[CALL_STACK_SIZE];   /* Raw return word the caller pushed. */
static uint32_t s_caller_bias[CALL_STACK_SIZE];  /* Caller's bias when it called. */
/* A normal RTS may pop another alias of the same physical return. The caller's
 * inline C continuation was translated in its own coordinates, so it resumes at
 * caller_bias + (popped_raw - expected_raw) (mod 2^32): an exact return restores
 * the caller's bias exactly, and an alias shifts it by the difference. */
static uint32_t s_return_bias[CALL_STACK_SIZE];
static bool s_return_bias_set[CALL_STACK_SIZE];
static uint32_t s_tail; /* Raw (uncanonicalised) tail target. */
/* Logical PC minus physical (translated) PC for the running function. Only
 * A23-A0 select code, so it is the upper byte of the raw entry address
 * (raw - canon(raw)); PC-relative constants add it with 32-bit wraparound. */
static uint32_t s_pc_bias;
static bool s_tail_pending; /* Address zero is a target, not a sentinel. */
/* Activation kind and return anchor: the one stack slot (canonical A7, bank S) whose consumption returns the
 * activation to its C caller.
 *   SUB         func_table_jsr / call_expecting: A7 right after the push, i.e. the return word's slot.
 * Every other kind has no pushed word; its anchor is A7 at entry:
 *   HOST_CALL   func_table_call: RTS/RTR whose PC slot is the anchor, or RTE at the anchor, returns to the host.
 *   HOST_ENTRY  func_table_enter: no anchor, never returns; every pop is a guest transfer.
 *   INTERRUPT   legacy adapters: only RTE exactly at the anchor returns.
 *   EXCEPTION   m68k_sync_exception (hardware frame at the anchor): RTE at or above the anchor returns.
 * Every activation other than SUB is also an unwind barrier. */
enum
{
    KIND_SUB,
    KIND_HOST_CALL,
    KIND_HOST_ENTRY,
    KIND_INTERRUPT,
    KIND_EXCEPTION
};
static uint8_t s_kind[CALL_STACK_SIZE];
static uint32_t s_anchor[CALL_STACK_SIZE];
static bool s_anchor_s[CALL_STACK_SIZE];
/* Frame whose dispatch_call must return to its caller now: a guest RTS/RTE consumed that frame's anchor while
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

void func_table_dump_stack(FILE *f)
{
    fprintf(f, "call stack (%d):", s_call_depth);
    for (int i = 0; i < s_call_depth; i++)
        fprintf(f, " $%06X", s_stack[i]);
    fprintf(f, "\n");
}

static _Noreturn void dispatch_fail(const char *reason, uint32_t target)
{
    target = canon(target);
    fprintf(stderr, "genrecomp: fatal dispatch error: %s at $%06X\n", reason, target);
    /* The context PC is not maintained at every generated instruction. */
    fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X\n", g_m68k.pc, g_m68k.a[7], m68k_get_sr());
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "D%d=$%08X A%d=$%08X%s", i, g_m68k.d[i], i, g_m68k.a[i], i == 7 ? "\n" : "  ");
    func_table_dump_stack(stderr);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

void func_table_init(void)
{
    memset(s_table, 0, sizeof(s_table));
    memset(s_stack, 0, sizeof(s_stack));
    memset(s_expect, 0, sizeof(s_expect));
    memset(s_expect_raw, 0, sizeof(s_expect_raw));
    memset(s_caller_bias, 0, sizeof(s_caller_bias));
    memset(s_return_bias, 0, sizeof(s_return_bias));
    memset(s_return_bias_set, 0, sizeof(s_return_bias_set));
    memset(s_kind, 0, sizeof(s_kind));
    memset(s_anchor, 0, sizeof(s_anchor));
    memset(s_anchor_s, 0, sizeof(s_anchor_s));
    s_unwind_to = -1;
    s_call_depth = 0;
    s_tail = 0;
    s_tail_pending = false;
    s_pc_bias = 0;
    memset(s_jb, 0, sizeof(s_jb));
    memset(s_owner, 0, sizeof(s_owner));
    s_barrier_floor = 0;
}

bool func_table_can_unwind(void)
{
    return s_call_depth > 0 && s_call_depth - 1 >= s_barrier_floor && s_jb[s_call_depth - 1];
}

int func_table_frame_kind(void)
{
    int d = s_call_depth - 1;
    if (d < 0)
        return FUNC_TABLE_FRAME_NONE;
    if (s_owner[d])
        return FUNC_TABLE_FRAME_OWNER;
    return s_kind[d] == KIND_SUB ? FUNC_TABLE_FRAME_SUBROUTINE : FUNC_TABLE_FRAME_ENTRY;
}

bool func_table_release_owner(void)
{
    int d = s_call_depth - 1;
    if (d < 0 || !s_owner[d])
        return false;
    s_owner[d]--;
    return true;
}

int func_table_barrier_enter(void)
{
    int previous = s_barrier_floor;
    s_barrier_floor = s_call_depth;
    return previous;
}

void func_table_barrier_leave(int previous)
{
    s_barrier_floor = previous;
}

void func_table_tail_checked(uint32_t raw, const char *reason)
{
    if (!func_table_lookup(raw))
        dispatch_fail(reason, raw);
    func_table_tail(raw);
}

_Noreturn void func_table_unwind_to_dispatch(uint32_t raw_target)
{
    if (!func_table_can_unwind())
        dispatch_fail("unwind outside an owned dispatch frame", raw_target);
    func_table_tail(raw_target);
    s_owner[s_call_depth - 1]++;
    longjmp(*s_jb[s_call_depth - 1], 1);
}

uint32_t func_table_logical_pc(uint32_t physical)
{
    return physical + s_pc_bias;
}

void func_table_set_logical_pc(uint32_t raw)
{
    s_pc_bias = raw - canon(raw);
}

static uint32_t hash_addr(uint32_t addr)
{
    addr = ((addr >> 16) ^ addr) * 0x45D9F3B;
    addr = ((addr >> 16) ^ addr) * 0x45D9F3B;
    addr = (addr >> 16) ^ addr;
    return addr & (FUNC_TABLE_SIZE - 1);
}

void func_table_register(uint32_t m68k_addr, gen_func_t func)
{
    m68k_addr = canon(m68k_addr);
    if (!func)
        dispatch_fail("null function registration", m68k_addr);
    uint32_t idx = hash_addr(m68k_addr);
    for (uint32_t i = 0; i < FUNC_TABLE_SIZE; i++)
    {
        uint32_t slot = (idx + i) & (FUNC_TABLE_SIZE - 1);
        if (!s_table[slot].occupied || s_table[slot].m68k_addr == m68k_addr)
        {
            s_table[slot].m68k_addr = m68k_addr;
            s_table[slot].func = func;
            s_table[slot].occupied = true;
            return;
        }
    }
    dispatch_fail("function table full", m68k_addr);
}

gen_func_t func_table_lookup(uint32_t m68k_addr)
{
    m68k_addr = canon(m68k_addr);
    uint32_t idx = hash_addr(m68k_addr);
    for (uint32_t i = 0; i < FUNC_TABLE_SIZE; i++)
    {
        uint32_t slot = (idx + i) & (FUNC_TABLE_SIZE - 1);
        if (!s_table[slot].occupied)
            return NULL;
        if (s_table[slot].m68k_addr == m68k_addr)
            return s_table[slot].func;
    }
    return NULL;
}

void func_table_tail(uint32_t m68k_addr)
{
    s_tail = m68k_addr;
    s_tail_pending = true;
}

/* a - b on the 24-bit bus as a signed offset, so A7 aliases and the $000000/$FFFFFF wrap compare as the bus sees
 * them. */
static int32_t sdist24(uint32_t a, uint32_t b)
{
    return (int32_t)(((a - b) & ADDR_MASK) ^ 0x800000u) - 0x800000;
}
#define OTHER_BANK INT32_MIN
/* Offset of a pop starting at canonical `base` from frame d's anchor, or OTHER_BANK. */
static int32_t anchor_offset(int d, uint32_t base)
{
    return s_anchor_s[d] == g_m68k.flag_S ? sdist24(base, s_anchor[d]) : OTHER_BANK;
}
/* Youngest activation whose anchor a pop on stack bank `bank` consumes, or -1. A SUB anchor is consumed through the
 * popped PC's slot, a frameless one through the frame base (the same slot for RTS/RTR). A slot has one owner:
 * anything older with the same slot is shadowed. */
static int anchor_owner(uint32_t pc_slot, uint32_t base, bool bank)
{
    for (int k = s_call_depth - 1; k >= 0; k--)
    {
        if (s_kind[k] == KIND_HOST_ENTRY || s_anchor_s[k] != bank)
            continue;
        if (s_anchor[k] == (s_kind[k] == KIND_SUB ? pc_slot : base))
            return k;
    }
    return -1;
}
/* A recognised unwind must be performed or refused, never replaced by a tail redirect: that would silently run a
 * registered entry for the same address while the skipped frames stay live. */
static void check_unwind(int k, int d, bool rte, uint32_t target)
{
    if (k < s_barrier_floor)
        dispatch_fail(rte ? "RTE would unwind across a native barrier" : "RTS would unwind across a native barrier",
                      target);
    for (int f = k; f <= d; f++)
        if (s_owner[f])
            dispatch_fail(rte ? "RTE would unwind across a pending vector-3 frame"
                              : "RTS would unwind across a pending vector-3 frame",
                          target);
}
/* Frame k returns to ITS caller exactly once; the younger frames and the running generated function are discarded
 * by longjmp, so the skipped callers never resume and dispatch depth drops back. */
static _Noreturn void unwind_to_frame(int k)
{
    for (int f = k + 1; f < s_call_depth; f++)
        s_jb[f] = NULL;
    s_call_depth = k + 1;
    s_tail_pending = false;
    s_unwind_to = k;
    longjmp(*s_jb[k], 1);
}

bool func_table_jsr(uint32_t m68k_addr, uint32_t ret)
{
    m68k_insn_defer_begin();
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], ret);
    m68k_insn_defer_end();
    return func_table_call_expecting(m68k_addr, ret);
}

/* Opt-in timed JSR/BSR (--instrument-call-timing). The interval spans the complete push (A7
 * update plus both stack beats) and closes BEFORE the callee's dispatch frame exists, so a queued
 * VBlank callback or IRQ sees the finished push, the callee entry as the resume PC and no callee
 * code executed. `extra` is the instruction total minus the two 4-cycle stack beats. The
 * boundary PC is the raw (uncanonicalised, 32-bit) target. */
bool func_table_jsr_timed(uint32_t m68k_addr, uint32_t ret, uint32_t insn_pc, unsigned extra)
{
    bus_insn_begin(insn_pc);
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], ret);
    bus_insn_end(m68k_addr, extra);
    return func_table_call_expecting(m68k_addr, ret);
}

static void rts_pop(bool timed, uint32_t insn_pc, unsigned extra, uint32_t stacked_pc, uint16_t opcode)
{
    /* RTS follows a rewritten/pushed continuation, never an invented C
     * return when the requested continuation has no translated entry. */
    if (timed)
        bus_insn_begin(insn_pc);
    else
        m68k_insn_defer_begin();
    uint32_t popped_slot = canon(g_m68k.a[7]);
    bool bank = g_m68k.flag_S;
    uint32_t raw = bus_read32(g_m68k.a[7]);
    uint32_t r = canon(raw);
    g_m68k.a[7] += 4;
    int d = s_call_depth - 1;
    bool has_frame = d >= 0 && s_kind[d] == KIND_SUB;
    /* A subroutine returns on its expected value. Without a JSR/BSR frame the popped word is a guest transfer
     * unless it consumes an anchor. */
    bool redirect = d >= 0 && (!has_frame || r != s_expect[d]);

    if (d >= 0 && !has_frame)
    {
        int32_t off = anchor_offset(d, popped_slot);
        switch (s_kind[d])
        {
        case KIND_HOST_CALL:
            if (off == 0)
                redirect = false; /* host return: the generated `return;` ends the activation */
            else if (off != OTHER_BANK && off > -4 && off < 4)
                dispatch_fail("RTS return word straddles the host call's entry stack", r);
            break;
        case KIND_INTERRUPT:
        case KIND_EXCEPTION:
            /* The anchor and everything above it is the exception frame or the interrupted context. */
            if (off != OTHER_BANK && off > -4)
                dispatch_fail("RTS popped the interrupt/exception entry stack", r);
            break;
        default:
            break;
        }
    }

    /* RTS to an OLDER frame. The guest dropped younger frames' return words (LEA 4(A7),A7 ; RTS), so the word it
     * pops consumes the anchor of a frame k below the one whose C code is running. That frame, not the running one,
     * must return to its caller, and nothing between may resume. A SUB anchor is matched by slot, bank AND value
     * (a rewritten word is an ordinary redirect); a HOST_CALL anchor has no pushed value, so by slot and bank. A
     * pushed continuation (PEA/RTS) sits in a slot nobody owns. Only searched when the word did not come from the
     * running frame's own slot, so an ordinary return stays cheap. */
    int unwind_to = -1;
    if (d >= 0 && (!has_frame || popped_slot != s_anchor[d] || bank != s_anchor_s[d]))
    {
        int k = anchor_owner(popped_slot, popped_slot, bank);
        if (k >= 0 && k < d)
        { /* k == d is the running activation's own anchor, decided above and below */
            if (s_kind[k] == KIND_SUB)
            {
                if (r == s_expect[k])
                    unwind_to = k;
            }
            else if (s_kind[k] == KIND_HOST_CALL)
            {
                unwind_to = k;
            }
            else
            {
                dispatch_fail("RTS popped an interrupt/exception entry stack", r);
            }
        }
    }
    if (unwind_to >= 0)
    {
        check_unwind(unwind_to, d, false, r);
    }
    else if (redirect)
    {
        if (opcode && (raw & 1u))
        {
            m68k_insn_meta(stacked_pc, opcode);
            m68k_address_error(raw, true, true);
        }
        if (!func_table_lookup(r))
            dispatch_fail("unresolved RTS continuation", r);
    }
    /* Timed: close after the full longword is popped and A7 updated, and BEFORE touching any
     * dispatch state. The boundary's queued work may run guest code through dispatch_call, which
     * rewrites s_tail/s_tail_pending; the continuation decision is applied only afterwards. The
     * boundary PC is the popped word, the logical PC of the resume in every case. */
    if (timed)
        bus_insn_end(raw, extra);
    else
        m68k_insn_defer_end();
    if (unwind_to >= 0)
    {
        /* Applied only now, after any timed boundary has drained its queued work (which may run nested guest
         * code and rewrite s_tail). A subroutine resumes its caller at the inline continuation, with the
         * caller's bias shifted for an alias. */
        if (s_kind[unwind_to] == KIND_SUB)
        {
            s_return_bias[unwind_to] = s_caller_bias[unwind_to] + (raw - s_expect_raw[unwind_to]);
            s_return_bias_set[unwind_to] = true;
        }
        unwind_to_frame(unwind_to);
    }
    if (redirect)
    {
        func_table_tail(raw); /* The popped word is the new logical PC. */
    }
    else if (has_frame)
    {
        /* Same physical return: resume inline at the popped logical PC. */
        s_return_bias[d] = s_caller_bias[d] + (raw - s_expect_raw[d]);
        s_return_bias_set[d] = true;
    }
}

void func_table_rts(void)
{
    rts_pop(false, 0, 0, 0, 0);
}

void func_table_rts_checked(uint32_t stacked_pc, uint16_t opcode)
{
    rts_pop(false, 0, 0, stacked_pc, opcode);
}

void func_table_rts_timed(uint32_t insn_pc, unsigned extra)
{
    rts_pop(true, insn_pc, extra, 0, 0);
}

void func_table_rts_timed_checked(uint32_t insn_pc, unsigned extra)
{
    rts_pop(true, insn_pc, extra, insn_pc + 2u, 0x4e75u);
}

/* RTE for activations that do not own a pending vector-3 frame. Split so this file stays free of frame reads, SR
 * changes and the critical section (m68k_rte in address_error.c does those). In order:
 *   1. rte_begin(): the running frameless activation's anchor, by A7 alone. ADAPTER: it returns to its adapter or
 *      host and nothing is read. POP: read the frame.
 *   2. rte_resolve(), before A7/SR change: whose anchor the frame consumes (-1: nobody's, a guest transfer in this
 *      activation), and whether the RTE itself pops SR/PC (transfer or subroutine return).
 *   3. rte_apply(), after the pop: tail, inline return or unwind. */
int func_table_rte_begin(void)
{
    int d = s_call_depth - 1;
    if (d < 0)
        dispatch_fail("RTE outside dispatch", g_m68k.a[7]);
    if (s_kind[d] == KIND_SUB)
        return FUNC_TABLE_RTE_POP;
    uint32_t base = canon(g_m68k.a[7]);
    int32_t off = anchor_offset(d, base);
    bool same_bank = off != OTHER_BANK;
    switch (s_kind[d])
    {
    case KIND_HOST_CALL:
        if (off == 0)
            return FUNC_TABLE_RTE_ADAPTER;
        if (same_bank && off > -6 && off < 6)
            dispatch_fail("RTE frame straddles the host call's entry stack", base);
        break;
    case KIND_INTERRUPT:
        if (off == 0)
            return FUNC_TABLE_RTE_ADAPTER;
        if (same_bank && off > -6 && off < 6)
            dispatch_fail("RTE does not match the interrupt entry stack", base);
        break;
    case KIND_EXCEPTION:
        if (same_bank && off >= 0)
        { /* the adapter pops the frame at the current A7 */
            s_exception_rte[d] = 2;
            return FUNC_TABLE_RTE_ADAPTER;
        }
        if (same_bank && off > -6)
            dispatch_fail("RTE frame straddles the exception entry stack", base);
        break;
    default:
        break;
    }
    return FUNC_TABLE_RTE_POP;
}

bool func_table_rte_anchor_claimed(void)
{
    int k = anchor_owner(canon(g_m68k.a[7] + 2u), canon(g_m68k.a[7]), g_m68k.flag_S);
    if (k < 0 || s_kind[k] == KIND_SUB)
        return false;
    for (int f = k; f < s_call_depth; f++)
        if (s_owner[f])
            return false; /* the vector-3 frame is the younger claim on this stack */
    return true;
}

int func_table_rte_resolve(uint32_t sp, uint32_t raw_pc, bool checked_fetch, bool *pop)
{
    int d = s_call_depth - 1;
    uint32_t r = canon(raw_pc);
    /* Same precedence as RTS: consuming an older activation's anchor wins over the running subroutine's expected
     * value. A subroutine anchor needs its value too; the running frameless anchor was classified by rte_begin(). */
    int k = anchor_owner(canon(sp + 2u), canon(sp), g_m68k.flag_S);
    int target = -1;
    if (k >= 0 && (s_kind[k] == KIND_SUB ? r == s_expect[k] : k < d))
        target = k;
    /* Otherwise the running subroutine returns on value alone, exactly as its RTS does. */
    if (target < 0 && s_kind[d] == KIND_SUB && r == s_expect[d])
        target = d;
    if (target >= 0 && target < d)
        check_unwind(target, d, true, r);
    if (target < 0 && !(checked_fetch && (raw_pc & 1u)) && !func_table_lookup(r))
        dispatch_fail("unresolved RTE continuation", r);
    *pop = target < 0 || s_kind[target] == KIND_SUB;
    return target;
}

void func_table_rte_apply(int target, uint32_t raw_pc)
{
    if (target < 0)
    { /* continue at the popped PC in this activation */
        func_table_tail(raw_pc);
        return;
    }
    if (s_kind[target] == KIND_SUB)
    {
        /* Return to the subroutine's caller, with the popped SR already in place. */
        s_return_bias[target] = s_caller_bias[target] + (raw_pc - s_expect_raw[target]);
        s_return_bias_set[target] = true;
    }
    else if (s_kind[target] == KIND_EXCEPTION)
    {
        s_exception_rte[target] = 2;
    }
    if (target < s_call_depth - 1)
        unwind_to_frame(target);
}

static bool dispatch_call(uint32_t raw_addr, uint32_t ret, uint8_t kind)
{
    uint32_t caller_bias = s_pc_bias;
    if (s_call_depth >= CALL_STACK_SIZE)
        dispatch_fail("call depth limit exceeded", canon(raw_addr));
    /* Host or adapter C code sits under every frameless activation: no return may unwind across it. The new frame
     * is at the floor, so younger frames can still unwind TO it. */
    volatile int previous_floor = kind == KIND_SUB ? 0 : func_table_barrier_enter(); /* volatile: -Wclobbered */
    int frame = s_call_depth++;
    s_stack[frame] = canon(raw_addr);
    s_expect[frame] = canon(ret);
    s_expect_raw[frame] = ret;
    s_caller_bias[frame] = caller_bias;
    s_exception_rte[frame] = kind == KIND_EXCEPTION ? 1 : 0;
    s_kind[frame] = kind;
    s_anchor[frame] = canon(g_m68k.a[7]);
    s_anchor_s[frame] = g_m68k.flag_S;
    s_return_bias_set[frame] = false;
    s_owner[frame] = 0;

    /* `next` is modified after setjmp and read after longjmp, so it is volatile;
     * every other local is assigned before setjmp and never changed. */
    volatile uint32_t next = raw_addr;
    volatile bool unwound = false;
    jmp_buf jb;
    s_jb[frame] = &jb;
    if (setjmp(jb))
    {
        if (s_unwind_to == frame)
        {
            /* A guest RTS/RTE returned from this frame to its caller from inside a younger frame. */
            s_unwind_to = -1;
            unwound = true;
        }
        else
        {
            /* Address error raised inside the generated function: the raiser left
             * the handler entry in s_tail. Re-enter the loop on it in this frame. */
            next = s_tail;
        }
    }

    /* Tail jumps run in the same frame rather than growing the C stack. */
    for (; !unwound;)
    {
        uint32_t raw = next;
        uint32_t m68k_addr = canon(raw);
        s_tail_pending = false;
        gen_func_t fn = func_table_lookup(m68k_addr);
        if (!fn)
            dispatch_fail("no function", m68k_addr);
        s_stack[frame] = m68k_addr;
        s_pc_bias = raw - m68k_addr;
        fn();
        if (!s_tail_pending)
            break;
        next = s_tail;
    }
    if (s_owner[frame])
        dispatch_fail("vector-3 handler activation returned without RTE", s_stack[frame]);
    if (s_exception_rte[frame] == 1)
        dispatch_fail("synchronous exception handler returned without RTE", s_stack[frame]);
    s_jb[frame] = NULL;

    /* Normal return: the popped word's logical PC if RTS supplied one, else the
     * caller's own context (RTE, falling off a function, func_table_call). */
    s_pc_bias = s_return_bias_set[frame] ? s_return_bias[frame] : s_caller_bias[frame];
    s_call_depth--;
    if (kind != KIND_SUB)
        func_table_barrier_leave(previous_floor);
    return true;
}

bool func_table_call(uint32_t m68k_addr)
{
    return dispatch_call(m68k_addr, 0, KIND_HOST_CALL);
}

_Noreturn void func_table_enter(uint32_t m68k_addr)
{
    dispatch_call(m68k_addr, 0, KIND_HOST_ENTRY);
    dispatch_fail("top-level activation returned to the host", m68k_addr);
}

void func_table_call_interrupt(uint32_t m68k_addr)
{
    dispatch_call(m68k_addr, 0, KIND_INTERRUPT);
}

bool func_table_call_expecting(uint32_t m68k_addr, uint32_t ret)
{
    return dispatch_call(m68k_addr, ret, KIND_SUB);
}

void func_table_call_exception(uint32_t target)
{
    dispatch_call(target, 0, KIND_EXCEPTION);
}

void func_table_note_exception_rte(void)
{
    int frame = s_call_depth - 1;
    if (frame >= 0 && s_exception_rte[frame] == 1)
        s_exception_rte[frame] = 2;
}
