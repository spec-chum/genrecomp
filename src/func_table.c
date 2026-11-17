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
static uint32_t s_tail;
static bool s_tail_pending;  /* Address zero is a target, not a sentinel. */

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
    s_call_depth = 0;
    s_tail = 0;
    s_tail_pending = false;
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
    s_tail = canon(m68k_addr);
    s_tail_pending = true;
}

bool func_table_jsr(uint32_t m68k_addr, uint32_t ret) {
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], ret);
    return func_table_call_expecting(m68k_addr, ret);
}

void func_table_rts(void) {
    /* RTS follows a rewritten/pushed continuation, never an invented C
     * return when the requested continuation has no translated entry. */
    uint32_t r = canon(bus_read32(g_m68k.a[7]));
    g_m68k.a[7] += 4;
    int d = s_call_depth - 1;
    if (d >= 0 && s_has_return[d] && r != s_expect[d]) {
        if (!func_table_lookup(r)) dispatch_fail("unresolved RTS continuation", r);
        func_table_tail(r);
    }
}

static bool dispatch_call(uint32_t m68k_addr, uint32_t ret, bool has_return) {
    m68k_addr = canon(m68k_addr);
    if (s_call_depth >= CALL_STACK_SIZE) dispatch_fail("call depth limit exceeded", m68k_addr);
    int frame = s_call_depth++;
    s_stack[frame] = m68k_addr;
    s_expect[frame] = canon(ret);
    s_has_return[frame] = has_return;

    /* Tail jumps run in the same frame rather than growing the C stack. */
    do {
        s_tail_pending = false;
        gen_func_t fn = func_table_lookup(m68k_addr);
        if (!fn) dispatch_fail("no function", m68k_addr);
        s_stack[frame] = m68k_addr;
        fn();
        m68k_addr = s_tail;
    } while (s_tail_pending);

    s_call_depth--;
    return true;
}

bool func_table_call(uint32_t m68k_addr) {
    return dispatch_call(m68k_addr, 0, false);
}

bool func_table_call_expecting(uint32_t m68k_addr, uint32_t ret) {
    return dispatch_call(m68k_addr, ret, true);
}
