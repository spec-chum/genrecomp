/*
 * Address-error stage 2 (runtime only): checked accessors, vector-3 frame, unwind
 * to the innermost dispatch frame, RTE seam. Hand-written stand-ins for generated
 * code and a stub raw bus; links the production m68k.c, func_table.c and
 * address_error.c, with no hardware backend.
 *
 * Without arguments: in-process positive tests. With a case name: one fail-closed
 * scenario that must terminate with EXIT_FAILURE (checked by
 * check_address_error_failure.cmake, which also bounds the run time).
 */
#include <genrecomp/address_error.h>
#include <genrecomp/func_table.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        checks++;                                                                                                      \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL line=%d: %s\n", __LINE__, #c);                                                       \
            exit(2);                                                                                                   \
        }                                                                                                              \
    } while (0)

/* ---------------- stub raw bus ---------------- */
static uint8_t memory[0x10000];
static unsigned raw_reads, raw_writes, ticks;
typedef struct
{
    char kind;
    uint32_t addr;
} BusLog;
static BusLog bus_log[256];
static unsigned bus_log_n;
static bool in_tick;
static unsigned irq_calls;

/* Every byte beat selects only A23-A0 (wrapping at 2^24); $FF0000-$FFFFFF mirrors the 64K
 * RAM and everything else must stay below $10000. */
static uint32_t map_byte(uint32_t address)
{
    address &= 0xFFFFFF;
    if (address >= 0xFF0000)
        address &= 0xFFFF;
    CHECK(address < sizeof(memory));
    return address;
}
static uint32_t load(uint32_t address, unsigned bytes)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < bytes; i++)
        v = (v << 8) | memory[map_byte(address + i)];
    return v;
}
static void store(uint32_t address, unsigned bytes, uint32_t value)
{
    for (unsigned i = bytes; i; i--)
    {
        memory[map_byte(address + i - 1)] = (uint8_t)value;
        value >>= 8;
    }
}
static void log_access(char kind, uint32_t addr)
{
    if (bus_log_n < 256)
    {
        bus_log[bus_log_n].kind = kind;
        bus_log[bus_log_n].addr = addr;
        bus_log_n++;
    }
    ticks++;
    /* The real bus clock: takes a held-back IRQ once the mask drops, inside a barrier. */
    if (in_tick)
        return;
    in_tick = true;
    int floor = func_table_barrier_enter();
    if (g_m68k_irq_pending > g_m68k.int_mask)
        recomp_m68k_interrupt(g_m68k_irq_pending);
    func_table_barrier_leave(floor);
    in_tick = false;
}
uint8_t bus_read8(uint32_t a)
{
    raw_reads++;
    log_access('r', a);
    return (uint8_t)load(a, 1);
}
uint16_t bus_read16(uint32_t a)
{
    raw_reads++;
    log_access('r', a);
    return (uint16_t)load(a, 2);
}
uint32_t bus_read32(uint32_t a)
{
    raw_reads++;
    log_access('R', a);
    return load(a, 4);
}
void bus_write8(uint32_t a, uint8_t v)
{
    raw_writes++;
    log_access('w', a);
    store(a, 1, v);
}
void bus_write16(uint32_t a, uint16_t v)
{
    raw_writes++;
    log_access('w', a);
    store(a, 2, v);
}
void bus_write32(uint32_t a, uint32_t v)
{
    raw_writes++;
    log_access('W', a);
    store(a, 4, v);
}
/* func_table.c's opt-in timed helpers reference the interval API; this stub bus never uses them. */
void bus_insn_begin(uint32_t pc)
{
    (void)pc;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)pc;
    (void)extra;
}

/* ---------------- scenario state ---------------- */
enum
{
    RD16,
    RD32,
    WR16,
    WR32,
    RDP16,
    RDP32,
    KINDS
};
static const struct
{
    const char *name;
    bool read, program;
    uint16_t opcode, ssw_sup, ssw_user;
} kinds[KINDS] = {
    {"read16", true, false, 0x3010, 0x3015, 0x3011},   {"read32", true, false, 0x2010, 0x2015, 0x2011},
    {"write16", false, false, 0x3080, 0x3085, 0x3081}, {"write32", false, false, 0x2080, 0x2085, 0x2081},
    {"readp16", true, true, 0x303A, 0x3036, 0x3032},   {"readp32", true, true, 0x203A, 0x2036, 0x2032},
};

typedef struct
{
    uint16_t ssw, opcode, sr;
    uint32_t addr, pc, a7, usp, ssp, pending_irq, a2;
    bool S, T;
    uint8_t mask;
    unsigned irq_calls, raw_reads, raw_writes, ticks, log_n;
    int frame_kind;
    BusLog log[8];
} Seen;
static Seen seen[4];
static unsigned handler_entries;
static uint32_t handler_resume_pc; /* raw PC the handler stacks */
static uint16_t handler_resume_sr; /* 0 = leave the stacked SR alone */
static bool handler_poke_irq;      /* touch the bus (clock tick) before returning */
static int handler_mode;           /* 1: first entry faults in its own body */
static uint32_t body_fault_resume;

static unsigned fault_kind;
static uint32_t fault_addr, fault_pc;
static uint16_t fault_opcode;
static bool fault_raise_irq, irq_fault, irq_clobber;
static uint32_t irq_saved_resume;
static unsigned pre_reads, pre_writes, pre_ticks;
static unsigned callee_runs, after_fault_ran, resume_runs, caller_runs, caller_after, mid_after, outer_after;
static uint32_t resume_logical, caller_logical_after, resume_ret_word;
static uint32_t jsr_ret;
static unsigned irq_resume_runs, h_cont_runs, trap_after;

static void do_fault(void)
{
    m68k_insn_meta(fault_pc, fault_opcode);
    if (fault_raise_irq)
        g_m68k_irq_pending = 4;
    bus_log_n = 0;
    pre_reads = raw_reads;
    pre_writes = raw_writes;
    pre_ticks = ticks;
    switch (fault_kind)
    {
    case RD16:
        (void)m68k_read16(fault_addr);
        break;
    case RD32:
        (void)m68k_read32(fault_addr);
        break;
    case WR16:
        m68k_write16(fault_addr, 0x5555);
        break;
    case WR32:
        m68k_write32(fault_addr, 0x55555555);
        break;
    case RDP16:
        (void)m68k_read16_program(fault_addr);
        break;
    default:
        (void)m68k_read32_program(fault_addr);
        break;
    }
    after_fault_ran++; /* must never run */
}

static void fn_callee(void)
{
    callee_runs++;
    do_fault();
}
static void fn_resume(void)
{
    resume_runs++;
    resume_logical = func_table_logical_pc(0x1140);
    if (resume_ret_word)
        store(g_m68k.a[7], 4, resume_ret_word); /* rewrite the return alias */
    func_table_rts();
}
static void fn_caller(void)
{
    volatile uint32_t canary = 0xC0FFEE00u + caller_runs;
    uint32_t c = canary;
    caller_runs++;
    jsr_ret = func_table_logical_pc(0x1006);
    func_table_jsr(0x1100, jsr_ret);
    caller_after++;
    caller_logical_after = func_table_logical_pc(0x1006);
    CHECK(canary == c);
}
static void fn_mid(void)
{
    volatile uint32_t canary = 0xBEEF0000u;
    func_table_jsr(0x1100, func_table_logical_pc(0x1206));
    mid_after++;
    CHECK(canary == 0xBEEF0000u);
    func_table_rts();
}
static void fn_outer(void)
{
    volatile uint32_t canary = 0xABBA0000u;
    func_table_jsr(0x1200, func_table_logical_pc(0x1306));
    outer_after++;
    CHECK(canary == 0xABBA0000u);
}

static void capture(Seen *s)
{
    uint32_t sp = g_m68k.a[7];
    s->ssw = (uint16_t)load(sp, 2);
    s->addr = load(sp + 2, 4);
    s->opcode = (uint16_t)load(sp + 6, 2);
    s->sr = (uint16_t)load(sp + 8, 2);
    s->pc = load(sp + 10, 4);
    s->a7 = sp;
    s->usp = g_m68k.usp;
    s->ssp = g_m68k.ssp;
    s->S = g_m68k.flag_S;
    s->T = g_m68k.flag_T;
    s->mask = g_m68k.int_mask;
    s->irq_calls = irq_calls;
    s->raw_reads = raw_reads;
    s->raw_writes = raw_writes;
    s->ticks = ticks;
    s->log_n = bus_log_n;
    s->pending_irq = g_m68k_irq_pending;
    for (unsigned i = 0; i < 8 && i < bus_log_n; i++)
        s->log[i] = bus_log[i];
    s->frame_kind = func_table_frame_kind();
    s->a2 = g_m68k.a[2];
}

static void fn_handler(void)
{ /* vector 3, guest handler at $800 */
    unsigned n = handler_entries++;
    uint32_t my_resume = handler_resume_pc;
    CHECK(n < 4);
    capture(&seen[n]);
    if (handler_mode == 1 && n == 0)
    { /* fault in the handler body: distinct, fresh vector 3 */
        m68k_insn_meta(0x00000850, 0x4E71);
        (void)m68k_read16(0x3001);
        after_fault_ran += 100;
    }
    if (handler_mode == 2 && n == 0)
    { /* switch to another supervisor stack, then fault */
        g_m68k.a[7] = 0x7800;
        m68k_insn_meta(0x00000850, 0x4E71);
        (void)m68k_read16(0x3001);
        after_fault_ran += 100;
    }
    if (handler_mode >= 1 && n == 1)
        my_resume = 0x0840;
    if (handler_poke_irq && n == 0)
        (void)bus_read16(0x2000); /* mask restored: IRQ may fire here */
    g_m68k.a[7] += 8;             /* 68000 RTE pops only SR+PC */
    store(g_m68k.a[7] + 2, 4, my_resume);
    if (handler_resume_sr && n == 0)
        store(g_m68k.a[7], 2, handler_resume_sr);
    m68k_rte();
}
static void fn_handler_cont(void)
{ /* $840: the outer handler frame after a body fault */
    h_cont_runs++;
    if (handler_mode == 2)
        g_m68k.a[7] = seen[0].a7; /* back to the first frame's stack */
    g_m68k.a[7] += 8;
    store(g_m68k.a[7] + 2, 4, body_fault_resume);
    m68k_rte();
}
static void fn_irq(void)
{ /* level 4 autovector, $A00 */
    irq_calls++;
    if (irq_clobber)
        m68k_insn_meta(0x00009999, 0x4E71);
    if (irq_fault)
    {
        irq_fault = false;
        irq_saved_resume = handler_resume_pc;
        handler_resume_pc = 0x0A40;
        m68k_insn_meta(0x00000A12, 0x3010);
        (void)m68k_read16(0x3001);
        after_fault_ran += 1000;
    }
}
static void fn_irq_resume(void)
{
    irq_resume_runs++;
    handler_resume_pc = irq_saved_resume;
}
static void fn_two_access(void)
{ /* first access aligned (IRQ may be taken), second odd */
    callee_runs++;
    m68k_insn_meta(fault_pc, fault_opcode);
    g_m68k_irq_pending = 4;
    (void)m68k_read16(0x2000);
    m68k_write16(fault_addr, 0x5555);
    after_fault_ran++;
}
static void fn_irq_with_rte(void)
{
    irq_calls++;
    m68k_rte();
}
static void reset_cpu_for_test(void)
{
    store(0, 4, 0x8000);
    store(4, 4, 0x200);
    recomp_m68k_reset();
}
static void fn_trap(void)
{ /* legacy TRAP #0 handler body, $B00; faults, no RTE seam of its own */
    handler_resume_pc = 0x0B40;
    m68k_insn_meta(0x00000B12, 0x3010);
    (void)m68k_read16(0x3001);
    after_fault_ran += 10000;
}
static void fn_trap_resume(void)
{
    trap_after++;
}

static void reset_world(void)
{
    memset(memory, 0, sizeof(memory));
    memset(&g_m68k, 0, sizeof(g_m68k));
    memset(seen, 0, sizeof(seen));
    raw_reads = raw_writes = ticks = bus_log_n = irq_calls = 0;
    in_tick = false;
    handler_entries = 0;
    handler_resume_sr = 0;
    handler_poke_irq = false;
    handler_mode = 0;
    callee_runs = after_fault_ran = resume_runs = caller_runs = caller_after = mid_after = outer_after = 0;
    irq_resume_runs = h_cont_runs = trap_after = 0;
    resume_ret_word = 0;
    fault_raise_irq = irq_fault = irq_clobber = false;
    g_m68k_irq_pending = 0;
    func_table_init();
    m68k_address_error_reset();
    func_table_register(0x1000, fn_caller);
    func_table_register(0x1100, fn_callee);
    func_table_register(0x1140, fn_resume);
    func_table_register(0x1200, fn_mid);
    func_table_register(0x1300, fn_outer);
    func_table_register(0x0800, fn_handler);
    func_table_register(0x0840, fn_handler_cont);
    func_table_register(0x0A00, fn_irq);
    func_table_register(0x0A40, fn_irq_resume);
    func_table_register(0x0B00, fn_trap);
    func_table_register(0x0B40, fn_trap_resume);
    store(3 * 4, 4, 0x800);
    store(28 * 4, 4, 0x0A00);
    store(32 * 4, 4, 0x0B00);
    g_m68k.usp = 0x3000;
    g_m68k.ssp = 0x7000;
}
static void enter_mode(bool user, uint16_t ccr_flags)
{
    m68k_set_sr((uint16_t)(0x8000 | (3u << 8) | ccr_flags | (user ? 0 : 0x2000)));
    g_m68k.usp = 0x3000;
    g_m68k.ssp = 0x7000;
    g_m68k.a[7] = user ? 0x3000 : 0x7000;
}

/* ---------------- positive tests ---------------- */
static void check_frames_and_resume(void)
{
    for (unsigned kind = 0; kind < KINDS; kind++)
        for (unsigned user = 0; user < 2; user++)
            for (unsigned alias = 0; alias < 2; alias++)
            {
                reset_world();
                enter_mode(user, 0x15);
                fault_kind = kind;
                fault_addr = 0xAB002001u + 2 * kind;
                fault_pc = 0xAB000F12u + kind;
                fault_opcode = kinds[kind].opcode;
                handler_resume_pc = alias ? 0xAB001140u : 0x1140u;
                uint32_t caller_entry = alias ? 0xCD001000u : 0x1000u;
                memset(memory + 0x2000, 0x77, 0x100);
                uint8_t mem_before[0x100];
                memcpy(mem_before, memory + 0x2000, sizeof(mem_before));
                uint32_t a7_start = g_m68k.a[7];

                func_table_call(caller_entry);

                CHECK(handler_entries == 1 && callee_runs == 1 && after_fault_ran == 0);
                CHECK(resume_runs == 1 && caller_runs == 1 && caller_after == 1);
                const Seen *s = &seen[0];
                uint32_t base = (user ? 0x7000u : 0x6FFCu) - 14;
                CHECK(s->a7 == base && s->ssp == base);
                CHECK(s->ssw == (user ? kinds[kind].ssw_user : kinds[kind].ssw_sup));
                CHECK(s->addr == fault_addr); /* full raw 32-bit address */
                CHECK(s->opcode == fault_opcode && s->pc == fault_pc);
                CHECK(s->sr == (user ? 0x8315 : 0xA315)); /* old SR incl. T and mask */
                CHECK(s->S && !s->T && s->mask == 3);
                CHECK(s->usp == (user ? 0x2FFCu : 0x3000u));
                CHECK(!memcmp(mem_before, memory + 0x2000, sizeof(mem_before)));
                /* Backend suppression: nothing between the odd check and the frame; no tick for the access. */
                CHECK(s->log_n == 6);
                CHECK(s->log[0].kind == 'w' && s->log[0].addr == base);
                CHECK(s->log[1].kind == 'W' && s->log[1].addr == base + 2);
                CHECK(s->log[2].kind == 'w' && s->log[2].addr == base + 6);
                CHECK(s->log[3].kind == 'w' && s->log[3].addr == base + 8);
                CHECK(s->log[4].kind == 'W' && s->log[4].addr == base + 10);
                CHECK(s->log[5].kind == 'R' && s->log[5].addr == 12);
                CHECK(s->ticks == pre_ticks + 6 && s->raw_reads == pre_reads + 1 && s->raw_writes == pre_writes + 5);
                /* Same dispatch activation throughout; resume used the alias bias. */
                CHECK(s->frame_kind == FUNC_TABLE_FRAME_OWNER);
                CHECK(resume_logical == (alias ? 0xAB001140u : 0x1140u));
                CHECK(caller_logical_after == jsr_ret && jsr_ret == (alias ? 0xCD001006u : 0x1006u));
                /* State after the guest caller returned. */
                CHECK(m68k_get_sr() == (user ? 0x8315 : 0xA315));
                CHECK(g_m68k.a[7] == a7_start);
                CHECK(g_m68k.flag_S == !user);
                if (user)
                    CHECK(g_m68k.ssp == 0x7000);
                else
                    CHECK(g_m68k.usp == 0x3000);
                CHECK(func_table_frame_kind() == FUNC_TABLE_FRAME_NONE && !func_table_can_unwind());
            }
}

static void check_even_access_passthrough(void)
{
    reset_world();
    store(0x2000, 4, 0x11223344);
    store(0x2004, 4, 0xAABBCCDD);
    uint32_t t;
    /* Even accesses reach the backend exactly once with the raw 32-bit address. */
    t = ticks;
    CHECK(m68k_read16(0xAB002000u) == 0x1122 && ticks == t + 1 && bus_log[bus_log_n - 1].addr == 0xAB002000u);
    t = ticks;
    CHECK(m68k_read32(0xAB002000u) == 0x11223344 && ticks == t + 1);
    t = ticks;
    CHECK(m68k_read16_program(0x2004) == 0xAABB && ticks == t + 1);
    t = ticks;
    CHECK(m68k_read32_program(0x2004) == 0xAABBCCDD && ticks == t + 1);
    m68k_write16(0x2010, 0x1234);
    m68k_write32(0xFF002020u, 0xCAFEBABEu);
    CHECK(load(0x2010, 2) == 0x1234 && load(0x2020, 4) == 0xCAFEBABEu);
    m68k_insn_meta(1, 2);
    CHECK(g_m68k.insn.stacked_pc == 1 && g_m68k.insn.opcode == 2);
}

static void check_nested_pending_callers(void)
{
    reset_world();
    enter_mode(false, 0x04);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    func_table_call(0x1300);
    CHECK(handler_entries == 1 && resume_runs == 1 && after_fault_ran == 0);
    CHECK(mid_after == 1 && outer_after == 1); /* pending C callers resumed in order */
    CHECK(g_m68k.a[7] == 0x7000 && func_table_frame_kind() == FUNC_TABLE_FRAME_NONE);
    /* The resume entry may rewrite its return word to another alias of the same caller. */
    reset_world();
    enter_mode(false, 0);
    fault_kind = RD32;
    fault_addr = 0x2003;
    fault_pc = 0x1104;
    fault_opcode = 0x2010;
    handler_resume_pc = 0xAB001140u;
    resume_ret_word = 0xEF001006u;
    func_table_call(0xCD001000u);
    CHECK(resume_runs == 1 && caller_after == 1);
    CHECK(caller_logical_after == 0xEF001006u);
    CHECK(g_m68k.a[7] == 0x7000);
}

static void check_altered_stacked_sr(void)
{
    /* Handler changes the stacked SR to user mode: RTE restores the banks accordingly. */
    reset_world();
    enter_mode(false, 0x01);
    fault_kind = WR16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3080;
    handler_resume_pc = 0x1140;
    handler_resume_sr = 0x0013;
    resume_ret_word = 0x1006; /* user stack is empty: plant the return word */
    func_table_call(0x1000);
    CHECK(resume_runs == 1 && !g_m68k.flag_S && caller_after == 1);
    CHECK(g_m68k.ssp == 0x6FFC && g_m68k.a[7] == 0x3004 && m68k_get_sr() == 0x0013);
}

static void check_handler_body_fault(void)
{
    reset_world();
    enter_mode(false, 0x08);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    body_fault_resume = 0x1140;
    handler_mode = 1;
    func_table_call(0x1000);
    CHECK(handler_entries == 2 && h_cont_runs == 1 && resume_runs == 1 && after_fault_ran == 0);
    CHECK(seen[0].a7 == 0x6FFCu - 14 && seen[1].a7 == seen[0].a7 - 14); /* a fresh, separate frame */
    CHECK(seen[1].pc == 0x850 && seen[1].opcode == 0x4E71 && seen[1].ssw == 0x4E75);
    CHECK(seen[1].addr == 0x3001 && seen[1].sr == 0x2308);
    CHECK(caller_after == 1 && g_m68k.a[7] == 0x7000);
}

static void fn_handler_with_odd_return(void)
{
    unsigned n = handler_entries++;
    CHECK(n < 2);
    capture(&seen[n]);
    g_m68k.a[7] += 8u;
    store(g_m68k.a[7] + 2u, 4, n == 0 ? 0xab001141u : 0x1140u);
    m68k_rte_checked(0x802u);
}

static void check_odd_return_from_vector3_handler(void)
{
    reset_world();
    enter_mode(false, 0x08);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    func_table_register(0x800, fn_handler_with_odd_return);
    func_table_call(0x1000);
    CHECK(handler_entries == 2 && resume_runs == 1 && after_fault_ran == 0);
    CHECK(seen[1].a7 == seen[0].a7); // Pop the first frame before stacking the second.
    CHECK(seen[1].pc == 0x802 && seen[1].opcode == 0x4e73 && seen[1].ssw == 0x4e76);
    CHECK(seen[1].addr == 0xab001141u && seen[1].sr == seen[0].sr);
    CHECK(caller_after == 1 && g_m68k.a[7] == 0x7000 && g_m68k_bus_critical == 0);
}

static void check_irq_inhibit_and_legacy(void)
{
    /* An IRQ held back by the mask must not fire while the frame is being built, and
     * fires once the saved mask is back (at the first bus access in the handler). */
    reset_world();
    enter_mode(false, 0);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    fault_raise_irq = true;
    handler_poke_irq = true;
    func_table_call(0x1000);
    CHECK(seen[0].irq_calls == 0 && seen[0].pending_irq == 4 && seen[0].mask == 3);
    CHECK(irq_calls == 1 && resume_runs == 1 && g_m68k_irq_pending == 0);
    CHECK(g_m68k.a[7] == 0x7000 && m68k_get_sr() == 0xA300);

    /* A vector-3 fault inside the IRQ handler (running in the bus clock's barrier) is
     * handled in the IRQ's own frame; the interrupt adapter restores the context. */
    reset_world();
    enter_mode(false, 0);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    fault_raise_irq = true;
    handler_poke_irq = true;
    irq_fault = true;
    func_table_call(0x1000);
    CHECK(handler_entries == 2 && irq_calls == 1 && irq_resume_runs == 1 && after_fault_ran == 0);
    CHECK(resume_runs == 1 && caller_after == 1 && g_m68k.a[7] == 0x7000);

    /* Legacy TRAP: the guest handler faults; the unwind stops at the TRAP handler's own
     * dispatch frame, so the legacy exception cleanup (frame pop) still runs. */
    reset_world();
    enter_mode(true, 0x02);
    g_m68k.pc = 0x00001234;
    uint32_t user_sp = g_m68k.a[7];
    recomp_m68k_exception(32);
    CHECK(trap_after == 1 && after_fault_ran == 0 && handler_entries == 1);
    CHECK(g_m68k.pc == 0x1234 && !g_m68k.flag_S && g_m68k.a[7] == user_sp && m68k_get_sr() == 0x8302);
    CHECK(func_table_frame_kind() == FUNC_TABLE_FRAME_NONE);
}

/* A barrier makes an access in the middle of C (no new dispatch frame) fatal;
 * entering a new frame inside the barrier is a valid target again. */
static void fn_barrier_ok(void)
{
    int floor = func_table_barrier_enter();
    CHECK(!func_table_can_unwind());
    func_table_call(0x1100); /* callee faults inside a frame entered after the barrier */
    CHECK(!func_table_can_unwind());
    func_table_barrier_leave(floor);
    CHECK(func_table_can_unwind());
}
static void check_barrier_positive(void)
{
    reset_world();
    enter_mode(false, 0);
    func_table_register(0x1500, fn_barrier_ok);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    func_table_call(0x1500);
    CHECK(handler_entries == 1 && resume_runs == 1 && after_fault_ran == 0);
}

static void check_metadata_survives_irq(void)
{
    /* An IRQ taken during the first (aligned) access of a two-access instruction clobbers the
     * metadata; the odd second access must still stack the original instruction's. */
    for (unsigned variant = 0; variant < 2; variant++)
    {
        reset_world();
        enter_mode(false, 0);
        func_table_register(0x1100, fn_two_access);
        fault_pc = 0xAB000F12u;
        fault_opcode = 0x30A8;
        fault_addr = 0x2001;
        handler_resume_pc = 0x1140;
        irq_clobber = true;
        irq_fault = variant == 1;
        func_table_call(0x1000);
        CHECK(irq_calls == 1 && after_fault_ran == 0 && resume_runs == 1 && caller_after == 1);
        CHECK(handler_entries == 1 + variant); /* variant 1: the IRQ handler itself faulted first */
        const Seen *s = &seen[variant];
        CHECK(s->pc == fault_pc && s->opcode == fault_opcode && s->ssw == 0x30A5);
        CHECK(g_m68k.insn.stacked_pc == 0xAB000F12u && g_m68k.insn.opcode == 0x30A8);
    }
    /* recomp_m68k_reset clears it. */
    reset_world();
    m68k_insn_meta(5, 6);
    reset_cpu_for_test();
    CHECK(g_m68k.insn.stacked_pc == 0 && g_m68k.insn.opcode == 0);
}

static void check_wrapped_aliased_and_switched_stacks(void)
{
    /* Aliased SSP (upper byte set): frame, RTE equality and bank restore are 32-bit exact. */
    reset_world();
    enter_mode(false, 0);
    g_m68k.a[7] = 0xAB007000u;
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    func_table_call(0x1000);
    CHECK(seen[0].a7 == 0xAB006FFCu - 14 && resume_runs == 1 && g_m68k.a[7] == 0xAB007000u);
    /* SSP wraps through 2^32 while stacking (frame spans $FFFFFFF6..$00000003). */
    reset_world();
    enter_mode(false, 0);
    g_m68k.a[7] = 8; /* the JSR push leaves A7 = 4 */
    fault_kind = RD32;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x2010;
    handler_resume_pc = 0x1140;
    func_table_call(0x1000);
    CHECK(seen[0].a7 == 0xFFFFFFF6u && seen[0].pc == fault_pc && seen[0].addr == 0x2001);
    CHECK(resume_runs == 1 && caller_after == 1 && g_m68k.a[7] == 8);
    /* A handler that moves to another (numerically higher) supervisor stack and faults:
     * the first frame stays pending and its RTE still succeeds. */
    reset_world();
    enter_mode(false, 0);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    body_fault_resume = 0x1140;
    handler_mode = 2;
    func_table_call(0x1000);
    CHECK(handler_entries == 2 && h_cont_runs == 1 && resume_runs == 1 && after_fault_ran == 0);
    CHECK(seen[1].a7 == 0x7800u - 14 && seen[1].a7 > seen[0].a7);
    CHECK(caller_after == 1 && g_m68k.a[7] == 0x7000);
}

/* One RTE seam: legacy IRQ/TRAP activations fall back, the vector-3 owner is strict. */
static void check_single_rte_seam(void)
{
    reset_world();
    enter_mode(false, 0);
    func_table_register(0x0A00, fn_irq_with_rte);
    fault_kind = RD16;
    fault_addr = 0x2001;
    fault_pc = 0x1104;
    fault_opcode = 0x3010;
    handler_resume_pc = 0x1140;
    fault_raise_irq = true;
    handler_poke_irq = true;
    func_table_call(0x1000); /* the IRQ inside the owning handler runs the same seam: legacy no-op */
    CHECK(irq_calls == 1 && resume_runs == 1 && caller_after == 1 && g_m68k.a[7] == 0x7000);
    /* A legacy TRAP handler that ends with the seam: the adapter still pops its own frame. */
    reset_world();
    enter_mode(true, 0x02);
    func_table_register(0x0B00, fn_irq_with_rte);
    g_m68k.pc = 0x1234;
    uint32_t user_sp = g_m68k.a[7];
    recomp_m68k_exception(32);
    CHECK(irq_calls == 1 && g_m68k.pc == 0x1234 && !g_m68k.flag_S && g_m68k.a[7] == user_sp);
}

/* ---------------- fail-closed children ---------------- */
static void report_at_exit(void)
{
    fprintf(stderr, "report: raw_writes=%u raw_reads=%u handler_entries=%u after_fault=%u\n", raw_writes, raw_reads,
            handler_entries, after_fault_ran);
}
static void fn_fault_odd_read(void)
{
    m68k_insn_meta(0x1004, 0x3010);
    (void)m68k_read16(0x2001);
    after_fault_ran++;
}
static void fn_in_barrier(void)
{
    (void)func_table_barrier_enter();
    fn_fault_odd_read();
}
static void fn_rte_plain(void)
{
    m68k_rte();
}
static void fn_corrupt_ssp_fault(void)
{
    handler_entries++;
    g_m68k.a[7] |= 1u;
    fn_fault_odd_read();
}
static void fn_rte_unresolved(void)
{
    g_m68k.a[7] += 8;
    store(g_m68k.a[7] + 2, 4, 0x1FFE);
    m68k_rte();
}
static void fn_rte_odd(void)
{
    g_m68k.a[7] += 8;
    store(g_m68k.a[7] + 2, 4, 0x1901);
    m68k_rte();
}
static void fn_rte_inner(void)
{
    m68k_rte();
}
static void fn_rte_subcall(void)
{
    g_m68k.a[7] += 8;
    func_table_jsr(0x0900, 0x0806);
}
static void fn_abandon(void)
{
    g_m68k.a[7] += 14;
} /* returns to its caller without RTE */
static void fn_body_fault_loop(void)
{
    handler_entries++;
    m68k_insn_meta(0x850, 0x4E71);
    (void)m68k_read16(0x3001);
}
static void fn_rte_via_jsr(void)
{
    func_table_jsr(0x0900, 0x1906);
}
/* Vector-3 handler leaving through a BSR'd shared exit: that RTE runs outside the activation owning the frame. */
static void fn_v3_bsr_exit(void)
{
    g_m68k.a[7] += 8;
    func_table_jsr(0x0910, 0x0806);
}
static void fn_shared_exit(void)
{
    g_m68k.a[7] += 4;
    m68k_rte();
}

/* Synchronous-exception fail-closed stand-ins. */
static void fn_sync_source32(void)
{
    uint32_t n = func_table_logical_pc(0x1902);
    (void)m68k_sync_exception(32, n, n);
}
static void fn_sync_no_rte(void)
{ /* returns to its caller without RTE */
}
static void fn_sync_rte_unresolved(void)
{
    store(g_m68k.a[7] + 2, 4, 0x1FFE);
    m68k_rte();
}
static void fn_sync_rte_odd(void)
{
    store(g_m68k.a[7] + 2, 4, 0x1901);
    m68k_rte();
}
static void fn_sync_rte_via_jsr(void)
{
    func_table_jsr(0x0900, 0x0B06);
}

/* (An)+ / -(An) helpers on A2: fault address, An at the fault, and the aligned path.
 * an_fault is relative to the starting An: every (An)+ leaves it unchanged (rules and evidence in
 * address_error.h), every -(An) has already decremented it. */
enum
{
    H_R16PI,
    H_R16PD,
    H_R32PI,
    H_R32PD,
    H_W16PI,
    H_W16PD,
    H_W32PI,
    H_W32PD,
    HELPERS
};
static const struct
{
    bool read;
    unsigned bytes;
    int step, an_fault;
} helpers[HELPERS] = {
    {true, 2, +2, 0},  {true, 2, -2, -2},  {true, 4, +4, 0},  {true, 4, -4, -4},
    {false, 2, +2, 0}, {false, 2, -2, -2}, {false, 4, +4, 0}, {false, 4, -4, -4},
};
static unsigned helper_kind, helper_done;
static uint32_t helper_value;
static void fn_helper(void)
{
    callee_runs++;
    m68k_insn_meta(0x1104, 0x4E71);
    bus_log_n = 0;
    pre_reads = raw_reads;
    pre_writes = raw_writes;
    pre_ticks = ticks;
    switch (helper_kind)
    {
    case H_R16PI:
        helper_value = m68k_read16_postinc(2);
        break;
    case H_R16PD:
        helper_value = m68k_read16_predec(2);
        break;
    case H_R32PI:
        helper_value = m68k_read32_postinc(2);
        break;
    case H_R32PD:
        helper_value = m68k_read32_predec(2);
        break;
    case H_W16PI:
        m68k_write16_postinc(2, 0xA1B2);
        break;
    case H_W16PD:
        m68k_write16_predec(2, 0xA1B2);
        break;
    case H_W32PI:
        m68k_write32_postinc(2, 0xA1B2C3D4u);
        break;
    default:
        m68k_write32_predec(2, 0xA1B2C3D4u);
        break;
    }
    helper_done++;
}
static void check_an_side_effect_helpers(void)
{
    for (unsigned kind = 0; kind < HELPERS; kind++)
        for (unsigned user = 0; user < 2; user++)
        {
            const int step = helpers[kind].step;
            const uint32_t access = 0xAB002001u, start = step > 0 ? access : access - (uint32_t)step;
            /* Odd: vector 3 with the documented An, no backend access, nothing after the access runs. */
            reset_world();
            enter_mode(user, 0x15);
            func_table_register(0x1100, fn_helper);
            helper_kind = kind;
            helper_done = 0;
            handler_resume_pc = 0x1140;
            g_m68k.a[2] = start;
            memset(memory + 0x2000, 0x77, 0x10);
            func_table_call(0x1000);
            const Seen *s = &seen[0];
            CHECK(handler_entries == 1 && helper_done == 0 && resume_runs == 1 && caller_after == 1);
            CHECK(s->addr == access && s->pc == 0x1104 && s->opcode == 0x4E71);
            CHECK(s->ssw == (0x4E60u | (helpers[kind].read ? 0x10u : 0u) | (user ? 1u : 5u)));
            CHECK(s->a2 == start + (uint32_t)helpers[kind].an_fault);
            CHECK(g_m68k.a[2] == s->a2); /* nothing rewinds it after the handler */
            CHECK(s->log_n == 6 && s->raw_reads == pre_reads + 1 && s->raw_writes == pre_writes + 5);
            for (unsigned i = 0; i < 0x10; i++)
                CHECK(memory[0x2000 + i] == 0x77);
            /* Exception frame state, and the interrupted mode after the handler's RTE. The JSR to the
             * helper pushed its return address on the active stack. */
            const uint32_t frame_base = (user ? 0x7000u : 0x6FFCu) - 14;
            CHECK(s->a7 == frame_base && s->ssp == frame_base && s->usp == (user ? 0x2FFCu : 0x3000u));
            CHECK(s->sr == (user ? 0x8315 : 0xA315) && s->S && !s->T && s->mask == 3);
            CHECK(m68k_get_sr() == (user ? 0x8315 : 0xA315) && g_m68k.a[7] == (user ? 0x3000u : 0x7000u));
            CHECK(user ? g_m68k.ssp == 0x7000 : g_m68k.usp == 0x3000);

            /* Aligned: one backend access at the right address, An updated once, after the access. */
            reset_world();
            enter_mode(user, 0x15);
            const uint32_t even = access - 1u, even_start = step > 0 ? even : even - (uint32_t)step;
            store(0x2000, 4, 0x11223344u);
            g_m68k.a[2] = even_start;
            helper_kind = kind;
            helper_done = 0;
            helper_value = 0;
            bus_log_n = 0;
            func_table_register(0x1100, fn_helper);
            func_table_call(0x1100);
            CHECK(handler_entries == 0 && helper_done == 1);
            CHECK(g_m68k.a[2] == even_start + (uint32_t)step);
            CHECK(bus_log_n == 1 && bus_log[0].addr == even);
            if (helpers[kind].read)
                CHECK(bus_log[0].kind == (helpers[kind].bytes == 4 ? 'R' : 'r') &&
                      helper_value == (helpers[kind].bytes == 4 ? 0x11223344u : 0x1122u));
            else
                CHECK(bus_log[0].kind == (helpers[kind].bytes == 4 ? 'W' : 'w') &&
                      load(0x2000, 4) == (helpers[kind].bytes == 4 ? 0xA1B2C3D4u : 0xA1B23344u));
        }
}

static int run_failure_case(const char *name)
{
    atexit(report_at_exit);
    reset_world();
    enter_mode(false, 0);
    if (!strncmp(name, "sync_", 5))
    {
        func_table_register(0x1900, fn_sync_source32);
        func_table_register(0x0900, fn_rte_inner);
        func_table_register(0x0B00, fn_sync_rte_via_jsr);
        if (!strcmp(name, "sync_outside"))
        {
            (void)m68k_sync_exception(32, 0x1902, 0x1902);
            return 4;
        }
        if (!strcmp(name, "sync_no_rte"))
            func_table_register(0x0B00, fn_sync_no_rte);
        else if (!strcmp(name, "sync_rte_unresolved"))
            func_table_register(0x0B00, fn_sync_rte_unresolved);
        else if (!strcmp(name, "sync_rte_odd"))
            func_table_register(0x0B00, fn_sync_rte_odd);
        else if (!strcmp(name, "sync_odd_ssp"))
            g_m68k.a[7] = g_m68k.ssp = 0x7001;
        else if (!strcmp(name, "sync_odd_vector"))
            store(32 * 4, 4, 0x0B01);
        else if (!strcmp(name, "sync_unregistered_vector"))
            store(32 * 4, 4, 0x0C00);
        else if (strcmp(name, "sync_rte_in_subroutine"))
            return 3;
        func_table_call(0x1900);
        return 4;
    }
    func_table_register(0x1600, fn_fault_odd_read);
    func_table_register(0x1700, fn_in_barrier);
    func_table_register(0x0900, fn_rte_inner);
    func_table_register(0x1800, fn_rte_plain);
    if (!strcmp(name, "outside"))
    {
        m68k_address_error(0x2001, true, false);
    }
    else if (!strcmp(name, "barrier"))
    {
        func_table_call(0x1700);
    }
    else if (!strcmp(name, "odd_ssp"))
    {
        g_m68k.a[7] = 0x7001;
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "odd_ssp_user"))
    {
        enter_mode(true, 0);
        g_m68k.ssp = 0x7001;
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "odd_vector"))
    {
        store(12, 4, 0x801);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "odd_ssp_in_handler"))
    {
        func_table_register(0x0800, fn_corrupt_ssp_fault);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_outside"))
    {
        m68k_rte();
    }
    else if (!strcmp(name, "rte_sub"))
    {
        func_table_register(0x1900, fn_rte_via_jsr);
        func_table_call(0x1900);
    }
    else if (!strcmp(name, "abandon_return"))
    {
        func_table_register(0x0800, fn_abandon);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "too_many"))
    {
        func_table_register(0x0800, fn_body_fault_loop);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_unskipped"))
    {
        func_table_register(0x0800, fn_rte_plain);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_unresolved"))
    {
        func_table_register(0x0800, fn_rte_unresolved);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_odd"))
    {
        /* Rejected for being odd even though an entry is registered at that address. */
        func_table_register(0x0800, fn_rte_odd);
        func_table_register(0x1901, fn_abandon);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_wrong_frame"))
    {
        func_table_register(0x0800, fn_rte_subcall);
        func_table_call(0x1600);
    }
    else if (!strcmp(name, "rte_v3_from_sub"))
    {
        func_table_register(0x0800, fn_v3_bsr_exit);
        func_table_register(0x0910, fn_shared_exit);
        func_table_call(0x1600);
    }
    else
        return 3;
    return 4; /* a failure case must not return */
}

static bool sync_redirect;

static void fn_sync_handler(void)
{
    CHECK(g_m68k.flag_S && !g_m68k.flag_T);
    CHECK(g_m68k.a[7] == 0x6FFAu);
    CHECK(load(0x6FFA, 2) == 0x8315u);
    CHECK(load(0x6FFC, 4) == 0xAB001902u);
    CHECK(g_m68k.usp == 0x3000u);
    if (sync_redirect)
        store(0x6FFC, 4, 0xCD001940u);
    m68k_rte();
}

static void fn_sync_source(void)
{
    uint32_t next = func_table_logical_pc(0x1902);
    if (m68k_sync_exception(32, next, next))
        return;
    caller_after++;
}

static void fn_sync_destination(void)
{
    CHECK(func_table_logical_pc(0x1940) == 0xCD001940u);
    resume_runs++;
}

static void check_synchronous_rte(void)
{
    for (unsigned i = 0; i < 2; ++i)
    {
        reset_world();
        enter_mode(true, 0x15);
        sync_redirect = i != 0;
        func_table_register(0x1900, fn_sync_source);
        func_table_register(0x1940, fn_sync_destination);
        func_table_register(0x0B00, fn_sync_handler);
        func_table_call(0xAB001900);
        CHECK(caller_after == (unsigned)!sync_redirect);
        CHECK(resume_runs == i);
        CHECK(m68k_get_sr() == 0x8315u);
        CHECK(g_m68k.a[7] == 0x3000u && g_m68k.ssp == 0x7000u);
        CHECK(g_m68k.pc == (sync_redirect ? 0xCD001940u : 0xAB001902u));
        CHECK(g_m68k_bus_critical == 0);
    }
}

int main(int argc, char **argv)
{
    if (argc == 2)
        return run_failure_case(argv[1]);
    CHECK(argc == 1);
    check_even_access_passthrough();
    check_frames_and_resume();
    check_nested_pending_callers();
    check_altered_stacked_sr();
    check_handler_body_fault();
    check_odd_return_from_vector3_handler();
    check_irq_inhibit_and_legacy();
    check_barrier_positive();
    check_metadata_survives_irq();
    check_wrapped_aliased_and_switched_stacks();
    check_single_rte_seam();
    check_synchronous_rte();
    check_an_side_effect_helpers();
    printf("test_address_error: %u checks passed\n", checks);
    return 0;
}
