/* RTS to an older frame ("LEA 4(A7),A7 ; RTS" drops a callee's own return word, so the RTS returns from the
 * CALLER's frame). Modelled on Fire Shark's task loop with its real addresses and guest stack values:
 *
 *   task loop (frame 0)   movem.l {A1,A0},-(SP) ; jsr (task) -> pushes $4C2 at A7-4
 *   handler $5990 (1)     bsr $421E ; bsr $667E (pushes $5B98) ; ... ; rts
 *   object routine $667E  death path: bsr $5BE6 ; lea 4(A7),A7 ; rts   -> pops the handler's $4C2
 *
 * The skipped callers must never resume, the intended continuation must run exactly once, and repeated skips must
 * not grow dispatch depth, whether or not the continuation address is also a registered entry. No hardware, no ROM. */
#include <genrecomp/func_table.h>
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c);                                                       \
            exit(2);                                                                                                   \
        }                                                                                                              \
    } while (0)

M68kContext g_m68k;

_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space)
{
    (void)address;
    (void)read;
    (void)program_space;
    abort();
}
static uint32_t stack[1024];
#define TOP ((uint32_t)sizeof(stack))

uint32_t bus_read32(uint32_t addr)
{
    addr &= 0xFFFFFF;
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    return stack[addr / 4];
}
void bus_write32(uint32_t addr, uint32_t value)
{
    addr &= 0xFFFFFF;
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    stack[addr / 4] = value;
}

enum
{
    MAIN = 0x2FA,
    HANDLER = 0x5990,
    SUB = 0x667E,
    HELPER = 0x421E,
    CONT = 0x4C2,
    SUBA = 0x6000,
    SUBB = 0x6010,
    TRAMP = 0x7100,
    OWNER_TGT = 0x7000,
    DRAIN = 0x9000,
    DRAIN_TAIL = 0x9100
};
#define N 6
enum
{
    S_KILL,
    S_SKIP3,
    S_RECURSE,
    S_ALIAS_UNWIND,
    S_TIMED_ALIAS,
    S_PEA_OTHER_SLOT,
    S_PEA_TRAMP,
    S_ALIAS_SAME_SLOT,
    S_BARRIER,
    S_OWNER
};

static int scenario, task, done, rec_level;
static unsigned kill_mask;
static int cont_inline[N], after_sub[N], depth_at_cont[N], helper_runs, f2_resumed, skipped_resumed, cont_entry_runs;
static uint32_t lpc_after_call[N], lpc_after_sub[N];
static int killed_task[N];

/* timed-boundary hooks */
static int begins, ends, drain_armed, drain_runs, drain_tail_runs, depth_at_end, depth_in_drain;
static uint32_t begin_pc, end_pc, a7_at_end;

static int depth(void)
{
    FILE *t = tmpfile();
    int d = -1;
    CHECK(t);
    func_table_dump_stack(t);
    rewind(t);
    if (fscanf(t, "call stack (%d)", &d) != 1)
        d = -1;
    fclose(t);
    return d;
}
void bus_insn_begin(uint32_t pc)
{
    begins++;
    begin_pc = pc;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)extra;
    ends++;
    end_pc = pc;
    a7_at_end = g_m68k.a[7];
    depth_at_end = depth();
    if (drain_armed)
    { /* queued work: runs guest code through nested dispatch, rewriting s_tail */
        drain_armed = 0;
        func_table_call(DRAIN);
    }
}

static int is_kill(void)
{
    return (kill_mask >> task) & 1;
}
static void push32(uint32_t v)
{
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], v);
}
static int is_skip_scenario(void)
{
    return scenario == S_KILL || scenario == S_SKIP3 || scenario == S_ALIAS_UNWIND || scenario == S_TIMED_ALIAS ||
           scenario == S_BARRIER || scenario == S_OWNER;
}

static void helper(void)
{
    helper_runs++;
    func_table_rts();
}
static void drain_fn(void)
{
    drain_runs++;
    depth_in_drain = depth();
    func_table_tail(DRAIN_TAIL);
}
static void drain_tail(void)
{
    drain_tail_runs++;
}
static void tramp(void)
{
    func_table_rts();
} /* PEA X ; RTS target that just returns */
/* A registered entry at the outer continuation: in a skip scenario it must never run (it would be a silent tail
 * redirect); in S_PEA_OTHER_SLOT it is the legitimate trampoline target. */
static void cont_entry(void)
{
    cont_entry_runs++;
    func_table_rts();
}

static void task_loop(void)
{
    while (task < N)
    {
        push32(g_m68k.a[1]);
        push32(g_m68k.a[0]);                                  /* movem.l {A1 A0},-(SP) */
        func_table_jsr(HANDLER, func_table_logical_pc(CONT)); /* jsr (0,A0,D0) */
        cont_inline[task]++;                                  /* loc_0004C2 */
        lpc_after_call[task] = func_table_logical_pc(0x4C6);
        depth_at_cont[task] = depth();
        g_m68k.a[0] = bus_read32(g_m68k.a[7]);
        g_m68k.a[7] += 4; /* movem.l (SP)+,{A0 A1} */
        g_m68k.a[1] = bus_read32(g_m68k.a[7]);
        g_m68k.a[7] += 4;
        task++;
    }
}
static void main_fn(void)
{
    g_m68k.a[7] = TOP;
    task = 0;
    task_loop();
    done = 1;
}

static void handler(void)
{
    int my_task = task;
    func_table_jsr(HELPER, func_table_logical_pc(0x5B8C)); /* bsr $421E */
    if (scenario == S_BARRIER && is_kill())
    {
        int previous = func_table_barrier_enter(); /* guest code entered from native C */
        func_table_jsr(SUB, func_table_logical_pc(0x5B98));
        func_table_barrier_leave(previous);
    }
    else
    {
        func_table_jsr(SUB, func_table_logical_pc(0x5B98)); /* bsr $667E */
    }
    if (killed_task[my_task])
    {
        skipped_resumed++;
        return;
    } /* skipped caller came back */
    after_sub[task < N ? task : N - 1]++;
    lpc_after_sub[task < N ? task : N - 1] = func_table_logical_pc(0x5B98);
    func_table_rts();
}

static void sub_a(void)
{
    func_table_jsr(SUBB, func_table_logical_pc(0x6004));
    f2_resumed++;
    func_table_rts();
}
static void sub_b(void)
{
    g_m68k.a[7] += 12;
    func_table_rts();
} /* drops 3 return words: SUBB, SUBA, SUB */
static void owner_target(void)
{
    g_m68k.a[7] += 4;
    func_table_rts();
}

static void sub(void)
{
    if (!is_kill())
    {
        func_table_rts();
        return;
    } /* ordinary return to $5B98 */
    if (is_skip_scenario())
        killed_task[task] = 1; /* its caller must never resume */
    switch (scenario)
    {
    case S_SKIP3:
        func_table_jsr(SUBA, func_table_logical_pc(0x66A0));
        f2_resumed++;
        func_table_rts();
        return;
    case S_RECURSE: /* two live frames expect the same word $5B98 */
        if (rec_level == 0)
        {
            rec_level = 1;
            func_table_jsr(SUB, func_table_logical_pc(0x5B98));
            f2_resumed++; /* F2 must not resume after F3 dropped F2's own slot */
            rec_level = 0;
            func_table_rts();
            return;
        }
        rec_level = 0;
        g_m68k.a[7] += 4;
        func_table_rts();
        return;
    case S_PEA_OTHER_SLOT: /* a word equal to the OUTER return, pushed in a new slot */
        push32(CONT);
        func_table_rts();
        return;
    case S_PEA_TRAMP:
        push32(TRAMP);
        func_table_rts();
        return;
    case S_ALIAS_SAME_SLOT: /* rewrite its OWN slot with an alias of $5B98 */
        bus_write32(g_m68k.a[7], 0xAB000000u | 0x5B98);
        func_table_rts();
        return;
    case S_OWNER:
        func_table_unwind_to_dispatch(OWNER_TGT); /* this frame now owns a pending vector-3 frame */
    default:
        break;
    }
    /* death path */
    func_table_jsr(HELPER, func_table_logical_pc(0x6724)); /* bsr $5BE6 */
    g_m68k.a[7] += 4;                                      /* lea 4(A7),A7 */
    if (scenario == S_ALIAS_UNWIND || scenario == S_TIMED_ALIAS)
        bus_write32(g_m68k.a[7], 0x5A000000u | CONT); /* the handler's word, aliased */
    if (scenario == S_TIMED_ALIAS)
    {
        drain_armed = 1;
        func_table_rts_timed(0x6728, 8);
        return;
    }
    func_table_rts();
}

static void setup(int sc, int register_cont)
{
    scenario = sc;
    task = done = rec_level = 0;
    kill_mask = (1u << 1) | (1u << 3) | (1u << 4); /* repeated skips */
    memset(cont_inline, 0, sizeof cont_inline);
    memset(after_sub, 0, sizeof after_sub);
    memset(depth_at_cont, 0, sizeof depth_at_cont);
    memset(killed_task, 0, sizeof killed_task);
    memset(lpc_after_call, 0, sizeof lpc_after_call);
    memset(lpc_after_sub, 0, sizeof lpc_after_sub);
    helper_runs = f2_resumed = skipped_resumed = cont_entry_runs = 0;
    begins = ends = drain_armed = drain_runs = drain_tail_runs = depth_at_end = depth_in_drain = 0;
    memset(stack, 0, sizeof stack);
    func_table_init();
    g_m68k.a[7] = TOP;
    func_table_register(MAIN, main_fn);
    func_table_register(HANDLER, handler);
    func_table_register(SUB, sub);
    func_table_register(HELPER, helper);
    func_table_register(SUBA, sub_a);
    func_table_register(SUBB, sub_b);
    func_table_register(TRAMP, tramp);
    func_table_register(OWNER_TGT, owner_target);
    func_table_register(DRAIN, drain_fn);
    func_table_register(DRAIN_TAIL, drain_tail);
    if (register_cont)
        func_table_register(CONT, cont_entry);
}
static void run(int sc, int register_cont)
{
    setup(sc, register_cont);
    CHECK(func_table_call(MAIN));
}

/* Every task: the continuation ran exactly once inline, at dispatch depth 1; killed tasks' callers never resumed. */
static void check_common(int register_cont)
{
    CHECK(done == 1 && g_m68k.a[7] == TOP && skipped_resumed == 0 && f2_resumed == 0);
    for (int t = 0; t < N; t++)
    {
        CHECK(cont_inline[t] == 1);
        CHECK(depth_at_cont[t] == 1); /* repeated skips never grow depth */
    }
    (void)register_cont;
}

static void test_skip(int sc, int register_cont)
{
    run(sc, register_cont);
    check_common(register_cont);
    CHECK(cont_entry_runs == 0); /* the registered outer entry never ran: no tail redirect hid the unwind */
    for (int t = 0; t < N; t++)
        CHECK(after_sub[t] == (((kill_mask >> t) & 1) ? 0 : 1));
    CHECK(helper_runs == (sc == S_KILL ? N + 3 : N)); /* $421E every task (+ $5BE6 per death in S_KILL) */
}

static void test_recursion(int register_cont)
{
    run(S_RECURSE, register_cont);
    check_common(register_cont);
    CHECK(cont_entry_runs == 0);
    /* F3 dropped its own slot and popped F2's: F2 returns to the handler (which legitimately resumes once) and F2's
     * own continuation after the nested call never runs. */
    for (int t = 0; t < N; t++)
        CHECK(after_sub[t] == 1);
}

static void test_alias_unwind(int register_cont)
{
    run(S_ALIAS_UNWIND, register_cont);
    check_common(register_cont);
    CHECK(cont_entry_runs == 0);
    int shifted = 0;
    for (int t = 0; t < N; t++)
    {
        int killed = (kill_mask >> t) & 1;
        CHECK(after_sub[t] == (killed ? 0 : 1));
        /* An aliased return word shifts the caller's resumed logical PC by the alias difference, and the shift stays
         * for the rest of that activation (later exact returns inherit the caller's bias). */
        shifted |= killed;
        CHECK(lpc_after_call[t] == (shifted ? 0x5A0004C6u : 0x4C6u));
    }
}

static void test_timed_alias_unwind(int register_cont)
{
    run(S_TIMED_ALIAS, register_cont);
    check_common(register_cont);
    CHECK(cont_entry_runs == 0);
    int kills = 3;
    /* Exactly one boundary per timed RTS, closed on the popped (aliased) word, A7 already advanced past it. */
    CHECK(begins == kills && ends == kills && begin_pc == 0x6728 && end_pc == (0x5A000000u | CONT));
    CHECK(a7_at_end == TOP - 8);
    /* The queued work ran INSIDE the boundary, while the skipped frames were still live (main, handler, sub = 3, plus
     * the nested drain frame), and BEFORE the unwind took effect; afterwards the unwind still happened. */
    CHECK(drain_runs == kills && drain_tail_runs == kills);
    CHECK(depth_at_end == 3 && depth_in_drain == 4);
    int shifted = 0;
    for (int t = 0; t < N; t++)
    {
        int killed = (kill_mask >> t) & 1;
        CHECK(after_sub[t] == (killed ? 0 : 1));
        shifted |= killed;
        CHECK(lpc_after_call[t] == (shifted ? 0x5A0004C6u : 0x4C6u));
    }
}

/* Ordinary paths are unchanged: PEA/RTS redirects, a same-slot alias, and a same-valued word in another slot. */
static void test_ordinary(void)
{
    for (int reg = 0; reg < 2; reg++)
    {
        run(S_PEA_TRAMP, reg);
        CHECK(done == 1 && g_m68k.a[7] == TOP && skipped_resumed == 0 && cont_entry_runs == 0);
        for (int t = 0; t < N; t++)
            CHECK(cont_inline[t] == 1 && after_sub[t] == 1 && depth_at_cont[t] == 1);

        run(S_ALIAS_SAME_SLOT, reg);
        CHECK(done == 1 && g_m68k.a[7] == TOP && skipped_resumed == 0 && cont_entry_runs == 0);
        for (int t = 0; t < N; t++)
        {
            int killed = (kill_mask >> t) & 1;
            CHECK(cont_inline[t] == 1 && after_sub[t] == 1 && depth_at_cont[t] == 1);
            CHECK(lpc_after_sub[t] == (killed ? 0xAB005B98u : 0x5B98u)); /* alias bias applied inline */
        }
    }
    /* $4C2 pushed in a NEW slot is value-equal to the handler's return but is not its slot: no unwind. The registered
     * entry is a plain tail redirect, runs once per kill inside the same frame, and the sub returns normally. */
    run(S_PEA_OTHER_SLOT, 1);
    CHECK(done == 1 && g_m68k.a[7] == TOP && skipped_resumed == 0 && cont_entry_runs == 3);
    for (int t = 0; t < N; t++)
        CHECK(cont_inline[t] == 1 && after_sub[t] == 1 && depth_at_cont[t] == 1);
}

int main(int argc, char **argv)
{
    if (argc > 1)
    { /* fatal cases: each must end in EXIT_FAILURE with a diagnostic */
        const char *c = argv[1];
        int reg = strstr(c, "_registered") != NULL;
        if (!strncmp(c, "barrier", 7))
            run(S_BARRIER, reg);
        else if (!strncmp(c, "owner", 5))
            run(S_OWNER, reg);
        else if (!strncmp(c, "pea_other_slot", 14))
            run(S_PEA_OTHER_SLOT, reg);
        else
            return 2;
        fprintf(stderr, "FAIL: execution continued after dispatch failure\n");
        return 0; /* the subprocess checker requires exactly EXIT_FAILURE */
    }
    for (int reg = 0; reg < 2; reg++)
    {
        test_skip(S_KILL, reg);       /* repeated skips of the real Fire Shark shape */
        test_skip(S_SKIP3, reg);      /* one RTS skipping three younger frames */
        test_recursion(reg);          /* two live frames with identical return words */
        test_alias_unwind(reg);       /* alias popped from the older frame's slot */
        test_timed_alias_unwind(reg); /* timed RTS skipping a frame, returning through an alias */
    }
    test_ordinary();
    puts("test_rts_unwind: ok");
    return 0;
}
