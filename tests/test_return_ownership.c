/*
 * Return ownership: which activation an RTS/RTR/RTE returns, and which pops are guest transfers.
 * Hand-written stand-ins for generated code on a flat 16 MB bus; links the production func_table.c,
 * address_error.c and m68k.c, with no hardware backend.
 *
 * Without arguments: positive cases, ending inside func_table_enter(), exit 0. With a case name: one
 * fail-closed scenario that must terminate with EXIT_FAILURE and the diagnostic named in CMakeLists.txt.
 */
#include <genrecomp/address_error.h>
#include <genrecomp/func_table.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                        \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

static uint8_t mem[0x1000000];
uint8_t bus_read8(uint32_t a)
{
    return mem[a & 0xFFFFFF];
}
uint16_t bus_read16(uint32_t a)
{
    return (uint16_t)(bus_read8(a) << 8 | bus_read8(a + 1));
}
uint32_t bus_read32(uint32_t a)
{
    return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2);
}
void bus_write8(uint32_t a, uint8_t v)
{
    mem[a & 0xFFFFFF] = v;
}
void bus_write16(uint32_t a, uint16_t v)
{
    bus_write8(a, (uint8_t)(v >> 8));
    bus_write8(a + 1, (uint8_t)v);
}
void bus_write32(uint32_t a, uint32_t v)
{
    bus_write16(a, (uint16_t)(v >> 16));
    bus_write16(a + 2, (uint16_t)v);
}
void bus_insn_begin(uint32_t pc)
{
    (void)pc;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)pc;
    (void)extra;
}

static void push32(uint32_t v)
{
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], v);
}
static void push16(uint16_t v)
{
    g_m68k.a[7] -= 2;
    bus_write16(g_m68k.a[7], v);
}

static int cont_runs, sub_resumed, exit_after, trap_after, irq_after, rec_level, f2_resumed;

/* ---- continuations and simple routines ---- */
static void cont_done(void)
{
    cont_runs++;
} /* continuation that just ends the activation */
static void cont_rts(void)
{
    cont_runs++;
    func_table_rts();
} /* continuation that RTSes onward */
static void cont_rte(void)
{
    cont_runs++;
    m68k_rte();
}
static void bare_rts(void)
{
    func_table_rts();
} /* host routine: RTS with nothing pushed */
static void bare_rte(void)
{
    m68k_rte();
} /* VBlank handler called directly: RTE */
static void returns(void)
{
}
static void callee(void)
{
    func_table_rts();
}
static void jsr_caller(void)
{
    func_table_jsr(0x2400, 0x2006);
    sub_resumed++;
}

/* ---- host / frameless activations ---- */
static void push_rts(void)
{
    push32(0x3000);
    func_table_rts();
} /* PEA $3000 ; RTS */
static void push_rtr(void)
{ /* PEA $3000 ; MOVE.W #$1F,-(SP) ; RTR */
    push32(0x3000);
    push16(0x001F);
    uint16_t ccr = bus_read16(g_m68k.a[7]);
    g_m68k.a[7] += 2;
    m68k_set_ccr((uint8_t)ccr);
    func_table_rts();
}
static void ccr_rtr(void)
{ /* MOVE.W #$11,-(SP) ; RTR with nothing under it */
    push16(0x0011);
    uint16_t ccr = bus_read16(g_m68k.a[7]);
    g_m68k.a[7] += 2;
    m68k_set_ccr((uint8_t)ccr);
    func_table_rts();
}
static void push_rte(void)
{
    push32(0x3000);
    push16(0x2400);
    m68k_rte();
} /* RTE as "set SR and jump" */
static void push_unregistered(void)
{
    push32(0x3F00);
    func_table_rts();
}
static void push_unregistered_rte(void)
{
    push32(0x3F00);
    push16(0x2700);
    m68k_rte();
}
static void straddle_rts(void)
{
    g_m68k.a[7] -= 2;
    func_table_rts();
}
static void straddle_rte(void)
{
    g_m68k.a[7] -= 4;
    m68k_rte();
}
static void skew_rte(void)
{
    g_m68k.a[7] += 2;
    m68k_rte();
}
/* Drop to user mode with a USP ABOVE the supervisor entry A7, push there and RTS: other bank, so followed. */
static void user_push_rts(void)
{
    g_m68k.usp = 0xFFF000;
    m68k_set_sr(0x0000);
    push32(0x3000);
    func_table_rts();
}
/* RTE into user mode: the popped supervisor SP must be saved before SR selects USP. */
static void push_user_rte(void)
{
    g_m68k.usp = 0xFF4000;
    push32(0x3000);
    push16(0x0000);
    m68k_rte();
}
static void pivot_up_push_rts(void)
{
    g_m68k.a[7] = 0xFF9000;
    push32(0x3000);
    func_table_rts();
}
static void alias_pivot_push_rts(void)
{
    g_m68k.a[7] = 0x00FF7F00;
    push32(0x3000);
    func_table_rts();
}
static void alias_anchor_rts(void)
{
    g_m68k.a[7] = 0x00FF8000;
    func_table_rts();
} /* same slot, other alias */
/* IRQ handler on the $FFFF8000 alias builds a frame on another stack and RTEs into alias_restore_rte. */
static void alias_irq_pivot_rte(void)
{
    g_m68k.a[7] = 0x00FF6000;
    push32(0x3000);
    push16(0x2700);
    m68k_rte();
}
static void alias_restore_rte(void)
{
    cont_runs++;
    g_m68k.a[7] = 0x00FF8000;
    m68k_rte();
}

/* ---- nested subroutines ---- */
static void drop_ret_rts(void)
{
    g_m68k.a[7] += 4;
    func_table_rts();
} /* sub: addq.l #4,sp ; rts */
static void jsr_dropper(void)
{
    func_table_jsr(0x2400, 0x2006);
    sub_resumed++;
}
static void rte_return_sr(void)
{
    push16(0x2300);
    m68k_rte();
} /* move.w #$2300,-(sp) ; rte */
static void rte_jump(void)
{
    push32(0x3000);
    push16(0x2400);
    m68k_rte();
} /* RTE as a jump inside a sub */
static void shared_exit(void)
{
    g_m68k.a[7] += 4;
    m68k_rte();
} /* addq.l #4,sp ; rte */
static void bsr_shared_exit(void)
{
    func_table_jsr(0x2400, 0x2006);
    exit_after++;
}
static void trap_site(void)
{
    if (!m68k_sync_exception(32, 0x1102, 0x1102))
        trap_after++;
}
/* Recursion with identical return words: the inner call drops its own and RTEs through the outer one's slot. */
static void rec_rte(void)
{
    if (rec_level == 0)
    {
        rec_level = 1;
        func_table_jsr(0x2400, 0x2406);
        f2_resumed++;
        return;
    }
    g_m68k.a[7] += 4;
    push16(0x2700);
    m68k_rte();
}
static void rec_host(void)
{
    func_table_jsr(0x2400, 0x2406);
    sub_resumed++;
}
/* Two subroutines whose return words share a slot address on different banks: $2400 is called on the user
 * stack, $2600 on the supervisor stack; $2600 then drops to user mode and RTSes the user slot. */
static void bank_host(void)
{
    g_m68k.usp = 0xFF4004;
    m68k_set_sr(0x0000);
    func_table_jsr(0x2400, 0x2006);
    sub_resumed++;
}
static void bank_outer(void)
{
    m68k_set_sr(0x2000);
    g_m68k.a[7] = 0xFF4004;
    func_table_jsr(0x2600, 0x2006);
    f2_resumed++;
}
static void bank_inner(void)
{
    m68k_set_sr(0x0000);
    func_table_rts();
}

/* ---- vector-3 handlers interrupted after skipping the extra 8 bytes ---- */
static void odd_read(void)
{
    m68k_insn_meta(0x3000, 0x3010);
    (void)m68k_read16(0xFF0001);
}
static void v3_skip_irq_rte(void)
{
    g_m68k.a[7] += 8;
    recomp_m68k_interrupt(7); /* the IRQ activation is entered at exactly the A7 the vector-3 RTE will use */
    irq_after++;
    m68k_rte();
}
static void v3_irq_before_skip(void)
{
    recomp_m68k_interrupt(7);
}
static void irq_skip_rte(void)
{
    g_m68k.a[7] += 8;
    m68k_rte();
} /* consumes the vector-3 frame */

/* ---- fail-closed stand-ins ---- */
static void callee_hostcall(void)
{
    push32(0x5555);
    func_table_call(0x2800);
} /* host C call from inside a SUB */
static void jsr_to_hostcaller(void)
{
    func_table_jsr(0x2400, 0x2006);
}
static void nested_host_pop(void)
{
    g_m68k.a[7] += 4;
    func_table_rts();
} /* pops the SUB slot under it */
static void sub_hostcall(void)
{
    func_table_call(0x2800);
}
static void host_jsr_rte(void)
{
    func_table_jsr(0x2900, 0x2806);
}
static void rte_outer_slot(void)
{
    g_m68k.a[7] += 4;
    push16(0x2700);
    m68k_rte();
}
static void v3_bsr(void)
{
    func_table_jsr(0x2600, 0x2206);
}
static void rte_owner_slot(void)
{
    g_m68k.a[7] = 0xFF7FFA;
    bus_write16(g_m68k.a[7], 0x2700);
    m68k_rte();
}
static void exception_straddle_rte(void)
{
    g_m68k.a[7] -= 2;
    m68k_rte();
}
static void user_rte(void)
{
    g_m68k.usp = 0xFF4000;
    m68k_set_sr(0x0000);
    m68k_rte();
}
static void odd_stack_rte(void)
{
    g_m68k.a[7] = 0xFF7F01;
    m68k_rte();
}
static void odd_pc_rte(void)
{
    push32(0x3001);
    push16(0x2700);
    m68k_rte();
}

static void reset_world(uint32_t sp)
{
    memset(mem, 0, sizeof mem);
    func_table_init();
    m68k_address_error_reset();
    memset(&g_m68k, 0, sizeof g_m68k);
    g_m68k.flag_S = true;
    g_m68k.int_mask = 7;
    g_m68k.a[7] = g_m68k.ssp = sp;
    g_m68k_irq_pending = 0;
    cont_runs = sub_resumed = exit_after = trap_after = irq_after = rec_level = f2_resumed = 0;
    func_table_register(0x3000, cont_done);
}

static int run_fatal(const char *name)
{
    reset_world(0xFF8000);
    if (!strcmp(name, "enter_returns"))
    {
        func_table_register(0x2000, returns);
        func_table_enter(0x2000);
    }
    if (!strcmp(name, "enter_bare_rts"))
    {
        func_table_register(0x2000, bare_rts);
        func_table_enter(0x2000);
    }
    if (!strcmp(name, "host_push_unregistered"))
    {
        func_table_register(0x2000, push_unregistered);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "host_straddle_rts"))
    {
        func_table_register(0x2000, straddle_rts);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "host_straddle_rte"))
    {
        func_table_register(0x2000, straddle_rte);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "irq_bare_rts"))
    {
        func_table_register(0x2000, bare_rts);
        func_table_call_interrupt(0x2000);
    }
    if (!strcmp(name, "exception_bare_rts"))
    {
        /* TRAP #0 from inside a host-called routine ($1100); the handler at $2000 ends with a bare RTS. */
        func_table_register(0x2000, bare_rts);
        bus_write32(32 * 4, 0x2000);
        func_table_register(0x1100, trap_site);
        func_table_call(0x1100);
    }
    if (!strcmp(name, "irq_rte_skewed"))
    {
        func_table_register(0x2000, skew_rte);
        func_table_call_interrupt(0x2000);
    }
    if (!strcmp(name, "irq_rte_unregistered"))
    {
        func_table_register(0x2000, push_unregistered_rte);
        func_table_call_interrupt(0x2000);
    }
    if (!strcmp(name, "irq_nested_rts"))
    {
        /* A BSR'd routine in an IRQ handler drops its return and RTSes: no frame exists at the IRQ anchor. */
        func_table_register(0x2000, jsr_dropper);
        func_table_register(0x2400, drop_ret_rts);
        func_table_call_interrupt(0x2000);
    }
    if (!strcmp(name, "exception_straddle_rte"))
    {
        func_table_register(0x2000, exception_straddle_rte);
        bus_write32(32 * 4, 0x2000);
        func_table_register(0x1100, trap_site);
        func_table_call(0x1100);
    }
    if (!strcmp(name, "host_call_unwind_across"))
    {
        /* SUB at $2400 (called from host-called $2000) makes a nested host call; that routine pops the SUB's
         * return slot. Host C sits between: must be refused, never resume the SUB's caller or return silently. */
        func_table_register(0x2000, jsr_to_hostcaller);
        func_table_register(0x2400, callee_hostcall);
        func_table_register(0x2800, nested_host_pop);
        func_table_register(0x2006, cont_done);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "rte_unwind_across_barrier"))
    {
        func_table_register(0x2000, jsr_to_hostcaller);
        func_table_register(0x2400, sub_hostcall);
        func_table_register(0x2800, host_jsr_rte);
        func_table_register(0x2900, rte_outer_slot);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "rte_unwind_across_vector3"))
    {
        /* SUB $2400 takes vector 3; the handler BSRs a routine that RTEs through $2400's return slot. */
        func_table_register(0x2000, jsr_caller);
        func_table_register(0x2400, odd_read);
        func_table_register(0x2200, v3_bsr);
        func_table_register(0x2600, rte_owner_slot);
        bus_write32(3 * 4, 0x2200);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "vector3_rte_from_irq"))
    {
        /* The IRQ activation's anchor is below the vector-3 SR/PC, so it may not consume them. */
        func_table_register(0x2000, odd_read);
        func_table_register(0x2200, v3_irq_before_skip);
        func_table_register(0x2800, irq_skip_rte);
        bus_write32(3 * 4, 0x2200);
        bus_write32(31 * 4, 0x2800);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "rte_user_mode"))
    {
        func_table_register(0x2000, user_rte);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "rte_odd_stack"))
    {
        func_table_register(0x2000, odd_stack_rte);
        func_table_call(0x2000);
    }
    if (!strcmp(name, "rte_odd_continuation"))
    {
        func_table_register(0x2000, odd_pc_rte);
        func_table_register(0x3001, cont_done);
        func_table_call(0x2000);
    }
    printf("case %s did not terminate\n", name);
    return 3;
}

/* Last positive case: runs inside func_table_enter(), which never returns. */
static void exit_ok(void)
{
    CHECK(cont_runs == 1 && g_m68k.a[7] == 0xFF8004);
    printf("test_return_ownership: %s (%d failures)\n", failures ? "FAIL" : "ok", failures);
    exit(failures ? 2 : 0);
}

int main(int argc, char **argv)
{
    if (argc > 1)
        return run_fatal(argv[1]);

    /* 1. Host routine RTS with nothing pushed: legacy return, popped word discarded (A7 + 4). */
    reset_world(0xFF8000);
    func_table_register(0x2000, bare_rts);
    CHECK(func_table_call(0x2000) && g_m68k.a[7] == 0xFF8004 && cont_runs == 0);

    /* 2. Handler called directly by a host (documented VBlank pattern): RTE at the entry A7 returns, A7 kept. */
    reset_world(0xFF8000);
    func_table_register(0x2000, bare_rte);
    CHECK(func_table_call(0x2000) && g_m68k.a[7] == 0xFF8000 && m68k_get_sr() == 0x2700);

    /* 3. PEA/RTS from a host-called routine follows the pushed continuation. */
    reset_world(0xFF8000);
    func_table_register(0x2000, push_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0xFF8000);

    /* 4. Push + RTR likewise. */
    reset_world(0xFF8000);
    func_table_register(0x2000, push_rtr);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0xFF8000);

    /* 5. RTE whose frame the activation pushed is architectural: SR and PC popped, continues at PC. */
    reset_world(0xFF8000);
    func_table_register(0x2000, push_rte);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0xFF8000 && m68k_get_sr() == 0x2400);

    /* 6. JSR/BSR frames are unchanged: the callee's RTS resumes the caller inline. */
    reset_world(0xFF8000);
    func_table_register(0x2000, jsr_caller);
    func_table_register(0x2400, callee);
    CHECK(func_table_call(0x2000) && sub_resumed == 1 && g_m68k.a[7] == 0xFF8000);

    /* 7. 32-bit wrap: entry A7 $01000000 (canonical 0), the pushed word lands at raw $00FFFFFC. */
    reset_world(0x01000000);
    func_table_register(0x2000, push_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0x01000000);
    reset_world(0);
    func_table_register(0x2000, push_rts); /* ... and at raw $FFFFFFFC */
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0);

    /* 8. Bank switch: pushed on a USP that is numerically above the supervisor entry A7: still followed. */
    reset_world(0xFF8000);
    func_table_register(0x2000, user_push_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && !g_m68k.flag_S && g_m68k.a[7] == 0xFFF000);
    reset_world(0xFF8000);
    func_table_register(0x2000, push_user_rte);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && !g_m68k.flag_S);
    CHECK(g_m68k.a[7] == 0xFF4000 && g_m68k.ssp == 0xFF8000);

    /* 9. Interrupt adapter activation: RTE at the entry A7 returns to the adapter; push+RTS is followed. */
    reset_world(0xFF8000);
    func_table_register(0x2000, bare_rte);
    func_table_call_interrupt(0x2000);
    CHECK(g_m68k.a[7] == 0xFF8000);
    reset_world(0xFF8000);
    func_table_register(0x2000, push_rts);
    func_table_register(0x3000, cont_rte);
    func_table_call_interrupt(0x2000);
    CHECK(g_m68k.a[7] == 0xFF8000 && cont_runs == 1);

    /* 11. Host-call anchor consumed from a nested JSR (sub drops its return and RTSes): returns to the host.
     * The word at the anchor is registered, so following it would run cont_done. */
    reset_world(0xFF8000);
    func_table_register(0x2000, jsr_dropper);
    func_table_register(0x2400, drop_ret_rts);
    bus_write32(0xFF8000, 0x3000);
    CHECK(func_table_call(0x2000) && cont_runs == 0 && sub_resumed == 0 && g_m68k.a[7] == 0xFF8004);

    /* 12. Host call pivots SP ABOVE the entry A7, pushes and RTSes: a guest transfer, not a host return. */
    reset_world(0xFF8000);
    func_table_register(0x2000, pivot_up_push_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0xFF9000);

    /* 13. Entry A7 on the $FFFF8000 alias, pivot to $00FF7F00 (below on the bus), push + RTS: followed. */
    reset_world(0xFFFF8000u);
    func_table_register(0x2000, alias_pivot_push_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && g_m68k.a[7] == 0x00FF7F00);
    /* The anchor popped through another alias is still the anchor. */
    reset_world(0xFFFF8000u);
    func_table_register(0x2000, alias_anchor_rts);
    bus_write32(0xFF8000, 0x3000);
    CHECK(func_table_call(0x2000) && cont_runs == 0 && g_m68k.a[7] == 0x00FF8004);
    /* IRQ stack switch on aliases: RTE into the continuation, which RTEs at the anchor's other alias. */
    reset_world(0xFFFF8000u);
    func_table_register(0x2000, alias_irq_pivot_rte);
    func_table_register(0x3000, alias_restore_rte);
    func_table_call_interrupt(0x2000);
    CHECK(cont_runs == 1 && g_m68k.a[7] == 0x00FF8000);

    /* 14. Host routine saves CCR and ends with RTR: the PC slot is the anchor, so it returns. */
    reset_world(0xFF8000);
    func_table_register(0x2000, ccr_rtr);
    CHECK(func_table_call(0x2000) && cont_runs == 0 && g_m68k.a[7] == 0xFF8004 && (m68k_get_sr() & 0x1F) == 0x11);

    /* 15. Subroutine returns with RTE ("return and set SR"). */
    reset_world(0xFF8000);
    func_table_register(0x2000, jsr_caller);
    func_table_register(0x2400, rte_return_sr);
    CHECK(func_table_call(0x2000) && sub_resumed == 1 && g_m68k.a[7] == 0xFF8000 && m68k_get_sr() == 0x2300);

    /* 16. RTE as a jump inside a subroutine: the target's RTS then returns that subroutine. */
    reset_world(0xFF8000);
    func_table_register(0x2000, jsr_caller);
    func_table_register(0x2400, rte_jump);
    func_table_register(0x3000, cont_rts);
    CHECK(func_table_call(0x2000) && cont_runs == 1 && sub_resumed == 1);
    CHECK(g_m68k.a[7] == 0xFF8000 && m68k_get_sr() == 0x2400);

    /* 17. Interrupt handler leaving through a BSR'd shared exit: unwinds to the adapter. */
    reset_world(0xFF8000);
    func_table_register(0x2000, bsr_shared_exit);
    func_table_register(0x2400, shared_exit);
    func_table_call_interrupt(0x2000);
    CHECK(exit_after == 0 && g_m68k.a[7] == 0xFF8000);

    /* 18. Synchronous exception handler, same shared exit: the adapter pops the frame and resumes inline. */
    reset_world(0xFF8000);
    func_table_register(0x1100, trap_site);
    func_table_register(0x2000, bsr_shared_exit);
    func_table_register(0x2400, shared_exit);
    bus_write32(32 * 4, 0x2000);
    CHECK(func_table_call(0x1100) && trap_after == 1 && exit_after == 0);
    CHECK(g_m68k.a[7] == 0xFF8000 && m68k_get_sr() == 0x2700);

    /* 19. An older frame's slot beats the running subroutine's identical expected value, as for RTS. */
    reset_world(0xFF8000);
    func_table_register(0x2000, rec_host);
    func_table_register(0x2400, rec_rte);
    CHECK(func_table_call(0x2000) && sub_resumed == 1 && f2_resumed == 0 && g_m68k.a[7] == 0xFF8000);
    /* ... and anchors belong to a bank: the pop consumes the older frame's slot on the current one. */
    reset_world(0xFF8000);
    func_table_register(0x2000, bank_host);
    func_table_register(0x2400, bank_outer);
    func_table_register(0x2600, bank_inner);
    CHECK(func_table_call(0x2000) && sub_resumed == 1 && f2_resumed == 0);
    CHECK(!g_m68k.flag_S && g_m68k.a[7] == 0xFF4004);

    /* 20. IRQ taken after a vector-3 handler skipped 8 bytes: the IRQ's RTE at that A7 is its own, directly
     * or through a shared exit. The vector-3 RTE still happens afterwards. */
    for (int nested = 0; nested < 2; nested++)
    {
        reset_world(0xFF8000);
        func_table_register(0x2000, odd_read);
        func_table_register(0x2200, v3_skip_irq_rte);
        func_table_register(0x2800, nested ? bsr_shared_exit : bare_rte);
        func_table_register(0x2400, shared_exit);
        bus_write32(3 * 4, 0x2200);
        bus_write32(31 * 4, 0x2800);
        CHECK(func_table_call(0x2000) && irq_after == 1 && exit_after == 0 && cont_runs == 1);
        CHECK(g_m68k.a[7] == 0xFF8000);
    }

    /* 10. Top-level entry: PEA/RTS into a continuation that RTSes again with nothing pushed. func_table_enter
     * follows the word above the reset SSP (here registered; unregistered is the enter_bare_rts fatal case)
     * instead of returning to the host. Both pops must happen; exit_ok ends the run. */
    reset_world(0xFF8000);
    func_table_register(0x2000, push_rts);
    func_table_register(0x3000, cont_rts);
    func_table_register(0x3800, exit_ok);
    bus_write32(0xFF8000, 0x3800);
    func_table_enter(0x2000);
}
