/*
 * 68000 address-error (vector 3) delivery and return. See address_error.h.
 *
 * All frame/vector traffic uses the RAW bus (never the checked accessors), so
 * stacking cannot itself raise, and the interrupt mask is forced to 7 while the
 * frame is built or popped so the bus clock cannot take an IRQ in between.
 *
 * Pending frames form a LIFO of their base addresses. Which activation owns the
 * newest one is tracked by the dispatcher (func_table_frame_kind / release_owner),
 * so no ordering by stack address is ever used.
 */

#include "genrecomp/address_error.h"
#include "genrecomp/func_table.h"
#include <stdio.h>
#include <stdlib.h>

#define AERR_MAX_PENDING 32

static uint32_t s_pending_base[AERR_MAX_PENDING]; /* A7 right after stacking. */
static int s_pending_count;

/* Non-zero while an exception frame is being built or popped. The bus clock (bus.c) then defers
 * the VBlank callback and IRQ delivery, and recomp_m68k_interrupt() queues instead of running
 * guest-visible code against a half-built frame. */
unsigned g_m68k_bus_critical;

void m68k_address_error_reset(void)
{
    s_pending_count = 0;
}

static _Noreturn void fatal(const char *reason, uint32_t value)
{
    fprintf(stderr, "genrecomp: fatal address error: %s (value $%08X)\n", reason, value);
    fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X stacked_pc=$%08X opcode=$%04X\n", g_m68k.pc, g_m68k.a[7],
            m68k_get_sr(), g_m68k.insn.stacked_pc, g_m68k.insn.opcode);
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "D%d=$%08X A%d=$%08X%s", i, g_m68k.d[i], i, g_m68k.a[i], i == 7 ? "\n" : "  ");
    func_table_dump_stack(stderr);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space)
{
    if (!func_table_can_unwind())
        fatal("no unwindable dispatch frame (outside dispatch or across a barrier)", address);
    if (s_pending_count >= AERR_MAX_PENDING)
        fatal("too many pending vector-3 frames", address);

    g_m68k.insn_live = false; /* already charged beats stand; no completion charge or drain */
    g_m68k.insn_defer = false;
    g_m68k_bus_critical++; /* ends right before the unwind: no bus access follows it */
    uint16_t old_sr = m68k_get_sr();
    uint8_t old_mask = g_m68k.int_mask;
    /* The SSP the stack will start from: A7 if already supervisor, else the saved bank. */
    uint32_t sp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
    /* Double fault while stacking: terminate before touching any state or memory. */
    if (sp & 1u)
        fatal("double fault: odd SSP while stacking the address-error frame", sp);

    uint8_t fc = (uint8_t)((g_m68k.flag_S ? 4u : 0u) | (program_space ? 2u : 1u));
    uint16_t ssw = (uint16_t)((g_m68k.insn.opcode & 0xFFE0u) | (read ? 0x10u : 0u) | fc);
    uint32_t stacked_pc = g_m68k.insn.stacked_pc;
    uint16_t opcode = g_m68k.insn.opcode;

    g_m68k.pc = stacked_pc;
    g_m68k.int_mask = 7;       /* no IRQ while the frame is being built */
    m68k_set_supervisor(true); /* saves the user A7, selects SSP */
    g_m68k.flag_T = false;

    uint32_t base = g_m68k.a[7] - 14;
    bus_write16(base + 0, ssw);
    bus_write32(base + 2, address);
    bus_write16(base + 6, opcode);
    bus_write16(base + 8, old_sr);
    bus_write32(base + 10, stacked_pc);
    g_m68k.a[7] = base;
    g_m68k.ssp = base;

    uint32_t target = bus_read32(3u * 4u);
    g_m68k.int_mask = old_mask;
    if (target & 1u)
        fatal("double fault: odd vector-3 handler address", target);

    s_pending_base[s_pending_count++] = base;
    g_m68k.pc = target;
    g_m68k_bus_critical--;
    func_table_unwind_to_dispatch(target); /* marks this activation as the frame's owner */
}

static void rte_vector3(bool checked_fetch, uint32_t stacked_pc)
{
    if (!g_m68k.flag_S)
        fatal("address-error RTE executed in user mode", g_m68k.a[7]);
    if (s_pending_count == 0)
        fatal("RTE owner without a pending vector-3 frame", g_m68k.a[7]);
    if (g_m68k.a[7] != s_pending_base[s_pending_count - 1] + 8u)
        fatal("RTE stack does not match the vector-3 frame (handler must skip 8 bytes)", g_m68k.a[7]);

    g_m68k_bus_critical++; /* protect the frame pop; a new fetch fault starts its own interval */
    uint8_t saved_mask = g_m68k.int_mask;
    g_m68k.int_mask = 7;
    uint32_t sp = g_m68k.a[7];
    uint16_t sr = bus_read16(sp);
    uint32_t pc = bus_read32(sp + 2);
    g_m68k.int_mask = saved_mask;
    if (pc & 1u)
    {
        if (!checked_fetch)
            fatal("odd address-error RTE continuation", pc);
    }
    else if (!func_table_lookup(pc))
        fatal("RTE continuation has no registered entry", pc);

    s_pending_count--;
    (void)func_table_release_owner();
    sp += 6;
    g_m68k.a[7] = sp;
    g_m68k.ssp = sp; /* save the popped supervisor SP before SR can select USP */
    m68k_set_sr(sr);
    g_m68k.pc = pc;
    g_m68k_bus_critical--;
    if (pc & 1u)
    {
        // The old frame is gone; the bad fetch starts a new vector-3 frame.
        m68k_insn_meta(stacked_pc, 0x4e73u);
        m68k_address_error(pc, true, true);
    }
    if (g_m68k.insn_defer)
        m68k_insn_defer_end();
    func_table_tail_checked(pc, "unresolved address-error RTE continuation");
}

static _Noreturn void sync_exception_fail(const char *reason, uint32_t value)
{
    fprintf(stderr, "genrecomp: synchronous exception: %s ($%08X)\n", reason, value);
    exit(EXIT_FAILURE);
}

static bool sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc, uint32_t retry_pc)
{
    if (!func_table_can_unwind())
        sync_exception_fail("no dispatch activation", stacked_pc);
    bool from_insn = g_m68k.insn_defer;
    g_m68k.insn_defer = false;
    uint32_t sp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
    if (sp & 1u)
        sync_exception_fail("odd SSP during exception entry", sp);
    uint16_t old_sr = m68k_get_sr();
    g_m68k_bus_critical++;
    m68k_set_supervisor(true);
    g_m68k.flag_T = false;
    g_m68k.a[7] = sp - 6u;
    g_m68k.ssp = g_m68k.a[7];
    bus_write32(sp - 4u, stacked_pc);
    bus_write16(sp - 6u, old_sr);
    uint32_t handler = bus_read32((uint32_t)vector * 4u);
    g_m68k_bus_critical--;
    if (handler & 1u)
        sync_exception_fail("odd exception handler", handler);
    g_m68k.pc = handler;
    func_table_call_exception(handler);

    sp = g_m68k.a[7];
    if (sp & 1u)
        sync_exception_fail("odd RTE stack", sp);
    g_m68k_bus_critical++;
    uint16_t sr = bus_read16(sp);
    uint32_t pc = bus_read32(sp + 2u);
    g_m68k.a[7] = g_m68k.ssp = sp + 6u;
    m68k_set_sr(sr);
    g_m68k.pc = pc;
    if (pc & 1u)
        sync_exception_fail("odd RTE continuation", pc);
    bool dispatch = pc != inline_pc && pc != retry_pc;
    g_m68k_bus_critical--;
    if (dispatch || from_insn)
        m68k_insn_defer_end();
    if (dispatch)
        func_table_tail_checked(pc, "unresolved synchronous RTE continuation");
    return dispatch;
}

bool m68k_sync_exception(uint8_t vector, uint32_t stacked_pc, uint32_t inline_pc)
{
    return sync_exception(vector, stacked_pc, inline_pc, inline_pc);
}

bool m68k_sync_privilege(uint32_t stacked_pc, uint32_t inline_pc)
{
    // The faulting instruction need not be a registered entry to retry it.
    return sync_exception(8, stacked_pc, inline_pc, stacked_pc);
}

/* RTE in an activation that owns no vector-3 frame. The dispatcher decides who the frame belongs to; all frame
 * reads and the SR/A7 pop happen here. */
static void rte_dispatch(bool checked_fetch, uint32_t stacked_pc)
{
    uint32_t sp = g_m68k.a[7];
    /* A pending vector-3 frame is returned only by its owner activation (rte_vector3). A younger activation entered
     * with exactly this A7 (an IRQ taken after the handler skipped the 8 bytes) consumes its own anchor instead. */
    if (s_pending_count && ((sp - (s_pending_base[s_pending_count - 1] + 8u)) & 0xFFFFFFu) == 0 &&
        !func_table_rte_anchor_claimed())
        fatal("vector-3 RTE outside the activation that owns the frame", sp);
    if (func_table_rte_begin() == FUNC_TABLE_RTE_ADAPTER)
    {
        g_m68k.insn_defer = false;
        return; /* the adapter/host takes it from here */
    }
    /* Generated code checks privilege first. Never pop a user stack into SSP if a caller did not. */
    if (!g_m68k.flag_S)
        fatal("RTE executed in user mode", sp);
    if (sp & 1u)
        fatal("odd RTE stack", sp);

    g_m68k_bus_critical++; /* ends right before apply: no bus access after it */
    uint8_t saved_mask = g_m68k.int_mask;
    g_m68k.int_mask = 7;
    uint16_t sr = bus_read16(sp);
    uint32_t pc = bus_read32(sp + 2u);
    g_m68k.int_mask = saved_mask;
    bool pop;
    int target = func_table_rte_resolve(sp, pc, checked_fetch, &pop);
    if (pop)
    {
        if (!checked_fetch && (pc & 1u))
            fatal("odd RTE continuation", pc);
        g_m68k.a[7] = g_m68k.ssp = sp + 6u; /* save the popped SSP before SR can select USP */
        m68k_set_sr(sr);
        g_m68k.pc = pc;
    }
    g_m68k_bus_critical--;
    if (pop && (pc & 1u))
    {
        // The popped SR and stack banks are already live when the target fetch faults.
        m68k_insn_meta(stacked_pc, 0x4e73u);
        m68k_address_error(pc, true, true);
    }
    if (pop && g_m68k.insn_defer)
        m68k_insn_defer_end();
    else
        g_m68k.insn_defer = false;
    func_table_rte_apply(target, pc);
}

static void rte(bool checked_fetch, uint32_t stacked_pc)
{
    switch (func_table_frame_kind())
    {
    case FUNC_TABLE_FRAME_OWNER:
        rte_vector3(checked_fetch, stacked_pc);
        return;
    case FUNC_TABLE_FRAME_ENTRY:
    case FUNC_TABLE_FRAME_SUBROUTINE:
        rte_dispatch(checked_fetch, stacked_pc);
        return;
    default:
        fatal("RTE outside dispatch", g_m68k.a[7]);
    }
}

void m68k_rte(void)
{
    rte(false, 0);
}

void m68k_rte_checked(uint32_t stacked_pc)
{
    rte(true, stacked_pc);
}
