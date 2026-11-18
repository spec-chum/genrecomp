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

static uint32_t s_pending_base[AERR_MAX_PENDING];  /* A7 right after stacking. */
static int s_pending_count;

/* Non-zero while a vector-3 frame is being built or popped. The bus clock (bus.c) then defers
 * the VBlank callback instead of running guest-visible code against a half-built frame. */
unsigned g_m68k_bus_critical;

void m68k_address_error_reset(void) {
    s_pending_count = 0;
}

static _Noreturn void fatal(const char *reason, uint32_t value) {
    fprintf(stderr, "genrecomp: fatal address error: %s (value $%08X)\n", reason, value);
    fprintf(stderr, "context PC=$%08X SP=$%08X SR=$%04X stacked_pc=$%08X opcode=$%04X\n",
            g_m68k.pc, g_m68k.a[7], m68k_get_sr(), g_m68k.insn.stacked_pc, g_m68k.insn.opcode);
    for (int i = 0; i < 8; i++)
        fprintf(stderr, "D%d=$%08X A%d=$%08X%s", i, g_m68k.d[i], i, g_m68k.a[i],
                i == 7 ? "\n" : "  ");
    func_table_dump_stack(stderr);
    fflush(stderr);
    exit(EXIT_FAILURE);
}

_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space) {
    if (!func_table_can_unwind())
        fatal("no unwindable dispatch frame (outside dispatch or across a barrier)", address);
    if (s_pending_count >= AERR_MAX_PENDING) fatal("too many pending vector-3 frames", address);

    g_m68k.insn_live = false;      /* already charged beats stand; no completion charge or drain */
    g_m68k_bus_critical++;         /* ends right before the unwind: no bus access follows it */
    uint16_t old_sr = m68k_get_sr();
    uint8_t old_mask = g_m68k.int_mask;
    /* The SSP the stack will start from: A7 if already supervisor, else the saved bank. */
    uint32_t sp = g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp;
    /* Double fault while stacking: terminate before touching any state or memory. */
    if (sp & 1u) fatal("double fault: odd SSP while stacking the address-error frame", sp);

    uint8_t fc = (uint8_t)((g_m68k.flag_S ? 4u : 0u) | (program_space ? 2u : 1u));
    uint16_t ssw = (uint16_t)((g_m68k.insn.opcode & 0xFFE0u) | (read ? 0x10u : 0u) | fc);
    uint32_t stacked_pc = g_m68k.insn.stacked_pc;
    uint16_t opcode = g_m68k.insn.opcode;

    g_m68k.pc = stacked_pc;
    g_m68k.int_mask = 7;           /* no IRQ while the frame is being built */
    m68k_set_supervisor(true);     /* saves the user A7, selects SSP */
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
    if (target & 1u) fatal("double fault: odd vector-3 handler address", target);

    s_pending_base[s_pending_count++] = base;
    g_m68k.pc = target;
    g_m68k_bus_critical--;
    func_table_unwind_to_dispatch(target);  /* marks this activation as the frame's owner */
}

static void rte_vector3(void) {
    if (!g_m68k.flag_S) fatal("address-error RTE executed in user mode", g_m68k.a[7]);
    if (s_pending_count == 0) fatal("RTE owner without a pending vector-3 frame", g_m68k.a[7]);
    if (g_m68k.a[7] != s_pending_base[s_pending_count - 1] + 8u)
        fatal("RTE stack does not match the vector-3 frame (handler must skip 8 bytes)", g_m68k.a[7]);

    g_m68k_bus_critical++;         /* ends after the tail target is set: no bus access in between */
    uint8_t saved_mask = g_m68k.int_mask;
    g_m68k.int_mask = 7;
    uint32_t sp = g_m68k.a[7];
    uint16_t sr = bus_read16(sp);
    uint32_t pc = bus_read32(sp + 2);
    g_m68k.int_mask = saved_mask;
    if (!func_table_lookup(pc))
        fatal("RTE continuation has no registered entry", pc);

    s_pending_count--;
    (void)func_table_release_owner();
    sp += 6;
    g_m68k.a[7] = sp;
    g_m68k.ssp = sp;   /* save the popped supervisor SP before SR can select USP */
    m68k_set_sr(sr);
    g_m68k.pc = pc;
    func_table_tail_checked(pc, "unresolved address-error RTE continuation");
    g_m68k_bus_critical--;
}

void m68k_rte(void) {
    switch (func_table_frame_kind()) {
    case FUNC_TABLE_FRAME_OWNER:
        rte_vector3();
        return;
    case FUNC_TABLE_FRAME_ENTRY:
        /* Separate legacy IRQ/TRAP (or host) activation: it owns no vector-3 frame, and
         * recomp_m68k_exception/interrupt restore their own state after it returns. */
        return;
    case FUNC_TABLE_FRAME_SUBROUTINE:
        fatal("RTE in a JSR/BSR subroutine activation", g_m68k.a[7]);
    default:
        fatal("RTE outside dispatch", g_m68k.a[7]);
    }
}
