/*
 * Recomp CPU state — the M68K registers your recompiled code uses.
 *
 * This is completely separate from Genesis Plus GX's M68K emulation.
 * In a recomp, YOUR native C code IS the CPU. This struct just holds
 * the register file so recompiled instructions can read/write D0-D7,
 * A0-A7, flags, etc.
 */

#include "genrecomp/m68k.h"
#include "genrecomp/bus.h"
#include "genrecomp/func_table.h"
#include "genrecomp/address_error.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

M68kContext g_m68k;

static void recomp_m68k_reset_state(void)
{
    memset(&g_m68k, 0, sizeof(g_m68k));

    /* Power-on defaults: supervisor mode, all interrupts masked */
    g_m68k.flag_S = true;
    g_m68k.int_mask = 7;
}

void recomp_m68k_reset_from_vectors(uint32_t ssp, uint32_t pc)
{
    recomp_m68k_reset_state();
    g_m68k.ssp = g_m68k.a[7] = ssp;
    g_m68k.pc = pc;
}

void recomp_m68k_reset(void)
{
    recomp_m68k_reset_state();
    /* Read initial SSP and PC from vector table (ROM addresses 0x000000-0x000007) */
    g_m68k.ssp = bus_read32(0x000000);
    g_m68k.pc = bus_read32(0x000004);
    g_m68k.a[7] = g_m68k.ssp;
    g_m68k.cycles = 0;
    g_m68k.target_cycles = 0;
}

_Noreturn void recomp_m68k_privilege_violation(uint32_t address)
{
    fprintf(stderr,
            "genrecomp: privilege violation at $%06X (SR=$%04X): "
            "architectural privilege exceptions are not implemented\n",
            address, m68k_get_sr());
    exit(EXIT_FAILURE);
}

void recomp_m68k_exception(uint8_t vector)
{
    /*
     * M68K exception processing:
     * 1. Switch to supervisor mode
     * 2. Push PC and SR on supervisor stack
     * 3. Load new PC from vector table
     * 4. Dispatch to handler via func_table_call_interrupt
     *
     * For TRAP instructions (vectors 32-47), the handler is called
     * directly. The handler saves/restores registers and ends with RTE,
     * which pops the saved PC and SR from the stack.
     */
    uint16_t old_sr = m68k_get_sr();

    /* Select the supervisor stack and disable tracing in the handler. */
    m68k_set_supervisor(true);
    g_m68k.flag_T = false;

    /* Push PC (long) then SR (word) onto supervisor stack */
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], g_m68k.pc);
    g_m68k.a[7] -= 2;
    bus_write16(g_m68k.a[7], old_sr);

    /* Load new PC from vector table */
    uint32_t handler_addr = bus_read32((uint32_t)vector * 4);
    g_m68k.pc = handler_addr;

    /* Update SSP */
    g_m68k.ssp = g_m68k.a[7];

    /* Dispatch to the handler function. Its RTE at this A7 returns here without
     * popping (see func_table_call_interrupt), so we clean up the exception
     * frame we pushed above. */
    g_m68k.insn_defer = false;
    func_table_call_interrupt(handler_addr);

    /* Pop the exception frame: SR (word) then PC (long) */
    uint16_t restored_sr = bus_read16(g_m68k.a[7]);
    g_m68k.a[7] += 2;
    g_m68k.pc = bus_read32(g_m68k.a[7]);
    g_m68k.a[7] += 4;
    /* Save the popped supervisor SP before SR can select the user bank. */
    g_m68k.ssp = g_m68k.a[7];
    m68k_set_sr(restored_sr);
}

uint8_t g_m68k_irq_pending; /* highest requested level not yet taken */
m68k_delivery_fn_t g_m68k_deliver_boundary;
m68k_irq_trace_fn_t g_m68k_irq_trace;

/* Shared by every delivery path: levels 1-6 need level > SR mask, level 7 is non-maskable (taken even at
 * mask 7). Level 0 is no request. A request level is not the physical IPL; the mask comparison is the only gate. */
bool recomp_m68k_irq_eligible(uint8_t level)
{
    return level != 0 && (level == 7 || level > g_m68k.int_mask);
}

void recomp_m68k_deliver_irq(uint8_t level)
{
    /* Queue requests during an instruction, while the boundary callback runs, or inside an
     * exception-frame critical section (half-built or half-popped frame). The highest level is kept;
     * the bus clock or instruction boundary delivers it once the section has ended. */
    if (g_m68k.insn_live || g_m68k.insn_defer || g_m68k.irq_deferred || g_m68k_bus_critical)
    {
        if (level > g_m68k_irq_pending)
            g_m68k_irq_pending = level;
        m68k_delivery_fn_t fn = g_m68k_deliver_boundary ? g_m68k_deliver_boundary : recomp_m68k_deliver_boundary;
        if (g_m68k_irq_pending)
            g_m68k.deliver_on_unmask = fn;
        if (recomp_m68k_irq_eligible(g_m68k_irq_pending))
            g_m68k.deliver_boundary = fn;
        return;
    }
    /* Masked (SR I2-I0 >= level, level 7 excepted): remember it; the bus
     * clock or instruction boundary takes it as soon as the mask drops. */
    if (!recomp_m68k_irq_eligible(level))
    {
        if (level > g_m68k_irq_pending)
            g_m68k_irq_pending = level;
        if (g_m68k_irq_pending)
            g_m68k.deliver_on_unmask = g_m68k_deliver_boundary ? g_m68k_deliver_boundary : recomp_m68k_deliver_boundary;
        return;
    }
    if (g_m68k_irq_pending <= level)
        g_m68k_irq_pending = 0;
    if (g_m68k_irq_trace)
        g_m68k_irq_trace(M68K_IRQ_TRACE_ACCEPT, level);

    /* The hardware stacks PC and SR and RTE restores them; the handler
     * saves any registers it uses. Recompiled code is interrupted in the
     * middle of a bus access, possibly between setting flags and branching
     * on them, so everything is restored here, not only what RTE would. */
    M68kContext saved = g_m68k;
    m68k_set_supervisor(true);
    g_m68k.flag_T = false;
    g_m68k.int_mask = level;
    func_table_call_interrupt(bus_read32((uint32_t)(24 + level) * 4));
    m68k_delivery_fn_t boundary = g_m68k.deliver_boundary;
    m68k_delivery_fn_t on_unmask = g_m68k.deliver_on_unmask;
    g_m68k = saved;
    g_m68k.deliver_boundary = boundary;
    g_m68k.deliver_on_unmask = on_unmask;
}

void recomp_m68k_deliver_boundary(void)
{
    if (g_m68k.insn_live || g_m68k.insn_defer || g_m68k.irq_deferred || g_m68k_bus_critical)
        return;
    if (g_m68k_deliver_boundary)
    {
        g_m68k_deliver_boundary();
        return;
    }
    if (recomp_m68k_irq_eligible(g_m68k_irq_pending))
        recomp_m68k_deliver_irq(g_m68k_irq_pending);
    g_m68k.deliver_on_unmask = g_m68k_irq_pending ? recomp_m68k_deliver_boundary : NULL;
    g_m68k.deliver_boundary = recomp_m68k_irq_eligible(g_m68k_irq_pending) ? recomp_m68k_deliver_boundary : NULL;
}

void recomp_m68k_interrupt(uint8_t level)
{
    if (g_m68k_irq_trace && level > g_m68k_irq_pending)
        g_m68k_irq_trace(M68K_IRQ_TRACE_REQUEST, level);
    recomp_m68k_deliver_irq(level);
}
