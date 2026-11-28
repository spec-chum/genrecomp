/*
 * VBlank callback vs vector-3 frame build / RTE pop, through the PRODUCTION bus clock
 * (src/bus.c bus_tick_cycles + GPGX counters) with synthetic memory handlers.
 *
 * A scanline crossing is armed so that the Nth bus access (tick) of the frame construction, or of
 * the RTE pops, crosses the VBlank line. The registered callback behaves like guest-visible code:
 * it checks the CPU/dispatcher state it observes and pushes on the stack it finds (a callback that
 * runs mid-construction would corrupt the frame). Required behaviour: the scanline/VDP accounting
 * still happens at the crossing, the callback is NOT run inside the critical section, and it runs
 * exactly once at the first tick afterwards, with consistent ownership, SR, A7 and logical-PC bias.
 * Aligned, non-fault crossings keep calling the callback immediately.
 */
#include <genrecomp/address_error.h>
#include <genrecomp/func_table.h>
#include <genrecomp/bus.h>
#include "shared.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL %s:%d: %s (scenario %s k=%u)\n", __FILE__, __LINE__, #c, scenario, arm_k);                    \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

static uint8_t s_low[0x10000], s_stack[0x10000]; /* regions $00 (vectors, data) and $FF (stack) */
static const char *scenario = "";
static unsigned arm_k;

static void direct_hook(void); /* direct recomp_m68k_interrupt() requests from inside a critical section */
static uint8_t *cell(unsigned a)
{
    return ((a >> 16) & 0xFF) == 0xFF ? &s_stack[a & 0xFFFF] : &s_low[a & 0xFFFF];
}
static unsigned h_r8(unsigned a)
{
    return *cell(a);
}
static unsigned h_r16(unsigned a)
{
    direct_hook();
    return (unsigned)(*cell(a) << 8 | *cell(a + 1));
}
static void h_w8(unsigned a, unsigned v)
{
    *cell(a) = (uint8_t)v;
}
static void h_w16(unsigned a, unsigned v)
{
    direct_hook();
    *cell(a) = (uint8_t)(v >> 8);
    *cell(a + 1) = (uint8_t)v;
}
static void install(unsigned region)
{
    cpu_memory_map *m = &m68k.memory_map[region];
    m->base = NULL;
    m->read8 = h_r8;
    m->read16 = h_r16;
    m->write8 = h_w8;
    m->write16 = h_w16;
}

/* Make the k-th bus access from now cross the VBlank scanline (production tick accounting). */
static void arm(unsigned k)
{
    status &= ~0x08;
    v_counter = 223;
    mcycles_vdp = 0;
    lines_per_frame = 262;
    m68k.cycles = 3420 - 28 * k;
}

/* ---- callback: observes state, then behaves like a guest routine using the stack it finds ---- */
enum
{
    PHASE_NORMAL,
    PHASE_HANDLER,
    PHASE_RESUMED
};
static int phase;
static unsigned cb_count, violations, handler_entry_cb, handler_entry_vblank, resume_entry_cb;
static uint32_t exp_base, orig_sp;
static uint16_t exp_mask;
static unsigned frame_intact;
static const uint8_t expect_frame[14] = {0x30, 0x15, 0, 0, 0x20, 0x01, 0x30, 0x10, 0x23, 0x03, 0xAB, 0x00, 0x10, 0x04};

static void callback(void)
{
    cb_count++;
    int ok = g_m68k.flag_S && g_m68k.int_mask == exp_mask;
    if (phase == PHASE_HANDLER)
    {
        ok = ok && g_m68k.a[7] == exp_base && func_table_frame_kind() == FUNC_TABLE_FRAME_OWNER &&
             func_table_logical_pc(0) == 0xAB000000u && !g_m68k.flag_T;
        for (unsigned i = 0; i < 14; i++)
            ok = ok && *cell(exp_base + i) == expect_frame[i];
    }
    else if (phase == PHASE_RESUMED)
    {
        ok = ok && g_m68k.a[7] == orig_sp && func_table_frame_kind() == FUNC_TABLE_FRAME_ENTRY &&
             func_table_logical_pc(0) == 0xCD000000u;
    }
    if (!ok)
        violations++;
    /* Guest-like use of the stack it finds (balanced): corrupts a half-built frame. */
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0xDEADBEEFu);
    g_m68k.a[7] += 4;
}

/* ---- Direct recomp_m68k_interrupt() requests made inside a critical section ----
 * direct_hook runs from the memory handlers: the first bus access made while g_m68k_bus_critical
 * is non-zero (and the hook is armed) issues the configured direct requests, as an untimed callback
 * or host code could. They must be queued (highest level kept), not run against the half-built or
 * half-popped frame, then delivered once by the clock at the first tick after the section. */
static int dir_armed, dir_arm_rte, dir_fired;
static uint8_t dir_levels[4];
static unsigned dir_nlevels, dir_runs, dir_violations, dir_runs_at_fire, dir_pending_at_fire;
static unsigned dir_last_level;
static uint32_t dir_a7;

static void direct_hook(void)
{
    if (!dir_armed || !g_m68k_bus_critical || dir_fired)
        return;
    dir_fired = 1;
    for (unsigned i = 0; i < dir_nlevels; i++)
        recomp_m68k_interrupt(dir_levels[i]);
    dir_runs_at_fire = dir_runs;
    dir_pending_at_fire = g_m68k_irq_pending;
}

static void dir_handler(void)
{
    dir_runs++;
    dir_last_level = g_m68k.int_mask;
    dir_a7 = g_m68k.a[7];
    if (g_m68k_bus_critical != 0 || !g_m68k.flag_S)
        dir_violations++;
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0xDEADBEEFu);
    g_m68k.a[7] += 4;
}

/* After reset_world()/sync_world(): autovectors 28-31 -> $0B00. */
static void dir_setup(void)
{
    for (unsigned v = 28; v <= 31; v++)
    {
        s_low[v * 4] = 0;
        s_low[v * 4 + 1] = 0;
        s_low[v * 4 + 2] = 0x0B;
        s_low[v * 4 + 3] = 0;
    }
    func_table_register(0x0B00, dir_handler);
    bus_set_vblank_callback(NULL);
    dir_armed = dir_arm_rte = dir_fired = 0;
    dir_nlevels = 0;
    dir_runs = dir_violations = dir_runs_at_fire = dir_pending_at_fire = dir_last_level = 0;
    dir_a7 = 0;
    m68k.cycles = 0;
    v_counter = 0;
    mcycles_vdp = 0;
    g_m68k_irq_pending = 0;
}
static void dir_request(unsigned n, uint8_t a, uint8_t b, uint8_t c)
{
    dir_nlevels = n;
    dir_levels[0] = a;
    dir_levels[1] = b;
    dir_levels[2] = c;
}

/* ---- guest stand-ins ---- */
static unsigned k_fault, k_rte, after_fault, resume_runs;
static void fn_fault(void)
{
    m68k_insn_meta(0xAB001004u, 0x3010);
    if (k_fault)
        arm(k_fault);
    else
    {
        v_counter = 0;
        mcycles_vdp = 0;
        m68k.cycles = 0;
    }
    (void)m68k_read16(0x2001);
    after_fault++;
}
static void fn_handler(void)
{
    handler_entry_cb = cb_count;
    handler_entry_vblank = (status & 0x08) != 0;
    phase = PHASE_HANDLER;
    for (unsigned i = 0; i < 14; i++)
        frame_intact += *cell(exp_base + i) == expect_frame[i];
    (void)bus_read16(0x2000); /* first tick outside the critical section */
    g_m68k.a[7] += 8;
    h_w16(g_m68k.a[7] + 2, 0xCD00);
    h_w16(g_m68k.a[7] + 4, 0x1100); /* stacked PC: aliased resume entry */
    phase = PHASE_RESUMED;
    if (k_rte)
        arm(k_rte);
    if (dir_arm_rte)
        dir_armed = 1;
    m68k_rte();
}
static void fn_resume(void)
{
    resume_entry_cb = cb_count;
    (void)bus_read16(0x2000); /* first tick after the pops */
    resume_runs++;
}
static void fn_plain(void)
{
    arm(arm_k);
    (void)m68k_read32(0x2000);
} /* two ticks */

static void reset_world(void)
{
    memset(s_low, 0, sizeof s_low);
    memset(s_stack, 0, sizeof s_stack);
    s_low[0x0C] = 0xAB;
    s_low[0x0D] = 0x00;
    s_low[0x0E] = 0x08;
    s_low[0x0F] = 0x00; /* vector 3 -> $AB000800 */
    memset(&g_m68k, 0, sizeof g_m68k);
    func_table_init();
    m68k_address_error_reset();
    g_m68k_irq_pending = 0;
    func_table_register(0x1000, fn_fault);
    func_table_register(0x0800, fn_handler);
    func_table_register(0x1100, fn_resume);
    func_table_register(0x1200, fn_plain);
    bus_set_vblank_callback(callback);
    cb_count = violations = handler_entry_cb = handler_entry_vblank = resume_entry_cb = after_fault = resume_runs =
        frame_intact = 0;
    phase = PHASE_NORMAL;
    m68k_set_sr(0x2300 | 0x03); /* supervisor, mask 3: only the VBlank callback is in play */
    g_m68k.a[7] = 0x00FF7000u;
    orig_sp = g_m68k.a[7];
    exp_base = 0x00FF7000u - 14;
    exp_mask = 3;
}

/* ---- Pending IRQ vs synchronous-exception (TRAP #0) frame build / RTE pop ----
 * A level-4 request is pending at mask 3 (set before the build, or just before the RTE). The clock
 * must not start the IRQ handler inside the critical section: it stays pending and runs exactly once
 * at the first tick after the frame is complete (or the pops are done), seeing consistent state. */
static unsigned irq_runs, irq_violations, irq_in_handler_phase;
static uint32_t sync_base;

static void irq_handler(void)
{
    irq_runs++;
    int ok = g_m68k_bus_critical == 0 && g_m68k.flag_S && g_m68k.int_mask == 4;
    if (phase == PHASE_HANDLER)
    { /* sync handler is running: frame must be complete */
        irq_in_handler_phase++;
        ok = ok && g_m68k.a[7] == sync_base && *cell(sync_base) == 0x23 && *cell(sync_base + 1) == 0x03 &&
             h_r16(sync_base + 2) == 0xAB00 && h_r16(sync_base + 4) == 0x1102;
    }
    else if (phase == PHASE_RESUMED)
    { /* after the RTE pops: original stack and SR */
        ok = ok && g_m68k.a[7] == orig_sp;
    }
    if (!ok)
        irq_violations++;
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0xDEADBEEFu);
    g_m68k.a[7] += 4; /* guest-like stack use */
}

static unsigned sync_entry_k, sync_rte_k, sync_resumed_inline;
static void fn_trap_source(void)
{
    uint32_t next = func_table_logical_pc(0x1102);
    if (sync_entry_k)
    {
        g_m68k_irq_pending = 4;
    }
    if (m68k_sync_exception(32, next, next))
        return;
    sync_resumed_inline++;
    phase = PHASE_RESUMED;
    (void)bus_read16(0x2000); /* first tick after the pops */
}
static void fn_trap_handler(void)
{
    phase = PHASE_HANDLER;
    (void)bus_read16(0x2000); /* first tick outside the critical section */
    if (sync_rte_k)
        g_m68k_irq_pending = 4; /* a request raised just before the RTE */
    phase = PHASE_HANDLER;
    if (dir_arm_rte)
        dir_armed = 1;
    m68k_rte();
}

static void sync_world(void)
{
    reset_world();
    memset(s_low + 0x80, 0, 4);
    s_low[0x80] = 0xAB;
    s_low[0x82] = 0x09; /* vector 32 -> $AB000900 */
    s_low[0x70] = 0;
    s_low[0x71] = 0;
    s_low[0x72] = 0x0A;
    s_low[0x73] = 0; /* level-4 autovector 28 -> $0A00 */
    func_table_register(0x1100, fn_trap_source);
    func_table_register(0x0900, fn_trap_handler);
    func_table_register(0x0A00, irq_handler);
    bus_set_vblank_callback(NULL);
    irq_runs = irq_violations = irq_in_handler_phase = sync_resumed_inline = 0;
    g_m68k_irq_pending = 0;
    sync_base = 0x00FF7000u - 6;
    orig_sp = 0x00FF7000u;
    m68k.cycles = 0;
    v_counter = 0;
    mcycles_vdp = 0;
}

static void check_sync_irq(void)
{
    /* Frame build: request pending from the start (every build tick is inside the critical section). */
    scenario = "sync-entry";
    sync_entry_k = 1;
    sync_rte_k = 0;
    arm_k = 0;
    sync_world();
    g_m68k.a[7] = 0x00FF7000u;
    CHECK(func_table_call(0xAB001100u));
    CHECK(sync_resumed_inline == 1);
    CHECK(irq_runs == 1 && irq_violations == 0 && irq_in_handler_phase == 1);
    CHECK(g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3 && g_m68k.flag_S);

    /* RTE pops: request raised just before the RTE; handler must run only once pops are done. */
    scenario = "sync-rte";
    sync_entry_k = 0;
    sync_rte_k = 1;
    sync_world();
    g_m68k.a[7] = 0x00FF7000u;
    CHECK(func_table_call(0xAB001100u));
    CHECK(sync_resumed_inline == 1);
    CHECK(irq_runs == 1 && irq_violations == 0 && irq_in_handler_phase == 0);
    CHECK(g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3);

    /* Outside a critical section nothing changes: an unmasked request is still taken at the next
     * tick, a masked one (level <= mask) stays pending. */
    scenario = "outside-unmasked";
    sync_world();
    g_m68k.a[7] = 0x00FF7000u;
    g_m68k_irq_pending = 4;
    phase = PHASE_NORMAL;
    (void)bus_read16(0x2000);
    CHECK(irq_runs == 1 && irq_violations == 0 && g_m68k_irq_pending == 0);
    scenario = "outside-masked";
    sync_world();
    g_m68k.a[7] = 0x00FF7000u;
    g_m68k_irq_pending = 3;
    phase = PHASE_NORMAL;
    (void)bus_read16(0x2000);
    CHECK(irq_runs == 0 && g_m68k_irq_pending == 3);
}

static void check_direct_requests(void)
{
    /* Sync TRAP frame build: 4, 6, 5 requested mid-build at mask 3 -> only 6 stays queued, nothing runs
     * inside the section, then one level-6 handler run at the handler's first tick (frame complete). */
    scenario = "direct-sync-entry";
    sync_entry_k = 0;
    sync_rte_k = 0;
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    dir_request(3, 4, 6, 5);
    dir_armed = 1;
    CHECK(func_table_call(0xAB001100u));
    CHECK(dir_fired && dir_runs_at_fire == 0 && dir_pending_at_fire == 6);
    CHECK(dir_runs == 1 && dir_last_level == 6 && dir_violations == 0 && dir_a7 == sync_base);
    CHECK(g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0 && sync_resumed_inline == 1);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3 && g_m68k.flag_S);

    /* A lower request after a higher one must not lower the queued level. */
    scenario = "direct-sync-entry-max";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    dir_request(2, 6, 4, 0);
    dir_armed = 1;
    CHECK(func_table_call(0xAB001100u));
    CHECK(dir_pending_at_fire == 6 && dir_runs == 1 && dir_last_level == 6 && dir_violations == 0);

    /* Sync RTE pops: a request made inside the pop section runs after SR/A7 are restored. */
    scenario = "direct-sync-rte";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    dir_request(2, 4, 5, 0);
    dir_arm_rte = 1;
    CHECK(func_table_call(0xAB001100u));
    CHECK(dir_fired && dir_runs_at_fire == 0 && dir_pending_at_fire == 5);
    CHECK(dir_runs == 1 && dir_last_level == 5 && dir_violations == 0 && dir_a7 == orig_sp);
    CHECK(g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0 && sync_resumed_inline == 1);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3);
    dir_arm_rte = 0;

    /* Vector-3 frame build and RTE pop, same contract. */
    scenario = "direct-v3-entry";
    k_fault = 0;
    k_rte = 0;
    reset_world();
    dir_setup();
    dir_request(2, 4, 6, 0);
    dir_armed = 1;
    CHECK(func_table_call(0x1000));
    CHECK(dir_fired && dir_runs_at_fire == 0 && dir_pending_at_fire == 6);
    CHECK(dir_runs == 1 && dir_last_level == 6 && dir_violations == 0 && dir_a7 == exp_base);
    CHECK(resume_runs == 1 && frame_intact == 14 && g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3);
    scenario = "direct-v3-rte";
    reset_world();
    dir_setup();
    dir_request(2, 5, 4, 0);
    dir_arm_rte = 1;
    CHECK(func_table_call(0x1000));
    CHECK(dir_fired && dir_runs_at_fire == 0 && dir_pending_at_fire == 5);
    CHECK(dir_runs == 1 && dir_last_level == 5 && dir_violations == 0 && dir_a7 == orig_sp);
    CHECK(resume_runs == 1 && g_m68k_irq_pending == 0 && g_m68k_bus_critical == 0);
    CHECK(g_m68k.a[7] == orig_sp && g_m68k.int_mask == 3);
    dir_arm_rte = 0;

    /* Outside a critical section the direct API is unchanged: an unmasked level runs immediately... */
    scenario = "direct-immediate";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    recomp_m68k_interrupt(6);
    CHECK(dir_runs == 1 && dir_last_level == 6 && g_m68k_irq_pending == 0 && g_m68k.int_mask == 3);
    CHECK(g_m68k.a[7] == 0x00FF7000u);
    /* ... a masked level (<= mask) is held, keeping the maximum. */
    scenario = "direct-masked";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    m68k_set_sr(0x2500);
    g_m68k_irq_pending = 6;
    recomp_m68k_interrupt(5);
    recomp_m68k_interrupt(4);
    CHECK(dir_runs == 0 && g_m68k_irq_pending == 6);
    /* Level 7 is non-maskable on every delivery path (recomp_m68k_irq_eligible): direct call, bus tick and
     * instruction boundary all take it at mask 7, exactly once, and levels 1-6 stay held at mask 7. */
    scenario = "level7-direct";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    m68k_set_sr(0x2700);
    recomp_m68k_interrupt(7);
    CHECK(dir_runs == 1 && dir_last_level == 7 && g_m68k_irq_pending == 0);
    scenario = "level7-queued-clock";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    m68k_set_sr(0x2700);
    g_m68k_irq_pending = 7;
    phase = PHASE_NORMAL;
    (void)bus_read16(0x2000);
    CHECK(dir_runs == 1 && dir_last_level == 7 && g_m68k_irq_pending == 0);
    (void)bus_read16(0x2000); /* no duplicate on later ticks */
    CHECK(dir_runs == 1);
    for (unsigned lv = 1; lv <= 6; lv++)
    { /* levels 1-6 at mask 7: held on tick and boundary */
        scenario = "levels1-6-mask7";
        sync_world();
        dir_setup();
        g_m68k.a[7] = 0x00FF7000u;
        m68k_set_sr(0x2700);
        g_m68k_irq_pending = (uint8_t)lv;
        phase = PHASE_NORMAL;
        (void)bus_read16(0x2000);
        bus_insn_begin(0x2000);
        bus_insn_end(0x2002, 0);
        CHECK(dir_runs == 0 && g_m68k_irq_pending == lv);
    }
    /* Deferred level 7 inside a critical section (mask 7): queued, then delivered once after it. */
    scenario = "level7-deferred-critical";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    m68k_set_sr(0x2700);
    phase = PHASE_NORMAL;
    g_m68k_bus_critical++;
    recomp_m68k_interrupt(7);
    g_m68k_bus_critical--;
    CHECK(dir_runs == 0 && g_m68k_irq_pending == 7);
    (void)bus_read16(0x2000);
    CHECK(dir_runs == 1 && g_m68k_irq_pending == 0);
    (void)bus_read16(0x2000);
    CHECK(dir_runs == 1);
    /* Instruction boundary: pending 7 at mask 7 is taken at bus_insn_begin; a request made while the
     * interval is live is queued and taken once at bus_insn_end. */
    scenario = "level7-insn-boundary";
    sync_world();
    dir_setup();
    g_m68k.a[7] = 0x00FF7000u;
    m68k_set_sr(0x2700);
    g_m68k_irq_pending = 7;
    phase = PHASE_NORMAL;
    bus_insn_begin(0x2000);
    CHECK(dir_runs == 1 && g_m68k_irq_pending == 0);
    recomp_m68k_interrupt(7); /* live interval: queued, not run mid-instruction */
    CHECK(dir_runs == 1 && g_m68k_irq_pending == 7);
    bus_insn_end(0x2002, 0);
    CHECK(dir_runs == 2 && g_m68k_irq_pending == 0);
    bus_insn_begin(0x2002);
    bus_insn_end(0x2004, 0);
    CHECK(dir_runs == 2);
}

int main(void)
{
    install(0x00);
    install(0xFF);

    /* Baseline: an aligned, non-fault crossing calls the callback immediately, once. */
    for (arm_k = 1; arm_k <= 2; arm_k++)
    {
        scenario = "plain";
        reset_world();
        CHECK(func_table_call(0x1200));
        CHECK(cb_count == 1 && violations == 0 && (status & 0x08) && v_counter == 224);
    }

    /* Crossing at every tick of the frame construction (7 write beats + 2 vector beats). */
    for (arm_k = 1; arm_k <= 9; arm_k++)
    {
        scenario = "frame-build";
        reset_world();
        k_fault = arm_k;
        k_rte = 0;
        CHECK(func_table_call(0x1000));
        CHECK(after_fault == 0 && resume_runs == 1);
        CHECK(handler_entry_vblank);  /* VDP/scanline accounting happened at the crossing */
        CHECK(handler_entry_cb == 0); /* ... but no callback inside the critical section */
        CHECK(frame_intact == 14);
        CHECK(cb_count == 1 && violations == 0); /* exactly once, at a consistent safe point */
        CHECK(resume_entry_cb == 1);             /* delivered at the handler's first tick, not later */
        CHECK(g_m68k.a[7] == orig_sp && g_m68k.flag_S && g_m68k.int_mask == 3);
    }

    /* Crossing at every tick of the RTE pops (word + long): callback after the state is restored. */
    for (arm_k = 1; arm_k <= 3; arm_k++)
    {
        scenario = "rte-pop";
        reset_world();
        k_fault = 0;
        k_rte = arm_k;
        CHECK(func_table_call(0x1000));
        CHECK(after_fault == 0 && resume_runs == 1);
        CHECK(resume_entry_cb == 0);             /* not during the pops / before the tail is set */
        CHECK(cb_count == 1 && violations == 0); /* once, at the resumed code's first tick */
        CHECK(g_m68k.a[7] == orig_sp && g_m68k.flag_S && g_m68k.int_mask == 3);
    }
    check_sync_irq();
    check_direct_requests();
    printf("test_address_error_bus: all scenarios passed\n");
    return 0;
}
