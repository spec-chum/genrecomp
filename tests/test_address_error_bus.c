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

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (scenario %s k=%u)\n", __FILE__, __LINE__, #c, scenario, arm_k); exit(1); } } while (0)

static uint8_t s_low[0x10000], s_stack[0x10000];   /* regions $00 (vectors, data) and $FF (stack) */
static const char *scenario = "";
static unsigned arm_k;

static uint8_t *cell(unsigned a) { return ((a >> 16) & 0xFF) == 0xFF ? &s_stack[a & 0xFFFF] : &s_low[a & 0xFFFF]; }
static unsigned h_r8(unsigned a) { return *cell(a); }
static unsigned h_r16(unsigned a) { return (unsigned)(*cell(a) << 8 | *cell(a + 1)); }
static void h_w8(unsigned a, unsigned v) { *cell(a) = (uint8_t)v; }
static void h_w16(unsigned a, unsigned v) { *cell(a) = (uint8_t)(v >> 8); *cell(a + 1) = (uint8_t)v; }
static void install(unsigned region) {
    cpu_memory_map *m = &m68k.memory_map[region];
    m->base = NULL; m->read8 = h_r8; m->read16 = h_r16; m->write8 = h_w8; m->write16 = h_w16;
}

/* Make the k-th bus access from now cross the VBlank scanline (production tick accounting). */
static void arm(unsigned k) {
    status &= ~0x08;
    v_counter = 223; mcycles_vdp = 0; lines_per_frame = 262;
    m68k.cycles = 3420 - 28 * k;
}

/* ---- callback: observes state, then behaves like a guest routine using the stack it finds ---- */
enum { PHASE_NORMAL, PHASE_HANDLER, PHASE_RESUMED };
static int phase;
static unsigned cb_count, violations, handler_entry_cb, handler_entry_vblank, resume_entry_cb;
static uint32_t exp_base, orig_sp;
static uint16_t exp_mask;
static unsigned frame_intact;
static const uint8_t expect_frame[14] = { 0x30, 0x15, 0, 0, 0x20, 0x01, 0x30, 0x10, 0x23, 0x03, 0xAB, 0x00, 0x10, 0x04 };

static void callback(void) {
    cb_count++;
    int ok = g_m68k.flag_S && g_m68k.int_mask == exp_mask;
    if (phase == PHASE_HANDLER) {
        ok = ok && g_m68k.a[7] == exp_base && func_table_frame_kind() == FUNC_TABLE_FRAME_OWNER
             && func_table_logical_pc(0) == 0xAB000000u && !g_m68k.flag_T;
        for (unsigned i = 0; i < 14; i++) ok = ok && *cell(exp_base + i) == expect_frame[i];
    } else if (phase == PHASE_RESUMED) {
        ok = ok && g_m68k.a[7] == orig_sp && func_table_frame_kind() == FUNC_TABLE_FRAME_ENTRY
             && func_table_logical_pc(0) == 0xCD000000u;
    }
    if (!ok) violations++;
    /* Guest-like use of the stack it finds (balanced): corrupts a half-built frame. */
    g_m68k.a[7] -= 4; bus_write32(g_m68k.a[7], 0xDEADBEEFu); g_m68k.a[7] += 4;
}

/* ---- guest stand-ins ---- */
static unsigned k_fault, k_rte, after_fault, resume_runs;
static void fn_fault(void) {
    m68k_insn_meta(0xAB001004u, 0x3010);
    if (k_fault) arm(k_fault); else { v_counter = 0; mcycles_vdp = 0; m68k.cycles = 0; }
    (void)m68k_read16(0x2001);
    after_fault++;
}
static void fn_handler(void) {
    handler_entry_cb = cb_count; handler_entry_vblank = (status & 0x08) != 0;
    phase = PHASE_HANDLER;
    for (unsigned i = 0; i < 14; i++) frame_intact += *cell(exp_base + i) == expect_frame[i];
    (void)bus_read16(0x2000);                       /* first tick outside the critical section */
    g_m68k.a[7] += 8;
    h_w16(g_m68k.a[7] + 2, 0xCD00); h_w16(g_m68k.a[7] + 4, 0x1100);   /* stacked PC: aliased resume entry */
    phase = PHASE_RESUMED;
    if (k_rte) arm(k_rte);
    m68k_rte();
}
static void fn_resume(void) {
    resume_entry_cb = cb_count;
    (void)bus_read16(0x2000);                       /* first tick after the pops */
    resume_runs++;
}
static void fn_plain(void) { arm(arm_k); (void)m68k_read32(0x2000); }   /* two ticks */

static void reset_world(void) {
    memset(s_low, 0, sizeof s_low); memset(s_stack, 0, sizeof s_stack);
    s_low[0x0C] = 0xAB; s_low[0x0D] = 0x00; s_low[0x0E] = 0x08; s_low[0x0F] = 0x00;   /* vector 3 -> $AB000800 */
    memset(&g_m68k, 0, sizeof g_m68k);
    func_table_init(); m68k_address_error_reset(); g_m68k_irq_pending = 0;
    func_table_register(0x1000, fn_fault); func_table_register(0x0800, fn_handler);
    func_table_register(0x1100, fn_resume); func_table_register(0x1200, fn_plain);
    bus_set_vblank_callback(callback);
    cb_count = violations = handler_entry_cb = handler_entry_vblank = resume_entry_cb = after_fault = resume_runs = frame_intact = 0;
    phase = PHASE_NORMAL;
    m68k_set_sr(0x2300 | 0x03);                     /* supervisor, mask 3: only the VBlank callback is in play */
    g_m68k.a[7] = 0x00FF7000u; orig_sp = g_m68k.a[7];
    exp_base = 0x00FF7000u - 14; exp_mask = 3;
}

int main(void) {
    install(0x00); install(0xFF);

    /* Baseline: an aligned, non-fault crossing calls the callback immediately, once. */
    for (arm_k = 1; arm_k <= 2; arm_k++) {
        scenario = "plain"; reset_world();
        CHECK(func_table_call(0x1200));
        CHECK(cb_count == 1 && violations == 0 && (status & 0x08) && v_counter == 224);
    }

    /* Crossing at every tick of the frame construction (7 write beats + 2 vector beats). */
    for (arm_k = 1; arm_k <= 9; arm_k++) {
        scenario = "frame-build"; reset_world(); k_fault = arm_k; k_rte = 0;
        CHECK(func_table_call(0x1000));
        CHECK(after_fault == 0 && resume_runs == 1);
        CHECK(handler_entry_vblank);                 /* VDP/scanline accounting happened at the crossing */
        CHECK(handler_entry_cb == 0);                /* ... but no callback inside the critical section */
        CHECK(frame_intact == 14);
        CHECK(cb_count == 1 && violations == 0);     /* exactly once, at a consistent safe point */
        CHECK(resume_entry_cb == 1);                 /* delivered at the handler's first tick, not later */
        CHECK(g_m68k.a[7] == orig_sp && g_m68k.flag_S && g_m68k.int_mask == 3);
    }

    /* Crossing at every tick of the RTE pops (word + long): callback after the state is restored. */
    for (arm_k = 1; arm_k <= 3; arm_k++) {
        scenario = "rte-pop"; reset_world(); k_fault = 0; k_rte = arm_k;
        CHECK(func_table_call(0x1000));
        CHECK(after_fault == 0 && resume_runs == 1);
        CHECK(resume_entry_cb == 0);                 /* not during the pops / before the tail is set */
        CHECK(cb_count == 1 && violations == 0);     /* once, at the resumed code's first tick */
        CHECK(g_m68k.a[7] == orig_sp && g_m68k.flag_S && g_m68k.int_mask == 3);
    }
    printf("test_address_error_bus: all scenarios passed\n");
    return 0;
}
