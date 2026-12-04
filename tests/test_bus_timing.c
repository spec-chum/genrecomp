/*
 * Opt-in instruction intervals (bus_insn_begin / bus_insn_end) through the PRODUCTION bus clock
 * (src/bus.c bus_clock + GPGX counters), the production IRQ adapter (recomp_m68k_interrupt) and
 * the production vector-3 runtime, with synthetic memory handlers and handwritten stand-ins for
 * the instructions (no generator involvement). Stand-in cycle counts are the documented 68000
 * figures, stated independently of the implementation: MOVEQ/ADDQ.W Dn = 4, DBcc taken 10 /
 * expired 14, MOVE.L (An),(An) = 20 (four data beats x 4 = 16 charged by the bus + 4 extra).
 * Master clock = 7 x CPU clock; a data beat = 28 master clocks. No claim of exact hardware timing.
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
            printf("FAIL %s:%d: %s (scenario %s k=%u)\n", __FILE__, __LINE__, #c, scenario, k_cur);                    \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define SRC 0xFF0000u
#define DST 0xFF0010u
static uint8_t s_low[0x10000], s_ram[0x10000];
static const char *scenario = "";
static unsigned k_cur;
static unsigned data_beats, vector_beats;
static void (*access_hook)(unsigned a);

static uint8_t *cell(unsigned a)
{
    return ((a >> 16) & 0xFF) == 0xFF ? &s_ram[a & 0xFFFF] : &s_low[a & 0xFFFF];
}
static void note(unsigned a)
{
    if (((a >> 16) & 0xFF) == 0xFF)
        data_beats++;
    else
        vector_beats++;
    if (access_hook)
        access_hook(a);
}
static unsigned h_r8(unsigned a)
{
    note(a);
    return *cell(a);
}
static unsigned h_r16(unsigned a)
{
    note(a);
    return (unsigned)(*cell(a) << 8 | *cell(a + 1));
}
static void h_w8(unsigned a, unsigned v)
{
    note(a);
    *cell(a) = (uint8_t)v;
}
static void h_w16(unsigned a, unsigned v)
{
    note(a);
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
static uint32_t ram32(unsigned a)
{
    return (uint32_t)cell(a)[0] << 24 | cell(a)[1] << 16 | cell(a)[2] << 8 | cell(a)[3];
}

/* Zero the clock, or arm it so that the k-th data beat (extra = 0) crosses the VBlank line. */
static void clock_zero(void)
{
    status &= ~0x08;
    v_counter = 0;
    mcycles_vdp = 0;
    lines_per_frame = 262;
    m68k.cycles = 0;
}
static void arm_beat(unsigned k)
{
    status &= ~0x08;
    v_counter = 223;
    mcycles_vdp = 0;
    lines_per_frame = 262;
    m68k.cycles = 3420 - 28 * k;
}

/* ---- observers ---- */
typedef struct
{
    unsigned hits;
    uint32_t d0, dest, boundary_pc;
    unsigned data_beats, cycles, vcounter, vblank;
    int active;
} Snap;
static Snap irq, vb;
static unsigned cb_irq_request; /* VBlank callback asks for IRQ6 */
static void snap(Snap *s)
{
    s->hits++;
    s->d0 = g_m68k.d[0];
    s->dest = ram32(DST);
    s->boundary_pc = bus_insn_boundary_pc();
    s->data_beats = data_beats;
    s->cycles = (unsigned)m68k.cycles;
    s->vcounter = v_counter;
    s->vblank = (status & 0x08) != 0;
    s->active = bus_insn_active();
}
static void irq6_handler(void)
{
    snap(&irq);
}
static void vblank_cb(void)
{
    snap(&vb);
    if (cb_irq_request)
        recomp_m68k_interrupt(6);
}

static void vblank_with_timed_work(void)
{
    snap(&vb);
    recomp_m68k_interrupt(6);
    bus_insn_begin(0xEF000800u);
    (void)bus_read16(SRC);
    bus_insn_end(0xEF000802u, 0);
    CHECK(irq.hits == 0); /* neither the nested boundary nor its bus read may drain */
}

static void reset_world(void)
{
    memset(s_low, 0, sizeof s_low);
    memset(s_ram, 0, sizeof s_ram);
    s_low[0x78] = 0;
    s_low[0x79] = 0;
    s_low[0x7A] = 0x03;
    s_low[0x7B] = 0x00; /* vector 30 (IRQ6) -> $300 */
    s_low[0x0C] = 0;
    s_low[0x0D] = 0;
    s_low[0x0E] = 0x08;
    s_low[0x0F] = 0x00; /* vector 3 -> $800 */
    memset(&g_m68k, 0, sizeof g_m68k);
    func_table_init();
    m68k_address_error_reset();
    bus_insn_reset();
    g_m68k_irq_pending = 0;
    bus_set_vblank_callback(NULL);
    access_hook = NULL;
    cb_irq_request = 0;
    func_table_register(0x300, irq6_handler);
    m68k_set_sr(0x2000);
    g_m68k.a[7] = 0x00FF7000u;
    cell(SRC)[0] = 0x11;
    cell(SRC)[1] = 0x22;
    cell(SRC)[2] = 0x33;
    cell(SRC)[3] = 0x44;
    memset(cell(DST), 0xAA, 4);
    data_beats = vector_beats = 0;
    memset(&irq, 0, sizeof irq);
    memset(&vb, 0, sizeof vb);
    clock_zero();
}

/* ---- stand-in instructions ---- */
static void st_moveq(uint32_t pc, int r, uint32_t v)
{
    bus_insn_begin(pc);
    g_m68k.d[r] = v;
    bus_insn_end(pc + 2, 4);
}
static void st_addqw(uint32_t pc, int r)
{
    bus_insn_begin(pc);
    g_m68k.d[r] = (g_m68k.d[r] & 0xFFFF0000u) | ((g_m68k.d[r] + 1) & 0xFFFF);
    bus_insn_end(pc + 2, 4);
}
static bool st_dbra(uint32_t pc, int r, uint32_t target)
{
    bus_insn_begin(pc);
    int16_t c = (int16_t)(uint16_t)g_m68k.d[r] - 1;
    g_m68k.d[r] = (g_m68k.d[r] & 0xFFFF0000u) | (uint16_t)c;
    bool taken = c != -1;
    bus_insn_end(taken ? target : pc + 4, taken ? 10 : 14);
    return taken;
}
static void st_movel_mem(uint32_t pc)
{ /* MOVE.L (A0),(A1): 4 data beats + 4 extra cycles */
    bus_insn_begin(pc);
    uint32_t v = bus_read32(g_m68k.a[0]);
    bus_write32(g_m68k.a[1], v);
    bus_insn_end(pc + 2, 20 - 4 * 4);
}
static void set_ab(void)
{
    g_m68k.a[0] = SRC;
    g_m68k.a[1] = DST;
}

/* backend-requested interrupt during the 2nd data beat */
static void request_irq_hook(unsigned a)
{
    if (data_beats == 2 && (a >> 16) == 0xFF)
        recomp_m68k_interrupt(6);
}

/* ---- vector-3 fault inside a timed interval ---- */
static unsigned cb_at_handler, hits_at_handler, cyc_after_read, cyc_at_handler, after_fault, resumed;
static int active_at_handler;
static uint32_t pc_at_handler;
static void fn_fault(void)
{
    bus_insn_begin(0x1000);
    m68k_insn_meta(0x1004, 0x3010);
    arm_beat(1);
    (void)bus_read16(SRC);    /* crosses VBlank: deferred (live interval) */
    recomp_m68k_interrupt(6); /* queued; masked by SR anyway */
    cyc_after_read = (unsigned)m68k.cycles;
    (void)m68k_read16(0x2001); /* odd: vector 3, never returns */
    after_fault++;
    bus_insn_end(0x1006, 4); /* must not run */
}
static void fn_handler(void)
{
    cb_at_handler = vb.hits;
    hits_at_handler = irq.hits;
    active_at_handler = bus_insn_active();
    cyc_at_handler = (unsigned)m68k.cycles;
    pc_at_handler = bus_insn_boundary_pc();
    (void)bus_read16(SRC); /* first tick after the critical section: legacy delivery */
    g_m68k.a[7] += 8;
    m68k_rte();
}
static void fn_resume(void)
{
    st_moveq(0x1004, 2, 7);
    resumed++;
}

/* ---- VBlank callback that runs across a frame boundary (and a second VBlank line) ----
 * Guest code inside a callback makes many bus accesses. The hardware clock must keep advancing: scanlines and
 * the frame counter move, the frame is flushed and rebased exactly once, and m68k.cycles never runs a line ahead
 * of mcycles_vdp. No guest callback or IRQ is delivered while the callback runs; the second VBlank is queued and
 * delivered once, after it returns. */
/* The frame-end flush is counted, not mixed: audio hardware is not initialised in this test, so the executable
 * links the real src/bus.c through tests/bus_with_audio_probe.c, which routes bus.c's audio_update() call to a
 * counter. The production bus still decides WHEN the flush happens. */
extern unsigned g_bus_test_audio_flushes;
#define audio_flushes g_bus_test_audio_flushes
#define SPAN_ACCESSES                                                                                                  \
    34000u /* 952000 mclk = 278 lines from line 224: frame end at +38, VBlank again at +262, next frame end (+300) not \
              reached */
static unsigned span_entries, span_depth, span_max_depth, span_wraps, span_second_vblank, span_ahead_max;
static unsigned span_irq_hits_inside, span_flag_seen_after_second;
static unsigned span_cycles_at_entry, span_rebased;
static void vblank_span(void)
{
    span_entries++;
    span_depth++;
    if (span_depth > span_max_depth)
        span_max_depth = span_depth;
    if (span_entries == 1)
    {
        snap(&vb);
        span_cycles_at_entry = (unsigned)m68k.cycles;
        g_m68k_irq_pending = 6; /* deliverable (mask 0), but the bus clock must not deliver it while this
                                 * callback runs. (An explicit recomp_m68k_interrupt() call from an untimed
                                 * callback keeps its legacy behaviour and is not exercised here.) */
        unsigned prev_v = v_counter, prev_mv = (unsigned)mcycles_vdp;
        for (unsigned i = 0; i < SPAN_ACCESSES; i++)
        {
            (void)bus_read16(SRC);
            if (v_counter < prev_v)
            {
                span_wraps++;
                span_rebased += prev_mv + 3420u;
            } /* one 28 mclk access moves at most one line */
            prev_mv = (unsigned)mcycles_vdp;
            if (v_counter == 224 && prev_v != 224)
            {
                span_second_vblank++;
                span_flag_seen_after_second += (status & 0x08) != 0;
            }
            prev_v = v_counter;
            unsigned ahead = (unsigned)(m68k.cycles - mcycles_vdp);
            if (ahead > span_ahead_max)
                span_ahead_max = ahead;
        }
        span_irq_hits_inside = irq.hits;
    }
    span_depth--;
}

/* ---- VBlank callback during a timed RTS pop: nested call/return + tail dispatch ----
 * The callback runs guest code through the real dispatcher (func_table_call) at the boundary that
 * closes the outer RTS, before the outer continuation decision is applied. */
static unsigned re_seq, re_cb_seq, re_alias_seq, re_dest_seq;
static unsigned re_cb, re_nested_ret, re_tail_hit, re_alias_hit, re_dest_hit, re_tail_a7, re_cb_a7;
static uint32_t re_resume_lpc, re_dest_lpc;
static uint32_t re_rts_word;
static void re_put32(unsigned a, uint32_t v)
{
    cell(a)[0] = v >> 24;
    cell(a)[1] = v >> 16;
    cell(a)[2] = v >> 8;
    cell(a)[3] = (uint8_t)v;
}
static void re_nested_sub(void)
{
    re_put32(g_m68k.a[7], 0x44005006u);
    func_table_rts_timed(0x6000, 8);
}
static void re_cb_entry(void)
{ /* nested guest code, bias $77000000 */
    re_cb++;
    re_cb_seq = ++re_seq;
    re_cb_a7 = g_m68k.a[7];
    CHECK(func_table_logical_pc(0x5000) == 0x77005000u);
    func_table_jsr_timed(0x6000, func_table_logical_pc(0x5006), func_table_logical_pc(0x5000), 12);
    re_nested_ret++; /* alias return: inline, bias moved */
    CHECK(func_table_logical_pc(0x5006) == 0x44005006u);
    func_table_tail(0xAB005200u); /* leaves a stale s_tail behind */
}
static void re_tail_target(void)
{
    re_tail_hit++;
    re_tail_a7 = g_m68k.a[7];
    CHECK(func_table_logical_pc(0x5200) == 0xAB005200u);
}
static void re_vblank(void)
{
    CHECK(func_table_call(0x77005000u));
}
static void re_caller(void)
{ /* outer caller, bias $11000000 */
    func_table_jsr_timed(0x2000, func_table_logical_pc(0x1006), func_table_logical_pc(0x1000), 12);
    re_alias_hit++;
    re_alias_seq = ++re_seq;
    re_resume_lpc = func_table_logical_pc(0x1006);
}
static void re_outer_rts(void)
{
    re_put32(g_m68k.a[7], re_rts_word);
    arm_beat(re_rts_word == 0x22001006u ? 1 : 2); /* VBlank crosses during the stack pop */
    func_table_rts_timed(0x2000, 8);
}
static void re_dest(void)
{
    re_dest_hit++;
    re_dest_seq = ++re_seq;
    re_dest_lpc = func_table_logical_pc(0x4000);
}
static void re_run(const char *name, uint32_t word)
{
    scenario = name;
    reset_world();
    bus_set_vblank_callback(re_vblank);
    re_seq = re_cb_seq = re_alias_seq = re_dest_seq = 0;
    re_cb = re_nested_ret = re_tail_hit = re_alias_hit = re_dest_hit = 0;
    re_resume_lpc = re_dest_lpc = 0;
    re_rts_word = word;
    func_table_register(0x1000, re_caller);
    func_table_register(0x2000, re_outer_rts);
    func_table_register(0x4000, re_dest);
    func_table_register(0x5000, re_cb_entry);
    func_table_register(0x5200, re_tail_target);
    func_table_register(0x6000, re_nested_sub);
    unsigned a7 = g_m68k.a[7] = 0x00FF7000u;
    CHECK(func_table_call(0x11001000u));
    CHECK(re_cb == 1 && re_nested_ret == 1 && re_tail_hit == 1); /* callback ran once, fully */
    CHECK(re_cb_a7 == a7 && re_tail_a7 == a7);                   /* outer pop already applied */
    CHECK(g_m68k.a[7] == a7 && !bus_insn_active());
}

/* Compare at the same physical phase, not at the same polling iteration. The expected words
 * cover the first reference and timed H/V reads and the former line-crossing samples. */
static void check_hv_phase(void)
{
    static const struct
    {
        unsigned pal, width_reg, line, phase, value;
    } cases[] = {{0, 0x8C00, 159, 3256, 0x9F7C}, {0, 0x8C00, 159, 3312, 0x9F7F}, {0, 0x8C00, 160, 4, 0xA085},
                 {1, 0x8C81, 132, 3258, 0x849A}, {1, 0x8C81, 132, 3314, 0x849E}, {1, 0x8C81, 133, 6, 0x85A5}};
    scenario = "hv-phase";
    system_hw = SYSTEM_MD;
    for (k_cur = 0; k_cur < sizeof cases / sizeof cases[0]; ++k_cur)
    {
        reset_world();
        vdp_pal = cases[k_cur].pal;
        vdp_reset();
        m68k.memory_map[0xC0].read16 = vdp_read_word;
        lines_per_frame = vdp_pal ? 313 : 262;
        vdp_68k_ctrl_w(0x8004);
        vdp_68k_ctrl_w(0x8104);
        vdp_68k_ctrl_w(cases[k_cur].width_reg);
        /* For the early reads, the operand beat itself enters the next line. */
        v_counter = cases[k_cur].line - 1;
        mcycles_vdp = 3420;
        m68k.cycles = 3420 + 3420 + cases[k_cur].phase - 28;
        if (cases[k_cur].phase >= 28)
        {
            ++v_counter;
            mcycles_vdp += 3420;
        }
        CHECK(bus_read16(0xC00008) == cases[k_cur].value);
        CHECK(v_counter == cases[k_cur].line);
        CHECK(m68k.cycles - mcycles_vdp == cases[k_cur].phase);
    }
}

/* Six VRAM writes late in an active line. Four enter the FIFO, the fifth waits for the
 * last in-line slot, and the sixth stalls across the line boundary. Values are the H32/H40
 * slot clocks rounded up to a 7-master-clock CPU boundary, not measured cycle totals. */
static void check_fifo_stalls(bool timed)
{
    static const unsigned fifth[] = {3374, 3381};
    static const unsigned sixth[] = {3934, 4242};
    scenario = timed ? "vdp-fifo-timed" : "vdp-fifo-legacy";
    bus_set_fifo_timing(timed);
    system_hw = SYSTEM_MD;
    vdp_pal = 0;
    for (k_cur = 0; k_cur < 2; k_cur++)
    {
        reset_world();
        vdp_reset();
        memset(fifo_cycles, 0, sizeof fifo_cycles);
        zstate = 0;
        m68k.memory_map[0xC0].write16 = vdp_write_word;
        vdp_68k_ctrl_w(0x8004);
        vdp_68k_ctrl_w(0x8144);
        vdp_68k_ctrl_w(k_cur ? 0x8C81 : 0x8C00);
        vdp_68k_ctrl_w(0x8F02);
        vdp_68k_ctrl_w(0x4000); /* VRAM write, address 0 */
        vdp_68k_ctrl_w(0x0000);
        status &= ~8;
        v_counter = 10;
        m68k.cycles = 3200;
        for (unsigned i = 1; i <= 4; ++i)
        {
            bus_write16(0xC00000, (uint16_t)i);
            CHECK(m68k.cycles == 3200 + 28 * i);
        }
        bus_write16(0xC00000, 5);
        CHECK(m68k.cycles == fifth[k_cur]);
        bus_write16(0xC00000, 6);
        CHECK(m68k.cycles == sixth[k_cur]);
        CHECK(v_counter == (timed ? 11 : 10));
        CHECK(mcycles_vdp == (timed ? 3420 : 0));
        (void)bus_read16(SRC);
        CHECK(v_counter == 11 && mcycles_vdp == 3420);
    }
}

#ifdef GENRECOMP_GPGX_DMA_SLOTS
static void check_fifo_visibility(void)
{
    scenario = "vdp-fifo-visibility";
    reset_world();
    system_hw = SYSTEM_MD;
    vdp_pal = 0;
    vdp_reset();
    memset(fifo_cycles, 0, sizeof fifo_cycles);
    zstate = 0;
    m68k.memory_map[0xC0].write16 = vdp_write_word;
    vdp_68k_ctrl_w(0x8004);
    vdp_68k_ctrl_w(0x8144);
    vdp_68k_ctrl_w(0x8C00);
    vdp_68k_ctrl_w(0x8F03); /* second VRAM word has an odd address */
    vdp_68k_ctrl_w(0x4000);
    vdp_68k_ctrl_w(0x0000);
    status &= ~8;
    v_counter = 10;
    m68k.cycles = 100;
    CHECK(bus_set_fifo_visibility(true));
    bus_write16(0xC00000, 0x1122);
    bus_write16(0xC00000, 0x3344);
    bus_write16(0xC00004, 0xC002); /* CRAM word 1 */
    bus_write16(0xC00004, 0x0000);
    bus_write16(0xC00000, 0x000E);
    bus_write16(0xC00004, 0x4000); /* VSRAM word 0 */
    bus_write16(0xC00004, 0x0010);
    bus_write16(0xC00000, 0xABCD);
    CHECK(*(uint16 *)&vram[0] == 0 && *(uint16 *)&vram[2] == 0);
    CHECK(*(uint16 *)&cram[2] == 0 && *(uint16 *)&vsram[0] == 0);
    m68k.cycles = 509;
    bus_sync_reset_clock();
    CHECK(*(uint16 *)&vram[0] == 0);
    m68k.cycles = 510;
    bus_sync_reset_clock();
    CHECK(*(uint16 *)&vram[0] == 0x1122 && *(uint16 *)&vram[2] == 0);
    m68k.cycles = 970;
    bus_sync_reset_clock();
    CHECK(*(uint16 *)&vram[2] == 0x4433 && *(uint16 *)&cram[2] == 0);
    m68k.cycles = 1130;
    bus_sync_reset_clock();
    CHECK(*(uint16 *)&cram[2] == 7 && *(uint16 *)&vsram[0] == 0);
    m68k.cycles = 1450;
    bus_sync_reset_clock();
    CHECK(*(uint16 *)&vsram[0] == 0xABCD);

    /* At the sixth store the oldest slot belongs to the next scanline. The
     * post-stall catch-up must commit both due entries, but no later ones. */
    check_fifo_stalls(true);
    CHECK(*(uint16 *)&vram[0] == 1 && *(uint16 *)&vram[2] == 2 && *(uint16 *)&vram[4] == 0);
    CHECK(bus_set_fifo_visibility(false));
}
#endif

static uint8_t s_defer_irq_seen;
static void irq6_touch_dst_byte(void)
{
    snap(&irq);
    s_defer_irq_seen = *cell(DST);
    *cell(DST) |= 0x80u;
}
static bool s_defer_fault_flag;
static void fn_defer_fault_handler(void)
{
    s_defer_fault_flag = g_m68k.insn_defer;
    g_m68k.a[7] += 8u;
    m68k_rte();
}
static void fn_defer_fault_body(void)
{
    m68k_insn_defer_begin();
    m68k_insn_meta(0x1002u, 0x3010u);
    (void)m68k_read16(DST + 1u);
    m68k_insn_defer_end();
}
static void fn_defer_fault_resume(void)
{
    g_m68k.d[3] = 0x42u;
}

static void check_default_insn_defer(void)
{
    /* 1. RMW across a real VBlank crossing: bus accounting runs on beat 2, delivery waits until m68k_insn_defer_end().
     */
    scenario = "default-defer-rmw";
    reset_world();
    func_table_register(0x300, irq6_touch_dst_byte);
    bus_set_vblank_callback(vblank_cb);
    cb_irq_request = 1;
    *cell(DST) = 0x00u;
    s_defer_irq_seen = 0xFFu;
    arm_beat(2); /* beat 1 (read8) stays in active display; beat 2 (write8) crosses VBlank */
    m68k_insn_defer_begin();
    uint8_t v = bus_read8(DST);
    bus_write8(DST, (uint8_t)(v | 0x01u));
    CHECK(vb.hits == 0 && irq.hits == 0); /* deferred until instruction completes */
    CHECK((status & 0x08) != 0);          /* bus accounting ran normally on beat 2 */
    CHECK(*cell(DST) == 0x01u);           /* write completed before IRQ6 */
    m68k_insn_defer_end();
    CHECK(vb.hits == 1 && irq.hits == 1);
    CHECK(s_defer_irq_seen == 0x01u && *cell(DST) == 0x81u); /* no lost update */
    CHECK(!g_m68k.insn_defer);

    /* 2. Pending IRQ6 masked at SR=$2700 delivers immediately when SR unmask completes (no extra bus beat). */
    scenario = "default-defer-sr-unmask";
    reset_world();
    func_table_register(0x300, irq6_touch_dst_byte);
    m68k_set_sr(0x2700u);
    *cell(DST) = 0x00u;
    recomp_m68k_interrupt(6);
    CHECK(irq.hits == 0 && g_m68k_irq_pending == 6);
    unsigned beats_before = data_beats;
    m68k_insn_defer_begin();
    m68k_set_sr(0x2000u);
    m68k_insn_defer_end();
    CHECK(irq.hits == 1 && *cell(DST) == 0x80u && data_beats == beats_before);
    CHECK(!g_m68k.insn_defer && g_m68k_irq_pending == 0);

    /* 3. Address error inside m68k_insn_defer_begin() clears insn_defer so later delivery works. */
    scenario = "default-defer-fault";
    reset_world();
    func_table_register(0x300, irq6_touch_dst_byte);
    func_table_register(0x1000, fn_defer_fault_body);
    func_table_register(0x0800, fn_defer_fault_handler);
    func_table_register(0x1002, fn_defer_fault_resume);
    s_defer_fault_flag = true;
    *cell(DST) = 0x00u;
    CHECK(func_table_call(0x1000));
    CHECK(!s_defer_fault_flag && !g_m68k.insn_defer && g_m68k.d[3] == 0x42u);
    recomp_m68k_interrupt(6);
    CHECK(irq.hits == 1 && *cell(DST) == 0x80u);
}

int main(void)
{
    install(0x00);
    install(0xFF);
    scenario = "legacy";
    /* Unused API: unchanged mid-instruction delivery at the first bus beat. */
    reset_world();
    g_m68k_irq_pending = 6;
    (void)bus_read16(SRC);
    CHECK(irq.hits == 1 && irq.data_beats == 0 && irq.cycles == 3 * 28 && g_m68k_irq_pending == 0);
    reset_world();
    set_ab();
    access_hook = request_irq_hook;
    {
        uint32_t v = bus_read32(SRC);
        bus_write32(DST, v);
    }
    CHECK(irq.hits == 1 && irq.dest == 0xAAAAAAAAu); /* handler ran inside the "instruction" */

    scenario = "register-only";
    reset_world();
    st_moveq(0x200, 0, 0);
    st_moveq(0x202, 1, 9);
    while (1)
    {
        st_addqw(0x204, 0);
        if (!st_dbra(0x206, 1, 0x204))
            break;
    }
    CHECK(g_m68k.d[0] == 10 && (g_m68k.d[1] & 0xFFFF) == 0xFFFF);
    CHECK(data_beats == 0 && vector_beats == 0);
    CHECK((unsigned)m68k.cycles == (4 + 4 + 10 * 4 + 9 * 10 + 14) * 7); /* 152 CPU cycles = 1064 */
    CHECK(bus_insn_boundary_pc() == 0x20A && !bus_insn_active());

    scenario = "irq-at-entry";
    reset_world();
    g_m68k.d[0] = 0x55;
    g_m68k_irq_pending = 6;
    st_moveq(0x200, 0, 0);
    CHECK(irq.hits == 1 && irq.d0 == 0x55 && irq.boundary_pc == 0x200 && irq.active == 0);
    CHECK(g_m68k.d[0] == 0 && (unsigned)m68k.cycles == 2 * 28 + 4 * 7); /* vector fetch beats + MOVEQ */
    CHECK(g_m68k_irq_pending == 0);

    scenario = "irq-masked";
    reset_world();
    m68k_set_sr(0x2700);
    g_m68k_irq_pending = 6;
    st_moveq(0x200, 0, 1);
    st_moveq(0x202, 0, 2);
    CHECK(irq.hits == 0 && g_m68k_irq_pending == 6);
    m68k_set_sr(0x2000);
    st_moveq(0x204, 0, 3);
    CHECK(irq.hits == 1 && irq.boundary_pc == 0x204 && irq.d0 == 2);

    scenario = "backend-request";
    reset_world();
    set_ab();
    access_hook = request_irq_hook;
    st_movel_mem(0x300 + 0x40);
    CHECK(irq.hits == 1);
    CHECK(irq.dest == 0x11223344u && irq.boundary_pc == 0x300 + 0x42); /* completed result, next PC */
    CHECK(irq.data_beats == 4 && irq.cycles == 20 * 7 + 2 * 28);       /* 20 CPU cycles + vector beats */
    CHECK(irq.active == 0 && g_m68k_irq_pending == 0);

    for (int with_irq = 0; with_irq <= 1; with_irq++)
        for (k_cur = 1; k_cur <= 5; k_cur++)
        { /* 5 = crossing caused by the extra cycles */
            scenario = with_irq ? "vblank+irq" : "vblank";
            reset_world();
            set_ab();
            bus_set_vblank_callback(vblank_cb);
            cb_irq_request = with_irq;
            unsigned base;
            if (k_cur <= 4)
                arm_beat(k_cur);
            else
            {
                status &= ~0x08;
                v_counter = 223;
                mcycles_vdp = 0;
                m68k.cycles = 3420 - 130;
            }
            base = (unsigned)m68k.cycles;
            st_movel_mem(0x400);
            CHECK(vb.hits == 1);
            CHECK(vb.vblank && vb.vcounter == 224);          /* scanline accounting at the crossing */
            CHECK(vb.dest == 0x11223344u && vb.active == 0); /* callback saw the completed result */
            CHECK(vb.boundary_pc == 0x402 && vb.data_beats == 4);
            CHECK(vb.cycles - base == 20 * 7);
            if (with_irq)
            {
                CHECK(irq.hits == 1 && irq.dest == 0x11223344u && irq.boundary_pc == 0x402);
            }
            else
                CHECK(irq.hits == 0);
        }

    scenario = "nested-boundary-callback";
    reset_world();
    set_ab();
    arm_beat(4);
    bus_set_vblank_callback(vblank_with_timed_work);
    st_movel_mem(0xAB000400u);
    CHECK(vb.hits == 1 && vb.boundary_pc == 0xAB000402u);
    CHECK(irq.hits == 1 && irq.dest == 0x11223344u && irq.boundary_pc == 0xAB000402u);
    CHECK(irq.data_beats == 5 && bus_insn_boundary_pc() == 0xAB000402u);

    scenario = "callback-across-frame";
    reset_world();
    bus_set_vblank_callback(vblank_span);
    span_entries = span_depth = span_max_depth = span_wraps = span_second_vblank = span_ahead_max = 0;
    span_irq_hits_inside = span_flag_seen_after_second = span_rebased = 0;
    audio_flushes = 0;
    arm_beat(1);
    (void)bus_read16(SRC); /* crosses VBlank (line 224): the callback runs the long loop */
    CHECK(vb.hits == 1 && vb.vcounter == 224 && vb.vblank); /* delivered at the crossing, as before */
    CHECK(span_entries >= 1 && span_max_depth == 1);        /* never nested */
    CHECK(span_wraps == 1 && audio_flushes == 1);           /* one frame boundary: flushed and rebased once */
    CHECK(span_second_vblank == 1 && span_flag_seen_after_second == 1); /* hardware reached VBlank again */
    CHECK(span_ahead_max < 3420);     /* scanline accounting never fell a line behind */
    CHECK(span_irq_hits_inside == 0); /* pending IRQ not delivered inside the callback */
    { /* rebased exactly once, by exactly the line clock: elapsed = accesses x 28 with the folded-back amount added */
        unsigned long long total = (unsigned long long)span_rebased + (unsigned)m68k.cycles - span_cycles_at_entry;
        CHECK(total == (unsigned long long)SPAN_ACCESSES * 28u);
    }
    CHECK(Z80.cycles <= (unsigned)m68k.cycles + 3420u); /* Z80 bookkeeping followed the line clock */
    CHECK(span_entries == 1 && irq.hits == 0);          /* nothing was delivered at return: queued for the next tick */
    (void)bus_read16(SRC);                              /* first tick after the callback returned */
    CHECK(irq.hits == 1);                               /* the pending IRQ ran now */
    CHECK(span_entries == 2 && span_depth == 0 &&
          span_max_depth == 1); /* second VBlank: queued once, delivered after, not nested */
    CHECK(!bus_insn_active());

    scenario = "fault-in-interval";
    reset_world();
    bus_set_vblank_callback(vblank_cb);
    m68k_set_sr(0x2700); /* IRQ stays masked/queued */
    cb_at_handler = hits_at_handler = after_fault = resumed = 0;
    func_table_register(0x1000, fn_fault);
    func_table_register(0x0800, fn_handler);
    func_table_register(0x1004, fn_resume);
    CHECK(func_table_call(0x1000));
    CHECK(after_fault == 0);                           /* nothing after the faulting access ran */
    CHECK(!active_at_handler);                         /* live interval aborted before handler dispatch */
    CHECK(cb_at_handler == 0 && hits_at_handler == 0); /* nothing drained during stacking */
    CHECK(pc_at_handler == 0x1000);                    /* fault is not a completed instruction: no boundary advance */
    CHECK(cyc_at_handler == cyc_after_read + 9 * 28);  /* frame (7 beats) + vector (2): no extra/charge */
    CHECK(vb.hits == 1);                               /* deferred VBlank delivered at the handler's first tick */
    CHECK(vb.vblank && vb.dest == 0xAAAAAAAAu);
    CHECK(resumed == 1 && g_m68k.d[2] == 7 && !bus_insn_active()); /* API usable after the fault */
    CHECK(g_m68k_irq_pending == 6 && irq.hits == 0);               /* queued request still held, mask 7 */

    /* Outer RTS with a rewritten word: alias resumes inline once; redirect hits its entry once. */
    re_run("reentry-alias", 0x22001006u);
    CHECK(re_alias_hit == 1 && re_dest_hit == 0);
    CHECK(re_resume_lpc == 0x22001006u); /* $11000000 + ($22001006 - $11001006) */
    CHECK(re_cb_seq < re_alias_seq);     /* callback before the continuation */
    re_run("reentry-redirect", 0x33004000u);
    CHECK(re_dest_hit == 1 && re_dest_lpc == 0x33004000u);    /* raw logical PC, exactly once */
    CHECK(re_alias_hit == 1 && re_resume_lpc == 0x11001006u); /* frame then falls off to the caller */
    CHECK(re_cb_seq < re_dest_seq && re_dest_seq < re_alias_seq);

    check_default_insn_defer();
    check_hv_phase();
    check_fifo_stalls(false);
    check_fifo_stalls(true);
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    check_fifo_visibility();
#endif
    printf("test_bus_timing: all scenarios passed\n");
    return 0;
}
