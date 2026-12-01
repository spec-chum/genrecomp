/* Drive the real bus, VDP ports, IRQ adapter and renderer with native guest handlers. */
#include "shared.h"
#include "genrecomp/address_error.h"
#include "genrecomp/bus.h"
#include "genrecomp/func_table.h"
#include "genrecomp/genrecomp.h"
#include "genrecomp/platform.h"
#include "genrecomp/timing_trace.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CTRL 0xC00004u
#define DATA 0xC00000u
#define STACK 0x00FF7000u
#define ACTIVE_LINES 224
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "%s:%d: %s (line %u, IRQs %u)\n", __FILE__, __LINE__, #c, v_counter, irq_count);           \
            exit(EXIT_FAILURE);                                                                                        \
        }                                                                                                              \
    } while (0)

static uint32_t live[720 * 576];
static uint32_t presented[GEN_RENDER_WIDTH * GEN_RENDER_HEIGHT];
static unsigned presents;

void platform_present_frame(const uint8_t *fb)
{
    memcpy(presented, fb, sizeof presented);
    presents++;
}
void platform_frame_sync(void)
{
}
bool platform_init(const char *t, int s)
{
    (void)t;
    (void)s;
    return true;
}
void platform_queue_audio(const int16_t *s, int n)
{
    (void)s;
    (void)n;
}
bool platform_poll_events(void)
{
    return true;
}
void platform_shutdown(void)
{
}
bool platform_is_headless(void)
{
    return true;
}
uint16_t platform_scripted_buttons(void)
{
    return 0;
}
long platform_frame_number(void)
{
    return 0;
}
int platform_parse_args(int argc, char **argv)
{
    (void)argv;
    return argc;
}
void recomp_input_update(void)
{
}

static uint16_t vectors[128];
static unsigned irq_count;
static struct
{
    unsigned level, line;
} irq_log[ACTIVE_LINES + 2];
static bool write_df, swap_palette;
static unsigned resumes;

static void ctrl_write(unsigned a, unsigned v)
{
    if (a & 4)
        vdp_68k_ctrl_w(v);
    else
        vdp_68k_data_w(v);
}

static void advance(void)
{
    (void)bus_read16(0);
}

static void until_line(unsigned line)
{
    unsigned beats = 0;
    while (v_counter != line)
    {
        CHECK(++beats <= (unsigned)lines_per_frame * 124);
        advance();
    }
}

static void backdrop(uint16_t color)
{
    bus_write32(CTRL, 0xC0000000);
    bus_write16(DATA, color);
}

static void record_irq(unsigned level)
{
    CHECK(irq_count < sizeof irq_log / sizeof irq_log[0]);
    CHECK(g_m68k.flag_S && !g_m68k.flag_T && g_m68k.int_mask == level);
    CHECK(g_m68k_bus_critical == 0 && !g_m68k.insn_live);
    irq_log[irq_count].level = level;
    irq_log[irq_count++].line = v_counter;
}

static void hint_handler(void)
{
    genrecomp_timing_trace_instruction(func_table_logical_pc(0x400));
    record_irq(4);
    if (irq_count == 1 && write_df)
        bus_write16(CTRL, 0x8ADF);
    if (irq_count == 1 && swap_palette)
        backdrop(0x0E0E);
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], g_m68k.d[0]);
    g_m68k.d[0] = bus_read32(g_m68k.a[7]);
    g_m68k.a[7] += 4;
    g_m68k.d[0] = 0;
    m68k_rte();
}

static void vint_handler(void)
{
    record_irq(6);
    m68k_rte();
}
static void nmi_handler(void)
{
    record_irq(7);
    m68k_rte();
}
static void present(void)
{
    genrecomp_end_frame();
}

static void setup(unsigned reload, bool enabled, bool render)
{
    vdp_reset();
    render_reset();
    memset(&g_m68k, 0, sizeof g_m68k);
    bus_insn_reset();
    g_m68k_irq_pending = 0;
    bus_set_vblank_callback(NULL);
    irq_count = resumes = presents = 0;
    write_df = swap_palette = false;
    genrecomp_set_line_render(render);
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8_t *)live;
    bitmap.viewport.x = bitmap.viewport.y = 0;
    bitmap.viewport.w = 320;
    bitmap.viewport.h = ACTIVE_LINES;
    v_counter = ACTIVE_LINES;
    m68k.cycles = mcycles_vdp = 0;
    zstate = 0;
    m68k_set_sr(0x2000);
    g_m68k.a[7] = STACK;

    bus_write16(CTRL, enabled ? 0x8014 : 0x8004);
    bus_write16(CTRL, 0x8164); /* Mode 5, display and IE0 enabled */
    bus_write16(CTRL, 0x8C81); /* H40 */
    bus_write16(CTRL, 0x8F02);
    bus_write16(CTRL, 0x8A00 | reload);
}

static void test_cadence(void)
{
    const unsigned reloads[] = {0, 5, 0xDF};
    const unsigned counts[] = {225, 37, 1};
    for (unsigned i = 0; i < sizeof reloads / sizeof reloads[0]; i++)
    {
        setup(reloads[i], true, false);
        until_line(0);
        until_line(ACTIVE_LINES);
        CHECK(irq_count == counts[i]);
        for (unsigned n = 0; n < irq_count; n++)
        {
            CHECK(irq_log[n].line == reloads[i] + n * (reloads[i] + 1));
        }
        until_line(lines_per_frame - 1);
        CHECK(irq_count == counts[i]);
    }

    /* Register 10 changes the next reload, including one programmed in VBlank. */
    setup(5, true, false);
    write_df = true;
    until_line(12);
    CHECK(irq_count == 2 && irq_log[0].line == 5 && irq_log[1].line == 11);
    until_line(ACTIVE_LINES + 1);
    CHECK(irq_count == 2);
    bus_write16(CTRL, 0x8A05);
    until_line(5);
    CHECK(irq_count == 3 && irq_log[2].line == 5);

    /* The blanking edge follows the active height in 240-line mode too. */
    setup(0xEF, true, false);
    bus_write16(CTRL, 0x816C);
    until_line(0);
    until_line(224);
    CHECK(bitmap.viewport.h == 240 && irq_count == 0 && !(status & 0x08));
    until_line(240);
    CHECK(irq_count == 1 && irq_log[0].line == 239 && (status & 0x08));
}

static void test_gating(void)
{
    setup(5, false, false);
    until_line(8);
    CHECK(irq_count == 0);
    m68k_set_sr(0x2400);
    bus_write16(CTRL, 0x8014);
    advance();
    CHECK(irq_count == 0);
    bus_write16(CTRL, 0x8004);
    m68k_set_sr(0x2300);
    until_line(10);
    CHECK(irq_count == 0);
    bus_write16(CTRL, 0x8014);
    advance();
    CHECK(irq_count == 1 && irq_log[0].line == 10);
    until_line(11);
    CHECK(irq_count == 2 && irq_log[1].line == 11);
}

static void test_deferral_and_priority(void)
{
    setup(5, true, false);
    m68k_set_sr(0x2600);
    until_line(12); /* Two masked underflows coalesce. */
    CHECK(irq_count == 0);
    m68k_set_sr(0x2400);
    advance();
    CHECK(irq_count == 0);
    m68k_set_sr(0x2300);
    advance();
    advance();
    CHECK(irq_count == 1 && irq_log[0].line == 12);

    setup(5, true, false);
    until_line(4);
    g_m68k_bus_critical++;
    recomp_m68k_interrupt(7);
    until_line(5);
    CHECK(irq_count == 0 && g_m68k_irq_pending == 7);
    g_m68k_bus_critical--;
    advance();
    CHECK(irq_count == 1 && irq_log[0].level == 7);
    advance();
    CHECK(irq_count == 2 && irq_log[1].level == 4 && g_m68k_irq_pending == 0);

    setup(5, true, false);
    until_line(4);
    bus_insn_begin(0x200);
    until_line(5);
    CHECK(irq_count == 0);
    bus_insn_end(0x202, 0);
    CHECK(irq_count == 1 && irq_log[0].level == 4 && irq_log[0].line == 5);

    /* With a zero reload the first blanking line raises both requests. */
    for (unsigned timed = 0; timed <= 1; timed++)
    {
        setup(0, true, false);
        m68k_set_sr(0x2400);
        until_line(ACTIVE_LINES - 1);
        bus_set_vblank_callback(genrecomp_vblank_irq);
        if (timed)
            bus_insn_begin(0x200);
        until_line(ACTIVE_LINES);
        CHECK(irq_count == (timed ? 0 : 1));
        if (timed)
            bus_insn_end(0x202, 0);
        CHECK(irq_count == 1 && irq_log[0].level == 6 && irq_log[0].line == ACTIVE_LINES);
        m68k_set_sr(0x2300);
        advance();
        CHECK(irq_count == 2 && irq_log[1].level == 4 && irq_log[1].line == ACTIVE_LINES);
    }

    /* An older HInt pending on the exact untimed crossing still goes after VBlank. */
    setup(0, true, false);
    m68k_set_sr(0x2400);
    until_line(ACTIVE_LINES - 1);
    bus_set_vblank_callback(genrecomp_vblank_irq);
    m68k.cycles = mcycles_vdp + MCYCLES_PER_LINE - 28;
    m68k_set_sr(0x2300);
    advance();
    CHECK(irq_count == 2 && irq_log[0].level == 6 && irq_log[1].level == 4);
}

static void interrupted(void)
{
    uint32_t pc = func_table_logical_pc(0x200);
    g_m68k.pc = pc;
    g_m68k.d[0] = 0x13579BDF;
    m68k_set_sr(0xA310);
    until_line(112);
    CHECK(irq_count == 1 && irq_log[0].line == 112 && reg[10] == 0xDF);
    CHECK(g_m68k.pc == pc && func_table_logical_pc(0x200) == pc);
    CHECK(g_m68k.a[7] == STACK && g_m68k.d[0] == 0x13579BDF && m68k_get_sr() == 0xA310);
    resumes++;
    until_line(ACTIVE_LINES);
}

static void test_palette_split(void)
{
    setup(112, true, true);
    write_df = swap_palette = true;
    backdrop(0x0000);
    until_line(0);
    bus_set_vblank_callback(present);
    CHECK(func_table_call(0xAB000200u));
    CHECK(resumes == 1 && irq_count == 1 && presents == 1);
    /* The early HBlank CRAM write also remaps the trigger line in GPGX. */
    for (int y = 0; y < ACTIVE_LINES; y++)
    {
        for (int x = 0; x < GEN_RENDER_WIDTH; x++)
        {
            CHECK(presented[y * GEN_RENDER_WIDTH + x] == (y < 112 ? 0xFF000000u : 0xFFEE00EEu));
        }
    }
}

static void test_irq_trace(void)
{
    setup(5, true, false);
    until_line(4);
    m68k.cycles = mcycles_vdp + MCYCLES_PER_LINE - 28;
    bus_timing_trace_open();
    CHECK(g_timing_trace_on);
    bus_insn_begin(0x200);
    genrecomp_timing_trace_instruction(0x200);
    bus_insn_advance(8);
    CHECK(v_counter == 5 && irq_count == 0);
    advance();
    CHECK(irq_count == 0);
    bus_insn_end(0x202, 0);
    CHECK(irq_count == 1 && timing_trace_pc() == 0x200);
    timing_trace_close();

    const char *path = getenv("GENRECOMP_TIMING_TRACE");
    FILE *file = fopen(path, "r");
    CHECK(file);
    char line[512];
    unsigned asserts = 0;
    unsigned accepts = 0;
    while (fgets(line, sizeof line, file))
    {
        if (strstr(line, "\"event\":\"irq_assert\""))
        {
            CHECK(accepts == 0 && strstr(line, "\"src\":\"hint_latch\""));
            asserts++;
        }
        if (strstr(line, "\"event\":\"irq_accept\""))
        {
            CHECK(asserts == 1 && strstr(line, "\"level\":4"));
            accepts++;
        }
    }
    fclose(file);
    CHECK(asserts == 1 && accepts == 1);
}

int main(int argc, char **argv)
{
    genrecomp_init("HInt test", 1);
    system_hw = SYSTEM_MD;
    system_init();
    m68k.memory_map[0] = (cpu_memory_map){.base = (uint8_t *)vectors};
    m68k.memory_map[0xFF] = (cpu_memory_map){.base = work_ram};
    m68k.memory_map[0xC0] = (cpu_memory_map){.write16 = ctrl_write};
    vectors[0x72 / 2] = 0x400;
    vectors[0x7A / 2] = 0x600;
    vectors[0x7E / 2] = 0x700;
    func_table_init();
    func_table_register(0x200, interrupted);
    func_table_register(0x400, hint_handler);
    func_table_register(0x600, vint_handler);
    func_table_register(0x700, nmi_handler);
    if (argc == 2 && !strcmp(argv[1], "trace"))
    {
        test_irq_trace();
        return 0;
    }
    test_cadence();
    test_gating();
    test_deferral_and_priority();
    test_palette_split();
    puts("HInt cadence, gating, delivery, RTE and CRAM split passed");
    return 0;
}
