/*
 * 68K-bus DMA through the production bus and GPGX's real VDP port handlers: the unchanged instant default and
 * the opt-in line-batched schedule (bus_set_dma_line_timing). H40 expectations are worked out by hand from
 * GPGX's per-line word budgets: VRAM 9 active / 102 blanking, CRAM 198 blanking, 3420 master clocks per line,
 * NTSC 262 lines. They describe GPGX's batch model, not measured hardware.
 */
#include "shared.h"
#include "genrecomp/address_error.h"
#include "genrecomp/bus.h"
#include "genrecomp/func_table.h"
#include "genrecomp/genrecomp.h"
#include "genrecomp/platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CTRL 0xC00004u
#define DATA 0xC00000u
#define LINE 3420u
#define ACTIVE_LINES 224
#define SOURCE 0x200000u /* probed "ROM" region */
#define RAM_SOURCE 0xFF0000u
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "%s:%d: %s (%s: line %u, offset %d, dma_length %u)\n", __FILE__, __LINE__, #c, scenario,   \
                    v_counter, (int)(m68k.cycles - mcycles_vdp), (unsigned)dma_length);                                \
            exit(EXIT_FAILURE);                                                                                        \
        }                                                                                                              \
    } while (0)

static uint32_t live[720 * 576];

void platform_present_frame(const uint8_t *fb)
{
    (void)fb;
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

extern unsigned g_bus_test_audio_flushes;

static const char *scenario = "";
static uint16_t vectors[128];
static unsigned words_on_line[313];
static unsigned words_read, vblanks, hints, delivered_during_dma, vblank_line_seen, wrapped_stamps;

static uint16_t pattern(unsigned word)
{
    return (uint16_t)(0x1357u + word * 0x0101u);
}

static unsigned source_read16(unsigned address)
{
    words_read++;
    words_on_line[v_counter]++;
    delivered_during_dma += vblanks + hints;
    /* GPGX compares these unsigned: none may have wrapped below the DMA clock origin. */
    wrapped_stamps += Z80.cycles >= 0x80000000u || dma_endCycles >= 0x80000000u;
    for (unsigned i = 0; i < 4; i++)
        wrapped_stamps += fifo_cycles[i] >= 0x80000000u;
    return pattern((address - SOURCE) >> 1);
}

static void vblank_cb(void)
{
    vblanks++;
    vblank_line_seen = v_counter;
}

static void hint_handler(void)
{
    hints++;
    m68k_rte();
}

static void put_reg(unsigned r, unsigned value)
{
    bus_write16(CTRL, (uint16_t)(0x8000u | r << 8 | (value & 0xFF)));
}

/* Registers first (each write costs bus time), then the clock is placed exactly. The VBlank status bit is set on
 * blanking lines as the runtime's accounting leaves it, including the last line. */
static void setup(const char *name, bool timed, unsigned line, unsigned offset)
{
    scenario = name;
    vdp_reset();
    render_reset();
    memset(&g_m68k, 0, sizeof g_m68k);
    bus_insn_reset();
    g_m68k_irq_pending = 0;
    bus_set_vblank_callback(vblank_cb);
    bus_set_dma_line_timing(false);
    bitmap.width = 720;
    bitmap.height = 576;
    bitmap.pitch = 720 * 4;
    bitmap.data = (uint8_t *)live;
    bitmap.viewport.x = bitmap.viewport.y = 0;
    bitmap.viewport.w = 320;
    bitmap.viewport.h = ACTIVE_LINES;
    v_counter = 0;
    m68k.cycles = mcycles_vdp = Z80.cycles = 0;
    zstate = 0;
    status &= ~0x08;
    m68k_set_sr(0x2700);
    g_m68k.a[7] = 0x00FF7000u;

    put_reg(0, 0x04);
    put_reg(1, 0x74);  /* display, IE0, DMA, Mode 5 */
    put_reg(12, 0x81); /* H40 */
    put_reg(15, 2);
    put_reg(10, 0xFF);
    bitmap.viewport.changed = 0; /* the 224-line viewport above is already in effect */

    v_counter = line;
    mcycles_vdp = Z80.cycles = line * LINE;
    m68k.cycles = mcycles_vdp + offset;
    if (line >= ACTIVE_LINES)
        status |= 0x08;
    memset(words_on_line, 0, sizeof words_on_line);
    words_read = vblanks = hints = delivered_during_dma = vblank_line_seen = wrapped_stamps = 0;
    g_bus_test_audio_flushes = 0;
    bus_set_dma_line_timing(timed);
}

/* Everything up to the second command word, which starts a 68K-bus transfer. */
static void dma_prepare(uint32_t source, unsigned words)
{
    put_reg(19, words);
    put_reg(20, words >> 8);
    put_reg(21, source >> 1);
    put_reg(22, source >> 9);
    put_reg(23, (source >> 17) & 0x7F);
}

/* The trigger lands `offset` clocks into `line`: both command words cost 28 clocks first. */
static void dma_start(bool timed, const char *name, unsigned line, unsigned offset, uint32_t source, unsigned words,
                      uint16_t command)
{
    setup(name, false, line, 0);
    dma_prepare(source, words);
    bus_write16(CTRL, command);
    v_counter = line;
    mcycles_vdp = Z80.cycles = line * LINE;
    m68k.cycles = mcycles_vdp + offset - 28;
    bus_set_dma_line_timing(timed);
    bus_write16(CTRL, 0x0080);
}

static void check_vram(unsigned words)
{
    for (unsigned i = 0; i < words && i < 0x8000; i++)
        CHECK(*(uint16 *)&vram[i * 2] == pattern(words > 0x8000 ? i + 0x8000 : i));
}

static void check_clock(unsigned line, unsigned offset)
{
    CHECK(v_counter == line);
    CHECK(mcycles_vdp == line * LINE);
    CHECK(m68k.cycles - mcycles_vdp == offset);
    CHECK(dma_length == 0);
}

static void test_default_is_instant(void)
{
    dma_start(false, "default active", 10, 128, SOURCE, 100, 0x4000);
    /* Unchanged legacy result: data complete at once, no line crossed, CPU left at GPGX's first-batch end. */
    check_clock(10, LINE);
    CHECK(words_read == 100 && words_on_line[10] == 100 && vblanks == 0);
    check_vram(100);

    dma_start(false, "default blanking", 230, 128, SOURCE, 1000, 0x4000);
    CHECK(v_counter == 230 && dma_length == 0 && words_on_line[230] == 1000 && (status & 0x08));
    check_vram(1000);
}

static void test_active(void)
{
    dma_start(true, "active", 10, 128, SOURCE, 100, 0x4000);
    check_clock(21, 760);
    CHECK(words_read == 100 && words_on_line[10] == 8 && words_on_line[21] == 2);
    for (unsigned line = 11; line <= 20; line++)
        CHECK(words_on_line[line] == 9);
    CHECK(!(status & 0x08) && vblanks == 0);
    check_vram(100);

    /* Work-RAM source takes GPGX's other transfer routine with the same schedule. */
    for (unsigned i = 0; i < 20; i++)
        bus_ram_write16((uint16_t)(i * 2), pattern(i));
    dma_start(true, "work RAM source", 10, 128, RAM_SOURCE, 20, 0x4000);
    check_clock(12, 3 * LINE / 9);
    check_vram(20);

    /* Display off: blanking rate, still one line per batch. */
    setup("display off", false, 10, 0);
    put_reg(1, 0x34);
    dma_prepare(SOURCE, 100);
    bus_write16(CTRL, 0x4000);
    v_counter = 10;
    mcycles_vdp = Z80.cycles = 10 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    bus_set_dma_line_timing(true);
    bus_write16(CTRL, 0x0080);
    check_clock(11, 2 * LINE / 102);
    CHECK(words_on_line[10] == 98 && words_on_line[11] == 2);
}

static void test_blanking(void)
{
    /* Mid-VBlank: one batch measured from VBlank entry, not from line 0. */
    uint32_t fifo_before[4] = {11, 230 * LINE + 5, 99, 230 * LINE + 7};
    setup("blanking", false, 230, 0);
    dma_prepare(SOURCE, 1000);
    bus_write16(CTRL, 0x4000);
    v_counter = 230;
    mcycles_vdp = Z80.cycles = 230 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    memcpy(fifo_cycles, fifo_before, sizeof fifo_before);
    bus_set_dma_line_timing(true);
    bus_write16(CTRL, 0x0080);
    check_clock(239, 2877);
    CHECK(words_on_line[230] == 1000 && (status & 0x08) && vblanks == 0);
    CHECK(!memcmp(fifo_cycles, fifo_before, sizeof fifo_before));
    CHECK(dma_endCycles == 239 * LINE + 2877);
    check_vram(1000);

    CHECK(wrapped_stamps == 0);

    dma_start(true, "blanking CRAM", 230, 128, SOURCE, 64, 0xC000);
    check_clock(230, 128 + 64 * LINE / 198);

    /* A Z80 clock and DMA end older than VBlank entry survive a control write that starts nothing, and a
     * same-line transfer leaves a halted Z80's clock to the accounting loop. */
    setup("lagging stamps", true, 230, 100);
    Z80.cycles = 100;
    dma_endCycles = 123;
    put_reg(15, 2);
    CHECK(Z80.cycles == 100 && dma_endCycles == 123 && v_counter == 230);
    dma_prepare(SOURCE, 4);
    bus_write16(CTRL, 0xC000);
    bus_write16(CTRL, 0x0080);
    CHECK(v_counter == 230 && words_read == 4 && wrapped_stamps == 0 && Z80.cycles == 100);
    CHECK(dma_endCycles == (uint32_t)m68k.cycles);

    /* A Z80 waiting for the 68K bus is held to the same absolute end time. */
    setup("waiting Z80", true, 230, 100);
    dma_prepare(SOURCE, 64);
    bus_write16(CTRL, 0xC000);
    Z80.cycles = 100;
    zstate = 4;
    bus_write16(CTRL, 0x0080);
    CHECK(v_counter == 230 && Z80.cycles == (uint32_t)m68k.cycles && dma_endCycles == (uint32_t)m68k.cycles &&
          zstate == 0);

    /* Too long for this VBlank: batch to the last line, which counts as one ordinary line. */
    dma_start(true, "blanking into active", 250, 128, SOURCE, 3000, 0x4000);
    check_clock(208, LINE / 9);
    CHECK(words_on_line[250] == 1118 && words_on_line[261] == 9 && words_on_line[0] == 9 && words_on_line[208] == 1);
    for (unsigned line = 251; line < 261; line++)
        CHECK(words_on_line[line] == 0);
    CHECK(!(status & 0x08) && g_bus_test_audio_flushes == 1 && wrapped_stamps == 0);
    check_vram(3000);

    dma_start(true, "last line", 261, 128, SOURCE, 4, 0x4000);
    check_clock(261, 128 + 4 * LINE / 9);
    CHECK(words_on_line[261] == 4 && (status & 0x08));

    dma_start(true, "last line wrap", 261, 128, SOURCE, 20, 0x4000);
    check_clock(1, 3 * LINE / 9);
    CHECK(words_on_line[261] == 8 && words_on_line[0] == 9 && words_on_line[1] == 3 && !(status & 0x08));

    /* The runtime's first frame can sit past the active height without the VBlank bit: ordinary lines. */
    setup("blank lines without flag", false, 230, 0);
    status &= ~0x08;
    dma_prepare(SOURCE, 20);
    bus_write16(CTRL, 0x4000);
    v_counter = 230;
    mcycles_vdp = Z80.cycles = 230 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    status &= ~0x08;
    bus_set_dma_line_timing(true);
    bus_write16(CTRL, 0x0080);
    check_clock(232, 3 * LINE / 9);
    CHECK(!(status & 0x08));
}

static void test_deferred_delivery(void)
{
    /* Active transfer running into VBlank; nothing is delivered until the triggering write has returned. */
    dma_start(true, "vblank entry", 222, 128, SOURCE, 500, 0x4000);
    check_clock(228, 2514);
    CHECK(words_on_line[222] == 8 && words_on_line[223] == 9 && words_on_line[224] == 483);
    CHECK(vblanks == 0 && delivered_during_dma == 0 && (status & 0x08));
    (void)bus_read16(0xFF0000);
    CHECK(vblanks == 1 && vblank_line_seen == 228);

    /* Same inside an instruction interval: queued to the boundary. */
    setup("interval", false, 222, 0);
    dma_prepare(SOURCE, 500);
    bus_write16(CTRL, 0x4000);
    v_counter = 222;
    mcycles_vdp = Z80.cycles = 222 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    bus_set_dma_line_timing(true);
    bus_insn_begin(0x200);
    bus_write16(CTRL, 0x0080);
    (void)bus_read16(0xFF0000);
    CHECK(v_counter == 228 && dma_length == 0 && vblanks == 0);
    bus_insn_end(0x202, 0);
    CHECK(vblanks == 1);

    /* HInt latched on a stalled line is taken afterwards. */
    setup("hint", false, 10, 0);
    put_reg(10, 0);
    put_reg(0, 0x14);
    dma_prepare(SOURCE, 40);
    bus_write16(CTRL, 0x4000);
    v_counter = 10;
    mcycles_vdp = Z80.cycles = 10 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    h_counter = 0;
    m68k_set_sr(0x2000);
    bus_set_dma_line_timing(true);
    bus_write16(CTRL, 0x0080);
    CHECK(v_counter == 14 && dma_length == 0 && hints == 0 && delivered_during_dma == 0);
    (void)bus_read16(0xFF0000);
    CHECK(hints == 1);

    /* A maximum-length transfer spans many frames: one coalesced callback, every word moved. */
    dma_start(true, "multi-frame", 10, 128, SOURCE, 0x10000, 0x4000);
    /* 1925 words before the first VBlank, then 3774 + 9 + 224 * 9 = 5799 per frame: eleven frame wraps. */
    check_clock(204, 2 * LINE / 9);
    CHECK(words_read == 0x10000 && g_bus_test_audio_flushes == 11 && vblanks == 0);
    (void)bus_read16(0xFF0000);
    CHECK(vblanks == 1);
}

static void test_long_write(void)
{
    /* The high word starts the transfer; the low word reaches the VDP after it. */
    setup("long write", false, 10, 0);
    dma_prepare(SOURCE, 100);
    bus_write16(CTRL, 0x4000);
    v_counter = 10;
    mcycles_vdp = Z80.cycles = 10 * LINE;
    m68k.cycles = mcycles_vdp + 100;
    bus_set_dma_line_timing(true);
    bus_write32(CTRL, 0x00808F04u);
    check_clock(21, 760 + 28);
    CHECK(reg[15] == 4);
    check_vram(100);
}

static void test_fill_and_copy_stay_instant(void)
{
    const unsigned lines[] = {10, 230, 261};
    for (unsigned i = 0; i < sizeof lines / sizeof lines[0]; i++)
    {
        setup("fill", true, lines[i], 100);
        put_reg(15, 1);
        put_reg(19, 100);
        put_reg(20, 0);
        put_reg(23, 0x80);
        bus_write16(CTRL, 0x4000);
        bus_write16(CTRL, 0x0080);
        CHECK(dma_endCycles == 0xFFFFFFFFu);
        bus_write16(DATA, 0xABAB);
        CHECK(v_counter == lines[i] && dma_length == 0);
        for (unsigned n = 0; n < 100; n++)
            CHECK(vram[n] == 0xAB);

        put_reg(19, 50);
        put_reg(21, 0);
        put_reg(22, 0);
        put_reg(23, 0xC0);
        bus_write16(CTRL, 0x1000);
        bus_write16(CTRL, 0x00C0);
        CHECK(v_counter == lines[i] && dma_length == 0);
        for (unsigned n = 0; n < 50; n++)
            CHECK(vram[0x1000 + n] == 0xAB);
        CHECK(!!(status & 0x08) == (lines[i] >= ACTIVE_LINES));
    }
}

int main(void)
{
    genrecomp_init("DMA timing test", 1);
    system_hw = SYSTEM_MD;
    system_init();
    m68k.memory_map[0] = (cpu_memory_map){.base = (uint8_t *)vectors};
    m68k.memory_map[SOURCE >> 16] = (cpu_memory_map){.read16 = source_read16};
    m68k.memory_map[(SOURCE >> 16) + 1] = m68k.memory_map[SOURCE >> 16];
    m68k.memory_map[0xFF] = (cpu_memory_map){.base = work_ram};
    vectors[0x72 / 2] = 0x400;
    func_table_init();
    func_table_register(0x400, hint_handler);

    test_default_is_instant();
    test_active();
    test_blanking();
    test_deferred_delivery();
    test_long_write();
    test_fill_and_copy_stay_instant();
    puts("DMA default, line batches, VBlank origin, deferred delivery and long writes passed");
    return 0;
}
