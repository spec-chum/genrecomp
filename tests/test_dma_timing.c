/*
 * VDP DMA through the production bus and GPGX's real VDP port handlers: the unchanged instant default and
 * the opt-in line-batched schedule (bus_set_dma_line_timing) for 68K-bus transfers, VRAM fill and VRAM copy.
 * H40 expectations are worked out by hand from GPGX's per-line budgets: 68K to VRAM 9 words active / 102 blanking,
 * CRAM 198 blanking, 3420 master clocks per line, NTSC 262 lines. They describe GPGX's batch model, not measured
 * hardware.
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
#ifdef GENRECOMP_GPGX_DMA_SLOTS
static bool s_test_slots;
static unsigned s_read_phases[8];
static bool s_read_check_vram;
#endif
static uint16_t vectors[128];
static unsigned words_on_line[313];
static unsigned words_read, vblanks, hints, delivered_during_dma, vblank_line_seen, wrapped_stamps;

static uint16_t pattern(unsigned word)
{
    return (uint16_t)(0x1357u + word * 0x0101u);
}

static unsigned source_read16(unsigned address)
{
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (s_test_slots && words_read < sizeof s_read_phases / sizeof s_read_phases[0])
        s_read_phases[words_read] = m68k.cycles - mcycles_vdp;
    if (s_read_check_vram)
    {
        CHECK(*(uint16 *)&vram[2 * words_read] == 0);
        if (words_read)
            CHECK(*(uint16 *)&vram[2 * (words_read - 1)] == pattern(words_read - 1));
    }
#endif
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
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (s_test_slots)
        CHECK(bus_set_dma_slot_timing(true));
#endif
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

/* ---- VRAM fill and copy. H40 bytes per line: fill 18 active / 204 blanking, copy 9 / 102. A fill starts two
 * slots after its data write: 380 clocks active, 32 blanking. ---- */

#define FILL_DEST 0u
#define COPY_SOURCE 0x2000u
#define COPY_DEST 0x1000u

/* Absolute frame time of the CPU. */
static uint32_t at(unsigned line, unsigned offset)
{
    return line * LINE + offset;
}

/* Place the clock `offset` clocks into `line`, minus the next access's own 28. */
static void place(unsigned line, unsigned offset)
{
    v_counter = line;
    mcycles_vdp = Z80.cycles = line * LINE;
    m68k.cycles = mcycles_vdp + offset - 28;
    if (line >= ACTIVE_LINES)
        status |= 0x08;
    else
        status &= ~0x08;
    memset(fifo_cycles, 0, sizeof fifo_cycles);
}

/* One bus access which enters the next line. */
static void next_line(void)
{
    m68k.cycles = mcycles_vdp + LINE;
    (void)bus_read16(RAM_SOURCE);
}

static bool busy(void)
{
    return bus_read16(CTRL) & 0x02;
}

/* Fill command for `length` bytes at FILL_DEST; the transfer waits for the data write. */
static void fill_arm(const char *name, bool timed, unsigned line, unsigned length)
{
    setup(name, timed, line, 0);
    put_reg(15, 1);
    put_reg(19, length);
    put_reg(20, length >> 8);
    put_reg(21, 0x34);
    put_reg(22, 0x12);
    put_reg(23, 0x80);
    bus_write16(CTRL, 0x4000);
    bus_write16(CTRL, 0x0080);
}

static void fill_start(const char *name, bool timed, unsigned line, unsigned offset, unsigned length)
{
    fill_arm(name, timed, line, length);
    place(line, offset);
    bus_write16(DATA, 0xABAB);
}

static void copy_start(const char *name, bool timed, unsigned line, unsigned offset, unsigned length)
{
    setup(name, timed, line, 0);
    for (unsigned i = 0; i < length; i++)
        vram[COPY_SOURCE + i] = (uint8_t)(i % 251 + 1);
    put_reg(15, 1);
    put_reg(19, length);
    put_reg(20, length >> 8);
    put_reg(21, COPY_SOURCE & 0xFF);
    put_reg(22, COPY_SOURCE >> 8);
    put_reg(23, 0xC0);
    bus_write16(CTRL, COPY_DEST);
    place(line, offset);
    bus_write16(CTRL, 0x00C0);
}

/* Bytes written so far. The fill's data word covers two bytes, then each fill byte adds one. */
static unsigned filled(void)
{
    unsigned count = 0;
    for (unsigned i = 0; i < 0x1000; i++)
        count += vram[FILL_DEST + i] == 0xAB;
    return count;
}

static unsigned copied(void)
{
    unsigned count = 0;
    for (unsigned i = 0; i < 0x1000; i++)
        count += vram[COPY_DEST + i] != 0;
    return count;
}

static void check_copy_data(unsigned length)
{
    for (unsigned i = 0; i < length; i++)
        CHECK(vram[COPY_DEST + i] == vram[COPY_SOURCE + i]);
    CHECK(vram[COPY_DEST + length] == 0);
}

static void check_source_end(unsigned source)
{
    CHECK(reg[19] == 0 && reg[20] == 0);
    CHECK(reg[21] == (source & 0xFF) && reg[22] == ((source >> 8) & 0xFF));
}

/* Guest keeps polling and writing work RAM; data and busy must follow `done(line)` until the end time. */
static unsigned poll_to_end(unsigned (*count)(void), const unsigned *per_line, unsigned first_line, uint32_t end)
{
    unsigned polls = 0;
    for (;;)
    {
        bool is_busy = busy();
        CHECK(v_counter >= first_line && at(v_counter, 0) <= end);
        CHECK(count() == per_line[v_counter - first_line]);
        /* GPGX's status read adds the interpreter's current instruction time. */
        CHECK(is_busy == ((uint32_t)(m68k.cycles + m68k_cycles()) < end));
        if (!is_busy)
            break;
        bus_ram_write16(0, (uint16_t)polls);
        bus_write16(RAM_SOURCE, (uint16_t)++polls);
    }
    CHECK(dma_length == 0 && !busy());
    return polls;
}

static void test_default_fill_and_copy(void)
{
    const unsigned lines[] = {10, 230, 261};
    for (unsigned i = 0; i < sizeof lines / sizeof lines[0]; i++)
    {
        fill_start("default fill", false, lines[i], 128, 100);
        CHECK(v_counter == lines[i] && (uint32_t)m68k.cycles == at(lines[i], 128) && dma_length == 0);
        CHECK(filled() == 101 && !busy());

        copy_start("default copy", false, lines[i], 128, 50);
        CHECK(v_counter == lines[i] && (uint32_t)m68k.cycles == at(lines[i], 128) && dma_length == 0);
        check_copy_data(50);
        CHECK(!busy());
        CHECK(!!(status & 0x08) == (lines[i] >= ACTIVE_LINES));
    }
}

static void test_active_fill(void)
{
    fill_arm("active fill", true, 10, 100);
    CHECK(dma_endCycles == 0xFFFFFFFFu && busy() && filled() == 0);
    place(10, 128);
    bus_write16(DATA, 0xABAB);
    /* The write returns at once: 15 bytes fit after the start delay. */
    CHECK(v_counter == 10 && (uint32_t)m68k.cycles == at(10, 128) && dma_length == 85);
    const unsigned per_line[] = {16, 34, 52, 70, 88, 101};
    uint32_t end = at(15, 13 * LINE / 18);
    CHECK(poll_to_end(filled, per_line, 10, end) > 100);
    CHECK(v_counter == 15);
    check_source_end(0x1234 + 100);

    /* Instruction-interval time alone moves the next batch. */
    fill_start("fill in interval", true, 10, 128, 100);
    bus_insn_begin(0x200);
    bus_insn_advance(LINE / 7 + 1);
    CHECK(v_counter == 11 && filled() == 34 && busy());
    bus_insn_end(0x202, 0);

    /* Forced blank in the active area: blanking rate, still one batch per line. */
    fill_arm("forced blank fill", true, 10, 300);
    put_reg(1, 0x34); /* a register write replaces the access code, so issue the command again */
    bus_write16(CTRL, 0x4000);
    bus_write16(CTRL, 0x0080);
    place(10, 128);
    bus_write16(DATA, 0xABAB);
    CHECK(filled() == 1 + (LINE - 160) * 204 / LINE);
    next_line();
    CHECK(v_counter == 11 && dma_length == 0 && filled() == 301);
}

static void test_active_copy(void)
{
    copy_start("active copy", true, 10, 128, 20);
    CHECK(v_counter == 10 && (uint32_t)m68k.cycles == at(10, 128) && dma_length == 12);
    const unsigned per_line[] = {8, 17, 20};
    CHECK(poll_to_end(copied, per_line, 10, at(12, 3 * LINE / 9)) > 50);
    CHECK(v_counter == 12);
    check_copy_data(20);
    check_source_end(COPY_SOURCE + 20);

    /* Too late in the line for even one byte: busy, nothing moved until the next line. */
    copy_start("late copy", true, 10, LINE - 100, 20);
    CHECK(dma_length == 20 && copied() == 0 && busy());
    next_line();
    CHECK(copied() == 9 && dma_length == 11);
}

static void test_late_fill_start(void)
{
    /* Start exactly at the line end: GPGX's own empty batch. */
    fill_start("fill at limit", true, 10, LINE - 380, 100);
    CHECK(filled() == 2 && dma_length == 100 && busy());
    next_line();
    CHECK(filled() == 19 && dma_length == 82);

    /* One clock later GPGX alone would move everything; here one byte moves and the rest follows by line. */
    fill_start("late fill", true, 10, LINE - 379, 100);
    CHECK(v_counter == 10 && filled() == 2 && dma_length == 99 && busy());
    unsigned expected = 2;
    for (unsigned line = 11; line <= 15; line++)
    {
        next_line();
        expected += 18;
        CHECK(v_counter == line && filled() == expected && busy());
    }
    next_line();
    CHECK(v_counter == 16 && filled() == 101 && dma_length == 0 && dma_endCycles == at(16, 9 * LINE / 18) && busy());
    check_source_end(0x1234 + 100);
    m68k.cycles = dma_endCycles;
    CHECK(!busy());

    /* A FIFO stall alone pushes the start past the line end. */
    fill_arm("late fill after FIFO stall", true, 10, 100);
    place(10, 128);
    const uint32_t full[4] = {at(10, 3124), at(10, 3364), at(10, 3380), at(11, 352)};
    memcpy(fifo_cycles, full, sizeof full);
    bus_write16(DATA, 0xABAB);
    CHECK((uint32_t)m68k.cycles == (at(10, 3124) + 6) / 7 * 7 && memcmp(fifo_cycles, full, sizeof full));
    CHECK(filled() == 2 && dma_length == 99 && busy());
    next_line();
    CHECK(filled() == 20);

    /* A zero length register means 65536. */
    fill_start("late maximum fill", true, 10, LINE - 100, 0);
    CHECK(filled() == 2 && dma_length == 0xFFFF && busy());

    /* One byte has nothing to leave for later. */
    fill_start("late one byte fill", true, 10, LINE - 100, 1);
    CHECK(filled() == 2 && dma_length == 0);
}

static void test_blanking_fill_and_copy(void)
{
    /* Mid-VBlank everything moves in one batch measured from VBlank entry; the CPU is not held. */
    fill_arm("blanking fill", true, 230, 3000);
    place(230, 128);
    bus_write8(DATA, 0xAB); /* a byte write starts it too */
    CHECK(v_counter == 230 && (uint32_t)m68k.cycles == at(230, 128) && dma_length == 0 && filled() == 3001);
    uint32_t end = at(230, 128 + 32) + 3000 * LINE / 204;
    CHECK(dma_endCycles == end && (status & 0x08));
    unsigned per_line[32];
    for (unsigned i = 0; i < 32; i++)
        per_line[i] = 3001;
    poll_to_end(filled, per_line, 230, end);
    CHECK(v_counter == end / LINE);

    copy_start("blanking copy", true, 230, 128, 200);
    CHECK(v_counter == 230 && (uint32_t)m68k.cycles == at(230, 128) && dma_length == 0);
    end = at(230, 128) + 200 * LINE / 102;
    CHECK(dma_endCycles == end);
    for (unsigned i = 0; i < 32; i++)
        per_line[i] = 200;
    poll_to_end(copied, per_line, 230, end);
    check_copy_data(200);

    /* Too long for this VBlank: 302 bytes at once, nothing on 259-260, then one line per batch into the next frame. */
    copy_start("copy into next frame", true, 258, 128, 1000);
    CHECK(copied() == 302 && dma_length == 698);
    const unsigned after[] = {302, 302, 311, 320, 329};
    const unsigned lines[] = {259, 260, 261, 0, 1};
    for (unsigned i = 0; i < 5; i++)
    {
        next_line();
        CHECK(v_counter == lines[i] && copied() == after[i] && busy());
    }
    CHECK(g_bus_test_audio_flushes == 1);
    while (dma_length)
        next_line();
    CHECK(v_counter == 76 && !(status & 0x08));
    check_copy_data(1000);

    /* A fill running into VBlank: the entry batch finishes it, and VBlank is delivered while it is still busy. */
    fill_start("fill into VBlank", true, 222, 128, 2000);
    CHECK(filled() == 16);
    next_line();
    CHECK(filled() == 34 && vblanks == 0);
    next_line();
    CHECK(v_counter == 224 && filled() == 2001 && vblanks == 1 && busy());
    CHECK(dma_endCycles == at(224, 0) + 1967 * LINE / 204);

    /* Late in the VBlank batch: no burst, the last line takes over. */
    fill_start("late fill in VBlank", true, 260, LINE - 20, 100);
    CHECK(filled() == 2 && dma_length == 99 && (status & 0x02)); /* a status read here would itself cross the line */
    next_line();
    CHECK(v_counter == 261 && filled() == 20 && (status & 0x08));

    /* The last line is an ordinary line, and a FIFO stamp written there survives the clock view. */
    fill_start("fill on last line", true, 261, 128, 100);
    CHECK(filled() == 16 && dma_length == 85 && (status & 0x08));
    uint32_t newest = 0;
    for (unsigned i = 0; i < 4; i++)
        if (fifo_cycles[i] > newest)
            newest = fifo_cycles[i];
    CHECK(newest > at(261, 128) && newest <= at(261, LINE));
    next_line();
    CHECK(v_counter == 0 && filled() == 34 && busy());

    /* A fill armed across the frame wrap stays armed and busy until its data write. */
    fill_arm("armed across frames", true, 261, 100);
    next_line();
    CHECK(v_counter == 0 && g_bus_test_audio_flushes == 1);
    CHECK(dma_endCycles == 0xFFFFFFFFu && busy() && filled() == 0);
    place(0, 128);
    bus_write16(DATA, 0xABAB);
    CHECK(filled() == 16 && busy());

    /* Other VDP-region writes no longer force a running fill to completion. */
    bus_write16(0xC00018, 0); /* unused VDP-region word */
    CHECK(dma_length == 85);
}

#ifdef GENRECOMP_GPGX_DMA_SLOTS
static void reach(unsigned line, unsigned phase)
{
    CHECK((unsigned)m68k.cycles <= at(line, phase));
    m68k.cycles = at(line, phase);
    bus_sync_reset_clock();
}

static void test_68k_slot_visibility(void)
{
    s_test_slots = true;
    s_read_check_vram = true;
    dma_start(true, "slotted 68k VRAM", 10, 128, SOURCE, 3, 0x4000);
    check_clock(10, 1460);
    CHECK(words_read == 3 && s_read_phases[0] == 820 && s_read_phases[1] == 1076 && s_read_phases[2] == 1460);
    check_vram(3);
    dma_start(true, "slotted 68k VRAM across frame", 261, 3379, SOURCE, 2, 0x4000);
    check_clock(0, 948);
    CHECK(words_on_line[261] == 0 && words_on_line[0] == 2 && s_read_phases[0] == 352 && s_read_phases[1] == 948);
    check_vram(2);
    s_read_check_vram = false;

    dma_start(true, "slotted 68k CRAM", 10, 128, SOURCE, 3, 0xC000);
    check_clock(10, 948);
    CHECK(words_read == 3 && s_read_phases[0] == 352 && s_read_phases[1] == 820 && s_read_phases[2] == 948);
    CHECK(*(uint16 *)&cram[0] == ((pattern(0) & 0xE00) >> 3 | (pattern(0) & 0x0E0) >> 2 | (pattern(0) & 0x00E) >> 1));

    setup("slotted 68k waits for older FIFO data", true, 10, 0);
    CHECK(bus_set_fifo_visibility(true));
    dma_prepare(SOURCE, 1);
    bus_write16(CTRL, 0x4200);
    bus_write16(CTRL, 0);
    m68k.cycles = at(10, 100);
    bus_write16(DATA, 0xA55A);
    CHECK(*(uint16 *)&vram[0x200] == 0);
    bus_write16(CTRL, 0x4000);
    bus_write16(CTRL, 0x0080);
    check_clock(10, 1076); /* FIFO at 820, DMA at the second following access */
    CHECK(*(uint16 *)&vram[0x200] == 0xA55A && *(uint16 *)&vram[0] == pattern(0));
    CHECK(bus_set_fifo_visibility(false));
    CHECK(bus_set_dma_slot_timing(false));
    s_test_slots = false;
}

static unsigned s_bank_reads;
static bool s_bank_parked[2];

static unsigned read_z80_bank(unsigned address)
{
    CHECK(s_bank_reads < 2);
    s_bank_parked[s_bank_reads++] = (zstate & 4) != 0;
    return (address & 1) ? 0x5A : 0xA5;
}

static void test_slot_z80_contention(bool tracing)
{
    /* Two real Z80 bank reads straddle the command at hclk 320. Once the
     * second read parks, the following mailbox write must wait for release. */
    static const uint8_t program[] = {0x3A, 0, 0x80, 0x3A, 1, 0x80, 0x32, 0, 1, 0x76};
    s_test_slots = true;
    setup("slotted 68k and Z80 contention", true, 10, 0);
    dma_prepare(SOURCE, 28);
    bus_write16(CTRL, 0x4000);
    z80_reset();
    memcpy(zram, program, sizeof program);
    zram[0x100] = 0;
    zbank = SOURCE;
    zbank_memory_map[SOURCE >> 16].read = read_z80_bank;
    s_bank_reads = 0;
    Z80.cycles = at(10, 0);
    zstate = 1;
    m68k.cycles = at(10, 320 - 28);
    if (tracing)
        bus_timing_trace_open();
    bus_write16(CTRL, 0x0080);
    CHECK(s_bank_reads == 2 && !s_bank_parked[0] && s_bank_parked[1]);
    check_clock(13, 820);
    CHECK(zram[0x100] == 0 && zstate == 1 && Z80.cycles == dma_endCycles);
    reach(14, 0);
    CHECK(zram[0x100] == 0x5A);

    if (!tracing)
    {
        static const uint8_t local[] = {0x3E, 0x77, 0x32, 0, 1, 0x76};
        setup("Z80 RAM-only code during slotted DMA", true, 10, 0);
        dma_prepare(SOURCE, 28);
        bus_write16(CTRL, 0x4000);
        z80_reset();
        memcpy(zram, local, sizeof local);
        zram[0x100] = 0;
        Z80.cycles = at(10, 0);
        zstate = 1;
        m68k.cycles = at(10, 320 - 28);
        bus_write16(CTRL, 0x0080);
        check_clock(13, 820);
        CHECK(zram[0x100] == 0x77 && zstate == 1);
    }
    CHECK(bus_set_dma_slot_timing(false));
    s_test_slots = false;
}

static void test_slot_visibility(void)
{
    s_test_slots = true;
    fill_start("H40 fill access slots", true, 10, 128, 3);
    CHECK(filled() == 2 && dma_length == 3 && (status & 2)); /* seed word only */
    reach(10, 947);
    CHECK(filled() == 2 && dma_length == 3);
    reach(10, 948); /* two startup accesses, then the first fill byte */
    CHECK(dma_length == 2);
    reach(10, 1075);
    CHECK(filled() == 2 && dma_length == 2);
    reach(10, 1076);
    CHECK(filled() == 3 && dma_length == 1);
    reach(10, 1332);
    CHECK(filled() == 4 && dma_length == 0 && dma_endCycles == at(10, 1332));
    CHECK(!busy());

    copy_start("H40 copy read then write", true, 10, 128, 2);
    reach(10, 352); /* latch source byte, but destination stays unchanged */
    CHECK(copied() == 0);
    vram[COPY_SOURCE] = 0xAA; /* another actor changes source after the read slot */
    reach(10, 819);
    CHECK(copied() == 0 && dma_length == 2);
    reach(10, 820);
    CHECK(vram[COPY_DEST] == 1 && dma_length == 1);
    reach(10, 1076);
    CHECK(vram[COPY_DEST + 1] == 2 && dma_length == 0 && !busy());

    copy_start("H40 copy in blanking", true, 230, 128, 1);
    reach(230, 135); /* first of two evenly spaced accesses */
    CHECK(copied() == 0);
    reach(230, 150);
    CHECK(copied() == 0 && dma_length == 1);
    reach(230, 151);
    CHECK(vram[COPY_DEST] == 1 && dma_length == 0 && dma_endCycles == at(230, 151));

    fill_start("H40 late fill crosses wrap", true, 261, 3379, 3);
    CHECK(filled() == 2 && dma_length == 3);
    reach(262, 819); /* both startup accesses elapsed; neither was a fill byte */
    CHECK(v_counter == 0 && filled() == 2 && dma_length == 3);
    reach(0, 820);
    CHECK(dma_length == 2);

    copy_start("H40 copy latch survives wrap", true, 261, 3379, 1);
    reach(261, 3380);
    CHECK(copied() == 0 && dma_length == 1);
    reach(262, 351);
    CHECK(v_counter == 0 && copied() == 0);
    reach(0, 352);
    CHECK(vram[COPY_DEST] == 1 && dma_length == 0 && dma_endCycles == 352);
    CHECK(!busy());
    CHECK(bus_set_dma_slot_timing(false));
    s_test_slots = false;
}
#endif

int main(int argc, char **argv)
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

#ifdef GENRECOMP_GPGX_DMA_SLOTS
    if (argc == 2 && !strcmp(argv[1], "--z80-contention-trace"))
    {
        test_slot_z80_contention(true);
        return 0;
    }
#else
    (void)argc;
    (void)argv;
#endif
    test_default_is_instant();
    test_active();
    test_blanking();
    test_deferred_delivery();
    test_long_write();
    test_default_fill_and_copy();
    test_active_fill();
    test_active_copy();
    test_late_fill_start();
    test_blanking_fill_and_copy();
#ifdef GENRECOMP_GPGX_DMA_SLOTS
    test_slot_visibility();
    test_68k_slot_visibility();
    test_slot_z80_contention(false);
#endif
    puts("DMA default, line batches, VBlank origin, deferred delivery, long writes, fill and copy passed");
    return 0;
}
