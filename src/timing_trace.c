/*
 * Opt-in bounded timing trace (see timing_trace.h for the schema). Pure observation: the only state it owns is
 * the output file and the record count; the clock is read through the side's provider.
 */

#include "genrecomp/timing_trace.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define TRACE_SCHEMA 1
#define TRACE_DEFAULT_LIMIT 1000000u
#define TRACE_MAX_LIMIT 1000000000u

bool g_timing_trace_on;

static bool s_opened; /* first open decides */
static FILE *s_file;
static timing_trace_clock_fn_t s_clock;
static uint64_t s_limit;
static uint64_t s_events;
static uint32_t s_pc;

static _Noreturn void trace_fatal(const char *what, const char *detail)
{
    fprintf(stderr, "genrecomp: timing trace: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    fflush(stderr);
    exit(EXIT_FAILURE);
}

static void trace_check_write(int result)
{
    if (result < 0)
        trace_fatal("write failed", NULL);
}

bool timing_trace_parse_limit(const char *text, uint64_t *limit)
{
    if (!text || !*text)
        return false;
    uint64_t value = 0;
    for (const char *p = text; *p; p++)
    {
        if (*p < '0' || *p > '9')
            return false;
        value = value * 10 + (uint64_t)(*p - '0');
        if (value > TRACE_MAX_LIMIT)
            return false;
    }
    if (value == 0)
        return false;
    *limit = value;
    return true;
}

/* Common prefix: event, tick, pc, line, hclk. The caller appends its fields and the closing brace. */
static void trace_prefix(const char *event, int64_t extra_clocks)
{
    timing_trace_clock_t now = {0, -1, -1};
    s_clock(&now);
    trace_check_write(fprintf(
        s_file, "{\"event\":\"%s\",\"tick\":%" PRId64 ",\"pc\":%" PRIu32 ",\"line\":%" PRId32 ",\"hclk\":%" PRId32,
        event, now.tick + extra_clocks, s_pc, now.line, now.hclk));
}

static void trace_end(const char *reason)
{
    trace_prefix("trace_end", 0);
    trace_check_write(fprintf(s_file, ",\"reason\":\"%s\",\"events\":%" PRIu64 "}\n", reason, s_events));
    g_timing_trace_on = false;
    FILE *file = s_file;
    s_file = NULL;
    if (fclose(file) != 0)
        trace_fatal("close failed", NULL);
}

/* Count one event record; at the limit the trace ends instead and the caller must not write. */
static bool trace_admit(void)
{
    if (!g_timing_trace_on)
        return false;
    if (s_events < s_limit)
    {
        s_events++;
        return true;
    }
    trace_end("limit");
    fprintf(stderr, "genrecomp: timing trace: limit of %" PRIu64 " events reached, trace ended\n", s_limit);
    return false;
}

void timing_trace_close(void)
{
    if (!s_file)
        return;
    /* May run from atexit, where exit() must not be called again. */
    timing_trace_clock_t now = {0, -1, -1};
    s_clock(&now);
    int ok = fprintf(s_file,
                     "{\"event\":\"trace_end\",\"tick\":%" PRId64 ",\"pc\":%" PRIu32 ",\"line\":%" PRId32
                     ",\"hclk\":%" PRId32 ",\"reason\":\"exit\",\"events\":%" PRIu64 "}\n",
                     now.tick, s_pc, now.line, now.hclk, s_events) >= 0;
    g_timing_trace_on = false;
    FILE *file = s_file;
    s_file = NULL;
    if (fclose(file) != 0)
        ok = 0;
    if (!ok)
    {
        fprintf(stderr, "genrecomp: timing trace: write failed at close\n");
        fflush(stderr);
        _Exit(EXIT_FAILURE);
    }
}

bool timing_trace_open_with(const char *side, timing_trace_clock_fn_t clock, const char *unavailable, const char *path,
                            uint64_t limit)
{
    if (s_opened)
        return g_timing_trace_on;
    s_opened = true;
    if (!path || !*path)
        return false;
    if (!clock)
        trace_fatal("no clock provider", side);
    if (limit == 0 || limit > TRACE_MAX_LIMIT)
        trace_fatal("invalid limit", NULL);

    s_file = fopen(path, "w");
    if (!s_file)
        trace_fatal("cannot open", path);
    setvbuf(s_file, NULL, _IOFBF, 1 << 20);
    s_clock = clock;
    s_limit = limit;
    s_events = 0;
    s_pc = 0;

    trace_prefix("trace_begin", 0);
    trace_check_write(fprintf(s_file, ",\"schema\":%d,\"side\":\"%s\",\"limit\":%" PRIu64 ",\"unavailable\":[%s]}\n",
                              TRACE_SCHEMA, side, limit, unavailable ? unavailable : ""));
    g_timing_trace_on = true;
    atexit(timing_trace_close);
    return true;
}

bool timing_trace_open(const char *side, timing_trace_clock_fn_t clock, const char *unavailable)
{
    if (s_opened)
        return g_timing_trace_on;
    const char *path = getenv("GENRECOMP_TIMING_TRACE");
    if (!path || !*path)
    {
        s_opened = true;
        return false;
    }
    uint64_t limit = TRACE_DEFAULT_LIMIT;
    const char *text = getenv("GENRECOMP_TIMING_TRACE_LIMIT");
    if (text && !timing_trace_parse_limit(text, &limit))
        trace_fatal("invalid GENRECOMP_TIMING_TRACE_LIMIT (decimal 1..1000000000)", text);
    return timing_trace_open_with(side, clock, unavailable, path, limit);
}

void timing_trace_instruction(uint32_t logical_pc, int64_t extra_clocks, const char *src)
{
    if (!trace_admit())
        return;
    s_pc = logical_pc;
    trace_prefix("insn", extra_clocks);
    if (src)
        trace_check_write(fprintf(s_file, ",\"src\":\"%s\"}\n", src));
    else
        trace_check_write(fputs("}\n", s_file));
}

void genrecomp_timing_trace_instruction(uint32_t logical_pc)
{
    if (g_timing_trace_on)
        timing_trace_instruction(logical_pc, 0, NULL);
}

uint32_t timing_trace_pc(void)
{
    return s_pc;
}

void timing_trace_restore_pc(uint32_t pc)
{
    s_pc = pc;
}

void timing_trace_bus(timing_trace_bus_t kind, uint32_t addr, uint32_t value)
{
    static const char *const names[] = {"r8", "r16", "w8", "w16"};
    if (!trace_admit())
        return;
    trace_prefix(names[kind], 0);
    trace_check_write(fprintf(s_file, ",\"addr\":%" PRIu32 ",\"value\":%" PRIu32 "}\n", addr, value));
}

void timing_trace_irq(timing_trace_irq_t kind, uint8_t level, const char *src)
{
    static const char *const names[] = {"irq_assert", "irq_clear", "irq_accept"};
    if (!trace_admit())
        return;
    trace_prefix(names[kind], 0);
    if (src)
        trace_check_write(fprintf(s_file, ",\"level\":%u,\"src\":\"%s\"}\n", (unsigned)level, src));
    else
        trace_check_write(fprintf(s_file, ",\"level\":%u}\n", (unsigned)level));
}

void timing_trace_wait(unsigned clocks, const char *src)
{
    if (!trace_admit())
        return;
    trace_prefix("cpu_wait", 0);
    trace_check_write(fprintf(s_file, ",\"mclk\":%u,\"src\":\"%s\"}\n", clocks, src));
}

void timing_trace_fifo_commit(int64_t slot_tick, unsigned code, unsigned addr, unsigned value)
{
    if (!trace_admit())
        return;
    trace_prefix("fifo_commit", 0);
    trace_check_write(fprintf(s_file, ",\"slot_tick\":%" PRId64 ",\"code\":%u,\"addr\":%u,\"value\":%u}\n", slot_tick,
                              code, addr, value));
}

void timing_trace_z80_dma_wait(int64_t start_tick, int64_t until_tick)
{
    if (!trace_admit())
        return;
    trace_prefix("z80_dma_wait", 0);
    trace_check_write(
        fprintf(s_file, ",\"start_tick\":%" PRId64 ",\"until_tick\":%" PRId64 "}\n", start_tick, until_tick));
}

void timing_trace_vblank(bool deliver)
{
    if (!trace_admit())
        return;
    trace_prefix(deliver ? "vblank_deliver" : "vblank", 0);
    trace_check_write(fputs("}\n", s_file));
}
