/*
 * Opt-in timing trace (src/timing_trace.c) with a fake clock: exact JSONL records, the limit's trace_end,
 * explicit close, the environment switch and fatal configuration. No hardware, no GPGX.
 *
 *   genrecomp_test_timing_trace              schema and limit
 *   genrecomp_test_timing_trace env_exit     environment opens; explicit close writes reason "exit"
 *   genrecomp_test_timing_trace off          unset environment: off, nothing written
 *   genrecomp_test_timing_trace bad_limit|zero_limit|bad_path   must exit with EXIT_FAILURE
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <genrecomp/timing_trace.h>

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c);                                                       \
            exit(2);                                                                                                   \
        }                                                                                                              \
    } while (0)

static int64_t fake_tick;

static void fake_clock(timing_trace_clock_t *now)
{
    now->tick = fake_tick;
    now->line = 5;
    now->hclk = 7;
}

static void set_env(const char *name, const char *value)
{
#ifdef _WIN32
    CHECK(_putenv_s(name, value ? value : "") == 0);
#else
    if (value)
        CHECK(setenv(name, value, 1) == 0);
    else
        CHECK(unsetenv(name) == 0);
#endif
}

static void check_file(const char *path, const char *const *expected, int count)
{
    FILE *f = fopen(path, "r");
    CHECK(f);
    char line[512];
    int n = 0;
    while (fgets(line, sizeof(line), f))
    {
        CHECK(n < count);
        size_t len = strlen(line);
        CHECK(len > 0 && line[len - 1] == '\n');
        line[len - 1] = 0;
        if (strcmp(line, expected[n]) != 0)
        {
            fprintf(stderr, "line %d:\n  got      %s\n  expected %s\n", n + 1, line, expected[n]);
            exit(2);
        }
        n++;
    }
    fclose(f);
    CHECK(n == count);
}

static void test_parse_limit(void)
{
    uint64_t limit = 0;
    CHECK(timing_trace_parse_limit("1", &limit) && limit == 1);
    CHECK(timing_trace_parse_limit("1000000000", &limit) && limit == 1000000000u);
    limit = 77;
    CHECK(!timing_trace_parse_limit("1000000001", &limit));
    CHECK(!timing_trace_parse_limit("0", &limit));
    CHECK(!timing_trace_parse_limit("", &limit));
    CHECK(!timing_trace_parse_limit(NULL, &limit));
    CHECK(!timing_trace_parse_limit("-1", &limit));
    CHECK(!timing_trace_parse_limit("+1", &limit));
    CHECK(!timing_trace_parse_limit(" 5", &limit));
    CHECK(!timing_trace_parse_limit("5x", &limit));
    CHECK(!timing_trace_parse_limit("99999999999999999999999", &limit));
    CHECK(limit == 77); /* failures leave the output alone */
}

static int test_schema_and_limit(void)
{
    const char *path = "timing_trace_limit.jsonl";
    test_parse_limit();

    genrecomp_timing_trace_instruction(0x100); /* not open yet: no-op */
    CHECK(!g_timing_trace_on);
    CHECK(timing_trace_open_with("test", fake_clock, "\"vblank\"", path, 3));
    CHECK(g_timing_trace_on);

    fake_tick = 100;
    genrecomp_timing_trace_instruction(0x200);
    fake_tick = 128;
    timing_trace_bus(TIMING_TRACE_R16, 0xC00004, 0x3400);
    fake_tick = 156;
    timing_trace_irq(TIMING_TRACE_IRQ_ASSERT, 6, "request");
    fake_tick = 200;
    timing_trace_vblank(false); /* fourth record: the limit ends the trace instead */
    CHECK(!g_timing_trace_on);
    fake_tick = 300;
    timing_trace_bus(TIMING_TRACE_W8, 0xFF0000, 1); /* after the end: dropped */
    genrecomp_timing_trace_instruction(0x204);
    timing_trace_close();                                             /* already closed: no second trace_end */
    CHECK(!timing_trace_open_with("again", fake_clock, "", path, 5)); /* the first open decides */

    static const char *const expected[] = {
        "{\"event\":\"trace_begin\",\"tick\":0,\"pc\":0,\"line\":5,\"hclk\":7,\"schema\":1,\"side\":\"test\","
        "\"limit\":3,\"unavailable\":[\"vblank\"]}",
        "{\"event\":\"insn\",\"tick\":100,\"pc\":512,\"line\":5,\"hclk\":7}",
        "{\"event\":\"r16\",\"tick\":128,\"pc\":512,\"line\":5,\"hclk\":7,\"addr\":12582916,\"value\":13312}",
        "{\"event\":\"irq_assert\",\"tick\":156,\"pc\":512,\"line\":5,\"hclk\":7,\"level\":6,\"src\":\"request\"}",
        "{\"event\":\"trace_end\",\"tick\":200,\"pc\":512,\"line\":5,\"hclk\":7,\"reason\":\"limit\",\"events\":3}",
    };
    check_file(path, expected, 5);
    remove(path);
    printf("timing_trace: schema and limit OK\n");
    return 0;
}

static int test_env_exit(void)
{
    const char *path = "timing_trace_env.jsonl";
    set_env("GENRECOMP_TIMING_TRACE", path);
    set_env("GENRECOMP_TIMING_TRACE_LIMIT", "10");
    fake_tick = 1000;
    CHECK(timing_trace_open("runtime", fake_clock, ""));
    timing_trace_instruction(0x300, 40, "irq_delay");
    fake_tick = 1100;
    timing_trace_irq(TIMING_TRACE_IRQ_ACCEPT, 6, NULL);
    timing_trace_irq(TIMING_TRACE_IRQ_CLEAR, 4, "m68k_set_irq");
    timing_trace_bus(TIMING_TRACE_W16, 0xFFFFFE, 0xFFFF);
    timing_trace_vblank(true);
    timing_trace_close();
    CHECK(!g_timing_trace_on);

    static const char *const expected[] = {
        "{\"event\":\"trace_begin\",\"tick\":1000,\"pc\":0,\"line\":5,\"hclk\":7,\"schema\":1,\"side\":\"runtime\","
        "\"limit\":10,\"unavailable\":[]}",
        "{\"event\":\"insn\",\"tick\":1040,\"pc\":768,\"line\":5,\"hclk\":7,\"src\":\"irq_delay\"}",
        "{\"event\":\"irq_accept\",\"tick\":1100,\"pc\":768,\"line\":5,\"hclk\":7,\"level\":6}",
        "{\"event\":\"irq_clear\",\"tick\":1100,\"pc\":768,\"line\":5,\"hclk\":7,\"level\":4,\"src\":\"m68k_set_irq\"}",
        "{\"event\":\"w16\",\"tick\":1100,\"pc\":768,\"line\":5,\"hclk\":7,\"addr\":16777214,\"value\":65535}",
        "{\"event\":\"vblank_deliver\",\"tick\":1100,\"pc\":768,\"line\":5,\"hclk\":7}",
        "{\"event\":\"trace_end\",\"tick\":1100,\"pc\":768,\"line\":5,\"hclk\":7,\"reason\":\"exit\",\"events\":5}",
    };
    check_file(path, expected, 7);
    remove(path);
    printf("timing_trace: environment and exit OK\n");
    return 0;
}

static int test_off(void)
{
    set_env("GENRECOMP_TIMING_TRACE", NULL);
    set_env("GENRECOMP_TIMING_TRACE_LIMIT", "not a number"); /* ignored while off */
    CHECK(!timing_trace_open("runtime", fake_clock, ""));
    CHECK(!g_timing_trace_on);
    genrecomp_timing_trace_instruction(0x200);
    timing_trace_bus(TIMING_TRACE_R8, 0, 0);
    timing_trace_close();
    printf("timing_trace: off OK\n");
    return 0;
}

int main(int argc, char *argv[])
{
    const char *which = argc > 1 ? argv[1] : "";
    if (!*which)
        return test_schema_and_limit();
    if (!strcmp(which, "env_exit"))
        return test_env_exit();
    if (!strcmp(which, "off"))
        return test_off();

    /* Fatal configuration: each must exit with EXIT_FAILURE inside timing_trace_open. */
    set_env("GENRECOMP_TIMING_TRACE", "timing_trace_fatal.jsonl");
    if (!strcmp(which, "bad_limit"))
        set_env("GENRECOMP_TIMING_TRACE_LIMIT", "12x");
    else if (!strcmp(which, "zero_limit"))
        set_env("GENRECOMP_TIMING_TRACE_LIMIT", "0");
    else if (!strcmp(which, "bad_path"))
        set_env("GENRECOMP_TIMING_TRACE", "no_such_timing_trace_dir/trace.jsonl");
    else
        return 2;
    timing_trace_open("runtime", fake_clock, "");
    fprintf(stderr, "FAIL: fatal configuration was accepted\n");
    return 2;
}
