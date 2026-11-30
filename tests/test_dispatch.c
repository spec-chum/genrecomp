/* Isolated dispatcher regression tests, no hardware/ROM dependency. */
#include <genrecomp/func_table.h>
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL: %s\n", #c);                                                                         \
            exit(2);                                                                                                   \
        }                                                                                                              \
    } while (0)

M68kContext g_m68k;

_Noreturn void m68k_address_error(uint32_t address, bool read, bool program_space)
{
    (void)address;
    (void)read;
    (void)program_space;
    abort();
}
static uint32_t stack[1024];
static int continued;

/* Model 68000 bus selection: only A23-A0 choose the physical address. */
uint32_t bus_read32(uint32_t addr)
{
    addr &= 0xFFFFFF;
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    return stack[addr / 4];
}

void bus_write32(uint32_t addr, uint32_t value)
{
    addr &= 0xFFFFFF;
    CHECK((addr & 3) == 0 && addr / 4 < 1024);
    stack[addr / 4] = value;
}

/* Timed JSR/RTS helpers call the bus interval API. The dispatcher test has no bus clock, so these
 * stubs record the order and arguments: begin, then the stack beats, then end, then dispatch. */
static int insn_live, insn_events, last_end_extra;
static uint32_t last_begin_pc, last_end_pc, a7_at_end, word_at_end;
void bus_insn_begin(uint32_t pc)
{
    CHECK(!insn_live);
    insn_live = 1;
    insn_events++;
    last_begin_pc = pc;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    CHECK(insn_live);
    insn_live = 0;
    insn_events++;
    last_end_pc = pc;
    last_end_extra = (int)extra;
    a7_at_end = g_m68k.a[7];
    word_at_end = stack[(g_m68k.a[7] & 0xFFFFFF) / 4];
}
static int callee_ran_after_end;
static void timed_callee(void)
{
    CHECK(!insn_live);
    callee_ran_after_end = insn_events == 2;
}
static void timed_rts(void)
{
    func_table_rts_timed(0x1234, 8);
}
static void timed_alias_rts(void)
{
    bus_write32(g_m68k.a[7], 0x5A003000);
    func_table_rts_timed(0x1236, 8);
}
static void timed_redirect(void)
{
    bus_write32(g_m68k.a[7], 0x4000);
    func_table_rts_timed(0x1238, 8);
}

static void noop(void)
{
}
static void rts(void)
{
    func_table_rts();
}
static void missing(void)
{
    func_table_call(0xDEAD00);
    continued++;
}
static void tail_missing(void)
{
    func_table_tail(0xDEAD00);
}
static void tail_zero(void)
{
    func_table_tail(0);
}
static void recurse(void)
{
    func_table_call(0x1000);
}
static void bad_return(void)
{
    bus_write32(g_m68k.a[7], 0xDEAD00);
    func_table_rts();
}
static void continuation(void)
{
    continued++;
    func_table_rts();
}
static void pushed_return(void)
{
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0x3000);
    func_table_tail(0x2100);
}

static int hits_a, hits_b;
static uint32_t seen_sp, seen_word;
static void fn_a(void)
{
    hits_a++;
}
static void fn_b(void)
{
    hits_b++;
}
static void tail_high(void)
{
    func_table_tail(0xA5002100);
}
static void tail_high_zero(void)
{
    func_table_tail(0x7F000000);
}
static void record_rts(void)
{
    seen_sp = g_m68k.a[7];
    seen_word = bus_read32(g_m68k.a[7]);
    func_table_rts();
}
static void pushed_alias_return(void)
{
    g_m68k.a[7] -= 4;
    bus_write32(g_m68k.a[7], 0xCC003000);
    func_table_tail(0x9F002100);
}
static void rewrite_alias_same(void)
{
    bus_write32(g_m68k.a[7], 0x5A003000); /* Alias of the expected return. */
    func_table_rts();
}

static void test_aliases(void)
{
    func_table_init();
    func_table_register(0x01001000, fn_a);
    CHECK(func_table_lookup(0x1000) == fn_a && func_table_lookup(0xFF001000) == fn_a);
    func_table_register(0xFF001000, fn_b); /* Replaces, same key. */
    CHECK(func_table_lookup(0x01001000) == fn_b && func_table_lookup(0x1000) == fn_b);

    /* All 256 upper bytes alias one entry and consume exactly one slot. */
    for (uint32_t u = 0; u < 256; u++)
    {
        func_table_register((u << 24) | 0x1234, fn_a);
        CHECK(func_table_lookup(0x1234) == fn_a);
    }
    for (uint32_t u = 0; u < 256; u++)
        CHECK(func_table_lookup((u << 24) | 0x1234) == fn_a);
    for (uint32_t i = 0; i < 4094; i++)
        func_table_register(0x100000 + i * 2, fn_a);
    /* 1000, 1234 and 4094 others fill the table exactly. */
    CHECK(func_table_lookup(0x100000 + 4093 * 2) == fn_a);

    /* Bit 0 is significant. */
    func_table_init();
    func_table_register(0x1000, fn_a);
    CHECK(func_table_lookup(0x1001) == NULL && func_table_lookup(0x01001001) == NULL);
    func_table_register(0x81001001, fn_b);
    CHECK(func_table_lookup(0x1000) == fn_a && func_table_lookup(0x1001) == fn_b);

    /* High-bit direct call and tail. */
    func_table_init();
    hits_a = hits_b = 0;
    func_table_register(0x2000, fn_a);
    CHECK(func_table_call(0x80002000) && hits_a == 1);
    func_table_register(0x1000, tail_high);
    func_table_register(0x2100, fn_b);
    CHECK(func_table_call(0xFF001000) && hits_b == 1);

    /* Aliased zero is valid. */
    func_table_register(0xFF000000, fn_a);
    func_table_register(0x1000, tail_high_zero);
    CHECK(func_table_call(0x1000) && hits_a == 2);
    CHECK(func_table_lookup(0) == fn_a && func_table_call(0x01000000) && hits_a == 3);

    /* High-bit JSR: raw A7 and the full pushed return word are preserved. */
    func_table_init();
    func_table_register(0x1000, record_rts);
    g_m68k.a[7] = 0xA5000000u | sizeof(stack);
    CHECK(func_table_jsr(0x81001000, 0xA5003000));
    CHECK(seen_sp == (0xA5000000u | (sizeof(stack) - 4)));
    CHECK(seen_word == 0xA5003000);
    CHECK(g_m68k.a[7] == (0xA5000000u | sizeof(stack)));

    /* Expected-return alias accepted: no continuation. */
    continued = 0;
    func_table_register(0x3000, continuation);
    func_table_register(0x1000, rewrite_alias_same);
    CHECK(func_table_jsr(0x1000, 0x3000) && continued == 0);
    CHECK(g_m68k.a[7] == (0xA5000000u | sizeof(stack)));

    /* Redirected aliased RTS continuation is reached. */
    func_table_register(0x1000, pushed_alias_return);
    func_table_register(0x2100, rts);
    CHECK(func_table_jsr(0x1000, 0x800) && continued == 1);
    CHECK(g_m68k.a[7] == (0xA5000000u | sizeof(stack)));
    g_m68k.a[7] = sizeof(stack);
}

static void test_timed_calls(void)
{
    func_table_init();
    g_m68k.a[7] = 0x1000;
    func_table_register(0x2000, timed_callee);
    /* JSR: interval spans the push; end fires with A7 and the return word already updated and
     * before the callee runs; the boundary is the raw (aliased) target. */
    insn_events = callee_ran_after_end = 0;
    CHECK(func_table_jsr_timed(0xA5002000, 0x3000, 0x1111, 12));
    CHECK(insn_events == 2 && last_begin_pc == 0x1111 && last_end_pc == 0xA5002000 && last_end_extra == 12);
    CHECK(a7_at_end == 0x1000 - 4 && word_at_end == 0x3000 && callee_ran_after_end);
    CHECK(g_m68k.a[7] == 0x1000 - 4);

    /* Normal RTS and alias RTS: end after pop with A7 updated, boundary = popped raw word. */
    func_table_register(0x3000, timed_callee);
    g_m68k.a[7] = 0x1000;
    func_table_register(0x2000, timed_rts);
    insn_events = 0;
    CHECK(func_table_jsr_timed(0x2000, 0x3000, 0x1111, 12));
    CHECK(insn_events == 4 && last_end_pc == 0x3000 && a7_at_end == 0x1000 && last_end_extra == 8);
    g_m68k.a[7] = 0x1000;
    func_table_register(0x2000, timed_alias_rts);
    insn_events = 0;
    CHECK(func_table_jsr_timed(0x2000, 0x3000, 0x1111, 12));
    CHECK(insn_events == 4 && last_end_pc == 0x5A003000 && a7_at_end == 0x1000 && last_begin_pc == 0x1236);

    /* Redirected RTS: boundary is the popped word, resolved before the interval closes. */
    g_m68k.a[7] = 0x1000;
    func_table_register(0x4000, timed_callee);
    func_table_register(0x2000, timed_redirect);
    insn_events = 0;
    CHECK(func_table_jsr_timed(0x2000, 0x3000, 0x1111, 12));
    CHECK(insn_events == 4 && last_end_pc == 0x4000 && a7_at_end == 0x1000);
    g_m68k.a[7] = sizeof(stack);
}

int main(int argc, char **argv)
{
    func_table_init();
    g_m68k.pc = 0x200;
    g_m68k.a[7] = sizeof(stack);
    if (argc > 1)
    {
        const char *test = argv[1];
        if (!strcmp(test, "missing"))
            func_table_call(0xDEAD00);
        else if (!strcmp(test, "alias_missing"))
            func_table_call(0xFFDEAD00);
        else if (!strcmp(test, "nested"))
        {
            func_table_register(0x1000, missing);
            func_table_call(0x1000);
        }
        else if (!strcmp(test, "tail"))
        {
            func_table_register(0x1000, tail_missing);
            func_table_call(0x1000);
        }
        else if (!strcmp(test, "zero"))
        {
            func_table_register(0x1000, tail_zero);
            func_table_call(0x1000);
        }
        else if (!strcmp(test, "null"))
            func_table_register(0x1000, NULL);
        else if (!strcmp(test, "full"))
        {
            for (unsigned i = 0; i <= 4096; i++)
                func_table_register(i * 2, noop);
        }
        else if (!strcmp(test, "depth"))
        {
            func_table_register(0x1000, recurse);
            func_table_call(0x1000);
        }
        else if (!strcmp(test, "rts") || !strcmp(test, "rts_zero_expected"))
        {
            func_table_register(0x1000, bad_return);
            func_table_jsr(0x1000, !strcmp(test, "rts") ? 0x800 : 0);
        }
        else
            return 2;
        fprintf(stderr, "FAIL: execution continued after dispatch failure\n");
        return 0; /* The subprocess checker requires exactly EXIT_FAILURE. */
    }

    CHECK(func_table_lookup(0xDEAD00) == NULL); /* Probing is still nonfatal. */
    func_table_register(0x1000, noop);
    CHECK(func_table_call(0x1000));
    func_table_register(0x1000, rts); /* Replacing an entry remains supported. */
    CHECK(func_table_jsr(0x1000, 0));
    CHECK(g_m68k.a[7] == sizeof(stack));
    func_table_register(0x1000, pushed_return);
    func_table_register(0x2100, rts);
    func_table_register(0x3000, continuation);
    CHECK(func_table_jsr(0x1000, 0x800));
    CHECK(continued == 1 && g_m68k.a[7] == sizeof(stack));
    func_table_register(0, noop);
    func_table_register(0x1000, tail_zero);
    CHECK(func_table_call(0x1000)); /* Registered address zero is not discarded. */
    func_table_init();
    CHECK(func_table_lookup(0x1000) == NULL);
    test_aliases();
    test_timed_calls();
    puts("test_dispatch: ok");
    return 0;
}
