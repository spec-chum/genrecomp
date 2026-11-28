/* CPU status and stack-bank regressions, using the production CPU adapter. */
#include <genrecomp/m68k.h>
#include <genrecomp/bus.h>
#include <genrecomp/func_table.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

unsigned g_m68k_bus_critical; /* normally in address_error.c; this test links only m68k.c */
static unsigned checks;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        checks++;                                                                                                      \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL line=%d: %s\n", __LINE__, #c);                                                       \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)
static uint8_t memory[65536];
static unsigned reads, writes, calls;
static uint32_t handler_address, handler_stack, restored_pc;
static uint16_t handler_sr, frame_sr, restored_sr;
static bool interrupt_handler;

static uint32_t load(unsigned address, unsigned bytes)
{
    CHECK(address <= sizeof(memory) - bytes);
    uint32_t value = 0;
    for (unsigned i = 0; i < bytes; i++)
        value = (value << 8) | memory[address + i];
    return value;
}
static void store(unsigned address, unsigned bytes, uint32_t value)
{
    CHECK(address <= sizeof(memory) - bytes);
    for (unsigned i = bytes; i; i--)
    {
        memory[address + i - 1] = (uint8_t)value;
        value >>= 8;
    }
}
uint16_t bus_read16(uint32_t address)
{
    reads++;
    CHECK(g_m68k.flag_S);
    return (uint16_t)load(address, 2);
}
uint32_t bus_read32(uint32_t address)
{
    reads++;
    CHECK(g_m68k.flag_S);
    return load(address, 4);
}
void bus_write16(uint32_t address, uint16_t value)
{
    writes++;
    CHECK(g_m68k.flag_S);
    store(address, 2, value);
}
void bus_write32(uint32_t address, uint32_t value)
{
    writes++;
    CHECK(g_m68k.flag_S);
    store(address, 4, value);
}

bool func_table_call(uint32_t address);
/* m68k.c's adapters enter handlers through the interrupt activation; same stub handler. */
void func_table_call_interrupt(uint32_t address)
{
    (void)func_table_call(address);
}
bool func_table_call(uint32_t address)
{
    calls++;
    CHECK(address == handler_address);
    CHECK(g_m68k.a[7] == handler_stack);
    CHECK(m68k_get_sr() == handler_sr); /* S set, T clear; correct IRQ mask. */
    CHECK(g_m68k.usp == 0x2000);        /* User entry must save the live A7, not its cache. */
    if (interrupt_handler)
    {
        /* Preserve the existing interrupt adapter's full-context contract. */
        g_m68k.a[7] -= 4;
        g_m68k.usp = 0xBAD;
        g_m68k.d[0] ^= UINT32_MAX;
        m68k_set_ccr(0);
        g_m68k.cycles += 42;
    }
    else
    {
        CHECK(load(handler_stack, 2) == frame_sr);
        CHECK(load(handler_stack + 2, 4) == UINT32_C(0x12345678));
        store(handler_stack, 2, restored_sr);
        store(handler_stack + 2, 4, restored_pc);
        g_m68k.d[0] = 0xBEEF;
    }
    return true;
}

static void check_sr_words(void)
{
    /* Every incoming word, starting in both modes, including stale active-bank
     * cache fields. A7 is canonical; only an actual S transition saves it. */
    for (unsigned supervisor = 0; supervisor < 2; supervisor++)
        for (uint32_t sr = 0; sr <= UINT16_MAX; sr++)
        {
            memset(&g_m68k, 0, sizeof(g_m68k));
            g_m68k.flag_S = supervisor != 0;
            g_m68k.a[7] = UINT32_C(0x12345678);
            g_m68k.usp = UINT32_C(0x11223344);
            g_m68k.ssp = UINT32_C(0x55667788);
            g_m68k.d[0] = UINT32_C(0x89ABCDEF);
            bool next_supervisor = (sr & 0x2000) != 0;
            bool change = next_supervisor != (supervisor != 0);
            m68k_set_sr((uint16_t)sr);
            CHECK(m68k_get_sr() == (sr & 0xA71F));
            CHECK(g_m68k.flag_S == next_supervisor);
            CHECK(g_m68k.int_mask == ((sr >> 8) & 7));
            CHECK(g_m68k.a[7] ==
                  (change ? (next_supervisor ? UINT32_C(0x55667788) : UINT32_C(0x11223344)) : UINT32_C(0x12345678)));
            CHECK(g_m68k.usp == (change && next_supervisor ? UINT32_C(0x12345678) : UINT32_C(0x11223344)));
            CHECK(g_m68k.ssp == (change && !next_supervisor ? UINT32_C(0x12345678) : UINT32_C(0x55667788)));
            CHECK(g_m68k.d[0] == UINT32_C(0x89ABCDEF));
        }
}

static void check_ccr_bytes(void)
{
    const uint16_t states[] = {0, 0xA715, 0x871F, 0x2000};
    for (unsigned i = 0; i < sizeof(states) / sizeof(states[0]); i++)
        for (unsigned ccr = 0; ccr <= UINT8_MAX; ccr++)
        {
            memset(&g_m68k, 0, sizeof(g_m68k));
            m68k_set_sr(states[i]);
            g_m68k.a[7] = 0x1234;
            g_m68k.usp = 0x5678;
            g_m68k.ssp = 0x9ABC;
            m68k_set_ccr((uint8_t)ccr);
            CHECK(m68k_get_sr() == ((states[i] & 0xA700) | (ccr & 31)));
            CHECK(g_m68k.a[7] == 0x1234 && g_m68k.usp == 0x5678 && g_m68k.ssp == 0x9ABC);
        }
}

static void check_stack_round_trip(void)
{
    memset(&g_m68k, 0, sizeof(g_m68k));
    m68k_set_sr(0xA700);
    g_m68k.a[7] = 0x8000;
    g_m68k.usp = 0x2000;
    g_m68k.ssp = 0xBAD;
    g_m68k.a[7] -= 12;
    m68k_set_sr(0xA715); /* Same S must not reload stale SSP. */
    CHECK(g_m68k.a[7] == 0x7FF4 && g_m68k.ssp == 0xBAD);
    m68k_set_sr(0x811F);
    CHECK(g_m68k.a[7] == 0x2000 && g_m68k.ssp == 0x7FF4);
    g_m68k.a[7] += 8;
    m68k_set_sr(0x0015);
    CHECK(g_m68k.a[7] == 0x2008 && g_m68k.ssp == 0x7FF4);
    m68k_set_sr(0x2700);
    CHECK(g_m68k.a[7] == 0x7FF4 && g_m68k.usp == 0x2008);
}

static void check_exception_return(void)
{
    for (unsigned entry_supervisor = 0; entry_supervisor < 2; entry_supervisor++)
        for (unsigned return_supervisor = 0; return_supervisor < 2; return_supervisor++)
        {
            memset(&g_m68k, 0, sizeof(g_m68k));
            frame_sr = (uint16_t)(0x8115 | (entry_supervisor ? 0x2000 : 0));
            m68k_set_sr(frame_sr);
            g_m68k.a[7] = entry_supervisor ? 0x7000 : 0x2000;
            g_m68k.usp = 0x2000;
            g_m68k.ssp = 0x8000;
            g_m68k.pc = UINT32_C(0x12345678);
            uint32_t stack_top = entry_supervisor ? 0x7000 : 0x8000;
            handler_stack = stack_top - 6;
            handler_address = 0x1000;
            handler_sr = (uint16_t)((frame_sr & ~0x8000) | 0x2000);
            restored_sr = (uint16_t)(0xDFEF | (return_supervisor ? 0x2000 : 0));
            restored_pc = UINT32_C(0x89ABCDEF);
            store(32 * 4, 4, handler_address);
            reads = writes = calls = 0;
            interrupt_handler = false;
            recomp_m68k_exception(32);
            CHECK(calls == 1 && reads == 3 && writes == 2);
            CHECK(m68k_get_sr() == (restored_sr & 0xA71F));
            CHECK(g_m68k.pc == restored_pc && g_m68k.d[0] == 0xBEEF);
            CHECK(g_m68k.a[7] == (return_supervisor ? stack_top : 0x2000));
            CHECK(g_m68k.usp == 0x2000 && g_m68k.ssp == stack_top);
        }
}

static void check_interrupt_stack(void)
{
    for (unsigned supervisor = 0; supervisor < 2; supervisor++)
    {
        memset(&g_m68k, 0, sizeof(g_m68k));
        m68k_set_sr((uint16_t)(0x8115 | (supervisor ? 0x2000 : 0)));
        g_m68k.a[7] = supervisor ? 0x7000 : 0x2000;
        g_m68k.usp = supervisor ? 0x2000 : 0xBAD;
        g_m68k.ssp = 0x8000;
        g_m68k.d[0] = 0x1234;
        M68kContext before = g_m68k;
        handler_stack = supervisor ? 0x7000 : 0x8000;
        handler_address = 0x1200;
        handler_sr = 0x2615;
        store(30 * 4, 4, handler_address);
        reads = writes = calls = 0;
        interrupt_handler = true;
        g_m68k_irq_pending = 0;
        recomp_m68k_interrupt(6);
        CHECK(calls == 1 && reads == 1 && writes == 0);
        CHECK(!memcmp(&g_m68k, &before, sizeof(before)));
        CHECK(g_m68k_irq_pending == 0);
    }
}

static void check_reset(void)
{
    memset(&g_m68k, 0xFF, sizeof(g_m68k));
    store(0, 4, UINT32_C(0xFF008000));
    store(4, 4, 0x200);
    recomp_m68k_reset();
    CHECK(m68k_get_sr() == 0x2700);
    CHECK(g_m68k.a[7] == UINT32_C(0xFF008000) && g_m68k.ssp == g_m68k.a[7]);
    CHECK(g_m68k.usp == 0 && g_m68k.pc == 0x200);
    CHECK(g_m68k.cycles == 0 && g_m68k.target_cycles == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "privilege"))
    {
        m68k_set_sr(0x8115);
        recomp_m68k_privilege_violation(0x200);
        return 2; /* A privilege failure must not return. */
    }
    CHECK(argc == 1);
    check_sr_words();
    check_ccr_bytes();
    check_stack_round_trip();
    check_exception_return();
    check_interrupt_stack();
    check_reset();
    printf("test_status: %u checks passed\n", checks);
    return 0;
}
