/* Executes generated vector-3 instruction forms through the production dispatcher and address-error
 * runtime. forms_cases.h is produced by test_generate.py (bodies, generated vector-3 handler,
 * expected rows); this file holds only the stub bus and the checks. Build: see test_generate.py. */
#include <genrecomp/genrecomp.h>
#include "recomp_funcs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

M68kContext g_m68k;
static uint8_t memory[0x10000];
static unsigned odd_beats, boundaries, current;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "case=%u line=%d: %s\n", current, __LINE__, #c);                                           \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

/* Any byte/word beat at an odd address of the $2000 window counts: a faulting access must never
 * reach the backend, while the unwired control cases must. */
static void beat(uint32_t a)
{
    a &= 0xFFFFFF;
    if (a >= 0x2000 && a < 0x2010 && (a & 1))
        odd_beats++;
}
uint8_t bus_read8(uint32_t a)
{
    beat(a);
    return memory[a & 0xFFFF];
}
void bus_write8(uint32_t a, uint8_t v)
{
    beat(a);
    memory[a & 0xFFFF] = v;
}
uint16_t bus_read16(uint32_t a)
{
    if (a & 1)
        odd_beats++;
    return (uint16_t)(memory[a & 0xFFFF] << 8 | memory[(a + 1) & 0xFFFF]);
}
void bus_write16(uint32_t a, uint16_t v)
{
    if (a & 1)
        odd_beats++;
    memory[a & 0xFFFF] = v >> 8;
    memory[(a + 1) & 0xFFFF] = (uint8_t)v;
}
uint32_t bus_read32(uint32_t a)
{
    return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2);
}
void bus_insn_begin(uint32_t pc)
{
    (void)pc;
    boundaries++;
}
void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)pc;
    (void)extra;
    boundaries++;
}
void bus_write32(uint32_t a, uint32_t v)
{
    bus_write16(a, v >> 16);
    bus_write16(a + 2, (uint16_t)v);
}
_Noreturn void recomp_m68k_privilege_violation(uint32_t pc)
{
    fprintf(stderr, "privilege %06X\n", pc);
    exit(3);
}

typedef void (*fn)(void);
/* a0_fault: A0 at the vector-3 handler, or A0 afterwards for an aligned (no fault) control. */
typedef struct
{
    uint32_t entry, a0, a0_fault;
    unsigned user, fault;
    uint32_t stacked_pc, address;
    uint16_t ssw, opcode, ccr, sccr;
    unsigned zero;
    uint32_t usp, usp_fault;
} Case;
#include "forms_cases.h" /* case_N() bodies, generated_handler(), functions[], cases[] */
static void resume(void)
{
    g_m68k.d[5] = 0x7777;
}
/* Vector 5 must never be taken: an odd zero divisor is an address error first. */
static void divide_by_zero(void)
{
    fprintf(stderr, "case=%u: vector 5 taken\n", current);
    exit(5);
}

static unsigned handler_calls;
static struct
{
    uint16_t ssw, opcode, sr;
    uint32_t address, pc, a7, a0, d[8];
    int supervisor;
} seen;
static void handler_wrap(void)
{ /* observe the frame, then run the GENERATED handler (incl. its RTE) */
    uint32_t sp = g_m68k.a[7];
    handler_calls++;
    seen.ssw = bus_read16(sp);
    seen.address = bus_read32(sp + 2);
    seen.opcode = bus_read16(sp + 6);
    seen.sr = bus_read16(sp + 8);
    seen.pc = bus_read32(sp + 10);
    seen.a7 = sp;
    seen.a0 = g_m68k.a[0];
    memcpy(seen.d, g_m68k.d, sizeof(seen.d));
    seen.supervisor = g_m68k.flag_S;
    generated_handler();
}

int main(void)
{
    for (current = 0; current < sizeof(cases) / sizeof(cases[0]); current++)
    {
        const Case *c = &cases[current];
        memset(memory, 0, sizeof(memory));
        for (unsigned i = 0; i < 16; i++)
            memory[0x2000 + i] = (uint8_t)(0x10 + i);
        memory[0x0E] = 0x08;
        memory[0x0F] = 0x00; /* vector 3 -> $800 */
        memory[0x16] = 0x0A;
        memory[0x17] = 0x00; /* vector 5 -> $A00 */
        if (c->zero)         /* $0000 at the odd source word and both aligned words it spans */
            for (uint32_t a = c->address - 1; a <= c->address + 2; a++)
                memory[a & 0xFFFF] = 0;
        func_table_init();
        func_table_register(c->entry, functions[current]);
        func_table_register(0x800, handler_wrap);
        func_table_register(0x900, resume);
        func_table_register(0xA00, divide_by_zero);
        memset(&g_m68k, 0, sizeof(g_m68k));
        m68k_set_sr((uint16_t)((c->user ? 0x0000 : 0x2000) | 0x0300 | c->ccr));
        g_m68k.usp = c->usp;
        g_m68k.ssp = 0x7000;
        g_m68k.a[7] = c->user ? c->usp : 0x7000;
        g_m68k.a[0] = c->a0;
        g_m68k.d[0] = 0x11223344u;
        g_m68k.d[1] = 0x00010000u;
        for (unsigned n = 2; n < 8; n++)
            g_m68k.d[n] = 0x01010101u * n;
        g_m68k.d[5] = 0;
        g_m68k.d[6] = 0;
        uint8_t before[16];
        memcpy(before, memory + 0x2000, 16);
        handler_calls = 0;
        odd_beats = 0;
        boundaries = 0;
        CHECK(func_table_call(c->entry));
        if (!c->fault)
        { /* control: no exception, instruction completes */
            CHECK(handler_calls == 0 && g_m68k.d[6] == 0x5A5A);
            if (c->a0 & 1u)
                CHECK(odd_beats != 0); /* unchecked: raw odd access */
            else
                CHECK(odd_beats == 0 && g_m68k.a[0] == c->a0_fault); /* aligned: A0 afterwards */
            continue;
        }
        CHECK(handler_calls == 1);
        CHECK(boundaries == 0); /* no timed interval opened */
        CHECK(seen.ssw == c->ssw && seen.opcode == c->opcode);
        CHECK(seen.address == c->address && seen.pc == c->stacked_pc);
        CHECK(seen.sr == (uint16_t)((c->user ? 0x0000 : 0x2000) | 0x0300 | c->sccr));
        CHECK(seen.a7 == 0x7000u - 14 && seen.supervisor);
        CHECK(seen.a0 == c->a0_fault);                                 /* A0 as the handler sees it */
        CHECK(seen.d[0] == 0x11223344u && seen.d[1] == 0x00010000u);   /* destination untouched */
        CHECK(odd_beats == 0 && !memcmp(before, memory + 0x2000, 16)); /* no backend access/write */
        CHECK(g_m68k.d[6] == 0 && g_m68k.d[5] == 0x7777);              /* abandoned; $900 resumed */
        CHECK(g_m68k.flag_S == !c->user && g_m68k.a[7] == (c->user ? c->usp_fault : 0x7000u));
        CHECK(!c->user || g_m68k.ssp == 0x7000);
    }
    return 0;
}
