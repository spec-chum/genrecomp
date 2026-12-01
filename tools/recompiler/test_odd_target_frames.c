/* Compiled by test_generate.py with emitted instructions and the production dispatch/runtime. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <genrecomp/genrecomp.h>

#define CHECK(condition)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(condition))                                                                                              \
        {                                                                                                              \
            fprintf(stderr, "case %u, alias %08x, line %d: %s\n", current, (unsigned)bias, __LINE__, #condition);      \
            exit(2);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define SSP 0x7000u
#define USP 0x5000u
#define FRAME (SSP - 14u)
#define HANDLER 0x800u
#define NEW_PC 0xcd000900u

static unsigned current, entries, writes, continuations, fell_through;
static uint32_t bias;
static bool edit_pc;
static uint8_t frame[14];

uint16_t bus_read16(uint32_t address)
{
    if (address == 12u)
        return 0;
    if (address == 14u)
        return HANDLER;
    CHECK(address >= FRAME && address < SSP && !(address & 1u));
    unsigned offset = address - FRAME;
    return (uint16_t)((frame[offset] << 8) | frame[offset + 1]);
}

uint32_t bus_read32(uint32_t address)
{
    uint32_t hi = bus_read16(address);
    return hi << 16 | bus_read16(address + 2u);
}

void bus_write16(uint32_t address, uint16_t value)
{
    CHECK(address >= FRAME && address < SSP && !(address & 1u));
    unsigned offset = address - FRAME;
    frame[offset] = (uint8_t)(value >> 8);
    frame[offset + 1] = (uint8_t)value;
    writes++;
}

void bus_write32(uint32_t address, uint32_t value)
{
    bus_write16(address, (uint16_t)(value >> 16));
    bus_write16(address + 2u, (uint16_t)value);
}

void bus_insn_begin(uint32_t pc)
{
    (void)pc;
    CHECK(false); // Untimed fixture must not open an interval.
}

void bus_insn_end(uint32_t pc, unsigned extra)
{
    (void)pc;
    (void)extra;
    CHECK(false);
}

#include "odd-target-ops.h"

static void check_registers(void)
{
    CHECK(g_m68k.a[0] == 0xcd003000u);
    CHECK(g_m68k.d[1] == cases[current].d1);
    CHECK(g_m68k.usp == USP);
}

static void handler(void)
{
    entries++;
    CHECK(entries <= 2 && writes == 7u * entries);
    CHECK(g_m68k.pc == HANDLER && g_m68k.a[7] == FRAME);
    CHECK(m68k_get_sr() == ((cases[current].sr | 0x2000u) & 0x7fffu));
    check_registers(); // No JSR push and no DBcc decrement, including an expired counter.
    uint32_t target = cases[current].target + (cases[current].relative ? bias : 0);
    uint32_t stacked = bias + 0x202u;
    uint16_t opcode = cases[current].opcode;
    if (opcode == 0x56c9u)
        stacked = target + 2u;
    if (entries == 2)
    {
        CHECK(!edit_pc && opcode == 0x56c9u);
        target = stacked; // Unedited RTE attempted to fetch the saved odd PC, not retry DBcc.
        stacked = HANDLER + 2u;
        opcode = 0x4e73u;
    }
    CHECK(bus_read16(FRAME) == ((opcode & 0xffe0u) | 0x12u));
    CHECK(bus_read32(FRAME + 2u) == target);
    CHECK(bus_read16(FRAME + 6u) == opcode);
    CHECK(bus_read16(FRAME + 8u) == cases[current].sr);
    CHECK(bus_read32(FRAME + 10u) == stacked);
    if (edit_pc || entries == 2)
        bus_write32(FRAME + 10u, NEW_PC);
    else if (opcode != 0x56c9u)
        puts("checked JSR frame before unedited RTE");
    g_m68k.a[7] += 8;
    guest_rte();
}

static void continuation(void)
{
    continuations++;
    CHECK(func_table_logical_pc(0x900u) == NEW_PC);
    check_registers();
    CHECK(!g_m68k.flag_S && m68k_get_sr() == cases[current].sr);
    CHECK(g_m68k.a[7] == USP && g_m68k.ssp == SSP && g_m68k_bus_critical == 0);
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    current = (unsigned)strtoul(argv[1], NULL, 10);
    bias = (uint32_t)strtoul(argv[2], NULL, 16);
    edit_pc = strcmp(argv[3], "edit") == 0;
    CHECK(current < sizeof cases / sizeof cases[0]);
    func_table_init();
    m68k_address_error_reset();
    func_table_register(0x200u, cases[current].operation);
    func_table_register(HANDLER, handler);
    func_table_register(0x900u, continuation);
    m68k_set_sr(cases[current].sr);
    g_m68k.a[0] = 0xcd003000u;
    g_m68k.a[7] = g_m68k.usp = USP;
    g_m68k.ssp = SSP;
    g_m68k.d[1] = cases[current].d1;
    CHECK(func_table_call(bias + 0x200u));
    if (cases[current].no_fault)
    {
        CHECK(fell_through == 1 && entries == 0 && writes == 0 && continuations == 0);
        check_registers();
    }
    else
    {
        CHECK(fell_through == 0 && continuations == 1);
        CHECK(entries == (edit_pc ? 1u : 2u));
    }
    puts("odd target ok");
    return 0;
}
