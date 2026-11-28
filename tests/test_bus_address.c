/*
 * Production bus address-selection regression (src/bus.c via GPGX memory_map).
 * Only A23-A0 select the bus; CPU registers keep full 32-bit values. Uses
 * synthetic handlers/regions only: no ROM, VDP/IO or DMA regions are touched,
 * and this is not an alignment, fault or timing test.
 */
#include <genrecomp/m68k.h>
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
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                        \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#define MAX_LOG 8
typedef struct
{
    unsigned count;
    unsigned addr[MAX_LOG];
    unsigned val[MAX_LOG];
} Log;
static Log s_r8, s_r16, s_w8, s_w16;
static unsigned s_ret16; /* value returned by read16 handlers */

static void log_add(Log *l, unsigned addr, unsigned val)
{
    CHECK(l->count < MAX_LOG);
    l->addr[l->count] = addr;
    l->val[l->count] = val;
    l->count++;
}
static unsigned h_r8(unsigned a)
{
    log_add(&s_r8, a, 0);
    return 0x5A;
}
static unsigned h_r16(unsigned a)
{
    log_add(&s_r16, a, 0);
    return s_ret16 + (a & 1);
}
static void h_w8(unsigned a, unsigned v)
{
    log_add(&s_w8, a, v);
}
static void h_w16(unsigned a, unsigned v)
{
    log_add(&s_w16, a, v);
}

static void clear_logs(void)
{
    memset(&s_r8, 0, sizeof s_r8);
    memset(&s_r16, 0, sizeof s_r16);
    memset(&s_w8, 0, sizeof s_w8);
    memset(&s_w16, 0, sizeof s_w16);
}
/* Keep the bus tick from ever completing a scanline. */
static void quiet(void)
{
    m68k.cycles = 0;
    mcycles_vdp = 0;
    g_m68k_irq_pending = 0;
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

static _Alignas(uint16_t) uint8_t s_ram[0x10000];

int main(void)
{
    cpu_memory_map saved[3];
    const unsigned regions[3] = {0x00, 0x12, 0xFF};
    for (int i = 0; i < 3; i++)
    {
        saved[i] = m68k.memory_map[regions[i]];
        install(regions[i]);
    }
    g_m68k.a[7] = 0xDEADBEEF;
    g_m68k.a[0] = 0xFFFFFFFE;
    g_m68k.pc = 0;
    s_ret16 = 0x1234;

    /* Every upper-byte alias reaches the same canonical address, bytes/words/longs. */
    for (unsigned u = 0; u < 256; u++)
    {
        unsigned hi = u << 24;
        clear_logs();
        quiet();
        CHECK(bus_read8(hi | 0x12ABCD) == 0x5A);
        CHECK(s_r8.count == 1 && s_r8.addr[0] == 0x12ABCD); /* bit 0 kept */
        quiet();
        CHECK(bus_read16(hi | 0x12ABCC) == 0x1234);
        CHECK(s_r16.count == 1 && s_r16.addr[0] == 0x12ABCC);
        quiet();
        bus_write8(hi | 0x12ABCD, 0xA7);
        CHECK(s_w8.count == 1 && s_w8.addr[0] == 0x12ABCD && s_w8.val[0] == 0xA7);
        quiet();
        bus_write16(hi | 0x12ABCC, 0xBEEF);
        CHECK(s_w16.count == 1 && s_w16.addr[0] == 0x12ABCC && s_w16.val[0] == 0xBEEF);
        clear_logs();
        quiet();
        s_ret16 = 0x1234;
        CHECK(bus_read32(hi | 0x12ABC0) == 0x12341234);
        CHECK(s_r16.count == 2 && s_r16.addr[0] == 0x12ABC0 && s_r16.addr[1] == 0x12ABC2);
        quiet();
        bus_write32(hi | 0x12ABC0, 0x01234567);
        CHECK(s_w16.count == 2 && s_w16.addr[0] == 0x12ABC0 && s_w16.addr[1] == 0x12ABC2);
        CHECK(s_w16.val[0] == 0x0123 && s_w16.val[1] == 0x4567);
    }

    /* Long accesses at the top of the 24-bit space wrap to $000000. */
    static const unsigned long_starts[2] = {0xFFFFFE, 0xFFFFFFFE};
    for (int i = 0; i < 2; i++)
    {
        clear_logs();
        quiet();
        s_ret16 = 0xAAAA;
        unsigned v = bus_read32(long_starts[i]);
        CHECK(s_r16.count == 2 && s_r16.addr[0] == 0xFFFFFE && s_r16.addr[1] == 0x000000);
        CHECK(v == 0xAAAAAAAAu);
        quiet();
        bus_write32(long_starts[i], 0xCAFEF00D);
        CHECK(s_w16.count == 2 && s_w16.addr[0] == 0xFFFFFE && s_w16.addr[1] == 0x000000);
        CHECK(s_w16.val[0] == 0xCAFE && s_w16.val[1] == 0xF00D);
    }

    /* Direct-base region: big-endian byte view, reached through aliases. */
    cpu_memory_map *m = &m68k.memory_map[0x12];
    m->read8 = NULL;
    m->read16 = NULL;
    m->write8 = NULL;
    m->write16 = NULL;
    m->base = s_ram;
    quiet();
    bus_write32(0x7F120100, 0x11223344);
    quiet();
    CHECK(bus_read8(0x12120100) == 0x11);
    quiet();
    CHECK(bus_read8(0x80120101) == 0x22);
    quiet();
    CHECK(bus_read8(0xFF120102) == 0x33);
    quiet();
    CHECK(bus_read8(0x01120103) == 0x44);
    quiet();
    CHECK(bus_read16(0xAA120102) == 0x3344);
    quiet();
    bus_write8(0xC3120101, 0x99);
    quiet();
    CHECK(bus_read32(0x00120100) == 0x11993344);
    quiet();
    bus_write16(0x55120102, 0xCAFE);
    quiet();
    CHECK(bus_read32(0xFF120100) == 0x1199CAFE);

    /* Architectural registers were never masked. */
    CHECK(g_m68k.a[7] == 0xDEADBEEF && g_m68k.a[0] == 0xFFFFFFFE);

    for (int i = 0; i < 3; i++)
        m68k.memory_map[regions[i]] = saved[i];
    quiet();
    puts("test_bus_address: ok");
    return 0;
}
