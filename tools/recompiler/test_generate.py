"""Fail-closed generation tests. Run with the same Capstone PYTHONPATH as generate.py."""
import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import warnings

from generate import CodeGenerator, GenerationError, M68KTranslator, TranslationError, main as generate_main
from analyze import (GenesisROM, M68KAnalyzer, decode_control_operand, decode_control_target,
                     decode_instruction, new_disassembler)
from timing import fixed_timing, pre_operand_cycles


C_SOURCE = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "recomp_funcs.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "alias=%u case=%u line=%d: %s\n", alias, current, __LINE__, #c); exit(2); } } while (0)
static unsigned current, alias, source_reads;
static uint8_t memory[0x10000];
static uint32_t map(uint32_t a) { a &= 0xFFFFFF; if (a >= 0xFF0000) a &= 0xFFFF; CHECK(a < sizeof memory); return a; }
uint8_t bus_read8(uint32_t a) { return memory[map(a)]; }
uint16_t bus_read16(uint32_t a) {
    if (a == 0x3000) source_reads++;
    return (uint16_t)(bus_read8(a) << 8 | bus_read8(a + 1));
}
uint32_t bus_read32(uint32_t a) { return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { memory[map(a)] = v; }
void bus_write16(uint32_t a, uint16_t v) { bus_write8(a, (uint8_t)(v >> 8)); bus_write8(a + 1, (uint8_t)v); }
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
@FUNCTIONS@
static const struct { uint32_t entry; int user; uint32_t stacked, redirect, d0, a0, d1; unsigned sr, a7, retry; } cases[] = {
@ROWS@
};
static unsigned handler_runs, redirect_runs;
static uint32_t redirect_to, seen_pc, seen_a7, seen_usp, seen_ssp, seen_redirect_logical;
static uint16_t seen_sr;
static bool seen_s, seen_t;
static void handler(void) {
    handler_runs++;
    seen_s = g_m68k.flag_S; seen_t = g_m68k.flag_T; seen_a7 = g_m68k.a[7];
    seen_usp = g_m68k.usp; seen_ssp = g_m68k.ssp;
    seen_sr = bus_read16(g_m68k.a[7]); seen_pc = bus_read32(g_m68k.a[7] + 2);
    unsigned retry = cases[current].retry;
    if (retry) CHECK(source_reads == 0 && g_m68k.a[0] == 0x3000);
    if (retry == 1) bus_write16(g_m68k.a[7], seen_sr | 0x2000);
    if (redirect_to && (retry != 2 || handler_runs == 2)) bus_write32(g_m68k.a[7] + 2, redirect_to);
    m68k_rte();
}
static void redirect_target(void) {
    redirect_runs++; seen_redirect_logical = func_table_logical_pc(0x1100); g_m68k.d[3] = 9;
}
int main(void) {
    for (alias = 0; alias < 2; alias++)
    for (current = 0; current < sizeof cases / sizeof cases[0]; current++) {
        uint32_t base = alias ? 0xAB000000u : 0;
        uint32_t redirect = cases[current].redirect;
        int user = cases[current].user;
        memset(memory, 0, sizeof memory); memset(&g_m68k, 0, sizeof g_m68k);
        func_table_init(); m68k_address_error_reset();
@REGISTER@
        func_table_register(0x1100, redirect_target); func_table_register(0x0800, handler);
        bus_write32(4 * 4, 0x800); bus_write32(5 * 4, 0x800); bus_write32(8 * 4, 0x800); bus_write32(32 * 4, 0x800);
        unsigned retry = cases[current].retry;
        m68k_set_sr(retry ? 0x8515 : user ? 0x0015 : 0x2015);
        if (retry) bus_write16(0x3000, 0x2519);
        g_m68k.usp = 0x3000; g_m68k.ssp = 0x7000; g_m68k.a[7] = user ? 0x3000 : 0x7000;
        g_m68k.a[0] = 0x3000; g_m68k.d[0] = cases[current].d0;
        g_m68k.d[1] = 0x12345678u; g_m68k.d[2] = g_m68k.d[3] = 0;
        handler_runs = redirect_runs = source_reads = 0;
        redirect_to = redirect ? base + redirect : 0;
        CHECK(func_table_call(base + cases[current].entry));
        /* Entry: supervisor stack bank, T cleared, six-byte frame of original SR + logical PC. */
        CHECK(handler_runs == (retry == 2 ? 2u : 1u) && seen_s && !seen_t);
        CHECK(seen_a7 == 0x7000u - 6u && seen_ssp == seen_a7 && seen_usp == 0x3000u);
        CHECK(seen_sr == (retry ? 0x8515u : cases[current].sr)); /* Divide clears C before stacking. */
        if (retry) CHECK(source_reads == (retry == 1 ? 1u : 0u));
        CHECK(seen_pc == base + cases[current].stacked);
        /* Return: stacked SR restored (so the stack bank swaps back), side effects applied once. */
        CHECK(m68k_get_sr() == cases[current].sr && g_m68k.a[7] == cases[current].a7);
        CHECK(g_m68k.ssp == 0x7000u && g_m68k.usp == 0x3000u);
        CHECK(g_m68k.a[0] == cases[current].a0 && g_m68k.d[1] == cases[current].d1);
        CHECK(g_m68k_bus_critical == 0);
        CHECK(g_m68k.pc == base + (redirect ? redirect : cases[current].stacked));
        if (redirect == 0x1100) {
            CHECK(redirect_runs == 1 && g_m68k.d[2] == 0 && g_m68k.d[3] == 9);
            CHECK(seen_redirect_logical == base + 0x1100u);
        } else {
            CHECK(redirect_runs == 0 && g_m68k.d[2] == 7 && g_m68k.d[3] == 0);
        }
    }
    printf("sync exceptions ok\n");
    return 0;
}
'''

CHK_C_SOURCE = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "recomp_funcs.h"
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "alias=%u state=%u case=%u line=%d: %s\n", alias, state, current, __LINE__, #c); exit(2); } } while (0)
static unsigned current, alias, state;
static uint8_t memory[0x10000];
static uint32_t map(uint32_t a) { a &= 0xFFFFFF; if (a >= 0xFF0000) a &= 0xFFFF; CHECK(a < sizeof memory); return a; }
/* Bound reads are counted in total and before the first write (the exception frame may overlap the bound). */
static unsigned bound_reads, early_reads, writes;
static uint32_t bound_address, early_full;
uint8_t bus_read8(uint32_t a) { return memory[map(a)]; }
uint16_t bus_read16(uint32_t a) {
    if (bound_address && (a & 0xFFFFFF) == bound_address) { bound_reads++; if (!writes) { early_reads++; early_full = a; } }
    return (uint16_t)(bus_read8(a) << 8 | bus_read8(a + 1));
}
uint32_t bus_read32(uint32_t a) { return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { writes++; memory[map(a)] = v; }
void bus_write16(uint32_t a, uint16_t v) { bus_write8(a, (uint8_t)(v >> 8)); bus_write8(a + 1, (uint8_t)v); }
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
@FUNCTIONS@
/* Z, V and C are undefined after CHK: they are masked out of every comparison. */
#define DEFINED(sr) ((unsigned)(sr) & ~0x0007u)
static const struct { uint32_t entry; int user; uint32_t d0, d1, a0, bound_at; uint16_t bound; int trap, n;
                      uint32_t a0_final, redirect, stacked, full; int pcrel, sp_delta; } cases[] = {
@ROWS@
};
/* Initial T (bit 15) and interrupt mask (bits 10-8), crossed with initial X (bit 4) and N (bit 3). */
static const uint16_t systems[] = { 0x0000, 0x8000, 0x0500, 0x8700 };
static const uint16_t ccrs[] = { 0x00, 0x08, 0x10, 0x18 };
static unsigned handler_runs;
static uint32_t redirect_to, seen_pc, seen_a7, seen_ssp, seen_usp;
static uint16_t seen_sr;
static bool seen_s, seen_t;
static unsigned seen_mask;
static void handler(void) {
    handler_runs++;
    seen_s = g_m68k.flag_S; seen_t = g_m68k.flag_T; seen_mask = g_m68k.int_mask; seen_a7 = g_m68k.a[7];
    seen_usp = g_m68k.usp; seen_ssp = g_m68k.ssp;
    seen_sr = bus_read16(g_m68k.a[7]); seen_pc = bus_read32(g_m68k.a[7] + 2);
    if (redirect_to) bus_write32(g_m68k.a[7] + 2, redirect_to);
    m68k_rte();
}
static void redirect_target(void) { g_m68k.d[3] = 9; }
int main(void) {
    for (alias = 0; alias < 2; alias++)
    for (state = 0; state < 16; state++)
    for (current = 0; current < sizeof cases / sizeof cases[0]; current++) {
        uint32_t base = alias ? 0xAB000000u : 0;
        int user = cases[current].user;
        unsigned initial = (user ? 0u : 0x2000u) | systems[state / 4] | ccrs[state % 4];
        uint32_t sp = user ? 0x3000u : 0x7000u;
        uint32_t sp_final = sp + (uint32_t)cases[current].sp_delta;       /* A7 EA side effect */
        uint32_t frame = (user ? 0x7000u : sp_final) - 6u;               /* below SSP, after the EA */
        memset(memory, 0, sizeof memory); memset(&g_m68k, 0, sizeof g_m68k);
        func_table_init(); m68k_address_error_reset();
@REGISTER@
        func_table_register(0x1100, redirect_target); func_table_register(0x0800, handler);
        bus_write32(6 * 4, 0x800);
        m68k_set_sr((uint16_t)initial);
        g_m68k.usp = 0x3000; g_m68k.ssp = 0x7000; g_m68k.a[7] = sp;
        g_m68k.a[0] = cases[current].a0; g_m68k.d[0] = cases[current].d0; g_m68k.d[1] = cases[current].d1;
        g_m68k.d[2] = g_m68k.d[3] = 0;
        bound_address = 0;
        if (cases[current].bound_at) bus_write16(cases[current].bound_at, cases[current].bound);
        bound_address = cases[current].bound_at; bound_reads = early_reads = writes = 0; early_full = 0;
        handler_runs = 0;
        redirect_to = cases[current].redirect ? base + cases[current].redirect : 0;
        CHECK(func_table_call(base + cases[current].entry));
        CHECK(g_m68k.a[0] == cases[current].a0_final);   /* EA side effect applied exactly once */
        if (cases[current].bound_at) {
            uint32_t at = cases[current].bound_at & 0xFFFFu;
            int overlaps = cases[current].trap && at + 2 > frame && at < frame + 6;
            CHECK(early_reads == 1);                     /* bound fetched once, before any frame write */
            CHECK(overlaps || bound_reads == 1);
            CHECK(early_full == cases[current].full + (cases[current].pcrel ? base : 0));  /* logical PC */
        }
        CHECK(g_m68k_bus_critical == 0 && g_m68k.a[7] == sp_final);
        CHECK(user ? g_m68k.ssp == 0x7000u : g_m68k.usp == 0x3000u);         /* inactive bank untouched */
        if (!cases[current].trap) {
            CHECK(handler_runs == 0 && g_m68k.d[2] == 7 && g_m68k.d[3] == 0);
            /* N is undefined without a trap; X, T, S and the mask are unchanged. */
            CHECK((DEFINED(m68k_get_sr()) & ~0x08u) == (DEFINED(initial) & ~0x08u));
            continue;
        }
        /* The new N replaces the initial N (cleared above the bound); everything else defined survives. */
        unsigned expect = (DEFINED(initial) & ~0x08u) | (cases[current].n ? 0x08u : 0u);
        CHECK(handler_runs == 1 && seen_s && !seen_t && seen_mask == ((initial >> 8) & 7u));
        CHECK(seen_a7 == frame && seen_ssp == seen_a7 && seen_usp == (user ? sp_final : 0x3000u));
        CHECK(DEFINED(seen_sr) == expect);               /* stacked SR: original system byte, X, new N */
        CHECK(seen_pc == base + cases[current].stacked); /* next instruction, logical alias kept */
        CHECK(DEFINED(m68k_get_sr()) == expect);         /* RTE restored the stacked SR */
        CHECK(g_m68k.pc == base + (cases[current].redirect ? cases[current].redirect : cases[current].stacked));
        if (cases[current].redirect) CHECK(g_m68k.d[2] == 0 && g_m68k.d[3] == 9);
        else CHECK(g_m68k.d[2] == 7 && g_m68k.d[3] == 0);
    }
    printf("chk ok\n");
    return 0;
}
'''

# Flat-bus host for whole synthetic ROMs: one binary holds every case, selected by argv[1].
# Ports: write16 $FFFFFC = request an IRQ level, write16 $FFFFFE = done (dump state, exit 0).
OWNERSHIP_C_SOURCE = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
@DECLARATIONS@
static void (*const cases[])(void) = { @CASES@ };
static uint8_t rom[0x10000], ram[0x10000];
static void dump(const char *why) {
    printf("%s SR=%04X SSP=%08X MARK=", why, (unsigned)m68k_get_sr(),
           (unsigned)(g_m68k.flag_S ? g_m68k.a[7] : g_m68k.ssp));
    for (int i = 0; i < 16; i++) printf("%02X", ram[i]);
    printf("\n"); fflush(stdout);
}
uint8_t bus_read8(uint32_t a) { a &= 0xFFFFFF; return a >= 0xFF0000 ? ram[a & 0xFFFF] : (a < 0x10000 ? rom[a] : 0); }
uint16_t bus_read16(uint32_t a) { return (uint16_t)(bus_read8(a) << 8 | bus_read8(a + 1)); }
uint32_t bus_read32(uint32_t a) { return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { a &= 0xFFFFFF; if (a >= 0xFF0000) ram[a & 0xFFFF] = v; }
void bus_write16(uint32_t a, uint16_t v) {
    a &= 0xFFFFFF;
    if (a == 0xFFFFFE) { dump("DONE"); exit(0); }
    if (a == 0xFFFFFC) { recomp_m68k_interrupt((uint8_t)v); return; }
    bus_write8(a, (uint8_t)(v >> 8)); bus_write8(a + 1, (uint8_t)v);
}
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    FILE *file = fopen(argv[2], "rb");
    if (!file || !fread(rom, 1, sizeof rom, file)) return 2;
    fclose(file);
    func_table_init(); m68k_address_error_reset();
    cases[atoi(argv[1])]();
    recomp_m68k_reset();
    if (!strcmp(argv[3], "enter")) func_table_enter(g_m68k.pc);
    func_table_call(g_m68k.pc);
    dump("RETURNED_TO_HOST");
    return 3;
}
'''


def _code(*words):
    return bytes.fromhex(''.join(words))


def _mark(offset, value):
    return _code(f'33FC {value:04X} 00FF {offset:04X}')   # move.w #value,$FF00xx.l


_DONE = _code('33FC 0001 00FF FFFE', '60FE')              # move.w #1,$FFFFFE.l ; bra *
_IRQ6 = _code('33FC 0006 00FF FFFC')                      # request IRQ level 6
# Address error in the reset activation; the vector-3 handler skips the extra 8 bytes and THEN takes a
# level-6 IRQ, so the interrupt activation is entered at exactly the A7 the vector-3 RTE is about to use.
_V3_THEN_IRQ = {0x200: _code('46FC 2000', '41F9 00FF 0001', '3010'), 0x20C: _mark(2, 0x5678) + _DONE,
                0x2E0: _code('508F') + _IRQ6 + _code('4E73')}
# BSR to a shared exit that drops its own return word and RTEs through the exception frame.
_SHARED_EXIT = _code('6100 0006', '4E71', '4E71', '588F', '4E73')
# Enter user mode (USP $FFF000), then BEQ (not taken) and an RTE at $20E that raises vector 8. The handler
# at $2C0 advances the stacked PC to $210 (RTE+2) and returns. With BEQ.S to $218, $210 is never decoded,
# so the next decoded instruction after the RTE is $218; with BEQ.S to $210 it is adjacent.
_USER_RTE_HANDLER = {0x2C0: _code('54AF 0002', '4E73')}          # addq.l #2,2(a7) ; rte


def _user_rte(beq):
    return {0x200: _code('41F9 00FF F000', '4E60', '46FC 0000', beq, '4E73')
            + _mark(12, 0x5678) + _mark(14, 0x1234) + _DONE, **_USER_RTE_HANDLER}


# Whole-ROM return-ownership cases (reset PC $200). `expect` is (SR, SSP, MARK words at $FF0000) as left
# by the unmodified Genesis Plus GX Musashi core running the same ROM; `fatal` cases are guest programs
# the dispatcher must refuse. Case numbers follow the return-ownership design probes.
OWNERSHIP_CASES = {
    'T1 boot push + JMP + RTS': dict(
        code={0x200: _code('2F3C 0000 0220', '4EF9 0000 0230'), 0x220: _mark(0, 0x1234) + _DONE,
              0x230: _mark(2, 0x5678) + _code('4E75')},
        seeds={'0x220': 'stage2'}, expect=('2700', '00FF8000', '12345678000000000000000000000000')),
    'chained inferred RTS continuations and a normal JSR to the shared RTS': dict(
        code={0x200: _code('2F3C 0000 0220', '4E75'),
              0x220: _code('2F3C 0000 0240') + _mark(0, 0x1234) + _code('4E75'),
              0x240: _code('4EB9 0000 0206') + _mark(2, 0x5678) + _DONE},
        expect=('2700', '00FF8000', '12345678000000000000000000000000')),
    'T1r boot push + RTR': dict(
        code={0x200: _code('2F3C 0000 0220', '3F3C A515', '4E77'),
              0x220: _code('40F9 00FF 0002') + _mark(0, 0x1234) + _DONE},  # Capture SR before MOVE changes CCR.
        seeds={'0x220': 'stage2'}, expect=('2710', '00FF8000', '12342715000000000000000000000000')),
    'T2 IRQ push + RTS': dict(
        code={0x200: _code('46FC 2000') + _IRQ6 + _DONE, 0x240: _code('2F3C 0000 0250', '4E75'),
              0x250: _mark(4, 0x1234) + _code('4E73')},
        vectors={30: 0x240}, seeds={'0x250': 'irq_cont'},
        expect=('2000', '00FF8000', '00000000123400000000000000000000')),
    'T3 TRAP push + RTS': dict(
        code={0x200: _code('4E40') + _DONE, 0x260: _code('2F3C 0000 0270', '4E75'),
              0x270: _mark(6, 0x1234) + _code('4E73')},
        vectors={32: 0x260}, seeds={'0x270': 'trap_cont'},
        expect=('2700', '00FF8000', '00000000000012340000000000000000')),
    'T4 boot RTE as set-SR-and-jump': dict(
        code={0x200: _code('2F3C 0000 0280', '3F3C 2700', '4E73'), 0x280: _mark(8, 0x1234) + _DONE},
        seeds={'0x280': 'after_rte'}, expect=('2700', '00FF8000', '00000000000000001234000000000000')),
    'T6 user-mode RTE resumed across a decode gap': dict(
        code=_user_rte('670A'), vectors={8: 0x2C0},
        fatal='user-mode RTE continuation has no registered entry at $000210'),
    'T6s user-mode RTE resumed at a seeded entry': dict(
        code=_user_rte('670A'), vectors={8: 0x2C0}, seeds={'0x210': 'rte_resume'},
        expect=('0000', '00FF8000', '00000000000000000000000056781234')),
    'T6a user-mode RTE resumed at the adjacent instruction': dict(
        code=_user_rte('6702'), vectors={8: 0x2C0},
        expect=('0000', '00FF8000', '00000000000000000000000056781234')),
    'T11 boot SP reload above the entry A7': dict(
        code={0x200: _code('4FF9 00FF 9000', '2F3C 0000 0220', '4EF9 0000 0230'),
              0x220: _mark(0, 0x1234) + _DONE, 0x230: _mark(2, 0x5678) + _code('4E75')},
        seeds={'0x220': 'stage2'}, expect=('2700', '00FF9000', '12345678000000000000000000000000')),
    'T12 boot push of an unregistered continuation': dict(
        code={0x200: _code('2F3C 0000 0300', '4EF9 0000 0230'), 0x230: _mark(2, 0x5678) + _code('4E75')},
        fatal='unresolved RTS continuation'),
    'T13 IRQ inner RTE': dict(
        code={0x200: _code('46FC 2000') + _IRQ6 + _DONE,
              0x240: _code('2F3C 0000 0250', '3F3C 2600', '4E73'), 0x250: _mark(4, 0x1234) + _code('4E73')},
        vectors={30: 0x240}, seeds={'0x250': 'irq_cont'},
        expect=('2000', '00FF8000', '00000000123400000000000000000000')),
    'T14 IRQ bare RTS': dict(
        code={0x200: _code('46FC 2000') + _IRQ6 + _DONE, 0x240: _mark(4, 0x1234) + _code('4E75')},
        vectors={30: 0x240}, fatal='RTS popped the interrupt/exception entry stack'),
    'T16 A7 alias pivot, push + RTS': dict(
        ssp=0xFFFF8000,
        code={0x200: _code('4FF9 00FF 7F00', '2F3C 0000 0220', '4EF9 0000 0230'),
              0x220: _mark(0, 0x1234) + _DONE, 0x230: _mark(2, 0x5678) + _code('4E75')},
        seeds={'0x220': 'stage2'}, expect=('2700', '00FF7F00', '12345678000000000000000000000000')),
    'T17 IRQ stack switch across A7 aliases': dict(
        code={0x200: _code('4FF9 FFFF 8000', '46FC 2000') + _IRQ6 + _mark(2, 0x5678) + _DONE,
              0x240: _code('23CF 00FF 0100', '4FF9 00FF 6000', '2F3C 0000 0260', '3F3C 2600', '4E73'),
              0x260: _mark(4, 0x1234) + _code('2E79 00FF 0100', '4E73')},
        vectors={30: 0x240}, seeds={'0x260': 'irq_cont'},
        expect=('2000', 'FFFF8000', '00005678123400000000000000000000')),
    'T18 subroutine RTE returns with SR': dict(
        code={0x200: _code('4EB9 0000 02A0'), 0x206: _mark(0, 0x1234) + _DONE, 0x2A0: _code('3F3C 2300', '4E73')},
        expect=('2300', '00FF8000', '12340000000000000000000000000000')),
    'T19 subroutine RTE as a jump': dict(
        code={0x200: _code('4EB9 0000 02A0') + _DONE, 0x2A0: _code('2F3C 0000 02C0', '3F3C 2700', '4E73'),
              0x2C0: _mark(0, 0x1234) + _DONE},
        seeds={'0x2C0': 'after_rte'}, expect=('2700', '00FF7FFC', '12340000000000000000000000000000')),
    'T20 IRQ leaves through a BSR shared exit': dict(
        code={0x200: _code('46FC 2000') + _IRQ6 + _mark(2, 0x5678) + _DONE,
              0x240: _mark(4, 0x1234) + _SHARED_EXIT},
        vectors={30: 0x240}, expect=('2000', '00FF8000', '00005678123400000000000000000000')),
    'T21 TRAP leaves through a BSR shared exit': dict(
        code={0x200: _code('4E40') + _mark(2, 0x5678) + _DONE, 0x260: _mark(6, 0x1234) + _SHARED_EXIT},
        vectors={32: 0x260}, expect=('2700', '00FF8000', '00005678000012340000000000000000')),
    'T22 IRQ at the A7 of a pending vector-3 RTE': dict(
        code={**_V3_THEN_IRQ, 0x240: _mark(4, 0x1234) + _code('4E73')},
        vectors={30: 0x240, 3: 0x2E0}, seeds={'0x20C': 'after_fault'},
        expect=('2000', '00FF8000', '00005678123400000000000000000000')),
    'T23 IRQ shared exit at the A7 of a pending vector-3 RTE': dict(
        code={**_V3_THEN_IRQ, 0x240: _mark(4, 0x1234) + _SHARED_EXIT},
        vectors={30: 0x240, 3: 0x2E0}, seeds={'0x20C': 'after_fault'},
        expect=('2000', '00FF8000', '00005678123400000000000000000000')),
}


class GenerationTests(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[2] / 'build'
        build.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=build)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def generator(self, instructions):
        labels = {}
        functions = {}
        for addr, (_, _, size, _) in instructions.items():
            functions[addr] = dict(start=addr, end=addr + size, name=f'sub_{addr:06X}',
                                   insn_count=1, size=size, has_return=True, insn_addrs=[addr])
        analyzer = SimpleNamespace(functions=functions, instructions=instructions, labels=labels)
        analyzer._build_functions = lambda entries: None  # Deliberately cannot resolve new targets.
        generator = CodeGenerator(SimpleNamespace(size=0x400), analyzer,
                                  M68KTranslator(None, labels), str(self.root / 'output'))
        generator.title = 'synthetic test'
        generator.MAX_FUNCS_PER_FILE = 1
        return generator

    def generate(self, generator):
        with contextlib.redirect_stdout(io.StringIO()):
            generator.generate_all()

    def test_unsupported_forms_have_instruction_context(self):
        translator = M68KTranslator(None, {})
        for mnemonic, operands in (
            ('reset', ''), ('dc.w', '$ffff'), ('move.w', 'bogus, d0'),
            ('move.w', 'd0, bogus'), ('lea.l', 'bogus, a0'),
            ('movem.l', 'd0-d1, bogus'), ('movem.l', 'bogus, d0-d1'),
            ('bra.w', 'bogus'), ('bsr.w', 'bogus'), ('bne.w', 'bogus'),
            ('jmp', 'bogus'), ('jsr', 'bogus'), ('move.w', ''),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                with self.assertRaises(TranslationError) as failure:
                    translator.translate_instruction(0x200, mnemonic, operands,
                                                     bytes.fromhex('4e70'), 0x200, 0x204)
                self.assertIn('$000200:', str(failure.exception))
                self.assertIn(mnemonic, str(failure.exception))
                self.assertIn(operands, str(failure.exception))
                self.assertIn('[4E 70]', str(failure.exception))

    def test_failure_preserves_old_output(self):
        generator = self.generator({0x200: ('nop', '', 2, bytes.fromhex('4e71')),
                                    0x204: ('reset', '', 2, bytes.fromhex('4e70'))})
        output = Path(generator.output_dir)
        output.mkdir()
        old = {'recomp_old.c': 'previous source', 'recomp_funcs.h': 'previous header'}
        for name, contents in old.items():
            (output / name).write_text(contents)
        with self.assertRaises(TranslationError):
            self.generate(generator)
        self.assertEqual({p.name: p.read_text() for p in output.iterdir()}, old)

    def test_success_publishes_complete_output(self):
        generator = self.generator({0x200: ('rts', '', 2, bytes.fromhex('4e75'))})
        output = Path(generator.output_dir)
        output.mkdir()
        (output / 'recomp_old.c').write_text('stale generated source')
        (output / 'keep.txt').write_text('not generated')
        self.generate(generator)
        self.assertEqual({p.name for p in output.iterdir()},
                         {'recomp_000200_000202.c', 'recomp_funcs.h', 'recomp_control_flow.json', 'keep.txt'})
        self.assertIn('func_table_register(0x000200', (output / 'recomp_funcs.h').read_text())

    def test_empty_or_incomplete_analysis_fails(self):
        generator = self.generator({})
        with self.assertRaisesRegex(GenerationError, 'no functions'):
            self.generate(generator)
        generator = self.generator({0x200: ('rts', '', 2, bytes.fromhex('4e75'))})
        generator.analyzer.instructions.clear()
        with self.assertRaisesRegex(GenerationError, 'missing instruction'):
            self.generate(generator)
        generator.analyzer.functions[0x200]['insn_addrs'] = []
        with self.assertRaisesRegex(GenerationError, 'empty function'):
            self.generate(generator)
        self.assertFalse(Path(generator.output_dir).exists())

    def test_unresolved_static_jsr_fails(self):
        generator = self.generator({0x200: ('bsr.w', '$300', 4, bytes.fromhex('610000fe'))})
        with self.assertRaisesRegex(GenerationError, 'unregistered ROM targets.*000300'):
            self.generate(generator)
        self.assertFalse(Path(generator.output_dir).exists())

    def test_quick_arithmetic_memory_address_updates_execute_correctly(self):
        # Opcode, An, update, original value, result, CCR, original address.
        # Include all operand widths, A7's byte stride, quick=8, carry/overflow,
        # address-register wraparound and non-updating controls.
        cases = [
            ('5258', 0, 2, 0x7FFF, 0x8000, 0x0A, 0x1000),
            ('5218', 0, 1, 0x7F, 0x80, 0x0A, 0x1000),
            ('5298', 0, 4, 0x7FFFFFFF, 0x80000000, 0x0A, 0x1002),
            ('521f', 7, 2, 0xFF, 0, 0x15, 0x1000),
            ('525f', 7, 2, 0xFFFF, 0, 0x15, 0x1000),
            ('529f', 7, 4, 0xFFFFFFFF, 0, 0x15, 0x1002),
            ('5058', 0, 2, 1, 9, 0, 0x1000),
            ('5258', 0, 2, 0xFFFF, 0, 0x15, 0xFFFFFFFE),
            ('521f', 7, 2, 0, 1, 0, 0xFFFFFFFE),
            ('5250', 0, 0, 0, 1, 0, 0x1000),
            ('5358', 0, 2, 0x8000, 0x7FFF, 0x02, 0x1000),
            ('5318', 0, 1, 0x80, 0x7F, 0x02, 0x1000),
            ('5398', 0, 4, 0x80000000, 0x7FFFFFFF, 0x02, 0x1002),
            ('531f', 7, 2, 0, 0xFF, 0x19, 0x1000),
            ('535f', 7, 2, 0, 0xFFFF, 0x19, 0x1000),
            ('539f', 7, 4, 0, 0xFFFFFFFF, 0x19, 0x1002),
            ('5158', 0, 2, 9, 1, 0, 0x1000),
            ('5358', 0, 2, 1, 0, 0x04, 0xFFFFFFFE),
            ('531f', 7, 2, 1, 0, 0x04, 0xFFFFFFFE),
            ('5350', 0, 0, 1, 0, 0x04, 0x1000),
        ]
        # EA mode 4 (predecrement) follows mode 3 (postincrement) in the
        # opcode. Reuse arithmetic expectations, but reverse An's update.
        cases += [(f'{int(opcode, 16) + 8:04x}', register, -step, before, after, ccr, address)
                  for opcode, register, step, before, after, ccr, address in cases if step > 0]
        cases += [('5260', 0, -2, 0x7FFF, 0x8000, 0x0A, 0),
                  ('5327', 7, -2, 1, 0, 0x04, 0)]
        self._check_memory_execution(cases)

    def test_rmw_memory_address_updates_execute_correctly(self):
        # NEG/NEGX/NOT/BSET/BCLR/BCHG memory destinations. Columns: opcode, An, step, cell
        # before, cell after, CCR after (initial CCR is 0x1F), An before the instruction.
        # Predecrement updates An before the access; postincrement reads at the old address
        # and steps once afterwards. Byte operations through A7 step by two. Bit sources are
        # D1 (bit 1, from 0x12345679) and immediate. The (a0) row is an unchanged control.
        cases = [
            ('4410', 0, 0, 0x01, 0xFF, 0x19, 0x1000),        # neg.b (a0)
            ('4418', 0, 1, 0x80, 0x80, 0x1B, 0x1000),        # neg.b (a0)+, V from 0x80
            ('4460', 0, -2, 0x0001, 0xFFFF, 0x19, 0x1002),   # neg.w -(a0)
            ('4427', 7, -2, 0x00, 0x00, 0x04, 0x2002),       # neg.b -(a7): A7 byte steps by two
            ('441F', 7, 2, 0x01, 0xFF, 0x19, 0x2000),        # neg.b (a7)+
            ('4058', 0, 2, 0x0005, 0xFFFA, 0x19, 0x1000),    # negx.w (a0)+, X=1 from initial CCR
            ('46A0', 0, -4, 0x0000FFFF, 0xFFFF0000, 0x18, 0x1004),  # not.l -(a0), X kept
            ('461F', 7, 2, 0x0F, 0xF0, 0x18, 0x2000),        # not.b (a7)+
            ('03D8', 0, 1, 0x00, 0x02, 0x1F, 0x1000),        # bset d1,(a0)+: bit was clear, Z=1
            ('03A0', 0, -1, 0x0F, 0x0D, 0x1B, 0x1001),       # bclr d1,-(a0): bit was set, Z=0
            ('085F0003', 7, 2, 0x08, 0x00, 0x1B, 0x2000),    # bchg #3,(a7)+ (byte through A7)
            ('08E70007', 7, -2, 0x00, 0x80, 0x1F, 0x2002),   # bset #7,-(a7) (byte through A7)
        ]
        self._check_memory_execution(cases)

    def test_binary_rmw_memory_address_updates_execute_correctly(self):
        self._check_rmw_execution([
            dict(raw='9158', a_before={0: 0x2000}, a_after={0: 0x2002}, d_before={0: 1},
                 ccr_before=0x1F, ccr_after=0x04,
                 accesses=[('r', 16, 0x2000, 1, 0, 0x2000), ('w', 16, 0x2000, 0, 0, 0x2002)]),
            dict(raw='00270080', a_before={7: 0x2002}, a_after={7: 0x2000},
                 ccr_before=0x1F, ccr_after=0x18,
                 accesses=[('r', 8, 0x2000, 1, 7, 0x2000), ('w', 8, 0x2000, 0x81, 7, 0x2000)]),
        ])

    def test_roxr_byte_register_count_executes_raw_encoding(self):
        self._check_rmw_execution([
            dict(raw='e030', d_before={0: 0x12340001}, d_after={0: 0x12340080},
                 ccr_before=0x1F, ccr_after=0x19, accesses=[]),
            dict(raw='e237', d_before={1: 0, 7: 0xABCD0000},
                 ccr_before=0x10, ccr_after=0x15, accesses=[]),
        ])

    def test_btst_immediate_pc_relative_uses_second_extension(self):
        self._check_rmw_execution([
            dict(raw='083a009f0004', ccr_before=0x1F, ccr_after=0x1B,
                 accesses=[('r', 8, 0x208, 0x80, -1, 0)]),
            dict(raw='083b009f8004', a_before={0: 0x4000}, ccr_before=0x1B, ccr_after=0x1F,
                 accesses=[('r', 8, 0x4208, 0x00, -1, 0)]),
        ])

    def test_scc_memory_address_updates_execute_correctly(self):
        # This Scc/ST/SF emission path performs no read and one write to the operand
        # address. Check the An update and unchanged CCR (initial 0x1F).
        # Columns: opcode, An, step, cell before, cell after (0x00/0xFF), CCR, An before.
        # ST and SEQ (Z=1) are true; SF and SNE are false.
        cases = [
            ('50D0', 0, 0, 0x00, 0xFF, 0x1F, 0x1000),          # st (a0) control, unchanged
            ('50D8', 0, 1, 0x00, 0xFF, 0x1F, 0x1000),          # st (a0)+
            ('51E0', 0, -1, 0xFF, 0x00, 0x1F, 0x1001),         # sf -(a0)
            ('57DF', 7, 2, 0x00, 0xFF, 0x1F, 0x2000),          # seq (a7)+: A7 byte steps by two
            ('56E7', 7, -2, 0xFF, 0x00, 0x1F, 0x2002),         # sne -(a7): A7 byte steps by two
        ]
        self._check_memory_execution(cases, reads_expected=0)

    def test_memory_shift_rotate_address_updates_execute_correctly(self):
        # Memory forms always shift/rotate a word by one bit. Initial X=1.
        # Include ASL as a control: its separate raw-opcode emitter already
        # handles predecrement/postincrement and must remain correct.
        operations = [
            (0xE3C0, 0x0002, 0x11),  # LSL
            (0xE2C0, 0x4000, 0x11),  # LSR
            (0xE1C0, 0x0002, 0x13),  # ASL
            (0xE0C0, 0xC000, 0x19),  # ASR
            (0xE7C0, 0x0003, 0x11),  # ROL
            (0xE6C0, 0xC000, 0x19),  # ROR
            (0xE5C0, 0x0003, 0x11),  # ROXL
            (0xE4C0, 0xC000, 0x19),  # ROXR
        ]
        cases = []
        for opcode, after, ccr in operations:
            for register in (0, 7):
                for mode, step in ((3, 2), (4, -2), (2, 0)):
                    raw = f'{opcode | (mode << 3) | register:04x}'
                    cases.append((raw, register, step, 0x8001, after, ccr, 0x1000))
        cases += [('e3d8', 0, 2, 0x8001, 2, 0x11, 0xFFFFFFFE),
                  ('e3e0', 0, -2, 0x8001, 2, 0x11, 0)]
        self._check_memory_execution(cases)

    def _check_memory_execution(self, cases, reads_expected=1):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Memory execution regression requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000

        translator = M68KTranslator(None, {})
        disassembler = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        rows, operations = [], []
        for index, (opcode, register, step, before, after, ccr, address) in enumerate(cases):
            instruction = next(disassembler.disasm(bytes.fromhex(opcode), 0x200, count=1))
            code = '\n'.join(translator.translate_instruction(
                0x200, instruction.mnemonic, instruction.op_str,
                bytes(instruction.bytes), 0x200, 0x202))
            effective_address = (address + step) & 0xFFFFFFFF if step < 0 else address
            rows.append('{' + f'{register},0x{address:08X}u,0x{effective_address:08X}u,'
                        f'0x{(address + step) & 0xFFFFFFFF:08X}u,'
                        f'0x{before:08X}u,0x{after:08X}u,{ccr}' + '}')
            operations.append(f'case {index}: {{ {code} }} break;')
        source = self.root / 'memory_operation.c'
        executable = self.root / ('memory_operation.exe' if sys.platform == 'win32' else 'memory_operation')
        source.write_text(f'#define EXPECTED_READS {reads_expected}u\n' + '''#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
M68kContext g_m68k;
/* Emitted ASL.W memory code uses checked accessors: provide the logical-PC and fault
 * symbols of the runtime (address errors are never expected in these aligned cases). */
uint32_t func_table_logical_pc(uint32_t p) { return p; }
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) {
    (void)a; (void)r; (void)p; fprintf(stderr, "unexpected address error\\n"); exit(2);
}
static unsigned current, reads, writes, address_register;
static uint32_t address, after_address, cell;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u line=%d: %s\\n", current, __LINE__, #c); return 1; } } while (0)
#define BUS(bits) \\
uint##bits##_t bus_read##bits(uint32_t a) { \\
    if (a != address || g_m68k.a[address_register] != address || reads || writes) reads += 100; \\
    reads++; return (uint##bits##_t)cell; \\
} \\
void bus_write##bits(uint32_t a, uint##bits##_t v) { \\
    if (a != address || reads != EXPECTED_READS || writes || \\
        (EXPECTED_READS && g_m68k.a[address_register] != after_address)) writes += 100; \\
    writes++; cell = v; \\
}
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
BUS(8)
BUS(16)
BUS(32)
static const struct {
    unsigned reg;
    uint32_t before_address, address, after_address, before, after;
    unsigned ccr;
} cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases)/sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof(g_m68k));
        for (unsigned n = 0; n < 8; n++) {
            g_m68k.d[n] = 0x12345678u + n;
            g_m68k.a[n] = 0xABCD0000u + n;
        }
        address = cases[current].address;
        after_address = cases[current].after_address;
        address_register = cases[current].reg;
        g_m68k.a[address_register] = cases[current].before_address;
        cell = cases[current].before;
        reads = writes = 0;
        m68k_set_ccr(0x1F);
        switch (current) {
''' + '\n'.join(operations) + '''
        }
        CHECK(g_m68k.a[cases[current].reg] == cases[current].after_address);
        CHECK(cell == cases[current].after);
        CHECK(m68k_get_ccr() == cases[current].ccr);
        CHECK(reads == EXPECTED_READS && writes == 1);
        for (unsigned n = 0; n < 8; n++) {
            CHECK(g_m68k.d[n] == 0x12345678u + n);
            if (n != cases[current].reg) CHECK(g_m68k.a[n] == 0xABCD0000u + n);
        }
    }
    return 0;
}
''', encoding='utf-8')
        include = Path(__file__).resolve().parents[2] / 'include'
        compile_result = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(include),
                                         str(source), '-o', str(executable)],
                                        capture_output=True, text=True, timeout=60)
        self.assertEqual(compile_result.returncode, 0, compile_result.stdout + compile_result.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_extend_memory_operand_order_executes_correctly(self):
        cases = []
        for base in (0xD108, 0x9108):  # ADDX and SUBX share memory operand handling.
            for size_code, bits in ((0, 8), (0x40, 16), (0x80, 32)):
                mask = (1 << bits) - 1
                for source, destination, start, ccr in (
                    (0, 0, 0x1008, 0x14), (0, 0, 0x1008, 0x10),
                    (0, 7, 0x1008, 0x04),
                ):
                    source_step = 2 if bits == 8 and source == 7 else bits // 8
                    destination_step = 2 if bits == 8 and destination == 7 else bits // 8
                    source_address = start - source_step
                    destination_address = (source_address if source == destination else start) - destination_step
                    if source == destination:
                        left, right, result, flags = mask, 0, 0, ccr | 1
                    elif base == 0xD108:
                        left, right, result, flags = 1, (1 << (bits - 1)) - 1, 1 << (bits - 1), 0x0A
                    else:
                        left, right, result, flags = 1, 1 << (bits - 1), (1 << (bits - 1)) - 1, 0x02
                    cases.append(dict(raw=f'{base | size_code | (destination << 9) | source:04x}',
                        a_before={source: start, destination: start},
                        a_after={source: source_address, destination: destination_address},
                        ccr_before=ccr, ccr_after=flags,
                        accesses=[('r', bits, source_address, left, source),
                                  ('r', bits, destination_address, right, destination),
                                  ('w', bits, destination_address, result, destination)]))
                # Register-only control: preserve the destination's upper bits.
                before = 1 if bits == 32 else 0x12340001
                after = (before & ~mask) | (3 if base == 0xD108 else mask)
                cases.append(dict(raw=f'{(base & ~8) | size_code:04x}',
                    d_before={0: before}, d_after={0: after}, ccr_before=0x14,
                    ccr_after=0 if base == 0xD108 else 0x19, accesses=[]))
            for register, start, source_address, destination_address in (
                (7, 0x1008, 0x1006, 0x1004), (0, 0, 0xFFFFFFFF, 0xFFFFFFFE),
            ):
                cases.append(dict(raw=f'{base | (register << 9) | register:04x}',
                    a_before={register: start}, a_after={register: destination_address},
                    ccr_before=0x14, ccr_after=0x15,
                    accesses=[('r', 8, source_address, 0xFF, register),
                              ('r', 8, destination_address, 0, register),
                              ('w', 8, destination_address, 0, register)]))
        self._check_ordered_memory_execution(cases)

    def test_cmpm_operand_order_and_a7_updates_execute_correctly(self):
        cases = []
        for size_code, bits in ((0, 8), (0x40, 16), (0x80, 32)):
            for source, destination, left, right, ccr_before, ccr_after in (
                (0, 0, 1, 0, 0x1F, 0x19),
                (7, 7, 1 << (bits - 1), (1 << (bits - 1)) - 1, 0x1F, 0x1B),
                (0, 7, 3, 3, 0x0F, 0x04),
            ):
                source_step = 2 if bits == 8 and source == 7 else bits // 8
                destination_step = 2 if bits == 8 and destination == 7 else bits // 8
                destination_address = 0x1000 + source_step if source == destination else 0x1100
                cases.append(dict(raw=f'{0xB108 | size_code | (destination << 9) | source:04x}',
                    a_before={source: 0x1000, destination: 0x1000 if source == destination else 0x1100},
                    a_after={source: 0x1000 + source_step, destination: destination_address + destination_step},
                    ccr_before=ccr_before, ccr_after=ccr_after,
                    accesses=[('r', bits, 0x1000, left, source),
                              ('r', bits, destination_address, right, destination)]))
        cases.append(dict(raw='bf0f', a_before={7: 0xFFFFFFFE}, a_after={7: 2},
            ccr_before=0x1F, ccr_after=0x19,
            accesses=[('r', 8, 0xFFFFFFFE, 5, 7), ('r', 8, 0, 4, 7)]))
        self._check_ordered_memory_execution(cases)

    def test_movem_reads_discarded_address_register_slot(self):
        cases = []
        for bits, base in ((16, 0x4C98), (32, 0x4CD8)):
            step = bits // 8
            for register, mask in ((0, 0x0100), (7, 0x8000)):
                cases.append(dict(raw=f'{base | register:04x}{mask:04x}',
                    a_before={register: 0x1002}, a_after={register: 0x1002 + step},
                    ccr_before=0x1F, ccr_after=0x1F,
                    accesses=[('r', bits, 0x1002, 0xFFFF if bits == 16 else 0xDEADBEEF, register)]))
            first, last = (0x8001, 0x7FFF) if bits == 16 else (0x12345678, 0x87654321)
            first_result = 0xFFFF8001 if bits == 16 else first
            for include_base in (False, True):
                accesses = [('r', bits, 0x1002, first, 0)]
                if include_base:
                    accesses.append(('r', bits, 0x1002 + step, 0xDEAD, 0))
                accesses.append(('r', bits, 0x1002 + len(accesses) * step, last, 0))
                cases.append(dict(raw=f'{base:04x}{0x0301 if include_base else 0x0201:04x}',
                    a_before={0: 0x1002}, a_after={0: 0x1002 + len(accesses) * step, 1: last},
                    d_after={0: first_result}, ccr_before=0x1F, ccr_after=0x1F, accesses=accesses))
        self._check_ordered_memory_execution(cases)

    def _check_movem_execution(self, cases):
        """Run emitted C for MOVEM memory-to-register forms against an ordered read script.

        Each case: raw instruction bytes (hex), d_before/a_before overrides, reads [(bits, address, value)] in
        order, d_after/a_after overrides. Registers not listed keep their initial value; CCR is checked unchanged.
        """
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('MOVEM execution regression requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000

        translator = M68KTranslator(None, {})
        disassembler = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        array = lambda values: '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'
        rows, events, operations = [], [], []
        for index, case in enumerate(cases):
            d = [0x12345678 + n for n in range(8)]
            a = [0xABCD0000 + n for n in range(8)]
            for n, value in case.get('d_before', {}).items(): d[n] = value
            for n, value in case.get('a_before', {}).items(): a[n] = value
            after_d, after_a = d.copy(), a.copy()
            for n, value in case.get('d_after', {}).items(): after_d[n] = value
            for n, value in case.get('a_after', {}).items(): after_a[n] = value
            first = len(events)
            for bits, address, value in case['reads']:
                events.append('{' + f'{bits},0x{address:08X}u,0x{value:08X}u' + '}')
            ccr = case.get('ccr', 0x1F)
            rows.append('{' + ','.join((array(d), array(a), array(after_d), array(after_a),
                                        str(ccr), str(first), str(len(events)))) + '}')
            instruction = next(disassembler.disasm(bytes.fromhex(case['raw']), 0x200, count=1))
            self.assertEqual(instruction.size, len(case['raw']) // 2, case['raw'])   # no extra bytes consumed
            code = '\n'.join(translator.translate_instruction(0x200, instruction.mnemonic,
                instruction.op_str, bytes(instruction.bytes), 0x200, 0x200 + instruction.size))
            operations.append(f'case {index}: {{ {code} }} break;')
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'movem_exec.c'
        executable = self.root / ('movem_exec.exe' if sys.platform == 'win32' else 'movem_exec')
        source.write_text('''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <string.h>
#include "recomp_funcs.h"
M68kContext g_m68k;
static unsigned current, position, end, bad_access;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u read=%u line=%d: %s\\n", current, position, __LINE__, #c); return 1; } } while (0)
static const struct { unsigned bits; uint32_t address, value; } reads[] = {
''' + ',\n'.join(events) + '''
};
static uint32_t read_memory(unsigned bits, uint32_t address) {
    if (position >= end) { bad_access = 1; return 0; }
    unsigned i = position++;
    if (reads[i].bits != bits || reads[i].address != address) {
        fprintf(stderr, "case=%u read=%u: bits %u address %08X, expected bits %u address %08X\\n",
                current, i, bits, address, reads[i].bits, reads[i].address);
        bad_access = 1;
    }
    return reads[i].value;
}
#define BUS_READ(bits) uint##bits##_t bus_read##bits(uint32_t a) { return (uint##bits##_t)read_memory(bits, a); }
#define BUS_WRITE(bits) void bus_write##bits(uint32_t a, uint##bits##_t v) { (void)a; (void)v; bad_access = 1; }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
#include <stdlib.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; abort(); }
BUS_READ(8) BUS_READ(16) BUS_READ(32) BUS_WRITE(8) BUS_WRITE(16) BUS_WRITE(32)
static const struct { uint32_t d[8], a[8], after_d[8], after_a[8]; unsigned ccr, first, end; } cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases)/sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof(g_m68k));
        memcpy(g_m68k.d, cases[current].d, sizeof(g_m68k.d));
        memcpy(g_m68k.a, cases[current].a, sizeof(g_m68k.a));
        m68k_set_ccr(cases[current].ccr);
        position = cases[current].first; end = cases[current].end; bad_access = 0;
        switch (current) {
''' + '\n'.join(operations) + '''
        }
        CHECK(!bad_access && position == end);
        CHECK(!memcmp(g_m68k.d, cases[current].after_d, sizeof(g_m68k.d)));
        CHECK(!memcmp(g_m68k.a, cases[current].after_a, sizeof(g_m68k.a)));
        CHECK(m68k_get_ccr() == cases[current].ccr);
    }
    return 0;
}
''', encoding='utf-8')
        include = Path(__file__).resolve().parents[2] / 'include'
        build = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(include), str(source),
                                str(Path(__file__).resolve().parents[2] / 'src/func_table.c'), '-o', str(executable)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_movem_word_absolute_and_brief_indexed_loads_execute_correctly(self):
        cases = []
        for ccr in (0x00, 0x1F, 0x15):                     # CCR must be left alone
            # Fire Shark $00404E: MOVEM.W $FF0408.L,D0-D1 (word values sign-extended to 32 bits).
            cases.append(dict(raw='4cb9000300ff0408', ccr=ccr,
                reads=[(16, 0xFF0408, 0x8001), (16, 0xFF040A, 0x7FFF)],
                d_after={0: 0xFFFF8001, 1: 0x00007FFF}))
        # (xxx).W sign-extends its address.
        cases.append(dict(raw='4cb80003f000', reads=[(16, 0xFFFFF000, 0x0001), (16, 0xFFFFF002, 0xFFFE)],
            d_after={0: 1, 1: 0xFFFFFFFE}))
        # Register order is fixed (D0..D7 then A0..A7 per mask bit), A destinations get the full sign extension.
        cases.append(dict(raw='4cb9c00100ff0408', reads=[(16, 0xFF0408, 0x1234), (16, 0xFF040A, 0x9ABC),
            (16, 0xFF040C, 0x0001)], d_after={0: 0x1234}, a_after={6: 0xFFFF9ABC, 7: 1}))
        # Fire Shark $007EA6: MOVEM.W (A0,D0.W),D0-D1 -- ext word 0000 = D0.W index, displacement 0.
        # D0 is also the first destination: the address is fixed before D0 is overwritten.
        cases.append(dict(raw='4cb000030000', a_before={0: 0x2000}, d_before={0: 0x00000004},
            reads=[(16, 0x2004, 0x8001), (16, 0x2006, 0x0102)],
            d_after={0: 0xFFFF8001, 1: 0x102}))
        # Negative word index (upper half ignored), displacement 4, and a .L index.
        cases.append(dict(raw='4cb000030004', a_before={0: 0x2000}, d_before={0: 0xABCDFFFE},
            reads=[(16, 0x2002, 0x7FFF), (16, 0x2004, 0xFFFF)], d_after={0: 0x7FFF, 1: 0xFFFFFFFF}))
        cases.append(dict(raw='4cb000030800', a_before={0: 0x2000}, d_before={0: 0x00010002},
            reads=[(16, 0x12002, 0x0011), (16, 0x12004, 0x0022)], d_after={0: 0x11, 1: 0x22}))
        # Index register is the second destination (D1), and an address register index with a displacement.
        cases.append(dict(raw='4cb000031004', a_before={0: 0x3000}, d_before={1: 0x0010},
            reads=[(16, 0x3014, 0x00AA), (16, 0x3016, 0x00BB)], d_after={0: 0xAA, 1: 0xBB}))
        cases.append(dict(raw='4cb100038000', a_before={1: 0x4000, 0: 0x0008},
            reads=[(16, 0x4008, 0x1111), (16, 0x400A, 0x2222)], d_after={0: 0x1111, 1: 0x2222}))
        self._check_movem_execution(cases)

    def test_movem_long_loads_use_the_same_effective_address_forms(self):
        cases = [dict(raw='4cf9000300ff0408', reads=[(32, 0xFF0408, 0x80000001), (32, 0xFF040C, 0x7FFF0002)],
                      d_after={0: 0x80000001, 1: 0x7FFF0002}),
                 dict(raw='4cf000030000', a_before={0: 0x2000}, d_before={0: 0x6},
                      reads=[(32, 0x2006, 0xDEADBEEF), (32, 0x200A, 0x01020304)],
                      d_after={0: 0xDEADBEEF, 1: 0x01020304})]
        self._check_movem_execution(cases)

    def test_movem_zero_register_mask_executes_without_transfers(self):
        """Even-EA zero-mask loads and odd-EA zero-mask stores: no bus access, no fault, no register change.
        The harness aborts on an address error and fails any unexpected bus access."""
        cases = []
        for opcode in (0x4C90, 0x4CD0, 0x4C98, 0x4CD8):                       # .W/.L (A0) and (A0)+
            cases.append(dict(raw=f'{opcode:04x}0000', a_before={0: 0x2000}, reads=[]))
        for raw in ('4ca800000004', '4cb000000004', '4cb800002000', '4cf9000000002000',
                    '4cba00000000', '4cfb00000000'):                         # D0.w = $5678: even index
            cases.append(dict(raw=raw, a_before={0: 0x2000}, reads=[]))
        for raw in ('48900000', '48d00000', '48a00000', '48e00000', '48b800002001'):
            cases.append(dict(raw=raw, a_before={0: 0x2001}, reads=[]))
        self._check_movem_execution(cases)

    def test_movem_indexed_spellings_are_equivalent_and_scaling_is_rejected(self):
        translator = M68KTranslator(None, {})
        raw = bytes.fromhex('4cb000030000')
        def emit(operands, mnemonic='movem.w'):
            return '\n'.join(translator.translate_instruction(0x200, mnemonic, operands, raw, 0x200, 0x206))
        expected = emit('(a0, d0.w), d0-d1')
        self.assertIn('_addr = (g_m68k.a[0] + 0 + (int16_t)(uint16_t)g_m68k.d[0])', expected)
        for spelling in ('(a0,d0.w), d0-d1', '$0(a0, d0.w), d0-d1', '$0(a0,d0.w), d0-d1', '0(a0, d0.w), d0-d1'):
            with self.subTest(spelling):
                self.assertEqual(emit(spelling).replace('0x0 ', '0 '), expected)
        for rejected in ('(a0, d0.w * 8), d0-d1', '$0(a0, d0.l * 2), d0-d1', '$2(a0, d0.w*4), d0-d1'):
            with self.subTest(rejected):
                with self.assertRaises(TranslationError) as failure:
                    emit(rejected)
                self.assertIn('unsupported MOVEM load address', str(failure.exception))
        # Stores to absolute-long and unscaled brief-indexed addresses are supported; scaling stays rejected.
        self.assertIn('_addr = 0x00FF0408u', emit('d0-d1, $ff0408.l'))
        self.assertIn('bus_write16(_addr, g_m68k.d[0])', emit('d0-d1, (a0, d0.w)'))
        for stored in ('d0-d1, (a0, d0.w * 8)', 'd0-d1, (a0, d0.l * 2)'):
            with self.subTest(stored):
                with self.assertRaises(TranslationError) as failure:
                    emit(stored)
                self.assertIn('unsupported MOVEM store address', str(failure.exception))

    def test_movem_zero_register_mask_is_zero_transfers(self):
        translator = M68KTranslator(None, {})
        # Capstone prints a zero list as #$0, in either operand position. The emitter keys on the raw mask.
        # Stores are no-ops; so are loads without checked access.
        unchecked = M68KTranslator(None, {})
        unchecked.checked_access = False
        for emitter, hexcode, operands in ((translator, '48900000', '#$0, (a0)'), (translator, '48e00000', '#$0, -(a0)'),
                                           (unchecked, '4c980000', '(a0)+, #$0'),
                                           (unchecked, '4cb000000000', '(a0,d0.w), #$0')):
            raw = bytes.fromhex(hexcode)
            with self.subTest(hexcode=hexcode):
                code = '\n'.join(emitter.translate_instruction(0x200, 'movem.w', operands, raw, 0x200, 0x200 + len(raw)))
                self.assertIn('zero register transfers', code)
                self.assertNotIn('bus_', code)
                self.assertNotIn('g_m68k', code)
        # A checked load keeps only the odd-EA check: no bus access and no register or An update.
        for hexcode, operands in (('4c980000', '(a0)+, #$0'), ('4cb000000000', '(a0,d0.w), #$0')):
            raw = bytes.fromhex(hexcode)
            with self.subTest(load=hexcode):
                code = '\n'.join(translator.translate_instruction(0x200, 'movem.w', operands, raw, 0x200, 0x200 + len(raw)))
                self.assertIn('m68k_address_error(', code)
                self.assertNotIn('bus_', code)
                self.assertNotRegex(code, r'g_m68k\.[ad]\[\d\]\s*[-+]?=[^=]')
        # A nonzero mask with the same store operands still transfers registers.
        code = '\n'.join(translator.translate_instruction(0x200, 'movem.w', 'd0, (a0)', bytes.fromhex('48900001'),
                                                         0x200, 0x204))
        self.assertIn('bus_write16(_addr, g_m68k.d[0])', code)
        # The mask word must be present in the raw bytes before it is read.
        with self.assertRaises(TranslationError) as failure:
            translator.translate_instruction(0x200, 'movem.w', '#$0, (a0)', bytes.fromhex('4890'), 0x200, 0x202)
        self.assertIn('MOVEM needs 4 raw bytes', str(failure.exception))

    def _check_movem_bus(self, cases, bias=0, pc=0x200):
        """Compile emitted MOVEM code and check the ordered bus events, the full address the code passes to
        the bus (not masked), and the final registers.

        cases: (raw_hex, operands, regs, memory, events, changed). regs and changed map register index
        (0-7 = D0-D7, 8-15 = A0-A7) to a value; memory maps a full address to the value a read returns;
        events are (kind, size_bytes, address, value) with kind 1 = read and 2 = write.
        func_table_logical_pc adds bias, so the logical instruction PC of a translated address is addr + bias.
        """
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('MOVEM bus regression requires GCC or Clang')
        translator = M68KTranslator(None, {})
        blocks, operations, rows = [], [], []
        for index, (raw_hex, operands, regs, memory, events, changed) in enumerate(cases):
            raw = bytes.fromhex(raw_hex)
            mnemonic = 'movem.l' if raw[1] & 0x40 else 'movem.w'
            code = '\n'.join(translator.translate_instruction(pc, mnemonic, operands, raw, pc, pc + len(raw)))
            before = [regs.get(i, 0) & 0xFFFFFFFF for i in range(16)]
            after = list(before)
            for i, value in changed.items():
                after[i] = value & 0xFFFFFFFF
            mem_rows = ','.join(f'{{0x{a:08X}u,0x{v:08X}u}}' for a, v in memory.items()) or '{0,0}'
            ev_rows = ','.join(f'{{{k},{s},0x{a:08X}u,0x{v:08X}u}}' for k, s, a, v in events) or '{0,0,0,0}'
            blocks.append(f'static const MemCell mem_{index}[] = {{{mem_rows}}};\n'
                          f'static const Ev ev_{index}[] = {{{ev_rows}}};')
            row = ('{' + '{' + ','.join(f'0x{v:08X}u' for v in before) + '},{'
                   + ','.join(f'0x{v:08X}u' for v in after) + '},'
                   + f'mem_{index},{len(memory)},ev_{index},{len(events)}' + '}')
            rows.append(row)
            operations.append(f'case {index}: {{ {code} }} break;')
        source = self.root / 'movem_bus.c'
        executable = self.root / ('movem_bus.exe' if sys.platform == 'win32' else 'movem_bus')
        source.write_text('''#include <genrecomp/address_error.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
M68kContext g_m68k;
#define BIAS 0x''' + f'{bias:08X}' + '''u
uint32_t func_table_logical_pc(uint32_t p) { return p + BIAS; }
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) {
    (void)a; (void)r; (void)p; fprintf(stderr, "unexpected address error\\n"); exit(2);
}
typedef struct { uint32_t address, value; } MemCell;
typedef struct { uint8_t kind, size; uint32_t address, value; } Ev;
typedef struct { uint32_t before[16], after[16]; const MemCell *mem; unsigned nmem; const Ev *ev; unsigned nev; } Case;
static const MemCell *cur_mem;
static unsigned cur_nmem;
static Ev seen[16];
static unsigned nseen;
static uint32_t lookup(uint32_t a) {
    for (unsigned i = 0; i < cur_nmem; i++) if (cur_mem[i].address == a) return cur_mem[i].value;
    return 0xDEADBEEFu;
}
static void log_ev(uint8_t k, uint8_t s, uint32_t a, uint32_t v) {
    if (nseen < 16) { seen[nseen].kind = k; seen[nseen].size = s; seen[nseen].address = a; seen[nseen].value = v; }
    nseen++;
}
uint8_t bus_read8(uint32_t a) { uint8_t v = (uint8_t)lookup(a); log_ev(1, 1, a, v); return v; }
uint16_t bus_read16(uint32_t a) { uint16_t v = (uint16_t)lookup(a); log_ev(1, 2, a, v); return v; }
uint32_t bus_read32(uint32_t a) { uint32_t v = lookup(a); log_ev(1, 4, a, v); return v; }
void bus_write8(uint32_t a, uint8_t v) { log_ev(2, 1, a, v); }
void bus_write16(uint32_t a, uint16_t v) { log_ev(2, 2, a, v); }
void bus_write32(uint32_t a, uint32_t v) { log_ev(2, 4, a, v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
''' + '\n'.join(blocks) + '''
static const Case cases[] = {''' + ',\n'.join(rows) + '''};
static void execute(unsigned operation) {
    switch (operation) {
''' + '\n'.join(operations) + '''
    }
}
int main(void) {
    int failed = 0;
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const Case *t = &cases[i];
        memset(&g_m68k, 0, sizeof(g_m68k));
        for (unsigned n = 0; n < 8; n++) { g_m68k.d[n] = t->before[n]; g_m68k.a[n] = t->before[8 + n]; }
        cur_mem = t->mem; cur_nmem = t->nmem; nseen = 0;
        execute(i);
        int bad = nseen != t->nev;
        for (unsigned e = 0; !bad && e < t->nev; e++)
            bad = seen[e].kind != t->ev[e].kind || seen[e].size != t->ev[e].size
               || seen[e].address != t->ev[e].address || seen[e].value != t->ev[e].value;
        for (unsigned n = 0; n < 8; n++) {
            bad |= g_m68k.d[n] != t->after[n];
            bad |= g_m68k.a[n] != t->after[8 + n];
        }
        if (bad) { failed++; fprintf(stderr, "FAIL case=%u events=%u expected=%u\\n", i, nseen, t->nev); }
    }
    return failed ? 1 : 0;
}
''', encoding='utf-8')
        include = Path(__file__).resolve().parents[2] / 'include'
        build = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(include), str(source), '-o', str(executable)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_movem_absolute_long_and_brief_index_stores_bus_sequence(self):
        # movem.l d0-d1, $00300020.l: two long writes, D0 then D1 at +4.
        # movem.w d0-d2, (a0,d2.w): index D2 is also in the list; word writes at EA, EA+2, EA+4, EA = A0 + sign(D2.w).
        # movem.l a0-a1, (a0,d0.l): the base A0 is in the list and the stored value is A0 as it was before the
        # instruction; the address is A0 + D0.l, captured before the first store.
        cases = [
            ('48f900030030 0020'.replace(' ', ''), 'd0-d1, $300020.l',
             {0: 0x11111111, 1: 0x22222222}, {}, [(2, 4, 0x00300020, 0x11111111), (2, 4, 0x00300024, 0x22222222)], {}),
            ('48b00007' '2000', 'd0-d2, (a0, d2.w)',
             {0: 0xAAAA1111, 1: 0x00002222, 2: 0x0004, 8: 0x1000},
             {}, [(2, 2, 0x1004, 0x1111), (2, 2, 0x1006, 0x2222), (2, 2, 0x1008, 0x0004)], {}),
            ('48f00300' '0800', 'a0-a1, (a0, d0.l)',
             {0: 0x0010, 8: 0x2000, 9: 0x3000}, {},
             [(2, 4, 0x00002010, 0x00002000), (2, 4, 0x00002014, 0x00003000)], {}),
        ]
        self._check_movem_bus(cases)

    def test_movem_index_register_in_list_is_captured_before_the_first_access(self):
        # movem.w (a0,d0.w), d0-d2 loads D0 first. The later loads must still use the old D0 (4), not 0x5555.
        cases = [
            ('4cb00007' '0000', '(a0, d0.w), d0-d2', {0: 0x0004, 8: 0x1000},
             {0x1004: 0x5555, 0x1006: 0x6666, 0x1008: 0x7777},
             [(1, 2, 0x1004, 0x5555), (1, 2, 0x1006, 0x6666), (1, 2, 0x1008, 0x7777)],
             {0: 0x5555, 1: 0x6666, 2: 0x7777}),
        ]
        self._check_movem_bus(cases)

    def test_movem_scaled_index_stores_stay_rejected(self):
        translator = M68KTranslator(None, {})
        raw = bytes.fromhex('48b00003' '0000')
        for stored in ('d0-d1, (a0, d0.w * 8)', 'd0-d1, (a0, d0.l * 2)'):
            with self.subTest(stored):
                with self.assertRaises(TranslationError) as failure:
                    translator.translate_instruction(0x200, 'movem.w', stored, raw, 0x200, 0x206)
                self.assertIn('unsupported MOVEM store address', str(failure.exception))

    def test_movem_pc_relative_load_starts_from_logical_pc_and_passes_full_address(self):
        # Physical instruction PC $FFFFF0; PC+4+$10 crosses the physical boundary.
        # The dispatcher bias has zero low 24 bits. Keep the carry, even if it wraps bit 31.
        for bias, ea in ((0xAB000000, 0xAC000004), (0xFF000000, 0x00000004)):
            with self.subTest(bias=bias):
                self._check_movem_bus([
                    ('4cfa00030010', '$1000002(pc), d0-d1', {}, {ea: 0x11223344, ea + 4: 0x55667788},
                     [(1, 4, ea, 0x11223344), (1, 4, ea + 4, 0x55667788)], {0: 0x11223344, 1: 0x55667788}),
                ], bias=bias, pc=0xFFFFF0)
        # D0.w = +32 is used before D0 is loaded; PC+4-16+32 crosses the same boundary.
        self._check_movem_bus([
            ('4cbb000300f0', '0(pc,d0.w), d0-d1', {0: 0x0020}, {0xAC000004: 0x8001, 0xAC000006: 0x0042},
             [(1, 2, 0xAC000004, 0x8001), (1, 2, 0xAC000006, 0x0042)], {0: 0xFFFF8001, 1: 0x42}),
        ], bias=0xAB000000, pc=0xFFFFF0)

    def test_movem_pc_relative_raw_extension_is_validated_before_decoding(self):
        translator = M68KTranslator(None, {})
        with self.assertRaises(TranslationError) as failure:
            translator.translate_instruction(0x200, 'movem.l', '$212(pc), d0-d1', bytes.fromhex('4cfa0003'),
                                             0x200, 0x204)
        self.assertIn('MOVEM needs 6 raw bytes', str(failure.exception))
        # The 68000 ignores extension bits 10-8, so they change nothing in the emitted address.
        emitted = {translator.translate_instruction(0x200, 'movem.w', '0(pc,d0.w), d0-d1',
                                                    bytes.fromhex(f'4cbb00030{high}10'), 0x200, 0x206)[-1]
                   for high in range(8)}
        self.assertEqual(len(emitted), 1, emitted)

    # Read-modify-write execution harness: ordered bus accesses (read AND write), the value written, An sampled at
    # each access, final registers and CCR. A case may hold several instructions (raw is their concatenated bytes).
    # accesses: ('r'|'w', bits, address, value, an_reg, an_at); an_reg -1 skips the An sample. For a read the value is
    # returned to the generated code; for a write it is the value that must be written.
    def _check_rmw_execution(self, cases):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('RMW execution regression requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000

        translator = M68KTranslator(None, {})
        disassembler = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        array = lambda values: '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'
        rows, events, operations = [], [], []
        for index, case in enumerate(cases):
            d = [0x12345678 + n for n in range(8)]
            a = [0xABCD0000 + n for n in range(8)]
            for n, value in case.get('d_before', {}).items(): d[n] = value
            for n, value in case.get('a_before', {}).items(): a[n] = value
            after_d, after_a = d.copy(), a.copy()
            for n, value in case.get('d_after', {}).items(): after_d[n] = value
            for n, value in case.get('a_after', {}).items(): after_a[n] = value
            first = len(events)
            for direction, bits, address, value, an_reg, an_at in case['accesses']:
                events.append('{' + f"'{direction}',{bits},0x{address:08X}u,0x{value:08X}u,{an_reg},0x{an_at:08X}u" + '}')
            rows.append('{' + ','.join((array(d), array(after_d), array(a), array(after_a), str(case['ccr_before']),
                                        str(case['ccr_after']), str(first), str(len(events)))) + '}')
            raw, offset, code = bytes.fromhex(case['raw']), 0, []
            while offset < len(raw):
                instruction = next(disassembler.disasm(raw[offset:], 0x200 + offset, count=1))
                code.extend(translator.translate_instruction(0x200 + offset, instruction.mnemonic, instruction.op_str,
                                                              bytes(instruction.bytes), 0x200, 0x200 + offset + instruction.size))
                offset += instruction.size
            operations.append(f'case {index}: {{ ' + '\n'.join(code) + ' } break;')
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'rmw_exec.c'
        executable = self.root / ('rmw_exec.exe' if sys.platform == 'win32' else 'rmw_exec')
        source.write_text('''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <string.h>
#include "recomp_funcs.h"
M68kContext g_m68k;
static unsigned current, position, end, bad_access;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u access=%u line=%d: %s\\n", current, position, __LINE__, #c); return 1; } } while (0)
static const struct { char direction; unsigned bits; uint32_t address, value; int an_reg; uint32_t an_at; } events[] = {
''' + ',\n'.join(events) + '''
};
static uint32_t access_memory(char direction, unsigned bits, uint32_t address, uint32_t value) {
    if (position >= end) { fprintf(stderr, "case=%u: unexpected extra %c%u at %08X\\n", current, direction, bits, address); bad_access = 1; return 0; }
    unsigned i = position++;
    if (events[i].direction != direction || events[i].bits != bits || events[i].address != address) {
        fprintf(stderr, "case=%u access=%u: got %c%u at %08X, expected %c%u at %08X\\n", current, i, direction, bits, address,
                events[i].direction, events[i].bits, events[i].address);
        bad_access = 1;
    }
    if (events[i].an_reg >= 0 && g_m68k.a[events[i].an_reg] != events[i].an_at) {
        fprintf(stderr, "case=%u access=%u: A%d = %08X at the access, expected %08X\\n", current, i, events[i].an_reg,
                g_m68k.a[events[i].an_reg], events[i].an_at);
        bad_access = 1;
    }
    if (direction == 'w' && (uint32_t)value != events[i].value) {
        fprintf(stderr, "case=%u access=%u: wrote %X, expected %X\\n", current, i, value, events[i].value);
        bad_access = 1;
    }
    return direction == 'r' ? events[i].value : 0;
}
#define BUS(bits) \\
uint##bits##_t bus_read##bits(uint32_t a) { return (uint##bits##_t)access_memory('r', bits, a, 0); } \\
void bus_write##bits(uint32_t a, uint##bits##_t v) { (void)access_memory('w', bits, a, v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
#include <stdlib.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; abort(); }
BUS(8) BUS(16) BUS(32)
static const struct { uint32_t d[8], after_d[8], a[8], after_a[8]; unsigned ccr, after_ccr, first, end; } cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases)/sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof(g_m68k));
        memcpy(g_m68k.d, cases[current].d, sizeof(g_m68k.d));
        memcpy(g_m68k.a, cases[current].a, sizeof(g_m68k.a));
        m68k_set_ccr(cases[current].ccr);
        position = cases[current].first; end = cases[current].end; bad_access = 0;
        switch (current) {
''' + '\n'.join(operations) + '''
        }
        CHECK(!bad_access && position == end);
        CHECK(!memcmp(g_m68k.d, cases[current].after_d, sizeof(g_m68k.d)));
        CHECK(!memcmp(g_m68k.a, cases[current].after_a, sizeof(g_m68k.a)));
        if (m68k_get_ccr() != cases[current].after_ccr) {
            fprintf(stderr, "case=%u: CCR %02X, expected %02X\\n", current, m68k_get_ccr(), cases[current].after_ccr);
            return 1;
        }
    }
    return 0;
}
''', encoding='utf-8')
        include = Path(__file__).resolve().parents[2] / 'include'
        build = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(include), str(source),
                                str(Path(__file__).resolve().parents[2] / 'src/func_table.c'), '-o', str(executable)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    # OR.W Dn,(An)+ = 8159 + (n<<9) | An ; ADD.L Dn,(An)+ = D198 | (n<<9) | An (Dn,(An)+ is opcode bit 8 set, mode 3).
    # GPGX does `ea = EA_AY_PI_16/32()` first, so An already holds address+size at the read and at the write.
    def test_or_w_dn_postincrement_destination_executes_correctly(self):
        X, N, Z, V, C = 0x10, 0x08, 0x04, 0x02, 0x01
        cases = [
            # result 0x0FFF: N/Z/V/C clear, X preserved; one read then one write at the SAME address; A1 += 2 exactly once
            dict(raw='8359', a_before={1: 0x1000}, d_before={1: 0xFFFF00F0}, ccr_before=0x1F, ccr_after=X, a_after={1: 0x1002},
                 accesses=[('r', 16, 0x1000, 0x0F0F, 1, 0x1002), ('w', 16, 0x1000, 0x0FFF, 1, 0x1002)]),
            # negative result sets N; X, V, C as before-or-cleared (OR clears V and C)
            dict(raw='8359', a_before={1: 0x1000}, d_before={1: 0x0001}, ccr_before=X | V | C, ccr_after=X | N, a_after={1: 0x1002},
                 accesses=[('r', 16, 0x1000, 0x8000, 1, 0x1002), ('w', 16, 0x1000, 0x8001, 1, 0x1002)]),
            # zero result sets Z; only the low word of Dn takes part
            dict(raw='8359', a_before={1: 0x1000}, d_before={1: 0xABCD0000}, ccr_before=X | N | V | C, ccr_after=X | Z, a_after={1: 0x1002},
                 accesses=[('r', 16, 0x1000, 0x0000, 1, 0x1002), ('w', 16, 0x1000, 0x0000, 1, 0x1002)]),
            # consecutive operations through the same A1 (Fire Shark $45DE): the old code reused $1000 every time
            dict(raw='8359' '8559' '8759', a_before={1: 0x1000}, d_before={1: 0x000F, 2: 0x00F0, 3: 0x0F00}, ccr_before=0x1F, ccr_after=X,
                 a_after={1: 0x1006},
                 accesses=[('r', 16, 0x1000, 0x1000, 1, 0x1002), ('w', 16, 0x1000, 0x100F, 1, 0x1002),
                           ('r', 16, 0x1002, 0x2000, 1, 0x1004), ('w', 16, 0x1002, 0x20F0, 1, 0x1004),
                           ('r', 16, 0x1004, 0x4000, 1, 0x1006), ('w', 16, 0x1004, 0x4F00, 1, 0x1006)]),
            # A7 steps by 2 for a word operand
            dict(raw='835f', a_before={7: 0x3000}, d_before={1: 3}, ccr_before=0, ccr_after=0, a_after={7: 0x3002},
                 accesses=[('r', 16, 0x3000, 0x000C, 7, 0x3002), ('w', 16, 0x3000, 0x000F, 7, 0x3002)]),
            # unchanged neighbours: (An) without update, and a source (An)+ (already incremented once by _postinc16)
            dict(raw='8351', a_before={1: 0x1000}, d_before={1: 0x00F0}, ccr_before=0x1F, ccr_after=X, a_after={1: 0x1000},
                 accesses=[('r', 16, 0x1000, 0x0F0F, 1, 0x1000), ('w', 16, 0x1000, 0x0FFF, 1, 0x1000)]),
            dict(raw='8258', a_before={0: 0x1000}, d_before={1: 0x0F00}, ccr_before=0x1F, ccr_after=X, a_after={0: 0x1002},
                 d_after={1: 0x0FF0}, accesses=[('r', 16, 0x1000, 0x00F0, -1, 0)]),
        ]
        self._check_rmw_execution(cases)

    def test_add_l_dn_postincrement_destination_executes_correctly(self):
        X, N, Z, V, C = 0x10, 0x08, 0x04, 0x02, 0x01
        cases = [
            # signed overflow: N and V set, X = C = 0 (ADD updates X)
            dict(raw='d199', a_before={1: 0x2000}, d_before={0: 0x7FFFFFFF}, ccr_before=X | Z | C, ccr_after=N | V, a_after={1: 0x2004},
                 accesses=[('r', 32, 0x2000, 0x00000001, 1, 0x2004), ('w', 32, 0x2000, 0x80000000, 1, 0x2004)]),
            # carry out: Z, C and X set
            dict(raw='d199', a_before={1: 0x2000}, d_before={0: 0xFFFFFFFF}, ccr_before=N | V, ccr_after=X | Z | C, a_after={1: 0x2004},
                 accesses=[('r', 32, 0x2000, 0x00000001, 1, 0x2004), ('w', 32, 0x2000, 0x00000000, 1, 0x2004)]),
            # consecutive operations through the same A1 (Fire Shark $45E6)
            dict(raw='d199' 'd599', a_before={1: 0x2000}, d_before={0: 1, 2: 2}, ccr_before=0x1F, ccr_after=0, a_after={1: 0x2008},
                 accesses=[('r', 32, 0x2000, 0x10, 1, 0x2004), ('w', 32, 0x2000, 0x11, 1, 0x2004),
                           ('r', 32, 0x2004, 0x20, 1, 0x2008), ('w', 32, 0x2004, 0x22, 1, 0x2008)]),
            # A7 steps by 4 for a long operand
            dict(raw='d19f', a_before={7: 0x3000}, d_before={0: 5}, ccr_before=0x1F, ccr_after=0, a_after={7: 0x3004},
                 accesses=[('r', 32, 0x3000, 7, 7, 0x3004), ('w', 32, 0x3000, 12, 7, 0x3004)]),
            # unchanged neighbours: (An) without update, and ADDQ.L #1,(An)+ which already worked (increments after the read)
            dict(raw='d191', a_before={1: 0x2000}, d_before={0: 1}, ccr_before=0x1F, ccr_after=0, a_after={1: 0x2000},
                 accesses=[('r', 32, 0x2000, 0x10, 1, 0x2000), ('w', 32, 0x2000, 0x11, 1, 0x2000)]),
            dict(raw='5299', a_before={1: 0x2000}, ccr_before=0, ccr_after=X | Z | C, a_after={1: 0x2004},
                 accesses=[('r', 32, 0x2000, 0xFFFFFFFF, -1, 0), ('w', 32, 0x2000, 0, -1, 0)]),
        ]
        self._check_rmw_execution(cases)

    def test_ea_addr_stays_side_effect_free_and_binary_rmw_updates_once(self):
        translator = M68KTranslator(None, {})
        # Address-only callers (LEA, PEA, JMP ...) share _ea_addr(): it must not gain the increment.
        self.assertEqual(translator._ea_addr('(a1)+'), 'g_m68k.a[1]')
        raw = bytes.fromhex('8359')
        def emit(mnemonic, operands):
            return '\n'.join(translator.translate_instruction(0x200, mnemonic, operands, raw, 0x200, 0x202))
        fixed = emit('or.w', 'd1, (a1)+')
        self.assertIn('uint32_t _ea = g_m68k.a[1];', fixed)
        self.assertIn('g_m68k.a[1] += 2; uint16_t _tmp = bus_read16(_ea);', fixed)
        self.assertEqual(emit('add.l', 'd0, (a1)+').count('g_m68k.a[1] += 4'), 1)
        self.assertEqual(fixed.count('g_m68k.a[1] +='), 1)
        # Generic postincrement forms read the original EA and then step once before writeback.
        for mnemonic, operands, bits in (('or.b', 'd1, (a1)+', 8), ('or.l', 'd1, (a1)+', 32),
                                         ('add.w', 'd0, (a1)+', 16), ('add.b', 'd0, (a1)+', 8),
                                         ('and.w', 'd1, (a1)+', 16), ('sub.l', 'd0, (a1)+', 32),
                                         ('eor.w', 'd1, (a1)+', 16), ('ori.w', '#$1, (a1)+', 16),
                                         ('addi.l', '#$1, (a1)+', 32)):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                code = emit(mnemonic, operands)
                read = 'bus_read8' if bits == 8 else f'm68k_read{bits}'
                self.assertIn(f'{read}(_ea); g_m68k.a[1] += {bits // 8};', code)
                self.assertEqual(code.count('g_m68k.a[1] +='), 1)   # none before a faulting read
        self.assertIn('g_m68k.a[1] -= 2; uint32_t _ea = g_m68k.a[1];', emit('or.w', 'd1, -(a1)'))
        self.assertNotIn('g_m68k.a[1] +=', emit('or.w', 'd1, (a1)'))

    def test_pea_captures_effective_address_before_stack_update(self):
        cases = []
        for raw, registers, value in (
            ('4857', {}, 0x1008),                         # (A7)
            ('486f0010', {}, 0x1018),                     # d16(A7)
            ('486ffff0', {}, 0x0FF8),                     # negative d16(A7)
            ('4877f800', {}, 0x2010),                     # A7 base and long index
            ('4877f000', {7: 0x18002}, 0x10004),           # word index sign boundary
            ('4870f800', {0: 0x3000}, 0x4008),             # A7 long index, other base
            ('4870f000', {0: 0x10000, 7: 0x8002}, 0x8002), # A7 signed word index
            ('4850', {0: 0x12345678}, 0x12345678),         # unrelated base control
            ('4878f000', {}, 0xFFFFF000),                 # absolute short
            ('487900123456', {}, 0x123456),               # absolute long
            ('487a0010', {}, 0x212),                      # PC-relative control
            ('487bf800', {}, 0x120A),                     # PC-relative, A7 index
            ('4857', {7: 2}, 2),                          # SP underflow
        ):
            before = {7: 0x1008, **registers}
            stack = (before[7] - 4) & 0xFFFFFFFF
            cases.append(dict(raw=raw, a_before=before, a_after={7: stack},
                ccr_before=0x1F, ccr_after=0x1F, accesses=[('w', 32, stack, value, 7)]))
        self._check_ordered_memory_execution(cases)

    def test_status_and_usp_instructions_execute_correctly(self):
        cases = []
        def add(raw, sr, after=None, **state):
            cases.append(dict(raw=raw, sr=sr, after=sr if after is None else after, **state))
        for sr in (0xA715, 0x8115):
            high = sr & 0xA700
            add('44fcffff', sr, high | 31)
            add('44fc8000', sr, high)
            add('44c0', sr, high | 31, d_before={0: 0xABCDFFFF})
            add('44d0', sr, high | 31, a_before={0: 0x1000}, events=[('r', 0x1000, 0xFFFF)])
            add('44d8', sr, high, a_before={0: 0x1000}, a_after={0: 0x1002}, events=[('r', 0x1000, 0x8000)])
            add('44e0', sr, high | 31, a_before={0: 0x1002}, a_after={0: 0x1000}, events=[('r', 0x1000, 0xA71F)])
            sp = 0x8000 if sr & 0x2000 else 0x2000
            add('44df', sr, high | 31, a_after={7: sp + 2}, events=[('r', sp, 0xFFFF)])
            for raw, ccr in (('003c001f', 31), ('023c0000', 0), ('0a3c001f', 10)):
                add(raw, sr, high | ccr)
            add('40c0', sr, d_after={0: 0x12340000 | sr})
            add('40d0', sr, a_before={0: 0x1000}, events=[('w', 0x1000, sr)])
            add('40df', sr, a_after={7: sp + 2}, events=[('w', sp, sr)])
        add('46fcffff', 0xA715, 0xA71F)
        add('46fc4000', 0xA715, 0, a_before={7: 0x8800}, a_after={7: 0x2000}, ssp_after=0x8800)
        add('46c0', 0xA715, 0x2704, d_before={0: 0xABCD2704})
        add('46df', 0xA715, 0x871F, a_before={7: 0x8800}, a_after={7: 0x2000}, ssp_after=0x8802, events=[('r', 0x8800, 0x871F)])
        add('46e7', 0xA715, 0, a_before={7: 0x8800}, a_after={7: 0x2000}, ssp_after=0x87FE, events=[('r', 0x87FE, 0)])
        add('007cffff', 0xA715, 0xA71F)
        add('027cdfff', 0xA715, 0x8715, a_after={7: 0x2000})
        add('0a7c2000', 0xA715, 0x8715, a_after={7: 0x2000})
        add('027c0000', 0xA715, 0, a_after={7: 0x2000})
        add('4e60', 0xA715, a_before={0: 0x89ABCDEF}, usp_after=0x89ABCDEF)
        add('4e67', 0xA715, usp_after=0x8000)
        add('4e68', 0xA715, usp=0x89ABCDEF, a_after={0: 0x89ABCDEF})
        add('4e6f', 0xA715, usp=0x89ABCDEF, a_after={7: 0x89ABCDEF})
        add('4e6f027cdfff', 0xA715, 0x8715, a_after={7: 0x2000}, ssp_after=0x2000)
        add('4e73', 0xA715)
        # A preceding SR write can drop S within the same translated function.
        add('027cdfff46df', 0xA715, 0x8715, a_after={7: 0x2000}, fault_pc=0x204)
        for raw in ('46fcffff', '46d0', '46df', '46e7', '007cffff', '027c0000', '0a7c2000', '4e60', '4e67', '4e68', '4e6f', '4e73'):
            add(raw, 0x8115, privilege=True)
        self._check_status_execution(cases)

    def test_status_forms_fail_closed_and_guarded_rte_is_terminal(self):
        translator = M68KTranslator(None, {})
        for operands in ('ccr, d0', 'sr, ccr', 'sr, a0', 'a0, sr', 'a0, ccr', 'd0, usp', 'usp, d0'):
            with self.subTest(operands=operands):
                with self.assertRaises(TranslationError):
                    translator.translate_instruction(0x200, 'move.w', operands,
                                                     bytes.fromhex('42c0'), 0x200, 0x202)
        generator = self.generator({0x200: ('rte', '', 2, bytes.fromhex('4e73')),
                                    0x202: ('rts', '', 2, bytes.fromhex('4e75'))})
        self.generate(generator)
        source = (Path(generator.output_dir) / 'recomp_000200_000202.c').read_text()
        self.assertIn('m68k_sync_privilege(func_table_logical_pc(0x00000200u), '
                      'func_table_logical_pc(0x00000202u))', source)
        self.assertNotIn('func_table_tail(', source)

    def _rte_function_source(self, follower):
        """One generated function: RTE at $300, then RTS at `follower` (adjacent or after a gap)."""
        instructions = {0x300: ('rte', '', 2, bytes.fromhex('4e73')),
                        follower: ('rts', '', 2, bytes.fromhex('4e75'))}
        generator = self.generator(instructions)
        generator.analyzer.functions = {0x300: dict(start=0x300, end=follower + 2, name='sub_000300',
                                                    insn_count=2, size=follower + 2 - 0x300,
                                                    has_return=True, insn_addrs=[0x300, follower])}
        self.generate(generator)
        return next(Path(generator.output_dir).glob('recomp_000300_*.c')).read_text().splitlines()

    def test_non_terminal_user_rte_dispatches_its_continuation_across_a_gap(self):
        lines = self._rte_function_source(0x308)
        rte = next(i for i, line in enumerate(lines) if line.endswith('/* RTE */'))
        self.assertIn('m68k_sync_privilege(func_table_logical_pc(0x00000300u), '
                      'func_table_logical_pc(0x00000302u))', lines[rte])
        self.assertEqual(lines[rte + 1].strip(),
                         '{ func_table_tail_checked(func_table_logical_pc(0x000302), '
                         '"user-mode RTE continuation has no registered entry"); return; }')
        self.assertEqual(sum('func_table_tail_checked' in line for line in lines), 1)

    def test_non_terminal_user_rte_with_an_adjacent_successor_continues_inline(self):
        lines = self._rte_function_source(0x302)
        rte = next(i for i, line in enumerate(lines) if line.endswith('/* RTE */'))
        self.assertIn('func_table_rts_checked(', lines[rte + 1])
        self.assertFalse(any('func_table_tail_checked' in line for line in lines))

    def _check_status_execution(self, cases):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Status execution regression requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        disassembler = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        translator = M68KTranslator(None, {})
        rows, events, operations = [], [], []
        array = lambda values: '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'
        for index, case in enumerate(cases):
            d = [0x12345678 + n for n in range(8)]
            a = [0xABCD0000 + n for n in range(8)]
            a[7] = 0x8000 if case['sr'] & 0x2000 else 0x2000
            for n, value in case.get('d_before', {}).items(): d[n] = value
            for n, value in case.get('a_before', {}).items(): a[n] = value
            after_d, after_a = d.copy(), a.copy()
            for n, value in case.get('d_after', {}).items(): after_d[n] = value
            for n, value in case.get('a_after', {}).items(): after_a[n] = value
            first = len(events)
            for direction, address, value in case.get('events', []):
                events.append('{' + f"'{direction}',0x{address:08X}u,0x{value:04X}u" + '}')
            usp, ssp = case.get('usp', 0x2000), 0x8000
            values = [usp, ssp, case.get('usp_after', usp), case.get('ssp_after', ssp),
                      case['sr'], case['after'], first, len(events), case.get('fault_pc', 0x200 if case.get('privilege') else 0)]
            rows.append('{' + ','.join([array(d), array(a), array(after_d), array(after_a), *map(str, values)]) + '}')
            raw = bytes.fromhex(case['raw'])
            code, consumed = [], 0
            for instruction in disassembler.disasm(raw, 0x200):
                code.extend(translator.translate_instruction(instruction.address, instruction.mnemonic,
                    instruction.op_str, bytes(instruction.bytes), 0x200, 0x200 + len(raw)))
                consumed += instruction.size
            self.assertEqual(consumed, len(raw), case['raw'])
            operations.append(f'case {index}: {{ ' + '\n'.join(code) + ' } break;')
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'status.c'
        executable = self.root / ('status.exe' if sys.platform == 'win32' else 'status')
        source.write_text('''#include <genrecomp/genrecomp.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include "recomp_funcs.h"
M68kContext g_m68k;
static unsigned current, position, end, bad_access;
static uint32_t fault_address;
static jmp_buf fault;
uint32_t func_table_logical_pc(uint32_t pc) { return pc; }
static unsigned fault_vector;
bool m68k_sync_privilege(uint32_t pc, uint32_t next) {
    (void)next; fault_vector = 8; fault_address = pc; longjmp(fault, 1);
}
static unsigned rte_seam_calls;
void m68k_rte_checked(uint32_t stacked_pc) { (void)stacked_pc; rte_seam_calls++; }  /* stand-in */
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "status case=%u line=%d: %s\\n", current, __LINE__, #c); return 1; } } while (0)
static const struct { char direction; uint32_t address; uint16_t value; } events[] = {
''' + ',\n'.join(events) + '''
};
static uint16_t access(char direction, uint32_t address, uint16_t value) {
    if (position >= end) { bad_access = 1; return 0; }
    unsigned i = position++;
    if (events[i].direction != direction || events[i].address != address
        || (direction == 'w' && events[i].value != value)) bad_access = 1;
    return direction == 'r' ? events[i].value : 0;
}
uint16_t bus_read16(uint32_t address) { return access('r', address, 0); }
void bus_write16(uint32_t address, uint16_t value) { (void)access('w', address, value); }
uint8_t bus_read8(uint32_t address) { (void)address; bad_access = 1; return 0; }
uint32_t bus_read32(uint32_t address) { (void)address; bad_access = 1; return 0; }
void bus_write8(uint32_t address, uint8_t value) { (void)address; (void)value; bad_access = 1; }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
#include <stdlib.h>
#include <genrecomp/address_error.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; exit(3); }
void bus_write32(uint32_t address, uint32_t value) { (void)address; (void)value; bad_access = 1; }
static void execute(unsigned operation) {
    switch (operation) {
''' + '\n'.join(operations) + '''
    }
}
static const struct {
    uint32_t d[8], a[8], after_d[8], after_a[8];
    uint32_t usp, ssp, after_usp, after_ssp;
    unsigned sr, after_sr, first, end, fault_pc;
} cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases)/sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof(g_m68k));
        m68k_set_sr((uint16_t)cases[current].sr); /* Initialise mode before raw bank/register state. */
        memcpy(g_m68k.d, cases[current].d, sizeof(g_m68k.d));
        memcpy(g_m68k.a, cases[current].a, sizeof(g_m68k.a));
        g_m68k.usp = cases[current].usp; g_m68k.ssp = cases[current].ssp;
        g_m68k.pc = 0xDEADBEEF; g_m68k.cycles = 42; g_m68k.target_cycles = 100;
        position = cases[current].first; end = cases[current].end; bad_access = fault_address = fault_vector = 0;
        if (!setjmp(fault)) execute(current);
        CHECK(fault_address == cases[current].fault_pc);
        CHECK(fault_vector == (cases[current].fault_pc ? 8u : 0u));
        CHECK(!bad_access && position == end);
        CHECK(!memcmp(g_m68k.d, cases[current].after_d, sizeof(g_m68k.d)));
        CHECK(!memcmp(g_m68k.a, cases[current].after_a, sizeof(g_m68k.a)));
        CHECK(g_m68k.usp == cases[current].after_usp && g_m68k.ssp == cases[current].after_ssp);
        CHECK(m68k_get_sr() == cases[current].after_sr);
        CHECK(g_m68k.pc == 0xDEADBEEF && g_m68k.cycles == 42 && g_m68k.target_cycles == 100);
    }
    return 0;
}
''', encoding='utf-8')
        result = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(Path(__file__).resolve().parents[2] / 'include'),
                                 str(source), '-o', str(executable)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def _check_ordered_memory_execution(self, cases):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Ordered memory regression requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000

        translator = M68KTranslator(None, {})
        disassembler = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        rows, events, operations = [], [], []
        array = lambda values: '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'
        for index, case in enumerate(cases):
            d = [0x12345678 + n for n in range(8)]
            a = [0xABCD0000 + n for n in range(8)]
            for n, value in case.get('d_before', {}).items(): d[n] = value
            for n, value in case.get('a_before', {}).items(): a[n] = value
            after_d, after_a = d.copy(), a.copy()
            for n, value in case.get('d_after', {}).items(): after_d[n] = value
            for n, value in case.get('a_after', {}).items(): after_a[n] = value
            first = len(events)
            for direction, bits, address, value, register in case['accesses']:
                events.append('{' + f"'{direction}',{bits},0x{address:08X}u,0x{value:08X}u,{register}" + '}')
            rows.append('{' + ','.join((array(d), array(a), array(after_d), array(after_a),
                        str(case['ccr_before']), str(case['ccr_after']), str(first), str(len(events)))) + '}')
            instruction = next(disassembler.disasm(bytes.fromhex(case['raw']), 0x200, count=1))
            code = '\n'.join(translator.translate_instruction(0x200, instruction.mnemonic,
                instruction.op_str, bytes(instruction.bytes), 0x200, 0x200 + instruction.size))
            operations.append(f'case {index}: {{ {code} }} break;')
        # Use the production-generated addressing helpers, including in the
        # pre-fix ADDX/SUBX code, rather than maintaining test-only copies.
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'ordered_memory.c'
        executable = self.root / ('ordered_memory.exe' if sys.platform == 'win32' else 'ordered_memory')
        source.write_text('''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <string.h>
#include "recomp_funcs.h"
M68kContext g_m68k;
static unsigned current, position, end, bad_access;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u access=%u line=%d: %s\\n", current, position, __LINE__, #c); return 1; } } while (0)
static const struct { char direction; unsigned bits; uint32_t address, value; unsigned reg; } events[] = {
''' + ',\n'.join(events) + '''
};
static uint32_t access_memory(char direction, unsigned bits, uint32_t address, uint32_t value) {
    if (position >= end) { bad_access = 1; return 0; }
    unsigned i = position++;
    if (events[i].direction != direction || events[i].bits != bits || events[i].address != address
        || g_m68k.a[events[i].reg] != address || (direction == 'w' && events[i].value != value)) bad_access = 1;
    return direction == 'r' ? events[i].value : 0;
}
#define BUS(bits) \\
uint##bits##_t bus_read##bits(uint32_t address) { return (uint##bits##_t)access_memory('r', bits, address, 0); } \\
void bus_write##bits(uint32_t address, uint##bits##_t value) { (void)access_memory('w', bits, address, value); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
#include <stdlib.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; abort(); }
BUS(8)
BUS(16)
BUS(32)
static const struct {
    uint32_t d[8], a[8], after_d[8], after_a[8];
    unsigned before_ccr, after_ccr, first, end;
} cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases)/sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof(g_m68k));
        memcpy(g_m68k.d, cases[current].d, sizeof(g_m68k.d));
        memcpy(g_m68k.a, cases[current].a, sizeof(g_m68k.a));
        m68k_set_ccr(cases[current].before_ccr);
        position = cases[current].first; end = cases[current].end; bad_access = 0;
        switch (current) {
''' + '\n'.join(operations) + '''
        }
        CHECK(!bad_access && position == end);
        CHECK(!memcmp(g_m68k.d, cases[current].after_d, sizeof(g_m68k.d)));
        CHECK(!memcmp(g_m68k.a, cases[current].after_a, sizeof(g_m68k.a)));
        CHECK(m68k_get_ccr() == cases[current].after_ccr);
    }
    return 0;
}
''', encoding='utf-8')
        compile_result = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(Path(__file__).resolve().parents[2] / 'include'),
                                         str(source), str(Path(__file__).resolve().parents[2] / 'src/func_table.c'), '-o', str(executable)], capture_output=True, text=True, timeout=60)
        self.assertEqual(compile_result.returncode, 0, compile_result.stdout + compile_result.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_control_targets_decode_bytes_not_operand_union(self):
        for raw, address, target in (
            ('4eb87ffe', 0x200, 0x7FFE), ('4eb88000', 0x200, 0xFF8000),
            ('4ef8fffe', 0x200, 0xFFFFFE), ('4eb9ab000300', 0x200, 0x300),
            ('4ef9ffffffff', 0x200, 0xFFFFFF), ('4eba0010', 0x200, 0x212),
            ('4efafffc', 0x200, 0x1FE), ('6102', 0xFFFFFE, 2),
            ('6000fffc', 0, 0xFFFFFE), ('66fe', 0x200, 0x200),
            ('60ff', 0x200, 0x201),  # -1 byte on 68000, NOT a 68020 long branch.
            ('51c8fffc', 0x1000000, 0xFFFFFE),
            ('4e90', 0x200, None), ('4ea80002', 0x200, None),
            ('4eb00802', 0x200, None), ('4ebb0802', 0x200, None),
            ('6000', 0x200, None), ('4eb9', 0x200, None),
        ):
            with self.subTest(raw=raw):
                code = bytes.fromhex(raw)
                self.assertEqual(decode_control_target(code, address), target)
        for word in range(65536):
            expected = word if word < 32768 else 0xFF0000 | word
            for opcode in (0x4EB8, 0x4EF8):
                self.assertEqual(decode_control_target(struct.pack('>HH', opcode, word), 0x200), expected)

    def test_analysis_masks_code_keys_without_truncating_reset_state(self):
        data = bytearray(0x400)
        struct.pack_into('>II', data, 0, 0xA5FFFE00, 0xAB000200)
        struct.pack_into('>I', data, 30 * 4, 0xCD000220)
        # JSR (A0) and an arbitrary immediate don't invent static targets. LEA
        # references both the untagged table and the tagged negative control.
        data[0x200:0x216] = bytes.fromhex('4e90 203cab000260 41f900000280 43f9000002c0 4e75')
        for address in (0x220, 0x230, 0x240, 0x242, 0x244, 0x250, 0x252, 0x254,
                        0x260, 0x270, 0x272, 0x274):
            data[address:address + 2] = bytes.fromhex('4e75')
        struct.pack_into('>III', data, 0x280, 0x240, 0x242, 0x244)  # Untagged heuristic table.
        struct.pack_into('>III', data, 0x2A0, 0xAB000250, 0xCD000252, 0xEF000254)  # Explicit table.
        struct.pack_into('>III', data, 0x2C0, 0xAD000270, 0xBE000272, 0xCF000274)  # Not pointers.
        path = self.root / 'aliased-code.bin'; path.write_bytes(data)
        rom = GenesisROM(path)
        analyzer = M68KAnalyzer(rom)
        analyzer.load_config({'seeds': {'0xEF000230': 'seeded'}, 'offset_tables': [
            {'table': '0x2a0', 'base': '0', 'size': 4, 'count': 3}]})
        with contextlib.redirect_stdout(io.StringIO()):
            analyzer.analyze()
        self.assertEqual((rom.initial_sp, rom.initial_pc), (0xA5FFFE00, 0xAB000200))
        self.assertEqual(rom.vectors['irq6_vblank'], 0x220)
        self.assertEqual(analyzer.labels[0x200], 'entry_point')
        self.assertEqual(analyzer.labels[0x230], 'seeded')
        self.assertTrue({0x200, 0x220, 0x230, 0x240, 0x242, 0x244, 0x250, 0x252, 0x254}
                        <= analyzer.instructions.keys())
        self.assertTrue({0x260, 0x270, 0x272, 0x274, 0x280}.isdisjoint(analyzer.instructions))
        self.assertEqual(analyzer.jump_tables, {0x280: [0x240, 0x242, 0x244]})
        self.assertFalse(any(0x200 in sources for sources in analyzer.xrefs_to.values()))
        self.assertTrue(all(address <= 0xFFFFFF for address in analyzer.labels))
        self.assertEqual(analyzer._parse_absolute_addr('$8000.w, a0'), 0xFF8000)
        self.assertEqual(analyzer._parse_absolute_addr('$ffff8000.w, a0'), 0xFF8000)
        self.assertEqual(analyzer._parse_absolute_addr('$8000.l, a0'), 0x8000)

    def test_emitted_control_addresses_use_production_dispatcher(self):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        decoder = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        # Target addresses here are independent ISA literals, not decoder output.
        cases = [
            ('4eb88000', 0x200, 0, 0, 0xFF8000, True),
            ('4ef88000', 0x200, 0, 0, 0xFF8000, False),
            ('4eb9ab000300', 0x200, 0, 0, 0x300, True),
            ('4ef9ab000300', 0x200, 0, 0, 0x300, False),
            ('4e90', 0x200, 0xAB000300, 0, 0x300, True),
            ('4ed0', 0x200, 0xAB000300, 0, 0x300, False),
            ('4ea8fffe', 0x200, 0xAB000302, 0, 0x300, True),
            ('4eb00800', 0x200, 0x00FFFFFE, 4, 2, True),
            ('4ebb0800', 0x200, 0, 0xAB000100, 0x302, True),
            ('4ebb0800', 0x200, 0, 0x7FFFFFFE, 0x200, True),
            ('4eba0010', 0x200, 0, 0, 0x212, True),
            ('4efafffc', 0x200, 0, 0, 0x1FE, False),
            ('6102', 0xA5000200, 0, 0, 0x204, True),
            ('6002', 0x200, 0, 0, 0x204, False),
            ('51c80002', 0x200, 0, 1, 0x204, False),
        ]
        functions, rows = [], []
        for index, (raw, address, a0, d0, target, call) in enumerate(cases):
            code = bytes.fromhex(raw)
            insn = next(decoder.disasm(code, address, count=1))
            translator = M68KTranslator(None, {})
            body = '\n'.join(translator.translate_instruction(address, insn.mnemonic, insn.op_str,
                                                               code, 0x800, 0x802))
            functions.append(f'static void operation_{index}(void) {{\n{body}\n}}')
            rows.append(f'{{operation_{index}, 0x{a0:08X}u, 0x{d0:08X}u, 0x{target:08X}u, '
                        f'0x{(address + len(code)) & 0xFFFFFFFF:08X}u, {int(call)}, '
                        f'0x{(d0 - 1) & 0xFFFFFFFF if raw.startswith("51c8") else d0:08X}u}}')
        ea_code = {}
        for name, raw in (('lea', '41fb0800'), ('pea', '487b0800'), ('read', '303b0800')):
            code = bytes.fromhex(raw)
            insn = next(decoder.disasm(code, 0x200, count=1))
            ea_code[name] = '\n'.join(M68KTranslator(None, {}).translate_instruction(
                0x200, insn.mnemonic, insn.op_str, code, 0x200, 0x204))
        # The parser also accepts scaled syntax; verify defined C arithmetic,
        # not the legality of 68020 scale/reserved extension bits on a 68000.
        translator = M68KTranslator(None, {})
        indexed = '$2(a0,d0.l*8)'
        indexed_read = translator._ea_read(indexed, 16)
        indexed_write = translator._ea_write(indexed, 16, '0xBEEF')
        indexed_address = translator._ea_addr(indexed)
        word_address = translator._ea_addr('$2(a0,d0.w*8)')
        functions.append('''static void effective_addresses(void) {
    g_m68k.d[0] = 0x7FFFFFFEu; g_m68k.a[7] = 0xA5009000u;
''' + ea_code['lea'] + '''
    CHECK(g_m68k.a[0] == 0x80000200u);
''' + ea_code['pea'] + '''
    CHECK(g_m68k.a[7] == 0xA5008FFCu && bus_read32(g_m68k.a[7]) == 0x80000200u);
''' + ea_code['read'] + '''
    CHECK(operand_address == 0x80000200u && g_m68k.d[0] == 0x7FFF1234u);
    g_m68k.d[0] = 0xFFFFFFFEu;
''' + ea_code['lea'] + '''
    CHECK(g_m68k.a[0] == 0x200u);
    g_m68k.a[0] = 0xFFFFFFFCu; g_m68k.d[0] = 0x7FFFFFFFu;
    CHECK((uint32_t)(''' + indexed_address + ''') == 0xFFFFFFF6u);
    (void)''' + indexed_read + ''';
    CHECK(operand_address == 0xFFFFFFF6u);
''' + indexed_write + '''
    CHECK(write_address == 0xFFFFFFF6u && write_value == 0xBEEF);
    g_m68k.d[0] = 0x1234FFFFu;
    CHECK((uint32_t)(''' + word_address + ''') == 0xFFFFFFF6u);
}''')
        source, executable = self.root / 'control.c', self.root / 'control.exe'
        source.write_text('''
#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/bus.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u line=%d\\n", current, __LINE__); exit(2); } } while (0)
M68kContext g_m68k;
static unsigned current, hits, call;
static uint32_t expected_return, operand_address, write_address;
static uint16_t write_value;
static uint8_t memory[65536];
uint16_t bus_read16(uint32_t address) { operand_address = address; return 0x1234; }
void bus_write16(uint32_t address, uint16_t value) { write_address = address; write_value = value; }
uint32_t bus_read32(uint32_t address) {
    address &= 0xFFFFFFu; CHECK(address <= sizeof(memory) - 4);
    return ((uint32_t)memory[address] << 24) | ((uint32_t)memory[address + 1] << 16)
        | ((uint32_t)memory[address + 2] << 8) | memory[address + 3];
}
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
#include <stdlib.h>
#include <genrecomp/address_error.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; exit(3); }
void bus_write32(uint32_t address, uint32_t value) {
    address &= 0xFFFFFFu; CHECK(address <= sizeof(memory) - 4);
    for (unsigned i = 0; i < 4; ++i) memory[address + 3 - i] = (uint8_t)(value >> (8 * i));
}
static void destination(void) {
    hits++;
    if (call) { CHECK(bus_read32(g_m68k.a[7]) == expected_return); func_table_rts(); }
}
''' + '\n'.join(functions) + '''
static const struct { gen_func_t function; uint32_t a0, d0, target, ret; unsigned call; uint32_t after_d0; } cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    effective_addresses();
    for (current = 0; current < sizeof(cases) / sizeof(cases[0]); ++current) {
        memset(&g_m68k, 0, sizeof(g_m68k)); func_table_init(); hits = 0;
        g_m68k.a[0] = cases[current].a0; g_m68k.d[0] = cases[current].d0;
        g_m68k.a[7] = 0xA5009000u; expected_return = cases[current].ret; call = cases[current].call;
        func_table_register(cases[current].target, destination);
        cases[current].function();
        CHECK(hits == 1 && g_m68k.a[7] == 0xA5009000u);
        CHECK(g_m68k.a[0] == cases[current].a0 && g_m68k.d[0] == cases[current].after_d0);
    }
    return 0;
}
''', encoding='utf-8')
        root = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(root / 'include'), str(source),
                                str(root / 'src/func_table.c'), '-o', str(executable)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_logical_pc_propagates_through_emitted_control_flow(self):
        """Alias entry keeps PC-relative values and return words logical.

        Relative BSR/BRA/PEA/LEA inherit the entry's upper byte; absolute and
        register-derived JSR/RTS targets supply a fresh raw address; a normal
        return restores the caller's context. Expected values are ISA
        arithmetic (instruction address + 2 + displacement), not decoder output."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        decoder = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)

        def emit(address, raw):
            code = bytes.fromhex(raw)
            insn = next(decoder.disasm(code, address, count=1))
            lines = M68KTranslator(None, {}).translate_instruction(
                address, insn.mnemonic, insn.op_str, code, address & ~0xF, (address & ~0xF) + 0xC)
            # CodeGenerator turns jumps out of a function into tail calls.
            return '\n    '.join(re.sub(r'func_table_call\(([^;]*)\); return;',
                                       r'func_table_tail(\1); return;', line) for line in lines)
        sequence = lambda *items: '\n    '.join(emit(a, r) for a, r in items)
        functions = {
            # entry: LEA (4,PC),A0 / BSR.W $310 / LEA (4,PC),A2 / RTS
            0x300: sequence((0x300, '41fa0004'), (0x304, '6100000a'), (0x308, '45fa0004'), (0x30c, '4e75')),
            # callee: LEA, MOVE.L (A7),D2, JSR $340.l, LEA, JSR (A5), RTS
            0x310: sequence((0x310, '43fa0004'), (0x314, '2417'), (0x316, '4eb900000340'),
                            (0x31c, '47fa0004')) + '\n    g_m68k.a[5] = 0xCD000350u;\n    '
                   + sequence((0x320, '4e95'), (0x322, '4e75')),
            0x340: sequence((0x340, '49fa0004'), (0x344, '2617'), (0x346, '4e75')),
            0x350: sequence((0x350, '4dfa0004'), (0x354, '2817'), (0x356, '4e75')),
            # PEA (4,PC); BRA.W $370 -> RTS; continuation $366: LEA (4,PC),A1 / RTS
            0x360: sequence((0x360, '487a0004'), (0x364, '6000000a')),
            0x370: sequence((0x370, '4e75')),
            0x366: sequence((0x366, '43fa0004'), (0x36a, '4e75')),
        }
        source = ['''#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/bus.h>
#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line=%d: %s\\n", __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static uint8_t memory[0x10000];
uint32_t bus_read32(uint32_t a) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    return ((uint32_t)memory[a] << 24) | ((uint32_t)memory[a+1] << 16) | ((uint32_t)memory[a+2] << 8) | memory[a+3];
}
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
void bus_write32(uint32_t a, uint32_t v) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    for (unsigned i = 0; i < 4; i++) memory[a + 3 - i] = (uint8_t)(v >> (8 * i));
}
uint16_t bus_read16(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write16(uint32_t a, uint16_t v) { (void)a; (void)v; CHECK(0); }
uint8_t bus_read8(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write8(uint32_t a, uint8_t v) { (void)a; (void)v; CHECK(0); }
''']
        for address, body in functions.items():
            source.append(f'static void f{address:03X}(void) {{\n    {body}\n}}')
        source.append('''
/* Redirect source: push a raw continuation word, then BRA to an RTS. */
static void raw_push(void) {
    g_m68k.a[7] -= 4; bus_write32(g_m68k.a[7], 0xEF000366u);
    func_table_tail(func_table_logical_pc(0x370));
}
/* Boundary: a function at $FFFFFC entered at raw $FFFFFFFC; +6 wraps to 2. */
static void boundary(void) {
    g_m68k.a[0] = func_table_logical_pc(0x1000002u);
    func_table_tail(func_table_logical_pc(0x1000004u)); /* raw $00000004 */
}
static void wrapped(void) { g_m68k.a[1] = func_table_logical_pc(0x6u); }

static void reset(void) {
    memset(&g_m68k, 0, sizeof g_m68k); func_table_init();
    func_table_register(0x300, f300); func_table_register(0x310, f310);
    func_table_register(0x340, f340); func_table_register(0x350, f350);
    func_table_register(0x360, f360); func_table_register(0x366, f366);
    func_table_register(0x370, f370); func_table_register(0x380, raw_push);
    func_table_register(0xFFFFFC, boundary); func_table_register(0x4, wrapped);
    g_m68k.a[7] = 0x9000;
}
static void check_main(uint32_t hi) {
    reset();
    CHECK(func_table_jsr(hi | 0x300, hi | 0x400));
    CHECK(g_m68k.a[0] == (hi | 0x306) && g_m68k.a[2] == (hi | 0x30E));   /* restored after BSR */
    CHECK(g_m68k.a[1] == (hi | 0x316) && g_m68k.d[2] == (hi | 0x308));   /* nested BSR return word */
    CHECK(g_m68k.a[3] == (hi | 0x322));                                  /* restored after abs JSR */
    CHECK(g_m68k.a[4] == 0x346 && g_m68k.d[3] == (hi | 0x31C));          /* abs target: fresh, bias 0 */
    CHECK(g_m68k.a[6] == 0xCD000356u && g_m68k.d[4] == (hi | 0x322));    /* indirect: fresh $CD */
    CHECK(g_m68k.a[7] == 0x9000 && func_table_logical_pc(0x10) == 0x10);  /* exact return restores host bias */
}
int main(void) {
    check_main(0); check_main(0xAB000000u); check_main(0xFF000000u);
    /* PEA continuation: redirected RTS keeps its pushed logical PC. */
    reset(); CHECK(func_table_jsr(0xAB000360u, 0xAB000400u));
    CHECK(g_m68k.a[1] == 0xAB00036Cu && g_m68k.a[7] == 0x9000);
    /* Raw popped target replaces the entry alias. */
    reset(); CHECK(func_table_jsr(0x00000380u, 0x00000400u));
    CHECK(g_m68k.a[1] == 0xEF00036Cu && g_m68k.a[7] == 0x9000);
    /* 32-bit wrap through relative PC arithmetic and canonical lookup. */
    reset(); CHECK(func_table_call(0xFFFFFFFCu));
    CHECK(g_m68k.a[0] == 0x00000002u && g_m68k.a[1] == 6u);
    return 0;
}
''')
        c_file = self.root / 'logical_pc.c'
        exe = self.root / ('logical_pc.exe' if sys.platform == 'win32' else 'logical_pc')
        c_file.write_text('\n'.join(source), encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'),
                                str(c_file), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_relative_control_targets_keep_unmasked_physical_sum(self):
        """BRA/BSR/Bcc/DBcc/JMP/JSR (d,PC) cross $FFFFFF both ways with the bias applied last.

        Expected targets are ISA arithmetic (address + 2 + displacement, 32-bit
        wrap), computed here independently of the decoder. The label key is the
        masked sum; the emitted logical PC is the unmasked sum plus the entry
        alias, so $ABFFFFFC + forward crossing becomes $AC......, not $AB......."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        decoder = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
        cases = []  # (hi, address, raw instruction, displacement, kind)
        for hi, address, disp in [(h, a, d) for h in (0xAB000000, 0xFF000000)
                                  for a, d in ((0xFFFFFC, 0x0A), (0x2, -0x100))]:
            word = f'{disp & 0xFFFF:04x}'
            cases += [(hi, address, '6100' + word, disp, 'call'), (hi, address, '6000' + word, disp, 'jump'),
                      (hi, address, '6700' + word, disp, 'jump'), (hi, address, '51c8' + word, disp, 'jump'),
                      (hi, address, '4efa' + word, disp, 'jump'), (hi, address, '4eba' + word, disp, 'call')]
        cases += [(0xAB000000, 0x2, '60f0', -0x10, 'jump'), (0xFF000000, 0x2, '60f0', -0x10, 'jump')]
        rows, functions = [], []
        for index, (hi, address, raw, disp, kind) in enumerate(cases):
            code = bytes.fromhex(raw)
            insn = next(decoder.disasm(code, address, count=1))
            decoded = decode_control_operand(code, address)
            raw_target = (address + 2 + disp) & 0xFFFFFFFF
            self.assertEqual(decoded, (True, raw_target), raw)
            self.assertEqual(decode_control_target(code, address), raw_target & 0xFFFFFF)
            lines = M68KTranslator(None, {}).translate_instruction(
                address, insn.mnemonic, insn.op_str, code, address & ~0xF, (address & ~0xF) + 0xC)
            # The same bytes with a function range containing the masked key:
            # a wrapped sum must still dispatch, never `goto` with the old bias.
            wrapped = M68KTranslator(None, {})
            wrapped.labels = {}
            wide = wrapped.translate_instruction(address, insn.mnemonic, insn.op_str, code, 0, 0x1000000)
            if raw_target != raw_target & 0xFFFFFF:
                self.assertFalse(any('goto' in line for line in wide), wide)
            body = '\n'.join(re.sub(r'func_table_call\(([^;]*)\); return;', r'func_table_tail(\1); return;', l)
                             for l in lines)
            logical = (raw_target + hi) & 0xFFFFFFFF
            ret = (address + len(code) + hi) & 0xFFFFFFFF
            functions.append(f'static void source_{index}(void) {{ g_m68k.flag_Z = true; g_m68k.d[0] = 1; {body} }}')
            rows.append(f'{{source_{index}, 0x{(hi | address) if address < 0x1000000 else address:08X}u, '
                        f'0x{raw_target & 0xFFFFFF:08X}u, 0x{logical & 0xFF000000:08X}u, '
                        f'0x{ret:08X}u, {int(kind == "call")}}}')
        source = '''#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/bus.h>
#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u line=%d: %s\\n", current, __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static unsigned current, reached;
static uint32_t seen_bias, seen_return;
static uint8_t memory[0x10000];
uint32_t bus_read32(uint32_t a) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    return ((uint32_t)memory[a] << 24) | ((uint32_t)memory[a+1] << 16) | ((uint32_t)memory[a+2] << 8) | memory[a+3];
}
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
void bus_write32(uint32_t a, uint32_t v) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    for (unsigned i = 0; i < 4; i++) memory[a + 3 - i] = (uint8_t)(v >> (8 * i));
}
uint16_t bus_read16(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write16(uint32_t a, uint16_t v) { (void)a; (void)v; CHECK(0); }
uint8_t bus_read8(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write8(uint32_t a, uint8_t v) { (void)a; (void)v; CHECK(0); }
#include <stdlib.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; abort(); }
static void target(void) {
    reached++; seen_bias = func_table_logical_pc(0); seen_return = bus_read32(g_m68k.a[7]);
}
''' + '\n'.join(functions) + '''
static const struct { gen_func_t function; uint32_t entry, key, bias, ret; unsigned call; } cases[] = {
''' + ',\n'.join(rows) + '''
};
int main(void) {
    for (current = 0; current < sizeof(cases) / sizeof(cases[0]); current++) {
        memset(&g_m68k, 0, sizeof g_m68k); func_table_init(); reached = 0;
        g_m68k.a[7] = 0x9000;
        func_table_register(cases[current].entry & 0xFFFFFF, cases[current].function);
        func_table_register(cases[current].key, target);
        CHECK(func_table_call(cases[current].entry));
        CHECK(reached == 1 && seen_bias == cases[current].bias);
        if (cases[current].call) CHECK(seen_return == cases[current].ret && g_m68k.a[7] == 0x9000 - 4);
    }
    return 0;
}
'''
        c_file = self.root / 'relative_targets.c'
        exe = self.root / ('relative_targets.exe' if sys.platform == 'win32' else 'relative_targets')
        c_file.write_text(source, encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'),
                                str(c_file), str(repo / 'src/func_table.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_rts_continuation_takes_popped_logical_pc(self):
        """A same-physical RTS word with another alias rebases the inline caller.

        Covers an alias rewritten to another upper byte and to none, a callee
        that tail-jumped (absolute JMP) into a rebased frame before RTS, and
        that the popped word, not the frame's current bias, defines the caller's PC."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        decoder = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)

        def emit(address, raw):
            code = bytes.fromhex(raw)
            insn = next(decoder.disasm(code, address, count=1))
            lines = M68KTranslator(None, {}).translate_instruction(
                address, insn.mnemonic, insn.op_str, code, address & ~0xF, (address & ~0xF) + 0xC)
            return '\n    '.join(re.sub(r'func_table_call\(([^;]*)\); return;',
                                       r'func_table_tail(\1); return;', line) for line in lines)
        sequence = lambda *items: '\n    '.join(emit(a, r) for a, r in items)
        caller = lambda base, callee: sequence(
            (base, '4eb9' + f'{callee:08x}'), (base + 6, '41fa0004'), (base + 10, '4e75'))
        functions = {
            0x500: caller(0x500, 0x540), 0x580: caller(0x580, 0x550), 0x5C0: caller(0x5C0, 0x560),
            0x5E0: caller(0x5E0, 0x590),
            # Continuation emitted in unwrapped coordinates ($1000000) after BSR at $FFFFFC.
            0xFFFFFC: sequence((0xFFFFFC, '6100000a'), (0x1000000, '41fa0004'), (0x1000004, '4e75')),
            0x8: sequence((0x8, '4e75')),
            # Rewrite the pushed word's alias (same physical return), then RTS.
            0x540: sequence((0x540, '2ebccd000506'), (0x546, '4e75')),
            0x550: sequence((0x550, '2ebc00000586'), (0x556, '4e75')),
            # Tail-jump (absolute) into a rebased frame, which then returns.
            0x560: sequence((0x560, '4ef9cd000570')),
            0x570: sequence((0x570, '4e75')),
            # Tail into a rebased frame that rewrites the word again.
            0x590: sequence((0x590, '4ef9ef0005a0')),
            0x5A0: sequence((0x5A0, '2ebcef0005e6'), (0x5A6, '4e75')),
        }
        source = ['''#include <genrecomp/m68k.h>
#include <genrecomp/func_table.h>
#include <genrecomp/bus.h>
#include <genrecomp/address_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line=%d: %s\\n", __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static uint8_t memory[0x10000];
uint32_t bus_read32(uint32_t a) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    return ((uint32_t)memory[a] << 24) | ((uint32_t)memory[a+1] << 16) | ((uint32_t)memory[a+2] << 8) | memory[a+3];
}
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
void bus_write32(uint32_t a, uint32_t v) {
    a &= 0xFFFFFFu; CHECK(a <= sizeof(memory) - 4);
    for (unsigned i = 0; i < 4; i++) memory[a + 3 - i] = (uint8_t)(v >> (8 * i));
}
uint16_t bus_read16(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write16(uint32_t a, uint16_t v) { (void)a; (void)v; CHECK(0); }
uint8_t bus_read8(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write8(uint32_t a, uint8_t v) { (void)a; (void)v; CHECK(0); }
#include <stdlib.h>
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; abort(); }
''']
        for address, body in functions.items():
            source.append(f'static void f{address:03X}(void) {{\n    {body}\n}}')
        source.append('''
static void reset(void) {
    memset(&g_m68k, 0, sizeof g_m68k); func_table_init();
''' + '\n'.join(f'    func_table_register(0x{a:X}, f{a:03X});' for a in functions) + '''
    g_m68k.a[7] = 0x9000;
}
int main(void) {
    /* Entry $AB000500; callee rewrites the pushed $AB000506 to $CD000506. */
    reset(); CHECK(func_table_jsr(0xAB000500u, 0xAB000600u));
    CHECK(g_m68k.a[0] == 0xCD00050Cu && g_m68k.a[7] == 0x9000);
    /* ... to plain $00000586 (alias removed). */
    reset(); CHECK(func_table_jsr(0xAB000580u, 0xAB000600u));
    CHECK(g_m68k.a[0] == 0x0000058Cu && g_m68k.a[7] == 0x9000);
    /* Same word through a rebased tail frame ($CD): the popped $AB word wins. */
    reset(); CHECK(func_table_jsr(0xAB0005C0u, 0xAB000600u));
    CHECK(g_m68k.a[0] == 0xAB0005CCu && g_m68k.a[7] == 0x9000);
    /* Exact return of a straddling continuation: no double-counted carry, also at 2^32. */
    reset(); CHECK(func_table_jsr(0xABFFFFFCu, 0xAB000600u));
    CHECK(g_m68k.a[0] == 0xAC000006u && g_m68k.a[7] == 0x9000);
    reset(); CHECK(func_table_jsr(0xFFFFFFFCu, 0xFF000600u));
    CHECK(g_m68k.a[0] == 0x00000006u && g_m68k.a[7] == 0x9000);
    /* Rebased tail frame that rewrites the word ($EF): its popped word wins. */
    reset(); CHECK(func_table_jsr(0xAB0005E0u, 0xAB000600u));
    CHECK(g_m68k.a[0] == 0xEF0005ECu && g_m68k.a[7] == 0x9000);
    return 0;
}
''')
        c_file = self.root / 'rts_logical_pc.c'
        exe = self.root / ('rts_logical_pc.exe' if sys.platform == 'win32' else 'rts_logical_pc')
        c_file.write_text('\n'.join(source), encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'),
                                str(c_file), str(repo / 'src/func_table.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    # ---------------- address-error (vector 3) integration ----------------

    def _translate_raw(self, raw_hex, address, checked=True, timed=False):
        from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
        from analyze import decode_instruction
        translator = M68KTranslator(None, {}, instrument_call_timing=timed)
        translator.checked_access = checked
        raw = bytes.fromhex(raw_hex)
        mnemonic, operands, size = decode_instruction(Cs(CS_ARCH_M68K, CS_MODE_M68K_000), raw, address)[:3]
        return '\n'.join(translator.translate_instruction(address, mnemonic, operands, raw[:size],
                                                          address, address + size))

    def test_address_error_support_matrix_emission(self):
        # (raw, stacked-PC offset, accessor) for every wired form; PC-relative DIV/MUL is program space.
        wired = [
            ('e1d0', 2, 'm68k_read16('), ('e1d8', 2, 'm68k_read16('), ('e1e0', 4, 'm68k_read16('),
            ('e1e80004', 2, 'm68k_read16('), ('e1f00004', 2, 'm68k_read16('),
            ('e1f82001', 4, 'm68k_read16('), ('e1f900002001', 6, 'm68k_read16('),
            ('e0d0', 2, 'm68k_read16('), ('e2d0', 2, 'm68k_read16('), ('e3d0', 2, 'm68k_read16('),
            ('e4d0', 2, 'm68k_read16('), ('e5d0', 2, 'm68k_read16('),
            ('e6d0', 2, 'm68k_read16('), ('e7d0', 2, 'm68k_read16('),
            ('83d0', 2, 'm68k_read16('), ('83d8', 2, 'm68k_read16_postinc('), ('83e0', 4, 'm68k_read16_predec('),
            ('83e80004', 2, 'm68k_read16('), ('83f00004', 2, 'm68k_read16('),
            ('83f82001', 4, 'm68k_read16('), ('83f900002001', 6, 'm68k_read16('),
            ('83fa0001', 2, 'm68k_read16_program('), ('83fb0001', 2, 'm68k_read16_program('),
            ('82d0', 2, 'm68k_read16('), ('82d8', 2, 'm68k_read16_postinc('), ('82e0', 4, 'm68k_read16_predec('),
            ('82e80004', 2, 'm68k_read16('), ('82f00004', 2, 'm68k_read16('),
            ('82f82001', 4, 'm68k_read16('), ('82f900002001', 6, 'm68k_read16('),
            ('82fa0001', 2, 'm68k_read16_program('), ('82fb0001', 2, 'm68k_read16_program('),
            ('c0d0', 2, 'm68k_read16('), ('c0d8', 2, 'm68k_read16_postinc('), ('c0e0', 4, 'm68k_read16_predec('),
            ('c0e80004', 2, 'm68k_read16('), ('c0f00004', 2, 'm68k_read16('),
            ('c0f82001', 4, 'm68k_read16('), ('c0f900002001', 6, 'm68k_read16('),
            ('c0fa0001', 2, 'm68k_read16_program('), ('c0fb0001', 2, 'm68k_read16_program('),
            ('c1d0', 2, 'm68k_read16('), ('c1d8', 2, 'm68k_read16_postinc('), ('c1e0', 4, 'm68k_read16_predec('),
            ('c1e80004', 2, 'm68k_read16('), ('c1f00004', 2, 'm68k_read16('),
            ('c1f82001', 4, 'm68k_read16('), ('c1f900002001', 6, 'm68k_read16('),
            ('c1fa0001', 2, 'm68k_read16_program('), ('c1fb0001', 2, 'm68k_read16_program('),
            ('4e50fff8', 6, 'm68k_address_error('), ('4e58', 4, 'm68k_read32('),
            ('4e77', 2, 'm68k_read16_postinc(7)'),
            ('4850', 4, 'm68k_write32_predec('), ('48680004', 6, 'm68k_write32_predec('),
            ('48782004', 4, 'm68k_write32_predec('), ('487900002004', 6, 'm68k_write32_predec('),
            ('d050', 2, 'm68k_read16('), ('d090', 2, 'm68k_read32('), ('d0a0', 2, 'm68k_read32_predec('),
            ('06500001', 4, 'm68k_read16('), ('069000000001', 6, 'm68k_read32('),
            ('5250', 2, 'm68k_read16('), ('5290', 2, 'm68k_read32('),
            ('d0d8', 2, 'm68k_read16_postinc('), ('d1d8', 2, 'm68k_read32_postinc('),
            ('b050', 2, 'm68k_read16('), ('0c500001', 4, 'm68k_read16('), ('b0d0', 2, 'm68k_read16('),
            ('b148', 2, 'm68k_read16_postinc('), ('d148', 4, 'm68k_read16('),
            ('c050', 2, 'm68k_read16('), ('8050', 2, 'm68k_read16('), ('b150', 2, 'm68k_read16('),
            ('4450', 2, 'm68k_read16('), ('4650', 2, 'm68k_read16('),
            ('4250', 2, 'm68k_address_error('), ('4a50', 2, 'm68k_read16('),
            ('4190', 2, 'm68k_read16('), ('40d0', 2, 'm68k_address_error('), ('46d0', 2, 'm68k_read16('),
            ('3010', 2, 'm68k_read16('), ('2010', 2, 'm68k_read32('),
            ('3018', 2, 'm68k_read16_postinc('), ('2018', 2, 'm68k_read32_postinc('),
            ('3020', 4, 'm68k_read16_predec('), ('2020', 2, 'm68k_read32_predec('),
            ('30280004', 2, 'm68k_read16('), ('30782001', 4, 'm68k_read16('), ('20782001', 4, 'm68k_read32('),
            ('3080', 4, 'm68k_write16('), ('2080', 4, 'm68k_write32('),
            ('30c0', 4, 'm68k_write16_postinc('), ('20c0', 4, 'm68k_write32_postinc('),
            ('3100', 4, 'm68k_write16_predec('), ('2100', 4, 'm68k_address_error('),
            ('48900003', 6, 'm68k_address_error('), ('4cd80003', 6, 'm68k_address_error('),
            ('48e0c000', 6, 'm68k_address_error('), ('4cf9000300002001', 10, 'm68k_address_error('),
            # Zero-mask MOVEM loads.
            ('4c900000', 6, 'm68k_address_error('), ('4cd80000', 6, 'm68k_address_error('),
            ('4ca800000004', 8, 'm68k_address_error('), ('4cb000000004', 8, 'm68k_address_error('),
            ('4cb800002001', 8, 'm68k_address_error('), ('4cf9000000002001', 10, 'm68k_address_error('),
            ('4cba00000001', 8, 'm68k_address_error('), ('4cfb00000001', 8, 'm68k_address_error('),
            # JSR (every EA: stacked PC = return address), BSR.B/.W and RTS on an odd A7.
            ('4e90', 2, 'm68k_address_error('), ('4ea80004', 4, 'm68k_address_error('),
            ('4eb00004', 4, 'm68k_address_error('), ('4eb82000', 4, 'm68k_address_error('),
            ('4eb900002000', 6, 'm68k_address_error('), ('4eba0010', 4, 'm68k_address_error('),
            ('4ebb0010', 4, 'm68k_address_error('), ('6104', 2, 'm68k_address_error('),
            ('61000010', 2, 'm68k_address_error('), ('4e75', 2, 'm68k_address_error('),
        ]
        for raw, offset, accessor in wired:
            with self.subTest(raw=raw):
                code = self._translate_raw(raw, 0x1000)
                self.assertIn(f'm68k_insn_meta_phys(0x{0x1000 + offset:06X}u, 0x{int(raw[:4], 16):04X}u);', code)
                self.assertIn(accessor, code)
                self.assertEqual(code.count('m68k_insn_meta_phys('), 1)
                # Disabling checked data accesses does not disable instruction-fetch faults.
                raw_code = self._translate_raw(raw, 0x1000, checked=False)
                self.assertNotIn('m68k_insn_meta_phys', raw_code)
                self.assertNotIn('m68k_read', raw_code)
                self.assertNotIn('m68k_write', raw_code)
                self.assertNotRegex(raw_code, r'm68k_address_error\([^;]*, false\);')
        # Byte operations never raise address errors and get no metadata.
        for raw in ('1010', '1080', 'd010', '4210'):
            with self.subTest(unwired=raw):
                code = self._translate_raw(raw, 0x1000)
                self.assertNotIn('m68k_insn_meta', code)
                self.assertNotIn('m68k_read', code)
                self.assertNotIn('m68k_write', code)

    def test_address_error_move_write_applies_flags_before_the_write(self):
        code = self._translate_raw('3080', 0x1000)
        self.assertLess(code.index('M68K_TST16(_mv)'), code.index('m68k_write16('))
        long_write = self._translate_raw('2080', 0x1000)
        self.assertLess(long_write.index('m68k_write32('), long_write.index('M68K_TST32(_mv)'))
        read = self._translate_raw('3010', 0x1000)
        self.assertLess(read.index('m68k_read16('), read.index('M68K_TST16(_mv)'))

    def test_rte_uses_the_unified_seam_behind_the_privilege_guard(self):
        code = self._translate_raw('4e73', 0x800)
        self.assertIn('if (!g_m68k.flag_S) { m68k_insn_defer_begin(); if (m68k_sync_privilege(func_table_logical_pc(0x00000800u), '
                      'func_table_logical_pc(0x00000802u))) { return; }', code)
        self.assertIn('else { { m68k_insn_defer_begin(); m68k_rte_checked(func_table_logical_pc(2050)); return; } }', code)
        self.assertIn('m68k_sync_exception(32, func_table_logical_pc(0x00000802u), '
                      'func_table_logical_pc(0x00000802u))', self._translate_raw('4e40', 0x800))
        self.assertIn('m68k_sync_exception(4, func_table_logical_pc(0x00000800u), '
                      'func_table_logical_pc(0x00000802u))', self._translate_raw('4afc', 0x800))
        checked_return = 'func_table_rts_checked(func_table_logical_pc(2050), 0x4E75u); return; }'
        self.assertIn(checked_return, self._translate_raw('4e75', 0x800))
        self.assertIn('{ ' + checked_return, self._translate_raw('4e75', 0x800, checked=False))

    def test_address_error_instruction_forms_execute_through_the_runtime(self):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Address-error execution regression requires GCC or Clang')
        root = Path(__file__).resolve().parents[2]
        idx = 0x2001 + 4 + 0x3344   # d8/d16 + sign-extended D0.w (D0 = $11223344)
        # zero: the source word at the odd EA is $0000, so a missed fault would take vector 5 instead.
        def spec(name, raw, a0, offset, a0_fault=None, address=None, rw='r', program=False, user=False,
                 ccr=0x1F, sccr=None, fault=True, zero=False, checked=True, usp=0x3000, usp_fault=None,
                 timed=False):
            return dict(name=name, raw=raw, a0=a0, offset=offset, rw=rw, program=program, user=user, ccr=ccr,
                        a0_fault=a0 if a0_fault is None else a0_fault, address=a0 if address is None else address,
                        sccr=ccr if sccr is None else sccr, fault=fault, zero=zero, checked=checked,
                        usp=usp, usp_fault=usp if usp_fault is None else usp_fault, timed=timed)
        # Odd user stack: a push faults at A7-4 with A7 already moved; a pop faults at A7 and leaves it.
        def push(name, raw, offset, timed=False):
            return spec(name, raw, 0x2000, offset, address=0x2FFD, rw='w', user=True, usp=0x3001,
                        usp_fault=0x2FFD, timed=timed)
        def pop(name, timed=False):
            return spec(name, '4e75', 0x2000, 2, address=0x2001, user=True, usp=0x2001, timed=timed)
        cases = [
            spec('asl (a0)', 'e1d0', 0x2001, 2), spec('asl (a0)+', 'e1d8', 0x2001, 2, 0x2001),
            spec('asl -(a0)', 'e1e0', 0x2003, 4, 0x2001, 0x2001), spec('asl d16', 'e1e80004', 0x2001, 2, address=0x2005),
            spec('asl idx', 'e1f00004', 0x2001, 2, address=idx), spec('asl abs.w', 'e1f82001', 0x2000, 4, address=0x2001),
            spec('asl abs.l', 'e1f900002001', 0x2000, 6, address=0x2001),
            spec('divs (a0)', '83d0', 0x2001, 2), spec('divs (a0)+', '83d8', 0x2001, 2, 0x2001),
            spec('divs -(a0)', '83e0', 0x2003, 4, 0x2001, 0x2001), spec('divs d16', '83e80004', 0x2001, 2, address=0x2005),
            spec('divs idx', '83f00004', 0x2001, 2, address=idx), spec('divs abs.w', '83f82001', 0x2000, 4, address=0x2001),
            spec('divs abs.l', '83f900002001', 0x2000, 6, address=0x2001),
            spec('divs d16(pc)', '83fa0001', 0x2000, 2, address='pc', program=True),
            spec('divs d8(pc,xn)', '83fb0001', 0x2000, 2, address='pc+d0', program=True),
            spec('divs user (a0)', '83d0', 0x2001, 2, user=True),
            spec('divs user d16(pc)', '83fa0001', 0x2000, 2, address='pc', program=True, user=True),
            spec('divu (a0)', '82d0', 0x2001, 2), spec('divu (a0)+', '82d8', 0x2001, 2, 0x2001),
            spec('divu -(a0)', '82e0', 0x2003, 4, 0x2001, 0x2001), spec('divu d16', '82e80004', 0x2001, 2, address=0x2005),
            spec('divu idx', '82f00004', 0x2001, 2, address=idx), spec('divu abs.w', '82f82001', 0x2000, 4, address=0x2001),
            spec('divu abs.l', '82f900002001', 0x2000, 6, address=0x2001),
            spec('divu d16(pc)', '82fa0001', 0x2000, 2, address='pc', program=True),
            spec('divu d8(pc,xn)', '82fb0001', 0x2000, 2, address='pc+d0', program=True),
            spec('divu user (a0)', '82d0', 0x2001, 2, user=True),
            spec('divu user d16(pc)', '82fa0001', 0x2000, 2, address='pc', program=True, user=True),
            # Odd EA holding $0000: vector 3 wins over divide-by-zero, D0/D1, CCR and memory untouched.
            spec('divu (a0),d0 zero', '80d0', 0x2001, 2, zero=True),
            spec('divu (a0)+ zero', '82d8', 0x2001, 2, 0x2001, zero=True),
            spec('divu -(a0) zero', '82e0', 0x2003, 4, 0x2001, 0x2001, zero=True),
            spec('divu abs.l zero', '82f900002001', 0x2000, 6, address=0x2001, zero=True),
            spec('divu user (a0) zero', '82d0', 0x2001, 2, user=True, zero=True),
            spec('divs (a0) zero', '83d0', 0x2001, 2, zero=True),
            spec('move.w (a0),d0', '3010', 0x2001, 2), spec('move.l (a0),d0', '2010', 0x2001, 2),
            spec('move.w (a0)+,d0', '3018', 0x2001, 2, 0x2001), spec('move.l (a0)+,d0', '2018', 0x2001, 2, 0x2001),
            spec('move.w -(a0),d0', '3020', 0x2003, 4, 0x2001, 0x2001), spec('move.l -(a0),d0', '2020', 0x2005, 2, 0x2001, 0x2001),
            spec('move.w d0,(a0)', '3080', 0x2001, 4, rw='w', sccr=0x10),
            spec('move.l d0,(a0)', '2080', 0x2001, 4, rw='w', sccr=0x1F),
            spec('move.w d0,(a0)+', '30c0', 0x2001, 4, 0x2001, rw='w', sccr=0x10),
            spec('move.l d0,(a0)+', '20c0', 0x2001, 4, 0x2001, rw='w', sccr=0x1F),
            spec('move.w d0,-(a0)', '3100', 0x2003, 4, 0x2001, 0x2001, rw='w', sccr=0x10),
            spec('move.l d0,-(a0)', '2100', 0x2005, 4, 0x2005, 0x2003, rw='w', sccr=0x10),
            spec('movea.w (a0)+,a1', '3258', 0x2001, 2, 0x2001), spec('movea.l (a0)+,a1', '2258', 0x2001, 2, 0x2001),
            spec('movea.l -(a0),a1', '2260', 0x2005, 2, 0x2001, 0x2001),
            spec('movem.w d0-d1,(a0)', '48900003', 0x2001, 6, rw='w'),
            spec('movem.l d0-d1,-(a0)', '48e0c000', 0x2005, 6, 0x2005, 0x2001, rw='w'),
            spec('movem.w (a0)+,d0-d1', '4cd80003', 0x2001, 6, 0x2001),
            spec('movem.l abs.l,d0-d1', '4cf9000300002001', 0x2000, 10, address=0x2001),
            spec('move.w user (a0),d0', '3010', 0x2001, 2, user=True),
            # Milestone C1: MULU/MULS (all 9 EAs + user), all 7 remaining memory shifts/rotates, LINK/UNLK/PEA.
            spec('mulu (a0)', 'c0d0', 0x2001, 2), spec('mulu (a0)+', 'c0d8', 0x2001, 2, 0x2001),
            spec('mulu -(a0)', 'c0e0', 0x2003, 4, 0x2001, 0x2001), spec('mulu d16', 'c0e80004', 0x2001, 2, address=0x2005),
            spec('mulu idx', 'c0f00004', 0x2001, 2, address=idx), spec('mulu abs.w', 'c0f82001', 0x2000, 4, address=0x2001),
            spec('mulu abs.l', 'c0f900002001', 0x2000, 6, address=0x2001),
            spec('mulu d16(pc)', 'c0fa0001', 0x2000, 2, address='pc', program=True),
            spec('mulu d8(pc,xn)', 'c0fb0001', 0x2000, 2, address='pc+d0', program=True),
            spec('muls (a0)', 'c1d0', 0x2001, 2), spec('muls (a0)+', 'c1d8', 0x2001, 2, 0x2001),
            spec('muls -(a0)', 'c1e0', 0x2003, 4, 0x2001, 0x2001), spec('muls abs.l', 'c1f900002001', 0x2000, 6, address=0x2001),
            spec('muls user d16(pc)', 'c1fa0001', 0x2000, 2, address='pc', program=True, user=True),
            spec('asr (a0)', 'e0d0', 0x2001, 2), spec('lsr (a0)+', 'e2d8', 0x2001, 2, 0x2001),
            spec('lsl -(a0)', 'e3e0', 0x2003, 4, 0x2001, 0x2001), spec('roxr d16', 'e4e80004', 0x2001, 2, address=0x2005),
            spec('roxl idx', 'e5f00004', 0x2001, 2, address=idx), spec('ror abs.w', 'e6f82001', 0x2000, 4, address=0x2001),
            spec('rol abs.l', 'e7f900002001', 0x2000, 6, address=0x2001),
            spec('unlk a0 sup', '4e58', 0x2001, 4, address=0x2001),
            spec('unlk a0 user', '4e58', 0x2001, 4, address=0x2001, user=True),
            spec('unlk a7 user', '4e5f', 0x2000, 4, address=0x3001, user=True, usp=0x3001, usp_fault=0x3001),
            spec('rtr odd user sp', '4e77', 0x2000, 2, address=0x2001, user=True, usp=0x2001),
            spec('link a0 user', '4e50fff8', 0x2000, 6, a0_fault=0x2FFD, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x3001),
            spec('link a7 user', '4e57fff8', 0x2000, 6, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x2FFD),
            spec('pea (a0) user', '4850', 0x2000, 4, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x2FFD),
            spec('pea d16(a0) user', '48680004', 0x2000, 6, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x2FFD),
            spec('pea abs.w user', '48782004', 0x2000, 4, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x2FFD),
            spec('pea abs.l user', '487900002004', 0x2000, 6, address=0x2FFD, rw='w', user=True, usp=0x3001, usp_fault=0x2FFD),
            # Milestone C2: arithmetic, logic, RMW, compare, CHK, MOVE SR.
            spec('add.w (a0),d0', 'd050', 0x2001, 2), spec('add.w (a0)+,d0', 'd058', 0x2001, 2, 0x2001),
            spec('add.l (a0)+,d0', 'd098', 0x2001, 2, 0x2001), spec('add.l -(a0),d0', 'd0a0', 0x2005, 2, 0x2001, 0x2001),
            spec('addi.w #1,(a0)', '06500001', 0x2001, 4), spec('addi.l #1,(a0)', '069000000001', 0x2001, 6),
            spec('addq.w #1,(a0)', '5250', 0x2001, 2), spec('addq.l #1,-(a0)', '52a0', 0x2005, 2, 0x2001, 0x2001),
            spec('adda.w (a0)+,a1', 'd2d8', 0x2001, 2, 0x2001), spec('adda.l (a0)+,a1', 'd3d8', 0x2001, 2, 0x2001),
            spec('cmp.w (a0),d0', 'b050', 0x2001, 2), spec('cmpi.w #1,(a0)', '0c500001', 0x2001, 4),
            spec('cmpa.l -(a0),a1', 'b3e0', 0x2005, 2, 0x2001, 0x2001),
            spec('cmpm.w (a0)+,(a1)+', 'b348', 0x2001, 2, 0x2001),
            spec('addx.w -(a0),-(a1)', 'd348', 0x2003, 4, 0x2001, 0x2001),
            spec('and.w (a0),d0', 'c050', 0x2001, 2), spec('or.w d0,(a0)+', '8158', 0x2001, 2, 0x2001),
            spec('add.l d0,(a0)+', 'd198', 0x2001, 2, 0x2001),
            spec('neg.w (a0)', '4450', 0x2001, 2), spec('not.l (a0)', '4690', 0x2001, 2),
            spec('clr.w (a0)+', '4258', 0x2001, 2, 0x2001), spec('clr.l (a0)+', '4298', 0x2001, 2, 0x2001),
            spec('tst.w (a0)', '4a50', 0x2001, 2),
            # A zero bound would make D0 trap on vector 6 if the odd read were allowed.
            spec('chk.w (a0),d0', '4190', 0x2001, 2, zero=True),
            spec('chk.w (a7)+,d0 user', '419f', 0x2000, 2, address=0x3001, user=True, usp=0x3001, zero=True),
            spec('chk.w -(a7),d0 user', '41a7', 0x2000, 4, address=0x3001, user=True, usp=0x3003,
                 usp_fault=0x3001, zero=True),
            spec('move sr,(a0)+', '40d8', 0x2001, 2, 0x2001),
            spec('move (a0),sr', '46d0', 0x2001, 2),
            # Aligned checked (An)+: no exception, A0 advances by 2 exactly once. One row per emission
            # path: source helpers, shift/rotate, generic and special RMW, and the dummy-read guard.
            *(spec(f'aligned {name} (a0)+', raw, 0x2000, 2, 0x2002, fault=False) for name, raw in (
                ('asl', 'e1d8'), ('lsr', 'e2d8'), ('divs', '83d8'), ('divu', '82d8'), ('mulu', 'c0d8'),
                ('muls', 'c1d8'), ('move.w', '3018'), ('movea.w', '3258'), ('add.w src', 'd058'),
                ('adda.w', 'd2d8'), ('cmpm.w', 'b348'), ('add.w dst', 'd158'), ('or.w dst', '8158'),
                ('neg.w', '4458'), ('not.w', '4658'), ('addq.w', '5258'), ('subq.w', '5358'),
                ('clr.w', '4258'), ('move sr', '40d8'))),
            # The checked_access opt-out keeps the raw odd reads/writes.
            spec('control move.w (a0)+,d0 unchecked', '3018', 0x2001, 2, fault=False, checked=False),
            spec('control add.w (a0),d0 unchecked', 'd050', 0x2001, 2, fault=False, checked=False),
            spec('control divu (a0) unchecked', '82d0', 0x2001, 2, fault=False, checked=False),
            spec('control mulu (a0) unchecked', 'c0d0', 0x2001, 2, fault=False, checked=False),
            spec('control lsl (a0) unchecked', 'e3d0', 0x2001, 2, fault=False, checked=False),
            spec('control unlk a0 unchecked', '4e58', 0x2001, 4, fault=False, checked=False),
            # JSR/BSR/RTS on an odd user stack, including the timed variants (no interval may open).
            push('jsr (a0)', '4e90', 2), push('jsr d16', '4ea80004', 4), push('jsr idx', '4eb00004', 4),
            push('jsr abs.w', '4eb82000', 4), push('jsr abs.l', '4eb900002000', 6),
            push('jsr d16(pc)', '4eba0010', 4), push('jsr d8(pc,xn)', '4ebb0010', 4),
            push('bsr.b', '6104', 2), push('bsr.w', '61000010', 2), pop('rts'),
            push('jsr abs.l timed', '4eb900002000', 6, timed=True), push('bsr.b timed', '6104', 2, timed=True),
            push('bsr.w timed', '61000010', 2, timed=True), pop('rts timed', timed=True),
            # Zero-mask MOVEM loads still check the EA; (An)+ leaves An unchanged.
            spec('movem.w (a0),none', '4c900000', 0x2001, 6), spec('movem.l (a0)+,none', '4cd80000', 0x2001, 6),
            spec('movem.w d16,none', '4ca800000004', 0x2001, 8, address=0x2005),
            spec('movem.l idx,none', '4cf000000004', 0x2001, 8, address=idx),
            spec('movem.w abs.w,none', '4cb800002001', 0x2000, 8, address=0x2001),
            spec('movem.l abs.l,none', '4cf9000000002001', 0x2000, 10, address=0x2001),
            spec('movem.w d16(pc),none', '4cba00000001', 0x2000, 8, address='movem-pc', program=True),
            spec('movem.l d8(pc,xn),none', '4cfb00000001', 0x2000, 8, address='movem-pc+d0', program=True),
            spec('movem.w user (a0),none', '4c900000', 0x2001, 6, user=True),
            spec('movem.w user d16(pc),none', '4cba00000001', 0x2000, 8, address='movem-pc', program=True, user=True),
            *(spec(f'aligned movem none {raw}', raw, 0x2000, 6, fault=False)
              for raw in ('4c900000', '4cd00000', '4c980000', '4cd80000')),
        ]
        rows, bodies = [], []
        for i, case in enumerate(cases):
            entry = 0x1000 + 0x40 * i
            code = self._translate_raw(case['raw'], entry, case['checked'], case['timed'])
            bodies.append(f'static void case_{i}(void) {{\n{code}\n'
                          '    g_m68k.d[6] = 0x5A5A;\n}')
            address = case['address']
            if isinstance(address, str):   # PC-relative: EA = extension word address + 1 [+ D0.w], odd
                # MOVEM has the register mask before the extension word, so its PC base is 2 higher.
                base = 5 if address.startswith('movem') else 3
                address = entry + base + (0x3344 if address.endswith('d0') else 0)
            fc = (0 if case['user'] else 4) | (2 if case['program'] else 1)
            ssw = (int(case['raw'][:4], 16) & 0xFFE0) | (0x10 if case['rw'] == 'r' else 0) | fc
            rows.append('{' + f'0x{entry:X},0x{case["a0"]:X},0x{case["a0_fault"]:X},{int(case["user"])},'
                        f'{int(case["fault"])},0x{entry + case["offset"]:X},0x{address:X},0x{ssw:04X},'
                        f'0x{int(case["raw"][:4], 16):04X},0x{case["ccr"]:X},0x{case["sccr"]:X},'
                        f'{int(case["zero"])},0x{case["usp"]:X},0x{case["usp_fault"]:X}' + '}')
        # Generated vector-3 handler: MOVE.L #$900,(10,A7); ADDQ.L #8,A7; RTE (rewrites the stacked PC).
        handler = '\n'.join(self._translate_raw(raw, address) for raw, address in
                            (('2f7c00000900000a', 0x800), ('508f', 0x808), ('4e73', 0x80a)))
        helpers = CodeGenerator(None, None, None, str(self.root))
        helpers._generate_registration([])   # _postinc16 etc. used by the unwired control cases
        (self.root / 'recomp_funcs.h').write_text(helpers.sources['recomp_funcs.h'])
        (self.root / 'forms_cases.h').write_text(
            '\n'.join(bodies) + '\nstatic void generated_handler(void) {\n' + handler + '\n}\n'
            'static const fn functions[] = {' + ','.join(f'case_{i}' for i in range(len(cases))) + '};\n'
            'static const Case cases[] = {\n' + ',\n'.join(rows) + '\n};\n', encoding='utf-8')
        executable = self.root / ('address_error_forms.exe' if sys.platform == 'win32' else 'address_error_forms')
        build = subprocess.run([compiler, '-std=c17', '-O2', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(root / 'include'), '-I', str(self.root),
                                str(Path(__file__).with_name('test_address_error_forms.c')),
                                str(root / 'src/func_table.c'), str(root / 'src/address_error.c'),
                                '-o', str(executable)], capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_call_and_return_stack_checks_execute_through_the_runtime(self):
        """Checked JSR/BSR/RTS, timed and not: an even stack pushes, calls and returns; an odd user stack
        stacks the logical (aliased) PC without entering the callee; an odd supervisor stack is a double
        fault, because the vector-3 frame would be built on it."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Call/return execution regression requires GCC or Clang')
        root = Path(__file__).resolve().parents[2]
        bodies, registrations, rows = [], [], []
        # (raw, timed): JSR abs.l (patched to its callee), JSR (A0), BSR.W to entry + $100.
        forms = (('4eb900000000', False), ('4eb900000000', True), ('4e90', False),
                 ('610000fe', False), ('610000fe', True))
        for i, (raw, timed) in enumerate(forms):
            entry = 0x1000 + 0x200 * i
            callee = entry + 0x100 if raw.startswith('61') else 0x900 + 0x10 * i
            if raw.startswith('4eb9'):
                raw = f'4eb9{callee:08x}'
            bodies.append(f'static void caller_{i}(void) {{\n{self._translate_raw(raw, entry, timed=timed)}\n'
                          '    g_m68k.d[6] = 0x5A5A;\n}\n'
                          f'static void callee_{i}(void) {{\n    callee_runs++; pushed = bus_read32(g_m68k.a[7]);\n'
                          f'{self._translate_raw("4e75", callee, timed=timed)}\n}}')
            registrations.append(f'func_table_register(0x{entry:X}, caller_{i}); '
                                 f'func_table_register(0x{callee:X}, callee_{i});')
            # length, which is also the stacked-PC offset: BSR.W stacks +2, not its length.
            length = len(raw) // 2
            offset = 2 if raw.startswith('61') else length
            rows.append(f'{{0x{entry:X}, 0x{callee:X}, {length}, {offset}, {2 if timed else 0}}}')
        for i, timed in enumerate((False, True)):
            entry = 0x2000 + 0x40 * i
            bodies.append(f'static void lone_rts_{i}(void) {{\n{self._translate_raw("4e75", entry, timed=timed)}\n}}')
            registrations.append(f'func_table_register(0x{entry:X}, lone_rts_{i});')
        harness = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
M68kContext g_m68k;
static uint8_t memory[0x10000];
static unsigned begins, ends, callee_runs, faults, current;
static uint32_t pushed, seen_pc, seen_address, seen_usp;
static uint16_t seen_ssw;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u line=%d: %s\n", current, __LINE__, #c); return 1; } } while (0)
uint8_t bus_read8(uint32_t a) { return memory[a & 0xFFFF]; }
void bus_write8(uint32_t a, uint8_t v) { memory[a & 0xFFFF] = v; }
uint16_t bus_read16(uint32_t a) { return (uint16_t)(memory[a & 0xFFFF] << 8 | memory[(a + 1) & 0xFFFF]); }
void bus_write16(uint32_t a, uint16_t v) { memory[a & 0xFFFF] = v >> 8; memory[(a + 1) & 0xFFFF] = (uint8_t)v; }
uint32_t bus_read32(uint32_t a) { return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2); }
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, v >> 16); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { (void)pc; begins++; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; ends++; }
@BODIES@
static void handler(void) {
    uint32_t sp = g_m68k.a[7];
    faults++; seen_ssw = bus_read16(sp); seen_address = bus_read32(sp + 2); seen_pc = bus_read32(sp + 10);
    seen_usp = g_m68k.usp;
    g_m68k.a[7] += 8; bus_write32(g_m68k.a[7] + 2, 0x800); m68k_rte();
}
static void resume(void) {}
typedef struct { uint32_t entry, callee, length, offset, boundaries; } Case;
static const Case cases[] = {@ROWS@};
static void reset(uint16_t sr, uint32_t stack) {
    func_table_init(); m68k_address_error_reset();
    @REGISTRATIONS@
    func_table_register(0x700, handler); func_table_register(0x800, resume);
    memset(memory, 0, sizeof(memory)); bus_write32(12, 0x700);
    memset(&g_m68k, 0, sizeof(g_m68k)); m68k_set_sr(sr);
    g_m68k.usp = stack; g_m68k.ssp = (sr & 0x2000) ? stack : 0x7000; g_m68k.a[7] = stack;
    begins = ends = callee_runs = faults = 0; pushed = 0;
}
int main(int argc, char **argv) {
    const uint32_t bias = 0xAB000000u;
    if (argc > 1) {   /* supervisor mode with an odd SSP: must not return */
        reset(0x2700, 0x3001);
        func_table_call(!strcmp(argv[1], "rts") ? 0x2000 : cases[0].entry);
        return 0;
    }
    for (current = 0; current < sizeof(cases) / sizeof(cases[0]); current++) {
        const Case *c = &cases[current];
        reset(0x0000, 0x3000);
        g_m68k.a[0] = bias | c->callee;       /* JSR (A0) replaces the logical PC with the raw A0 */
        CHECK(func_table_call(bias | c->entry));
        CHECK(!faults && callee_runs == 1 && g_m68k.d[6] == 0x5A5A);
        CHECK(pushed == (bias | (c->entry + c->length)) && g_m68k.a[7] == 0x3000);
        CHECK(begins == c->boundaries && ends == c->boundaries);
        reset(0x0000, 0x3001);
        g_m68k.a[0] = bias | c->callee;
        CHECK(func_table_call(bias | c->entry));
        CHECK(faults == 1 && !callee_runs && !g_m68k.d[6] && !begins && !ends);
        CHECK(seen_pc == (bias | (c->entry + c->offset)) && seen_address == 0x2FFD && seen_usp == 0x2FFD);
        CHECK((seen_ssw & 0x1F) == 0x01 && g_m68k.a[7] == 0x2FFD);
        CHECK(bus_read32(0x2FFC) == 0 && bus_read32(0x3000) == 0);     /* nothing was pushed */
    }
    for (current = 0; current < 2; current++) {
        uint32_t entry = 0x2000 + 0x40 * current;
        reset(0x0000, 0x3001);
        CHECK(func_table_call(bias | entry));
        CHECK(faults == 1 && !begins && !ends);
        CHECK(seen_pc == (bias | (entry + 2)) && seen_address == 0x3001 && seen_usp == 0x3001);
        CHECK((seen_ssw & 0x1F) == 0x11 && g_m68k.a[7] == 0x3001);
    }
    return 0;
}
'''
        for marker, text in (('@BODIES@', '\n'.join(bodies)), ('@ROWS@', ',\n'.join(rows)),
                             ('@REGISTRATIONS@', ' '.join(registrations))):
            harness = harness.replace(marker, text)
        source = self.root / 'call_stack.c'
        executable = self.root / ('call_stack.exe' if sys.platform == 'win32' else 'call_stack')
        source.write_text(harness, encoding='utf-8')
        build = subprocess.run([compiler, '-std=c17', '-O2', '-I', str(root / 'include'), str(source),
                                str(root / 'src/func_table.c'), str(root / 'src/address_error.c'),
                                '-o', str(executable)], capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        for which, fault_sp in (('jsr', 0x2FFD), ('rts', 0x3001)):
            with self.subTest(double_fault=which):
                run = subprocess.run([str(executable), which], capture_output=True, text=True, timeout=15)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(f'double fault: odd SSP while stacking the address-error frame (value ${fault_sp:08X})',
                              run.stderr)

    def test_absolute_short_addresses_are_sign_extended(self):
        translator = M68KTranslator(None, {})
        for operand, expected in (
            ('$7fff.w', '0x00007FFFu'), ('$8000.w', '0xFFFF8000u'),
            ('($ffff).w', '0xFFFFFFFFu'), ('$ffff8000.w', '0xFFFF8000u'),
            ('$8000.l', '0x00008000u'), ('$8000', '0x00008000u'),
        ):
            with self.subTest(operand=operand):
                self.assertIn(expected, translator._ea_read(operand, 16))
                self.assertIn(expected, translator._ea_write(operand, 16, '42'))
                self.assertEqual(translator._ea_addr(operand), expected)

    def test_bcd_memory_uses_aligned_stack_and_noncolliding_temporaries(self):
        translator = M68KTranslator(None, {})
        for mnemonic, raw in [('abcd', 'cf0f'), ('sbcd', '8f0f')]:
            code = '\n'.join(translator.translate_instruction(
                0x200, mnemonic, '-(a7), -(a7)', bytes.fromhex(raw), 0x200, 0x202))
            self.assertEqual(code.count('g_m68k.a[7] -= 2'), 2)
            self.assertIn(f'M68K_{mnemonic.upper()}(_bcd_destination, _bcd_source)', code)

    def test_divide_by_zero_paths_use_one_source_read_and_logical_next_pc(self):
        # (raw, checked_access, the one source read, divide macro); the opt-out keeps raw reads.
        for raw, checked, accessor, macro in (
                ('82d8', True, 'm68k_read16_postinc(0)', 'M68K_DIVU'),
                ('83d8', True, 'm68k_read16_postinc(0)', 'M68K_DIVS'),
                ('82f900003000', True, 'm68k_read16(0x00003000u)', 'M68K_DIVU'),
                ('82d8', False, '_postinc16(0)', 'M68K_DIVU'),
                ('83d8', False, '_postinc16(0)', 'M68K_DIVS'),
                ('82f900003000', False, 'bus_read16(0x00003000u)', 'M68K_DIVU')):
            with self.subTest(raw=raw, checked=checked):
                code = self._translate_raw(raw, 0x1000, checked)
                self.assertEqual('m68k_insn_meta_phys(' in code, checked)
                next_pc = f'func_table_logical_pc(0x{0x1000 + len(raw) // 2:08X}u)'
                self.assertEqual(code.count(accessor), 1)
                self.assertLess(code.index(accessor), code.index('if (!_divisor)'))
                self.assertIn(f'm68k_sync_exception(5, {next_pc}, {next_pc})', code)
                self.assertIn(f'else {{ {macro}(g_m68k.d[1], _divisor); }}', code)

    def test_synchronous_exceptions_execute_through_the_runtime(self):
        """Generated divide-by-zero and privilege code against the real exception entry and RTE."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Synchronous exception execution requires GCC or Clang')
        # Each body is the translated instruction followed by `d2 = 7` (inline continuation).
        bodies = {0x1000: '82d8', 0x1200: '83d8', 0x1300: '46c0', 0x1400: '4e73', 0x1500: '4e60',
                  0x1600: '4e40', 0x1700: '4afc'}
        functions = [f'static void f{address:04X}(void) {{\n{self._translate_raw(raw, address)}\n'
                     f'    g_m68k.d[2] = 7;\n}}' for address, raw in bodies.items()]
        # A user-mode RTE that is the LAST instruction of a generated function: the handler resumes
        # at the next PC, which must be dispatched, not silently returned to the caller. The body
        # comes from the real generator, followed by a separate function at the next PC.
        generated = self.generator({0x1800: ('rte', '', 2, bytes.fromhex('4e73'))})
        self.generate(generated)
        text = next((self.root / 'output').glob('recomp_001800_*.c')).read_text()
        functions.append('static ' + text[text.index('void sub_001800'):].replace('sub_001800', 'f1800'))
        functions.append('static void f1802(void) { g_m68k.d[2] = 7; }')
        # The privileged MOVE is inside f1900; 0x1902 is not a registered entry.
        functions.append(f'static void f1900(void) {{\n{self._translate_raw("4e71", 0x1900)}\n'
                         f'{self._translate_raw("46d8", 0x1902)}\n    g_m68k.d[2] = 7;\n}}')
        bodies = {**bodies, 0x1800: None, 0x1802: None, 0x1900: None}
        register = '\n'.join(f'        func_table_register(0x{a:X}, f{a:04X});' for a in bodies)
        # entry, user, stacked PC, handler-written continuation (0 = unchanged), d0, then expected
        # a0, d1, final SR and final A7. Divide stacks the next PC; privilege stacks the instruction.
        cases = [
            (0x1000, 1, 0x1002, 0,      0,      0x3002, 0x12345678, 0x0014, 0x3000),
            (0x1000, 0, 0x1002, 0,      0,      0x3002, 0x12345678, 0x2014, 0x7000),
            (0x1000, 1, 0x1002, 0x1100, 0,      0x3002, 0x12345678, 0x0014, 0x3000),
            (0x1200, 1, 0x1202, 0,      0,      0x3002, 0x12345678, 0x0014, 0x3000),
            (0x1200, 0, 0x1202, 0x1100, 0,      0x3002, 0x12345678, 0x2014, 0x7000),
            (0x1300, 1, 0x1300, 0x1302, 0x2700, 0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1300, 1, 0x1300, 0x1100, 0x2700, 0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1400, 1, 0x1400, 0x1402, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1400, 1, 0x1400, 0x1100, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1500, 1, 0x1500, 0x1502, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
            # TRAP #0 (vector 32) stacks the next instruction; ILLEGAL (vector 4) stacks its own
            # address, so resuming it inline would loop: its handler always redirects.
            (0x1600, 1, 0x1602, 0,      0,      0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1600, 0, 0x1602, 0,      0,      0x3000, 0x12345678, 0x2015, 0x7000),
            (0x1600, 1, 0x1602, 0x1100, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1700, 1, 0x1700, 0x1100, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
            (0x1700, 0, 0x1700, 0x1100, 0,      0x3000, 0x12345678, 0x2015, 0x7000),
            # RTE last in its function; the handler resumes at the next PC (a separate function).
            (0x1800, 1, 0x1800, 0x1802, 0,      0x3000, 0x12345678, 0x0015, 0x3000),
        ]
        # Retry in supervisor mode, or return in user mode, fault again, and skip the MOVE.
        cases = [(*case, 0) for case in cases] + [
            (0x1900, 1, 0x1902, 0,      0,      0x3002, 0x12345678, 0x2519, 0x7000, 1),
            (0x1900, 1, 0x1902, 0x1904, 0,      0x3000, 0x12345678, 0x8515, 0x3000, 2),
        ]
        rows = ',\n'.join('{' + ','.join(f'0x{value:X}u' for value in case) + '}' for case in cases)
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])  # Emits the _postinc helpers the bodies use.
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'sync_exceptions.c'
        exe = self.root / ('sync_exceptions.exe' if sys.platform == 'win32' else 'sync_exceptions')
        source.write_text(C_SOURCE.replace('@FUNCTIONS@', '\n'.join(functions))
                          .replace('@ROWS@', rows).replace('@REGISTER@', register), encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), str(source),
                                str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_return_ownership_roms_execute_through_the_runtime(self):
        """RTS/RTR/RTE ownership from generator CLI to runtime, entered by call and by enter."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Return-ownership execution regression requires GCC or Clang')
        roms, units = [], []
        for index, case in enumerate(OWNERSHIP_CASES.values()):
            rom = bytearray(0x1000)
            struct.pack_into('>II', rom, 0, case.get('ssp', 0x00FF8000), 0x200)
            for number, target in case.get('vectors', {}).items():
                struct.pack_into('>I', rom, number * 4, target)
            for address, raw in case['code'].items():
                rom[address:address + len(raw)] = raw
            roms.append(self.root / f'ownership{index}.bin')
            roms[-1].write_bytes(rom)
            config = self.root / f'ownership{index}.json'
            config.write_text(json.dumps({'seeds': case.get('seeds', {}), 'code_ranges': [
                [hex(a), hex(a + len(raw))] for a, raw in sorted(case['code'].items())]}))
            output = self.root / f'ownership{index}'
            # The real CLI entry point, in process: an interpreter per case dominates the test time.
            argv = ['generate.py', str(roms[-1]), '-o', str(output), '-c', str(config)]
            with mock.patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()),                     warnings.catch_warnings():
                warnings.simplefilter('ignore', ResourceWarning)   # main() does not close its config file
                generate_main()
            # Cases reuse function names, so each gets a translation unit with prefixed symbols.
            names = re.findall(r'func_table_register\(0x\w+, (\w+)\)', (output / 'recomp_funcs.h').read_text())
            unit = output / 'case_unit.c'
            unit.write_text('#include <genrecomp/genrecomp.h>\n'
                            + ''.join(f'#define {name} case{index}_{name}\n' for name in names)
                            + ''.join(f'#include "{p.name}"\n' for p in sorted(output.glob('recomp_*.c')))
                            + f'void register_case{index}(void) {{ recomp_register_all(); }}\n', encoding='utf-8')
            units.append(str(unit))
        source = self.root / 'ownership.c'
        exe = self.root / ('ownership.exe' if sys.platform == 'win32' else 'ownership')
        source.write_text(OWNERSHIP_C_SOURCE
                          .replace('@DECLARATIONS@', ''.join(f'void register_case{i}(void);\n'
                                                             for i in range(len(units))))
                          .replace('@CASES@', ', '.join(f'register_case{i}' for i in range(len(units)))),
                          encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), str(source), *units,
                                str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        for index, (name, case) in enumerate(OWNERSHIP_CASES.items()):
            for entry in ('call', 'enter'):
                with self.subTest(name, entry=entry):
                    run = subprocess.run([str(exe), str(index), str(roms[index]), entry],
                                         capture_output=True, text=True, timeout=15)
                    if 'fatal' in case:
                        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                        self.assertIn(f'genrecomp: fatal dispatch error: {case["fatal"]}', run.stderr)
                    else:
                        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                        self.assertEqual(run.stdout.strip(),
                                         'DONE SR={} SSP={} MARK={}'.format(*case['expect']))

    def test_chk_emits_a_synchronous_vector_6_with_signed_compare_and_single_bound_read(self):
        post = self._translate_raw('4198', 0x1000)   # CHK.W (A0)+,D0
        self.assertEqual(post.count('m68k_read16_postinc(') + post.count('_postinc16('), 1)
        self.assertIn('m68k_sync_exception(6, func_table_logical_pc(0x00001002u), '
                      'func_table_logical_pc(0x00001002u))', post)
        self.assertNotIn('recomp_m68k_exception', post)
        self.assertIn('if (_v < 0 || _v > _b)', post)
        # Stacked PC is the next instruction, including extension words.
        self.assertIn('func_table_logical_pc(0x00001004u)', self._translate_raw('41a80002', 0x1000))
        self.assertIn('func_table_logical_pc(0x00001004u)', self._translate_raw('41bc0007', 0x1000))

    def test_chk_executes_through_the_runtime(self):
        """CHK normal and both trap outcomes, handler resume and redirect, against the real runtime.

        Every case runs in both privilege modes, plain and $AB-aliased, from every combination of
        initial T, interrupt mask, X and N. Expected stacked PC and SR follow Exodus (CHK.h source:
        PC set to the next instruction before the frame; N set for Dn < 0, tested before the bound;
        N cleared for Dn > bound). GPGX/Musashi agrees on trap conditions and stacked PC but does
        not clear N above the bound, so it is no evidence for that. Only X, N and the system byte
        are compared: Z, V and C are undefined on a 68000 and differ between emulators, and N is
        undefined without a trap. Trace is not modelled; T is only checked as saved and restored."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('CHK execution regression requires GCC or Clang')
        W = 0xFFFF0000   # upper register bits must be ignored by the word compare
        # (raw, d0, d1, a0, bound_at, bound, trap, n, a0_final, redirect)
        # (An): 4190  (An)+: 4198  -(An): 41A0  d16(An): 41A8  D1: 4181  alias D0,D0: 4180  #imm: 41BC
        cases = [
            # Normal (no trap): inside, lower edge 0, upper edge equal to the bound, upper bits ignored.
            ('4198', 5, 0, 0x2FFE, 0x2FFE, 10, 0, 0, 0x3000, 0),
            ('4198', 0, 0, 0x2FFE, 0x2FFE, 10, 0, 0, 0x3000, 0),
            ('4198', 10, 0, 0x2FFE, 0x2FFE, 10, 0, 0, 0x3000, 0),
            ('4198', W | 0x7FFF, 0, 0x2FFE, 0x2FFE, 0x7FFF, 0, 0, 0x3000, 0),
            ('4198', 0x10000, 0, 0x2FFE, 0x2FFE, 0, 0, 0, 0x3000, 0),    # low word 0, bound 0
            # Dn < 0 (N set), tested before the bound: positive, negative and maximal bounds.
            ('4198', 0x8000, 0, 0x2FFE, 0x2FFE, 10, 1, 1, 0x3000, 0),
            ('4198', W | 0xFFFF, 0, 0x2FFE, 0x2FFE, 0x8000, 1, 1, 0x3000, 0),
            ('4198', W | 0xFFFE, 0, 0x2FFE, 0x2FFE, 0xFFFF, 1, 1, 0x3000, 0),
            ('4198', 0x8000, 0, 0x2FFE, 0x2FFE, 0x7FFF, 1, 1, 0x3000, 0),
            # Dn > bound (N cleared): signed edges and negative bounds (even Dn = 0 traps).
            ('4198', 11, 0, 0x2FFE, 0x2FFE, 10, 1, 0, 0x3000, 0),
            ('4198', 0x7FFF, 0, 0x2FFE, 0x2FFE, 0x7FFE, 1, 0, 0x3000, 0),
            ('4198', 0, 0, 0x2FFE, 0x2FFE, 0xFFFF, 1, 0, 0x3000, 0),     # bound -1
            ('4198', 0, 0, 0x2FFE, 0x2FFE, 0x8000, 1, 0, 0x3000, 0),     # bound -32768
            ('4198', 5, 0, 0x2FFE, 0x2FFE, 0xFFFB, 1, 0, 0x3000, 0),     # bound -5
            # Handler redirect (no inline resume) for both trap kinds.
            ('4198', 0x8000, 0, 0x2FFE, 0x2FFE, 10, 1, 1, 0x3000, 0x1100),
            ('4198', 11, 0, 0x2FFE, 0x2FFE, 10, 1, 0, 0x3000, 0x1100),
            # Other EA forms: one side effect, one read, correct next PC.
            ('41a0', 11, 0, 0x3000, 0x2FFE, 10, 1, 0, 0x2FFE, 0),
            ('41a0', 5, 0, 0x3000, 0x2FFE, 10, 0, 0, 0x2FFE, 0),
            ('41a80002', 11, 0, 0x2FFC, 0x2FFE, 10, 1, 0, 0x2FFC, 0),
            ('41a80002', 0x8000, 0, 0x2FFC, 0x2FFE, 10, 1, 1, 0x2FFC, 0),
            ('4190', 11, 0, 0x2FFE, 0x2FFE, 10, 1, 0, 0x2FFE, 0),
            # Register and immediate bounds.
            ('4181', 11, 10, 0x3000, 0, 0, 1, 0, 0x3000, 0),
            ('4181', 5, W | 10, 0x3000, 0, 0, 0, 0, 0x3000, 0),
            ('4181', 0, 0x8000, 0x3000, 0, 0, 1, 0, 0x3000, 0),          # D1 bound negative
            ('41bc000a', 11, 0, 0x3000, 0, 0, 1, 0, 0x3000, 0),
            ('41bc8000', 0, 0, 0x3000, 0, 0, 1, 0, 0x3000, 0),           # immediate bound negative
            # Source/destination alias: CHK D0,D0 traps only when negative (N set).
            ('4180', 0x7FFF, 0, 0x3000, 0, 0, 0, 0, 0x3000, 0),
            ('4180', 0, 0, 0x3000, 0, 0, 0, 0, 0x3000, 0),
            ('4180', 0x8000, 0, 0x3000, 0, 0, 1, 1, 0x3000, 0),
            ('4180', W | 0xFFFF, 0, 0x3000, 0, 0, 1, 1, 0x3000, 0),
        ]
        # D0 against a bound of 10: no trap, above the bound, negative, and a redirected trap.
        outcomes = ((5, 10, 0, 0, 0), (11, 10, 1, 0, 0), (0x8000, 10, 1, 1, 0), (11, 10, 1, 0, 0x1100))
        # A7 as the bound pointer: (raw, bound address - active SP, A7 change). The bound is on the
        # active stack (USP or SSP); a supervisor (A7)+ frame then overwrites it.
        a7_forms = (('419f', 0, 2), ('41a7', -2, -2))
        # (raw, d1, a0, bound address, full bus address); ('pc', k) is k bytes from the CHK opcode.
        ea_forms = (
            ('41a8fffe', 0, 0x3000, 0x2FFE, 0x2FFE),                  # -2(A0)
            ('41b01002', 0x1234FFFE, 0x2FFE, 0x2FFE, 0x2FFE),         # 2(A0,D1.W), negative word index
            ('41b018fe', 0x1002, 0x1FFE, 0x2FFE, 0x2FFE),             # -2(A0,D1.L)
            ('41b08000', 0, 0x17FF, 0x2FFE, 0x2FFE),                  # 0(A0,A0.W)
            # Extension bits 10-8 are ignored on a 68000 (Capstone applies 68020 rules to them).
            ('41b01102', 0x1234FFFE, 0x2FFE, 0x2FFE, 0x2FFE),
            ('41b01120', 0x1234FFFE, 0x2FDC, 0x2FFA, 0x2FFA),
            ('41b01202', 0x1234FFFE, 0x2FFE, 0x2FFE, 0x2FFE),
            ('41b01702', 0x1234FFFE, 0x2FFE, 0x2FFE, 0x2FFE),
            ('41b82ffe', 0, 0, 0x2FFE, 0x2FFE),                       # abs.W
            ('41b88000', 0, 0, 0xFF8000, 0xFFFF8000),                 # abs.W, sign extended
            ('41b900002ffe', 0, 0, 0x2FFE, 0x2FFE),                   # abs.L
            ('41b900ff2000', 0, 0, 0xFF2000, 0xFF2000),
            ('41ba0020', 0, 0, ('pc', 0x22), None),                   # d16(PC), forward and back
            ('41baffe0', 0, 0, ('pc', -0x1E), None),
            ('41bb1010', 0x1234FFFE, 0, ('pc', 0x10), None),          # d8(PC,D1.W)
            ('41bb18f0', 0x20, 0, ('pc', 0x12), None),                # d8(PC,D1.L)
            ('41bb8000', 0, 0x20, ('pc', 0x22), None),                # d8(PC,A0.W)
            ('41bb1210', 0x1234FFFE, 0, ('pc', 0x10), None),          # PC forms with bits 10-8 set
            ('41bb1510', 0x1234FFFE, 0, ('pc', 0x10), None),
            ('41bb1120', 0x1234FFFE, 0, ('pc', 0x20), None),
        )
        # Each run: (raw, values(entry, user) -> d0, d1, a0, a0_final, bound_at, full, pcrel, bound,
        # sp_delta, trap, n, redirect).
        def table_row(d0, d1, a0, bound_at, bound, trap, n, a0_final, redirect):
            return lambda entry, user: (d0, d1, a0, a0_final, bound_at, bound_at, 0, bound, 0, trap, n, redirect)

        def a7_row(offset, delta, d0, bound, trap, n, redirect):
            def values(entry, user):
                at = (0x3000 if user else 0x7000) + offset
                return d0, 0, 0x1234, 0x1234, at, at, 0, bound, delta, trap, n, redirect
            return values

        def ea_row(d1, a0, where, full, d0, bound, trap, n, redirect):
            def values(entry, user):
                pcrel = isinstance(where, tuple)
                at = entry + where[1] if pcrel else where
                return d0, d1, a0, a0, at, at if pcrel else full, int(pcrel), bound, 0, trap, n, redirect
            return values

        runs = [(case[0], table_row(*case[1:])) for case in cases]
        runs += [(raw, a7_row(offset, delta, *outcome)) for raw, offset, delta in a7_forms for outcome in outcomes]
        runs += [(raw, ea_row(*form, *outcome)) for raw, *form in ea_forms for outcome in outcomes]
        bodies, rows = [], []
        for i, (raw, values) in enumerate(runs):
            entry = 0x4000 + 0x40 * i
            bodies.append(f'static void c{i}(void) {{\n{self._translate_raw(raw, entry)}\n'
                          '    g_m68k.d[2] = 7;\n}')
            stacked = entry + len(raw) // 2
            for user in (0, 1):   # both privilege modes; entries are shared
                d0, d1, a0, a0_final, bound_at, full, pcrel, bound, delta, trap, n, redirect = values(entry, user)
                fields = (entry, user, d0, d1, a0, bound_at, bound, trap, n, a0_final, redirect, stacked, full)
                rows.append('{' + ','.join(f'0x{v:X}u' for v in fields) + f',{pcrel},{delta}}}')
        self.assertLess(0x4000 + 0x40 * len(runs), 0x6F00)   # entries (and PC bounds) stay below the stacks
        register = '\n'.join(f'        func_table_register(0x{0x4000 + 0x40 * i:X}, c{i});' for i in range(len(runs)))
        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        source = self.root / 'chk_exceptions.c'
        exe = self.root / ('chk_exceptions.exe' if sys.platform == 'win32' else 'chk_exceptions')
        source.write_text(CHK_C_SOURCE.replace('@FUNCTIONS@', '\n'.join(bodies))
                          .replace('@ROWS@', ',\n'.join(rows)).replace('@REGISTER@', register), encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), str(source),
                                str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('chk ok', run.stdout)

    def test_division_brief_extensions_preserve_next_instruction(self):
        for raw, mnemonic, operands in (
            ('87f5f11c', 'divs.w', '$1c(a5, a7.w), d3'),
            ('86f5f11c', 'divu.w', '$1c(a5, a7.w), d3'),
            ('83fb0500', 'divs.w', '$202(pc, d0.w), d1'),
            ('87fbf5fc', 'divs.w', '$1fe(pc, a7.w), d3'),
        ):
            with self.subTest(raw=raw):
                rom = bytearray(0x400)
                struct.pack_into('>II', rom, 0, 0xFFFE00, 0x200)
                rom[0x200:0x206] = bytes.fromhex(raw + '4e75')
                path = self.root / 'brief.bin'
                path.write_bytes(rom)
                analyzer = M68KAnalyzer(GenesisROM(path))
                with contextlib.redirect_stdout(io.StringIO()):
                    analyzer.analyze()
                self.assertEqual(analyzer.instructions[0x200][:3], (mnemonic, operands, 4))
                self.assertEqual(analyzer.instructions[0x204][0], 'rts')

    def test_link_pushes_the_original_register_like_the_68000(self):
        """LINK pushes An as it was before SP moves (so LINK A7 pushes the original A7), checked and not."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        bodies, rows = [], []
        for reg, opcode in ((7, '4e57'), (6, '4e56')):
            for displacement in (0x20, -8, 0):
                for checked in (True, False):
                    name = f'link_{len(rows)}'
                    raw = opcode + f'{displacement & 0xFFFF:04x}'
                    code = self._translate_raw(raw, 0x200, checked).strip()
                    self.assertEqual('m68k_address_error(' in code, checked)
                    bodies.append(f'static void {name}(void) {{ {code} }}')
                    rows.append(f'{{ {name}, "a{reg} #{displacement} checked={int(checked)}", '
                                f'{reg}, {displacement} }}')
        generator = self.generator({})
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'], encoding='utf-8')
        source = r'''#include "recomp_funcs.h"
#include <stdio.h>
#include <stdlib.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%s line=%d: %s\n", current, __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static const char *current = "";
static uint32_t written_at, written; static unsigned writes;
void bus_write32(uint32_t a, uint32_t v) { writes++; written_at = a; written = v; }
uint32_t func_table_logical_pc(uint32_t p) { return p; }
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; CHECK(0); exit(3); }
''' + '\n'.join(bodies) + '''
static const struct { void (*fn)(void); const char *name; unsigned reg; int displacement; } cases[] = {
''' + ',\n'.join(rows) + r'''
};
int main(void) {
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const uint32_t sp = 0x00FF8100u, a6 = 0x12345678u;
        current = cases[i].name; writes = 0;
        g_m68k.a[6] = a6; g_m68k.a[7] = sp;
        cases[i].fn();
        CHECK(writes == 1 && written_at == sp - 4u);
        CHECK(written == (cases[i].reg == 7 ? sp : a6));
        CHECK(g_m68k.a[7] == sp - 4u + (uint32_t)cases[i].displacement);
        CHECK(g_m68k.a[6] == (cases[i].reg == 6 ? sp - 4u : a6));
    }
    return 0;
}
'''
        c_file = self.root / 'link.c'
        exe = self.root / ('link.exe' if sys.platform == 'win32' else 'link')
        c_file.write_text(source, encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-Wall', '-Wextra', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'), '-I', str(self.root),
                                str(c_file), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    # (raw instruction, expected operand address, updated register or -1, its new value) for every
    # TAS memory EA, from the register values set by the harness in
    # test_tas_executes_like_a_mega_drive. Registers 0-7 are D0-D7, 8-15 are A0-A7.
    TAS_MEMORY_CASES = (
        ('4ad0', 0x00FF8010, -1, 0),                    # (a0)
        ('4ad8', 0x00FF8010, 8, 0x00FF8011),            # (a0)+
        ('4ae0', 0x00FF800F, 8, 0x00FF800F),            # -(a0)
        ('4ad7', 0x00FF9000, -1, 0),                    # (a7)
        ('4adf', 0x00FF9000, 15, 0x00FF9002),           # (a7)+ keeps SP even
        ('4ae7', 0x00FF8FFE, 15, 0x00FF8FFE),           # -(a7)
        ('4ae90010', 0x00FF8110, -1, 0),                # d16(a1)
        ('4ae9fff0', 0x00FF80F0, -1, 0),                # -d16(a1)
        ('4af21004', 0x00FF81F4, -1, 0),                # 4(a2,d1.w), index -16
        ('4af21704', 0x00FF81F4, -1, 0),                # the same: a 68000 ignores bits 10-8
        ('4af2b8fe', 0x010081FE, -1, 0),                # -2(a2,a3.l)
        ('4af08000', 0x00FF0020, -1, 0),                # (a0,a0.w)
        ('4af7f010', 0x00FF2010, -1, 0),                # $10(a7,a7.w)
        ('4af81234', 0x00001234, -1, 0),                # (xxx).w
        ('4af88000', 0xFFFF8000, -1, 0),                # (xxx).w, sign extended
        ('4af900ff1235', 0x00FF1235, -1, 0),            # (xxx).l
    )

    def test_tas_rejects_illegal_effective_addresses(self):
        """TAS is data alterable only: An, PC-relative and immediate forms must not translate."""
        translator = M68KTranslator(None, {})
        for raw, operands in (
            ('4ac8', 'a0'), ('4acf', 'a7'), ('4afa0010', '$212(pc)'), ('4afb0010', '$212(pc, d0.w)'),
            ('4afc0012', '#$12'), ('4afd', '$0'), ('4afe', '$0'), ('4aff', '$0'),
            ('4a00', 'd0'),     # not a TAS opcode
        ):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(TranslationError, 'invalid TAS encoding'):
                    translator.translate_instruction(0x200, 'tas.b', operands, bytes.fromhex(raw), 0x200, 0x206)

    def test_tas_translates_every_legal_effective_address_without_a_write(self):
        for opcode in range(0x4AC0, 0x4AFA):
            mode = (opcode >> 3) & 7
            if mode == 1:
                continue
            extension = ('' if mode < 5 else '00001234' if opcode == 0x4AF9 else '1004')
            with self.subTest(opcode=f'{opcode:04X}'):
                code = self._translate_raw(f'{opcode:04x}{extension}', 0x200)
                self.assertEqual(code, self._translate_raw(f'{opcode:04x}{extension}', 0x200, checked=False))
                self.assertNotIn('bus_write', code)
                self.assertEqual(code.count('bus_read8('), 0 if mode == 0 else 1)

    def test_tas_executes_like_a_mega_drive(self):
        """Compiled (C17, -O2, UBSan) TAS: N/Z from the original byte, V/C clear, X kept; Dn gets bit 7,
        memory is read exactly once (one An update, A7 by two) and never written."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        bodies, rows = [], []
        for register in range(8):
            name = f'tas_d{register}'
            bodies.append(f'static void {name}(void) {{ {self._translate_raw(f"4ac{register}", 0x200).strip()} }}')
            rows.append(f'{{ {name}, "d{register}", {register}, 0, -1, 0 }}')
        for raw, address, updated, value in self.TAS_MEMORY_CASES:
            name = f'tas_{raw}'
            bodies.append(f'static void {name}(void) {{ {self._translate_raw(raw, 0x200).strip()} }}')
            rows.append(f'{{ {name}, "{raw}", -1, 0x{address:08X}u, {updated}, 0x{value:08X}u }}')
        generator = self.generator({})
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'], encoding='utf-8')
        source = r'''#include "recomp_funcs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%s value=%02X ccr=%02X line=%d: %s\n", current, value, ccr, __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static const char *current = "";
static unsigned value, ccr, reads;
static uint32_t read_at;
uint8_t bus_read8(uint32_t a) { reads++; read_at = a; return (uint8_t)value; }
uint16_t bus_read16(uint32_t a) { (void)a; CHECK(0); return 0; }
uint32_t bus_read32(uint32_t a) { (void)a; CHECK(0); return 0; }
void bus_write8(uint32_t a, uint8_t v) { (void)a; (void)v; CHECK(0); }
void bus_write16(uint32_t a, uint16_t v) { (void)a; (void)v; CHECK(0); }
void bus_write32(uint32_t a, uint32_t v) { (void)a; (void)v; CHECK(0); }
''' + '\n'.join(bodies) + '''
static const struct { void (*fn)(void); const char *name; int data; uint32_t address; int updated; uint32_t after; } cases[] = {
''' + ',\n'.join(rows) + r'''
};
int main(void) {
    static const uint32_t initial[16] = {
        0xD0D0D000u, 0x1234FFF0u, 0xD2D2D200u, 0xD3D3D300u, 0xD4D4D400u, 0xD5D5D500u, 0xD6D6D600u, 0xD7D7D700u,
        0x00FF8010u, 0x00FF8100u, 0x00FF8200u, 0x00010000u, 0xA4A4A4A4u, 0xA5A5A5A5u, 0xA6A6A6A6u, 0x00FF9000u };
    unsigned runs = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++)
    for (value = 0; value < 256; value++)
    for (ccr = 0; ccr < 32; ccr++) {
        uint32_t expected[16];
        int data = cases[i].data;
        current = cases[i].name; reads = 0; read_at = 0;
        memset(&g_m68k, 0, sizeof g_m68k);
        memcpy(g_m68k.d, initial, sizeof g_m68k.d); memcpy(g_m68k.a, initial + 8, sizeof g_m68k.a);
        memcpy(expected, initial, sizeof expected);
        if (data >= 0) {
            g_m68k.d[data] = (initial[data] & 0xFFFFFF00u) | value;
            expected[data] = g_m68k.d[data] | 0x80u;
        } else if (cases[i].updated >= 0) {
            expected[cases[i].updated] = cases[i].after;
        }
        g_m68k.flag_X = ccr & 16; g_m68k.flag_N = ccr & 8; g_m68k.flag_Z = ccr & 4;
        g_m68k.flag_V = ccr & 2; g_m68k.flag_C = ccr & 1;
        g_m68k.flag_S = true; g_m68k.usp = 0x11111111u; g_m68k.ssp = 0x22222222u;
        cases[i].fn();
        CHECK(g_m68k.flag_N == (value >= 0x80) && g_m68k.flag_Z == (value == 0));
        CHECK(!g_m68k.flag_V && !g_m68k.flag_C && g_m68k.flag_X == !!(ccr & 16));
        CHECK(g_m68k.flag_S && g_m68k.usp == 0x11111111u && g_m68k.ssp == 0x22222222u);
        CHECK(!memcmp(g_m68k.d, expected, sizeof g_m68k.d) && !memcmp(g_m68k.a, expected + 8, sizeof g_m68k.a));
        CHECK(reads == (data >= 0 ? 0u : 1u) && read_at == cases[i].address);
        runs++;
    }
    printf("tas ok %u\n", runs);
    return 0;
}
'''
        c_file = self.root / 'tas.c'
        exe = self.root / ('tas.exe' if sys.platform == 'win32' else 'tas')
        c_file.write_text(source, encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-Wall', '-Wextra', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'), '-I', str(self.root),
                                str(c_file), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f'tas ok {len(rows) * 256 * 32}', run.stdout)

    # (name, raw opcode) for the UNLK / NBCD / ADDA / SUBA / MOVEP sequencing regressions.
    SEQUENCING_CASES = (
        ('unlk_a6', '4e5e'), ('unlk_a7', '4e5f'),
        ('nbcd_ind', '4810'), ('nbcd_pi', '4818'), ('nbcd_pd', '4820'),
        ('nbcd_pi7', '481f'), ('nbcd_pd7', '4827'),
        ('adda_w_pi', 'd0d8'), ('adda_w_pd', 'd0e0'), ('adda_l_pi', 'd1d8'), ('adda_l_pd', 'd1e0'),
        ('suba_w_pi', '90d8'), ('suba_w_pd', '90e0'), ('suba_l_pi', '91d8'), ('suba_l_pd', '91e0'),
        ('adda_w_pi_a1', 'd0d9'), ('adda_l_pd_a1', 'd1e1'), ('suba_w_pd_a1', '90e1'), ('suba_l_pi_a1', '91d9'),
        ('movep_w', '01080004'), ('movep_l', '01480004'),
    )

    def test_unlk_nbcd_adda_suba_movep_emit_sequenced_c(self):
        """UNLK A7 writes the popped value last; NBCD (An)+/-(An) update An once; ADDA/SUBA read the
        source (and update an aliased An) in its own statement; MOVEP reads bytes one statement each."""
        emitted = {name: self._translate_raw(raw, 0x200) for name, raw in self.SEQUENCING_CASES}
        self.assertEqual(emitted['unlk_a7'].strip(),
                         'm68k_insn_defer_begin(); { uint32_t _sp = g_m68k.a[7]; m68k_insn_meta_phys(0x000204u, 0x4E5Fu); '
                         'uint32_t _unlk = m68k_read32(_sp); g_m68k.a[7] = _sp + 4u; g_m68k.a[7] = _unlk; } '
                         'm68k_insn_defer_end();')
        self.assertIn('g_m68k.a[7] = _sp + 4u; g_m68k.a[6] = _unlk;', emitted['unlk_a6'])
        self.assertNotIn('+= 1', emitted['nbcd_ind'])
        self.assertNotIn('-= 1', emitted['nbcd_ind'])
        self.assertIn('uint32_t _ea = g_m68k.a[0]; uint8_t _t = bus_read8(_ea); g_m68k.a[0] += 1; M68K_NBCD(_t); '
                      'bus_write8(_ea, _t);', emitted['nbcd_pi'])
        self.assertIn('g_m68k.a[0] -= 1; uint32_t _ea = g_m68k.a[0]; uint8_t _t = bus_read8(_ea);', emitted['nbcd_pd'])
        self.assertIn('bus_read8(_ea); g_m68k.a[7] += 2;', emitted['nbcd_pi7'])
        self.assertIn('g_m68k.a[7] -= 2; uint32_t _ea = g_m68k.a[7];', emitted['nbcd_pd7'])
        for name, text in emitted.items():
            if not name.startswith(('adda', 'suba')):
                continue
            with self.subTest(name):
                op = name[:4]
                symbol = '+=' if op == 'adda' else '-='
                helper = 'm68k_read' + ('16' if '_w_' in name else '32') + ('_postinc' if '_pi' in name else '_predec')
                source = re.search(rf'uint32_t _{op}_source = ([^;]*);', text)
                self.assertIsNotNone(source, text)
                self.assertIn(helper + '(', source.group(1))
                # The destination update names only the temporary, never the side-effecting helper.
                update = re.search(rf'g_m68k\.a\[0\] {re.escape(symbol)} ([^;]*);', text)
                self.assertIsNotNone(update, text)
                self.assertEqual(update.group(1), f'_{op}_source')
                self.assertLess(source.start(), update.start())
                if '_w_' in name:
                    self.assertIn('(int16_t)(uint16_t)', source.group(1))
        for name, count in (('movep_w', 2), ('movep_l', 4)):
            with self.subTest(name):
                text = emitted[name]
                reads = re.findall(r'uint32_t _b(\d) = bus_read8\(_ea \+ (\d)\);', text)
                self.assertEqual(reads, [(str(i), str(2 * i)) for i in range(count)])
                self.assertEqual(text.count('bus_read8('), count)
                combine = text[text.rindex('g_m68k.d[0] ='):]
                self.assertNotIn('bus_read8', combine)
        self.assertIn('g_m68k.d[0] = (g_m68k.d[0] & 0xFFFF0000u) | (_b0 << 8) | (_b1 << 0);', emitted['movep_w'])

    def test_unlk_nbcd_adda_suba_movep_execute_like_the_68000(self):
        """Compiled (C17, -O2, UBSan) checks of the emitted C against 68000 / GPGX results."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if not compiler:
            self.skipTest('compiled emitted-C check requires GCC or Clang')
        functions = '\n'.join(f'static void {name}(void) {{ {self._translate_raw(raw, 0x200).strip()} }}'
                              for name, raw in self.SEQUENCING_CASES)
        generator = self.generator({})
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'], encoding='utf-8')
        source = r'''#include "recomp_funcs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%s line=%d: %s\n", current, __LINE__, #c); exit(2); } } while (0)
M68kContext g_m68k;
static const char *current = "";
static uint8_t memory[0x10000];
static uint32_t log_addr[16]; static char log_kind[16]; static unsigned log_count;
static uint32_t map(uint32_t a) { a &= 0xFFFFFFu; CHECK(a >= 0xFF0000u); return a & 0xFFFFu; }
static void note(char kind, uint32_t a) { CHECK(log_count < 16); log_kind[log_count] = kind; log_addr[log_count++] = a & 0xFFFFFFu; }
uint8_t bus_read8(uint32_t a) { note('r', a); return memory[map(a)]; }
uint32_t func_table_logical_pc(uint32_t p) { return p; }
_Noreturn void m68k_address_error(uint32_t a, bool r, bool p) { (void)a; (void)r; (void)p; CHECK(0); exit(3); }
uint16_t bus_read16(uint32_t a) { note('R', a); return (uint16_t)(memory[map(a)] << 8 | memory[map(a + 1)]); }
uint32_t bus_read32(uint32_t a) {
    note('L', a);
    return (uint32_t)memory[map(a)] << 24 | (uint32_t)memory[map(a + 1)] << 16 | (uint32_t)memory[map(a + 2)] << 8 | memory[map(a + 3)];
}
void bus_write8(uint32_t a, uint8_t v) { note('w', a); memory[map(a)] = v; }
void bus_write16(uint32_t a, uint16_t v) { (void)a; (void)v; CHECK(0); }
void bus_write32(uint32_t a, uint32_t v) { (void)a; (void)v; CHECK(0); }
static void put16(uint32_t a, uint16_t v) { memory[map(a)] = (uint8_t)(v >> 8); memory[map(a + 1)] = (uint8_t)v; }
static void put32(uint32_t a, uint32_t v) { put16(a, (uint16_t)(v >> 16)); put16(a + 2, (uint16_t)v); }
static void reset(const char *name) {
    current = name; memset(&g_m68k, 0, sizeof g_m68k); memset(memory, 0xEE, sizeof memory); log_count = 0;
}
''' + functions + r'''
static void unlk_a7_case(const char *name, bool supervisor, uint32_t sp, uint32_t popped) {
    reset(name);
    g_m68k.flag_S = supervisor; g_m68k.usp = 0x11111111u; g_m68k.ssp = 0x22222222u;
    g_m68k.a[7] = sp; put32(sp, popped);
    unlk_a7();
    CHECK(g_m68k.a[7] == popped);   /* not popped + 4 */
    CHECK(g_m68k.flag_S == supervisor && g_m68k.usp == 0x11111111u && g_m68k.ssp == 0x22222222u);
    CHECK(log_count == 1 && log_kind[0] == 'L' && log_addr[0] == (sp & 0xFFFFFFu));
}
static void nbcd_case(const char *name, void (*fn)(void), unsigned reg, uint32_t before, uint32_t after,
                      uint32_t ea, uint8_t value, bool x, uint8_t result, bool carry, bool zero) {
    reset(name);
    g_m68k.a[reg] = before; g_m68k.flag_X = x; g_m68k.flag_Z = true; memory[map(ea)] = value;
    fn();
    CHECK(g_m68k.a[reg] == after);
    CHECK(memory[map(ea)] == result && memory[map(ea - 1)] == 0xEE && memory[map(ea + 1)] == 0xEE);
    CHECK(g_m68k.flag_C == carry && g_m68k.flag_X == carry && g_m68k.flag_Z == zero);
    CHECK(log_count == 2 && log_kind[0] == 'r' && log_kind[1] == 'w' && log_addr[0] == ea && log_addr[1] == ea);
}
static void nbcd_form(const char *name, void (*fn)(void), unsigned reg, uint32_t before, uint32_t after, uint32_t ea) {
    nbcd_case(name, fn, reg, before, after, ea, 0x25, false, 0x75, true, false);
    nbcd_case(name, fn, reg, before, after, ea, 0x00, false, 0x00, false, true);   /* Z is kept */
    nbcd_case(name, fn, reg, before, after, ea, 0x00, true, 0x99, true, false);
}
static void address_case(const char *name, void (*fn)(void), unsigned src_reg, uint32_t read_at,
                         unsigned size, uint32_t value, uint32_t expected_src, uint32_t expected_a0) {
    reset(name);
    g_m68k.a[0] = 0x00FF8020u; g_m68k.a[1] = 0x00FF8060u;
    if (size == 2) put16(read_at, (uint16_t)value); else put32(read_at, value);
    fn();
    CHECK(g_m68k.a[0] == expected_a0);
    if (src_reg != 0) CHECK(g_m68k.a[src_reg] == expected_src);
    CHECK(log_count == 1 && log_kind[0] == (size == 2 ? 'R' : 'L') && log_addr[0] == read_at);
}
int main(void) {
    reset("unlk_a6");
    g_m68k.a[6] = 0x00FF8100u; g_m68k.a[7] = 0x00FF9000u; put32(0xFF8100u, 0x00FF8200u);
    unlk_a6();
    CHECK(g_m68k.a[6] == 0x00FF8200u && g_m68k.a[7] == 0x00FF8104u);
    unlk_a7_case("unlk_a7 supervisor", true, 0x00FF8100u, 0x00FF8200u);
    unlk_a7_case("unlk_a7 user", false, 0x00FF4100u, 0x00FF4200u);
    unlk_a7_case("unlk_a7 24-bit alias", true, 0xABFF8100u, 0xCDFF8200u);
    unlk_a7_case("unlk_a7 odd value", true, 0x00FF8100u, 0x00FF8201u);

    nbcd_form("nbcd (a0)", nbcd_ind, 0, 0x00FF8010u, 0x00FF8010u, 0xFF8010u);
    nbcd_form("nbcd (a0)+", nbcd_pi, 0, 0x00FF8010u, 0x00FF8011u, 0xFF8010u);
    nbcd_form("nbcd -(a0)", nbcd_pd, 0, 0x00FF8011u, 0x00FF8010u, 0xFF8010u);
    nbcd_form("nbcd (a7)+", nbcd_pi7, 7, 0x00FF8010u, 0x00FF8012u, 0xFF8010u);
    nbcd_form("nbcd -(a7)", nbcd_pd7, 7, 0x00FF8012u, 0x00FF8010u, 0xFF8010u);

    /* Aliased: A0 is updated by the source EA first, then A0 +/- source. A0 = $00FF8020. */
    address_case("adda.w (a0)+,a0", adda_w_pi, 0, 0xFF8020u, 2, 0x8002u, 0, 0x00FF8022u - 0x7FFEu);
    address_case("adda.w -(a0),a0", adda_w_pd, 0, 0xFF801Eu, 2, 0x0102u, 0, 0x00FF801Eu + 0x0102u);
    address_case("adda.l (a0)+,a0", adda_l_pi, 0, 0xFF8020u, 4, 0x80000010u, 0, 0x00FF8024u + 0x80000010u);
    address_case("adda.l -(a0),a0", adda_l_pd, 0, 0xFF801Cu, 4, 0x00000100u, 0, 0x00FF801Cu + 0x00000100u);
    address_case("suba.w (a0)+,a0", suba_w_pi, 0, 0xFF8020u, 2, 0x8002u, 0, 0x00FF8022u + 0x7FFEu);
    address_case("suba.w -(a0),a0", suba_w_pd, 0, 0xFF801Eu, 2, 0x0102u, 0, 0x00FF801Eu - 0x0102u);
    address_case("suba.l (a0)+,a0", suba_l_pi, 0, 0xFF8020u, 4, 0x00000100u, 0, 0x00FF8024u - 0x00000100u);
    address_case("suba.l -(a0),a0", suba_l_pd, 0, 0xFF801Cu, 4, 0x80000010u, 0, 0x00FF801Cu - 0x80000010u);
    /* Non-aliased controls: A1 is the source register, A1 = $00FF8060. */
    address_case("adda.w (a1)+,a0", adda_w_pi_a1, 1, 0xFF8060u, 2, 0xFFFEu, 0x00FF8062u, 0x00FF8020u - 2u);
    address_case("adda.l -(a1),a0", adda_l_pd_a1, 1, 0xFF805Cu, 4, 0x00000100u, 0x00FF805Cu, 0x00FF8120u);
    address_case("suba.w -(a1),a0", suba_w_pd_a1, 1, 0xFF805Eu, 2, 0x8000u, 0x00FF805Eu, 0x00FF8020u + 0x8000u);
    address_case("suba.l (a1)+,a0", suba_l_pi_a1, 1, 0xFF8060u, 4, 0x00000020u, 0x00FF8064u, 0x00FF8000u);

    reset("movep.w");
    g_m68k.a[0] = 0x00FF8040u; g_m68k.d[0] = 0xCAFEBABEu;
    memory[0x8044] = 0x12; memory[0x8046] = 0x34;
    movep_w();
    CHECK(g_m68k.d[0] == 0xCAFE1234u && g_m68k.a[0] == 0x00FF8040u);
    CHECK(log_count == 2);
    for (unsigned i = 0; i < 2; i++) CHECK(log_kind[i] == 'r' && log_addr[i] == 0xFF8044u + 2 * i);

    reset("movep.l");
    g_m68k.a[0] = 0x00FF8040u; g_m68k.d[0] = 0xCAFEBABEu;
    memory[0x8044] = 0x12; memory[0x8046] = 0x34; memory[0x8048] = 0x56; memory[0x804A] = 0x78;
    movep_l();
    CHECK(g_m68k.d[0] == 0x12345678u && g_m68k.a[0] == 0x00FF8040u);
    CHECK(log_count == 4);
    for (unsigned i = 0; i < 4; i++) CHECK(log_kind[i] == 'r' && log_addr[i] == 0xFF8044u + 2 * i);
    return 0;
}
'''
        c_file = self.root / 'sequencing.c'
        exe = self.root / ('sequencing.exe' if sys.platform == 'win32' else 'sequencing')
        c_file.write_text(source, encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        build = subprocess.run([compiler, '-std=c17', '-O2', '-Wall', '-Wextra', '-fsanitize=undefined',
                                '-fsanitize-undefined-trap-on-error', '-I', str(repo / 'include'), '-I', str(self.root),
                                str(c_file), '-o', str(exe)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_timing_pilot_brackets_only_approved_instruction_forms(self):
        """--instrument-timing restricts brackets to the narrow pilot forms: DBRA
        (not conditional DBcc, with its third, condition-true path) and
        ADDQ.W #imm,Dn (not other sizes or destinations)."""
        labels = {0x202: 'loc_000202'}

        def translated(mnemonic, operands, raw, instrumented):
            translator = M68KTranslator(None, labels, instrument_timing=instrumented)
            return '\n'.join(translator.translate_instruction(
                0x200, mnemonic, operands, raw, 0x200, 0x208))

        # DBRA (the 68000 always form) closes the interval on both exits, before
        # the transfer, with the taken and expired cycle counts.
        dbra = translated('dbra', 'd1, $202', bytes.fromhex('51c90000'), True)
        self.assertIn('bus_insn_begin(func_table_logical_pc(512));', dbra)
        self.assertIn('bus_insn_end(func_table_logical_pc(514), 10u); goto loc_000202;', dbra)
        self.assertIn('bus_insn_end(func_table_logical_pc(516), 14u);', dbra)
        self.assertEqual(dbra.count('bus_insn_begin'), 1)

        # ADDQ.W #imm,Dn charges its 4 CPU cycles at the end boundary.
        addq = translated('addq.w', '#$1, d0', bytes.fromhex('5240'), True)
        self.assertIn('bus_insn_begin(func_table_logical_pc(512));', addq)
        self.assertIn('bus_insn_end(func_table_logical_pc(514), 4u);', addq)

        # DBT stays uninstrumented (like other conditional DBcc forms), and DBF
        # (which Capstone decodes as dbra) is rejected, so neither can leave a
        # timing interval open.
        dbt = translated('dbt', 'd1, $204', bytes.fromhex('50c90002'), True)
        self.assertNotIn('bus_insn_begin', dbt)
        self.assertIn('M68K_CC_T', dbt)
        with self.assertRaises(TranslationError):
            translated('dbf', 'd1, $204', bytes.fromhex('51c90002'), True)

        # Emitted conditional DBcc variants and the unsupported ADDQ forms
        # emit byte-identical legacy output with no brackets.
        for mnemonic, operands, raw in (
            ('dbcc', 'd1, $204', bytes.fromhex('54c90002')),
            ('dbeq', 'd1, $204', bytes.fromhex('57c90002')),
            ('dbgt', 'd1, $204', bytes.fromhex('5ec90002')),
            ('addq.w', '#$1, a0', bytes.fromhex('5248')),
            ('addq.w', '#$1, $100', bytes.fromhex('52780100')),
            ('addq.l', '#$1, d0', bytes.fromhex('5280')),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                instrumented = translated(mnemonic, operands, raw, True)
                legacy = translated(mnemonic, operands, raw, False)
                self.assertNotIn('bus_insn', instrumented)
                self.assertEqual(instrumented, legacy)

    def test_timing_brackets_add_w_postinc_to_dn_only_and_leaves_neighbours_legacy(self):
        """--instrument-timing brackets ADD.W (An)+,Dn (8 CPU cycles: the word-read beat is charged at 4, so the
        end boundary adds 4) and nothing else. Neighbouring ADD forms keep legacy emission byte for byte, and
        default emission (no flags) never contains a bracket."""
        def translated(mnemonic, operands, raw, instrumented=None):
            kwargs = {} if instrumented is None else {'instrument_timing': instrumented}
            translator = M68KTranslator(None, {}, **kwargs)
            return '\n'.join(translator.translate_instruction(0x200, mnemonic, operands, raw, 0x200, 0x202))

        # Exact form: begin before the operation, end after it with the next logical PC and 4 extra cycles.
        timed = translated('add.w', '(a0)+, d0', bytes.fromhex('d058'), True)
        legacy = translated('add.w', '(a0)+, d0', bytes.fromhex('d058'), False)
        begin = 'bus_insn_begin(func_table_logical_pc(512)); '
        end = ' bus_insn_end(func_table_logical_pc(514), 4u);'
        self.assertIn(begin, timed)
        self.assertIn(end, timed)
        self.assertEqual(timed.count('bus_insn_begin'), 1)
        self.assertEqual(timed.replace(begin, '').replace(end, ''),
                         legacy.replace('m68k_insn_defer_begin(); ', '').replace(' m68k_insn_defer_end();', ''))
        self.assertNotIn('bus_insn', legacy)

        # Untimed neighbours: other source EAs, other sizes, other destinations, and ADDA.
        for mnemonic, operands, raw in (
            ('add.w', '(a0), d0', bytes.fromhex('d050')),        # (An) source
            ('add.w', '-(a0), d0', bytes.fromhex('d060')),       # -(An) source
            ('add.w', 'd1, d0', bytes.fromhex('d041')),          # Dn source
            ('add.l', '(a0)+, d0', bytes.fromhex('d098')),       # long size
            ('add.b', '(a0)+, d0', bytes.fromhex('d018')),       # byte size
            ('add.w', 'd0, (a1)+', bytes.fromhex('d159')),       # memory destination
            ('adda.w', '(a0)+, a0', bytes.fromhex('d0d8')),      # address register destination
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                instrumented = translated(mnemonic, operands, raw, True)
                self.assertNotIn('bus_insn', instrumented)
                self.assertEqual(instrumented, translated(mnemonic, operands, raw, False))

        # Default emission: no timing flags means no brackets, identical to instrument_timing=False.
        default = translated('add.w', '(a0)+, d0', bytes.fromhex('d058'))
        self.assertNotIn('bus_insn', default)
        self.assertEqual(default, legacy)

    def test_call_timing_is_a_separate_opt_in_for_jsr_abs_l_bsr_and_rts(self):
        """--instrument-call-timing times only JSR (xxx).L (20), BSR.B/.W (18) and RTS (16), charging
        the cycles left after the two 4-cycle stack beats, and is independent of the pilot flag."""
        def translated(mnemonic, operands, raw, **flags):
            translator = M68KTranslator(None, {}, **flags)
            return chr(10).join(translator.translate_instruction(
                0x200, mnemonic, operands, raw, 0x200, 0x300))

        pc = 'func_table_logical_pc(0x000200u)'
        cases = (
            ('jsr', '$1000', bytes.fromhex('4eb900001000'), 'func_table_jsr_timed(0x00001000u, '
             'func_table_logical_pc(0x000206), ' + pc + ', 12u);'),
            ('bsr.b', '$206', bytes.fromhex('6104'), 'func_table_jsr_timed(func_table_logical_pc(0x00000206u), '
             'func_table_logical_pc(0x000202), ' + pc + ', 10u);'),
            ('bsr.w', '$212', bytes.fromhex('61000010'), 'func_table_jsr_timed(func_table_logical_pc(0x00000212u), '
             'func_table_logical_pc(0x000204), ' + pc + ', 10u);'),
            ('rts', '', bytes.fromhex('4e75'), 'func_table_rts_timed_checked(' + pc + ', 8u); return; }'),
        )
        for mnemonic, operands, raw, expected in cases:
            with self.subTest(mnemonic=mnemonic):
                timed = translated(mnemonic, operands, raw, instrument_call_timing=True)
                self.assertIn(expected, timed)
                self.assertNotIn('bus_insn', timed)   # the helpers own begin/end
                # An odd-A7 fault is raised before the helper opens its interval.
                self.assertLess(timed.index('m68k_address_error('), timed.index('_timed'))
                legacy = translated(mnemonic, operands, raw)
                self.assertNotIn('_timed', legacy)
                self.assertNotIn('bus_insn', legacy)
                # The existing pilot flag alone never touches these forms.
                self.assertEqual(translated(mnemonic, operands, raw, instrument_timing=True), legacy)
                # Both flags together equal the call flag alone for these forms.
                self.assertEqual(translated(mnemonic, operands, raw, instrument_timing=True,
                                            instrument_call_timing=True), timed)
        # Other call forms keep byte-identical legacy emission (no 16/18-cycle claim for them).
        for mnemonic, operands, raw in (
            ('jsr', '$1000', bytes.fromhex('4eb81000')),       # JSR abs.w
            ('jsr', '(a0)', bytes.fromhex('4e90')),
            ('jsr', '$20c(pc)', bytes.fromhex('4eba000a')),
            ('rtr', '', bytes.fromhex('4e77')),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                self.assertEqual(translated(mnemonic, operands, raw, instrument_call_timing=True),
                                 translated(mnemonic, operands, raw))

    def test_bne_timing_brackets_both_sizes_and_paths_under_the_pilot_flag(self):
        """BNE.B/.W (--instrument-timing only): 10 cycles taken, 8 (B) / 12 (W) not taken, no operand
        beats to subtract. The interval opens before the condition and closes once per path, before the
        goto / tail dispatch, with full logical PCs. The long form and the call flag are untouched."""
        def translated(mnemonic, operands, raw, labels, **flags):
            translator = M68KTranslator(None, labels, **flags)
            return chr(10).join(translator.translate_instruction(
                0x200, mnemonic, operands, raw, 0x200, 0x210))

        pc = 'bus_insn_begin(func_table_logical_pc(0x200)); if (M68K_CC_NE) {'
        local = {0x206: 'loc_000206'}
        for mnemonic, raw, target, fall, not_taken in (
            ('bne.b', bytes.fromhex('6604'), 'func_table_logical_pc(0x00000206u)', 0x202, 8),
            ('bne.w', bytes.fromhex('66000004'), 'func_table_logical_pc(0x00000206u)', 0x204, 12),
        ):
            with self.subTest(mnemonic=mnemonic, form='local'):
                code = translated(mnemonic, '$206', raw, local, instrument_timing=True)
                self.assertEqual(code.strip(),
                    f'bus_insn_begin(func_table_logical_pc(512)); if (M68K_CC_NE) {{ bus_insn_end({target}, 10u); '
                    f'goto loc_000206; }} bus_insn_end(func_table_logical_pc({fall}), {not_taken}u);')
                self.assertEqual(code.count('bus_insn_begin'), 1)
                self.assertEqual(code.count('bus_insn_end'), 2)
                self.assertLess(code.index('bus_insn_begin'), code.index('M68K_CC_NE'))
                self.assertLess(code.index('bus_insn_end'), code.index('goto'))
            with self.subTest(mnemonic=mnemonic, form='non-local'):
                far = raw[:1] + b' ' + raw[2:] if len(raw) == 2 else raw[:3] + b' '   # target $222
                target = 'func_table_logical_pc(0x00000222u)'
                code = translated(mnemonic, '$222', far, {}, instrument_timing=True)
                self.assertIn(f'bus_insn_end({target}, 10u); {{ func_table_call({target}); return; }} }}', code)
                self.assertTrue(code.endswith(f'bus_insn_end(func_table_logical_pc({fall}), {not_taken}u);'))
                self.assertLess(code.index('bus_insn_end'), code.index('func_table_call'))
            with self.subTest(mnemonic=mnemonic, form='default and other flags'):
                legacy = translated(mnemonic, '$206', raw, local)
                self.assertEqual(legacy.strip(), 'if (M68K_CC_NE) goto loc_000206;')
                self.assertEqual(translated(mnemonic, '$206', raw, local, instrument_call_timing=True), legacy)
        # The 68020 long form is not timed.
        self.assertNotIn('bus_insn', translated('bne.l', '$206', bytes.fromhex('66FF00000004'), local,
                                                instrument_timing=True))

    def test_every_ordinary_bcc_and_even_bra_is_timed_under_the_pilot_flag(self):
        """All 14 Bcc conditions: 10 taken, 8 (.B) / 12 (.W) not taken. Even-target BRA.B/.W: 10.
        A byte displacement of $FF is an odd 68000 target: untaken is timed, taken faults inside the
        interval. Odd BRA, the long forms, calls, JMP, conditional DBcc and MOVEA stay as they were."""
        local = {0x206: 'loc_000206'}

        def translated(mnemonic, operands, raw, labels=local, **flags):
            translator = M68KTranslator(None, labels, **flags)
            return '\n'.join(translator.translate_instruction(
                0x200, mnemonic, operands, bytes.fromhex(raw), 0x200, 0x210)).strip()

        def pc(value):
            return f'func_table_logical_pc({value})'

        begin = f'bus_insn_begin({pc(512)}); '
        target = pc('0x00000206u')
        for code, (suffix, macro) in zip(range(2, 16), M68KTranslator.CC_MAP.items()):
            for size, raw, fall, cycles in (('b', f'{0x60 + code:02x}04', 0x202, 8),
                                            ('w', f'{0x60 + code:02x}000004', 0x204, 12)):
                with self.subTest(condition=suffix, size=size):
                    mnemonic = f'b{suffix}.{size}'
                    self.assertEqual(translated(mnemonic, '$206', raw, instrument_timing=True),
                                     f'{begin}if ({macro}) {{ bus_insn_end({target}, 10u); goto loc_000206; }} '
                                     f'bus_insn_end({pc(fall)}, {cycles}u);')
                    for flags in ({}, {'instrument_call_timing': True}):
                        self.assertEqual(translated(mnemonic, '$206', raw, **flags),
                                         f'if ({macro}) goto loc_000206;')
            with self.subTest(condition=suffix, size='$ff'):
                raw = f'{0x60 + code:02x}ff'
                legacy = translated(f'b{suffix}.b', '$201', raw)
                self.assertIn('m68k_address_error(', legacy)
                action = legacy[len(f'if ({macro}) '):]
                self.assertEqual(translated(f'b{suffix}.b', '$201', raw, instrument_timing=True),
                                 f'{begin}if ({macro}) {action} bus_insn_end({pc(514)}, 8u);')

        for mnemonic, raw in (('bra.b', '6004'), ('bra.w', '60000004')):
            with self.subTest(mnemonic=mnemonic):
                self.assertEqual(translated(mnemonic, '$206', raw, instrument_timing=True),
                                 f'{begin}bus_insn_end({target}, 10u); goto loc_000206;')
                self.assertEqual(translated(mnemonic, '$206', raw), 'goto loc_000206;')
                self.assertEqual(translated(mnemonic, '$206', raw, instrument_call_timing=True),
                                 'goto loc_000206;')
                traced = translated(mnemonic, '$206', raw, instrument_timing=True, trace_timing=True)
                self.assertTrue(traced.startswith(
                    f'{begin}genrecomp_timing_trace_instruction({pc("0x000200u")}); bus_insn_end('), traced)
        for mnemonic, raw in (('bra.b', '601e'), ('bra.w', '6000001e')):     # leaves the function
            with self.subTest(mnemonic=mnemonic, form='non-local'):
                far = pc('0x00000220u')
                self.assertEqual(translated(mnemonic, '$220', raw, {}, instrument_timing=True),
                                 f'{begin}bus_insn_end({far}, 10u); {{ func_table_call({far}); return; }}')

        for mnemonic, operands, raw in (
            ('bra.b', '$201', '60ff'), ('bra.b', '$207', '6005'), ('bra.w', '$207', '60000005'),
            ('bra.l', '$206', '60ff00000004'), ('beq.l', '$206', '67ff00000004'),
            ('bsr.b', '$206', '6104'), ('bsr.w', '$206', '61000004'), ('jsr', '$206.l', '4eb900000206'),
            ('jmp', '$206.l', '4ef900000206'), ('rts', '', '4e75'), ('dbeq', 'd1, $206', '57c90004'),
            ('movea.w', 'd0, a0', '3040'), ('movea.l', '(a0)+, a1', '2258'),
            ('move.w', 'd0, sr', '46c0'), ('move.w', 'sr, d0', '40c0'), ('move.l', 'a0, usp', '4e60'),
            ('andi.l', '#$1, d0', '028000000001'), ('andi.w', '#$1, (a0)', '02500001'),
            ('andi.b', '#$1, ccr', '023c0001'), ('eor.l', 'd0, d1', 'b181'), ('eor.b', 'd0, d1', 'b101'),
            ('eor.w', 'd0, (a1)', 'b151'),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands, form='untimed'):
                legacy = translated(mnemonic, operands, raw)
                self.assertEqual(translated(mnemonic, operands, raw, instrument_timing=True), legacy)
                self.assertNotIn('bus_insn', legacy)

    def test_fixed_timing_forms_execute_with_the_modelled_bus_beats_and_unchanged_results(self):
        """Every MOVE size/EA pair, LEA, ANDI.B/.W to Dn and EOR.W Dn,Dn: run the default and the timed,
        traced translation from one state. Same CPU state, memory and access sequence; one interval,
        trace call first, every access inside it, and exactly the beats timing.fixed_timing claims."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Fixed-timing execution regression requires GCC or Clang')
        address = 0x1000

        def extension(mode, register, size):
            if mode in (5,) or (mode, register) == (7, 2):
                return [0x0010]
            if mode == 6 or (mode, register) == (7, 3):
                return [0x2804]                                  # d2.l index, displacement 4
            if mode != 7:
                return []
            return {0: [0x2000], 1: [0x00FF, 0x2000], 4: [0, 0x0012] if size == 2 else [0x0012]}[register]

        encodings = []
        for r, s in ((0, 1), (7, 7)):
            sources = [(m, r) for m in range(7)] + [(7, n) for n in range(5)]
            targets = [(m, s) for m in (0, 2, 3, 4, 5, 6)] + [(7, 0), (7, 1)]
            for size in (1, 2, 3):                               # byte, long, word
                for sm, sr in sources:
                    for dm, dr in targets:
                        if size == 1 and sm == 1:
                            continue
                        opcode = size << 12 | dr << 9 | dm << 6 | sm << 3 | sr
                        encodings.append([opcode, *extension(sm, sr, size), *extension(dm, dr, size)])
            for sm, sr in [(2, r), (5, r), (6, r)] + [(7, n) for n in range(4)]:
                encodings.append([0x41C0 | s << 9 | sm << 3 | sr, *extension(sm, sr, 3)])
            encodings += [[0x0200 | r, 0x000F], [0x0240 | r, 0x0F0F], [0xB140 | r << 9 | s]]

        generator = CodeGenerator(None, None, None, str(self.root))
        generator._generate_registration([])
        (self.root / 'recomp_funcs.h').write_text(generator.sources['recomp_funcs.h'])
        disassembler = new_disassembler()
        functions, rows, leads = [], [], 0
        for index, words in enumerate(encodings):
            raw = struct.pack(f'>{len(words)}H', *words)
            decoded = decode_instruction(disassembler, raw, address)
            self.assertIsNotNone(decoded, raw.hex())
            mnemonic, operands, size, decoded_raw = decoded
            self.assertEqual((size, bytes(decoded_raw)), (len(raw), raw), raw.hex())
            model = fixed_timing(words[0])
            self.assertIsNotNone(model, raw.hex())
            total, beats = model
            self.assertGreaterEqual(total - 4 * beats, 0, raw.hex())
            for name, flags in (('plain', {}), ('timed', dict(instrument_timing=True, trace_timing=True))):
                body = M68KTranslator(None, {}, **flags).translate_instruction(
                    address, mnemonic, operands, raw, address, address + size)
                functions.append(f'static void {name}_{index}(void) {{\n' + '\n'.join(body) + '\n}')
            leading = pre_operand_cycles(words[0])
            self.assertGreaterEqual(total - 4 * beats - leading, 0, raw.hex())
            leads += bool(leading)
            rows.append(f'{{ plain_{index}, timed_{index}, {address + size}u, {beats}u, '
                        f'{total - 4 * beats - leading}u, {leading}u, "{raw.hex()} {mnemonic} {operands}" }},')

        harness = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <string.h>
#include "recomp_funcs.h"
static uint8_t memory[0x10000];
static struct { uint32_t address, value, kind; } trail[2][32];
static unsigned run, accesses[2], begins, ends, marks, outside, extra_seen, live, advances, lead_seen, misplaced;
static uint32_t next_seen, begin_pc, mark_pc;
static void note(uint32_t address, uint32_t value, uint32_t kind) {
    unsigned n = accesses[run]++;
    if (n < 32) { trail[run][n].address = address; trail[run][n].value = value; trail[run][n].kind = kind; }
    if (run && (!live || !marks)) outside++;
}
uint8_t bus_read8(uint32_t a) { uint8_t v = memory[a & 0xFFFF]; note(a, v, 1); return v; }
uint16_t bus_read16(uint32_t a) {
    uint16_t v = (uint16_t)(memory[a & 0xFFFF] << 8 | memory[(a + 1) & 0xFFFF]);
    note(a, v, 2); return v;
}
uint32_t bus_read32(uint32_t a) { uint32_t hi = bus_read16(a); return hi << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { note(a, v, 3); memory[a & 0xFFFF] = v; }
void bus_write16(uint32_t a, uint16_t v) {
    note(a, v, 4); memory[a & 0xFFFF] = (uint8_t)(v >> 8); memory[(a + 1) & 0xFFFF] = (uint8_t)v;
}
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { begins++; live = 1; begin_pc = pc; }
void bus_insn_advance(unsigned cycles) {
    advances++; lead_seen = cycles;
    if (!live || !marks || accesses[run]) misplaced++;
}
void bus_insn_end(uint32_t pc, unsigned extra) { ends++; live = 0; next_seen = pc; extra_seen = extra; }
void genrecomp_timing_trace_instruction(uint32_t pc) { if (live && !accesses[run]) marks++; mark_pc = pc; }
@FUNCTIONS@
static const struct { void (*plain)(void); void (*timed)(void); uint32_t next; unsigned beats, extra, lead;
                      const char *name; } cases[] = {
@ROWS@
};
static void reset(void) {
    for (unsigned i = 0; i < sizeof memory; i++) memory[i] = (uint8_t)(i * 7 + 3);
    memset(&g_m68k, 0, sizeof g_m68k);
    func_table_init(); m68k_set_sr(0x2715);
    for (unsigned i = 0; i < 8; i++) { g_m68k.d[i] = 0x89AB0000u + i * 0x112u; g_m68k.a[i] = 0x3000u + i * 0x200u; }
    g_m68k.d[2] = 4;
}
int main(void) {
    static uint8_t plain_memory[0x10000];
    int failures = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        M68kContext plain_state;
        accesses[0] = accesses[1] = begins = ends = marks = outside = live = 0;
        advances = lead_seen = misplaced = 0;
        memset(trail, 0, sizeof trail);
        run = 0; reset(); cases[i].plain();
        memcpy(&plain_state, &g_m68k, sizeof g_m68k); memcpy(plain_memory, memory, sizeof memory);
        if (begins || marks || advances) failures++;
        run = 1; reset(); cases[i].timed();
        int same = !memcmp(&plain_state, &g_m68k, sizeof g_m68k) && !memcmp(plain_memory, memory, sizeof memory)
                   && accesses[0] == accesses[1] && !memcmp(trail[0], trail[1], sizeof trail[0]);
        if (!same || begins != 1 || ends != 1 || marks != 1 || outside || accesses[1] != cases[i].beats
            || extra_seen != cases[i].extra || next_seen != cases[i].next || begin_pc != 0x1000u || mark_pc != 0x1000u
            || advances != (cases[i].lead != 0) || lead_seen != cases[i].lead || misplaced) {
            printf("%s: same=%d begins=%u ends=%u marks=%u outside=%u beats=%u/%u extra=%u/%u\n", cases[i].name,
                   same, begins, ends, marks, outside, accesses[1], cases[i].beats, extra_seen, cases[i].extra);
            failures++;
        }
    }
    printf("cases=%u failures=%d\n", (unsigned)(sizeof cases / sizeof cases[0]), failures);
    return failures != 0;
}
'''
        source = self.root / 'fixed.c'
        source.write_text(harness.replace('@FUNCTIONS@', '\n'.join(functions)).replace('@ROWS@', '\n'.join(rows)))
        repo = Path(__file__).resolve().parents[2]
        exe = self.root / ('fixed.exe' if sys.platform == 'win32' else 'fixed')
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), str(source),
                                str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=180)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout[-4000:] + run.stderr)
        self.assertIn(f'cases={len(encodings)} failures=0', run.stdout)
        self.assertGreater(leads, 0)

    # Records every interval, trace call and bus beat. The interval stubs enforce what bus.c enforces,
    # through g_m68k.insn_live, which m68k_address_error() clears when it abandons an interval.
    INTERVAL_C_SOURCE = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include "recomp_funcs.h"
static uint8_t rom[0x10000], ram[0x10000];
static unsigned hv_reads;
void genrecomp_timing_trace_instruction(uint32_t pc) { printf("T %06X\n", (unsigned)pc); }
void bus_insn_begin(uint32_t pc) {
    if (g_m68k.insn_live) { puts("FATAL begin inside a live interval"); exit(4); }
    g_m68k.insn_live = true; printf("B %06X\n", (unsigned)pc);
}
void bus_insn_end(uint32_t pc, unsigned extra) {
    if (!g_m68k.insn_live) { puts("FATAL end without a live interval"); exit(4); }
    g_m68k.insn_live = false; printf("E %06X %u\n", (unsigned)pc, extra);
}
void bus_insn_advance(unsigned cycles) {
    if (!g_m68k.insn_live) { puts("FATAL advance without a live interval"); exit(4); }
    printf("V %u\n", cycles);
}
static uint8_t peek(uint32_t a) { a &= 0xFFFFFF; return a >= 0xFF0000 ? ram[a & 0xFFFF] : (a < 0x10000 ? rom[a] : 0); }
static void beat(void) { printf("%s\n", g_m68k.insn_live ? "A" : "OUTSIDE"); }
uint8_t bus_read8(uint32_t a) { beat(); return peek(a); }
uint16_t bus_read16(uint32_t a) {
    beat();
    if ((a & 0xFFFFFF) == 0xC00008) return (uint16_t)(++hv_reads / 3 << 8);   /* V changes every third read */
    return (uint16_t)(peek(a) << 8 | peek(a + 1));
}
uint32_t bus_read32(uint32_t a) { uint32_t hi = bus_read16(a); return hi << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { beat(); a &= 0xFFFFFF; if (a >= 0xFF0000) ram[a & 0xFFFF] = v; }
void bus_write16(uint32_t a, uint16_t v) {
    beat(); a &= 0xFFFFFF;
    if (a == 0xFFFFFE || (a == 0xFF0002 && v == 0x600D)) {
        printf("DONE %u %u\n", (unsigned)(ram[0] << 8 | ram[1]), hv_reads); exit(0);
    }
    if (a >= 0xFF0000) { ram[a & 0xFFFF] = (uint8_t)(v >> 8); ram[(a + 1) & 0xFFFF] = (uint8_t)v; }
}
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    FILE *file = fopen(argv[1], "rb");
    if (!file || !fread(rom, 1, sizeof rom, file)) return 2;
    fclose(file);
    func_table_init(); m68k_address_error_reset(); recomp_register_all();
    m68k_set_sr(0x2700); g_m68k.a[7] = g_m68k.ssp = 0xFF8000;
    func_table_call((uint32_t)strtoul(argv[2], NULL, 16));
    return 3;
}
'''

    def build_interval_program(self, compiler, rom, config, timing=('--instrument-timing', '--instrument-call-timing')):
        """CLI generation with tracing and timing, compiled against the recording harness."""
        path = self.root / 'interval.json'
        path.write_text(json.dumps(config))
        output = self.root / 'interval'
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')), str(rom), '-o',
                              str(output), '-c', str(path), *timing, '--trace-timing'],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        source = output / 'harness.c'
        source.write_text(self.INTERVAL_C_SOURCE)
        repo = Path(__file__).resolve().parents[2]
        exe = output / ('interval.exe' if sys.platform == 'win32' else 'interval')
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'),
                                *map(str, sorted(output.glob('*.c'))), str(repo / 'src/m68k.c'),
                                str(repo / 'src/func_table.c'), str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        return output, exe

    def test_timed_fetch_and_data_faults_abandon_the_interval(self):
        """Untaken Bcc.B $FF completes; taken, it raises vector 3 with the interval abandoned, as does an
        odd read inside a timed MOVE. The handler's own intervals then open normally."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Timed fault execution regression requires GCC or Clang')
        done = '33fc000100fffffe' '60fe'
        rom = self.image({0x200: '7000' '66ff' '67ff' '4e75',
                          0x220: '41f900ff0001' '3010' '4e75',
                          0x240: done}, {3: 0x240})
        _, exe = self.build_interval_program(compiler, rom, {'seeds': {'0x220': 'odd_read'}})

        def events(entry):
            run = subprocess.run([str(exe), str(rom), entry], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            return run.stdout.splitlines()

        # Frame writes (7 beats) and the vector read (2) are exception processing, outside any interval.
        handler = ['OUTSIDE'] * 9 + ['B 000240', 'T 000240', 'V 12', 'A']      # MOVE.W #imm,abs.L
        self.assertEqual(events('200')[:-1], [
            'B 000200', 'T 000200', 'E 000202 4',
            'B 000202', 'T 000202', 'E 000204 8',
            'B 000204', 'T 000204', *handler])
        self.assertEqual(events('220')[:-1], [
            'B 000220', 'T 000220', 'E 000226 12',
            'B 000226', 'T 000226', *handler])

    def test_standalone_timing_probe_is_fully_timed_on_its_nominal_paths(self):
        """tools/validation/make_timing_rom.py: every instruction has an inline interval with the trace
        call straight after begin, no beat falls outside one, and the marked loop costs 152 cycles."""
        validation = Path(__file__).resolve().parents[1] / 'validation'
        if not (validation / 'make_timing_rom.py').is_file():
            self.skipTest('tools/validation/make_timing_rom.py is not present in this tree')
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Timing-probe execution regression requires GCC or Clang')
        with mock.patch.object(sys, 'path', [str(validation), *sys.path]):
            import make_timing_rom
        data, config, labels = make_timing_rom.build_rom()
        rom = self.root / 'probe.bin'
        rom.write_bytes(data)
        output, exe = self.build_interval_program(compiler, rom, config, timing=('--require-timing',))

        statements = [line for path in sorted(output.glob('recomp_*.c')) for line in path.read_text().splitlines()
                      if 'genrecomp_timing_trace_instruction(' in line]
        self.assertTrue(statements)
        for line in statements:
            self.assertRegex(line, r'^    bus_insn_begin\([^;]*\); genrecomp_timing_trace_instruction\(')

        # Entry $200 reads the version byte (memory: ROM data, so zero low nibble and no TMSS write).
        run = subprocess.run([str(exe), str(rom), '200'], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        lines = run.stdout.splitlines()
        self.assertRegex(lines[-1], r'^DONE 10 \d+$')
        live = None
        cycles = 0
        marks = []
        for index, line in enumerate(lines[:-1]):
            kind, *fields = line.split()
            if kind == 'B':
                self.assertIsNone(live)
                live = fields[0]
                self.assertEqual(lines[index + 1], f'T {live}')
                marks.append((int(live, 16), cycles))
            elif kind == 'A':
                self.assertIsNotNone(live)
                cycles += 4
            elif kind == 'V':
                self.assertEqual(lines[index - 1], f'T {live}')    # before the first beat
                cycles += int(fields[0])
            elif kind == 'E':
                self.assertIsNotNone(live)
                cycles += int(fields[1])
                live = None
            else:
                self.assertEqual((kind, fields), ('T', [live]))
        first = {}
        for pc, at in marks:
            first.setdefault(pc, at)
        self.assertEqual(first[labels['cycle_end']] - first[labels['cycle_start']], 152)
        self.assertIn(labels['hv_changed'], first)
        # MOVE.W $C00008.l,D0: 8 cycles, the read beat, then the remaining 4 of 16.
        poll = lines.index(f'B {labels["hv_poll"]:06X}')
        self.assertEqual([l.split()[0] for l in lines[poll:poll + 5]], ['B', 'T', 'V', 'A', 'E'])
        self.assertEqual((lines[poll + 2], lines[poll + 4].split()[2]), ('V 8', '4'))

    def test_leading_move_cycles_are_advanced_before_the_first_beat(self):
        """timing.pre_operand_cycles becomes bus_insn_advance inside the interval and leaves the
        end boundary charging only the remainder; other forms and default output have none."""
        for mnemonic, operands, raw, leading, extra in (
            ('move.w', '$c00008.l, d0', '303900c00008', 8, 4),
            ('move.l', '$ff0000.l, d0', '203900ff0000', 8, 4),
            ('move.w', 'd0, $ff0000.l', '33c000ff0000', 8, 4),
            ('move.w', '#$1, $ff0000.l', '33fc000100ff0000', 12, 4),
            ('move.l', '#$1, $ff0000.l', '23fc0000000100ff0000', 16, 4),
            ('move.w', '(a0), d0', '3010', 0, 4),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands):
                def translated(**flags):
                    return '\n'.join(M68KTranslator(None, {}, **flags).translate_instruction(
                        0x200, mnemonic, operands, bytes.fromhex(raw), 0x200, 0x210))
                code = translated(instrument_timing=True, trace_timing=True)
                self.assertEqual(code.count('bus_insn_advance'), 1 if leading else 0)
                if leading:
                    self.assertIn(f'0x000200u)); bus_insn_advance({leading}u); ', code)
                self.assertTrue(code.endswith(f', {extra}u);'), code)
                self.assertNotIn('bus_insn', translated())

    def test_require_timing_enables_both_timing_flags_and_rejects_untimed_instructions(self):
        def translated(mnemonic, operands, raw, **flags):
            return M68KTranslator(None, {}, **flags).translate_instruction(
                0x200, mnemonic, operands, bytes.fromhex(raw), 0x200, 0x210)

        both = dict(instrument_timing=True, instrument_call_timing=True)
        for mnemonic, operands, raw in (
            ('moveq', '#$1, d0', '7001'), ('move.w', 'd0, d1', '3200'), ('beq.b', '$206', '6704'),
            ('beq.b', '$201', '67ff'), ('bra.b', '$206', '6004'), ('dbra', 'd0, $200', '51c8fffe'),
            ('jsr', '$1000.l', '4eb900001000'), ('bsr.b', '$206', '6104'), ('rts', '', '4e75'),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands, form='timed'):
                self.assertEqual(translated(mnemonic, operands, raw, require_timing=True),
                                 translated(mnemonic, operands, raw, **both))
        # A static odd target leaves only the abort path: accepted, emitted as without the requirement.
        for mnemonic, operands, raw in (
            ('bra.b', '$201', '60ff'), ('bra.w', '$207', '60000005'), ('bsr.b', '$201', '61ff'),
            ('bsr.w', '$207', '61000005'), ('dbra', 'd0, $201', '51c8ffff'), ('jsr', '$201.l', '4eb900000201'),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands, form='abort only'):
                code = translated(mnemonic, operands, raw, require_timing=True)
                self.assertEqual(code, translated(mnemonic, operands, raw, **both))
                self.assertIn('m68k_address_error(', code[-1])
                self.assertNotIn('bus_insn', code[-1])
        for mnemonic, operands, raw in (
            ('nop', '', '4e71'), ('movea.w', 'd0, a0', '3040'), ('add.w', 'd1, d0', 'd041'),
            ('dbeq', 'd0, $200', '57c8fffe'), ('dbeq', 'd0, $201', '57c8ffff'),
            ('jsr', '(a0)', '4e90'), ('jsr', '$201.w', '4eb80201'), ('jsr', '$207(pc)', '4eba0005'),
            ('jmp', '(a0)', '4ed0'), ('jmp', '$201.l', '4ef900000201'), ('rte', '', '4e73'),
        ):
            with self.subTest(mnemonic=mnemonic, operands=operands, form='untimed'):
                translated(mnemonic, operands, raw, **both)       # translatable without the requirement
                with self.assertRaisesRegex(TranslationError, r'\$000200: .*no nominal timing rule'):
                    translated(mnemonic, operands, raw, require_timing=True)

    def test_require_timing_cli_covers_rom_and_ram_code_and_fails_without_output(self):
        def generate(code, name, *flags):
            config = self.root / f'{name}.json'
            config.write_text(json.dumps(self.TRACE_CONFIG))
            output = self.root / name
            run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')),
                                  str(self.image(code)), '-o', str(output), '-c', str(config), *flags],
                                 capture_output=True, text=True)
            return run, output

        timed = {0x200: '4eb900fff200' '60fe', 0x300: '7605' '4e75'}     # JSR RAM; BRA * / MOVEQ; RTS
        required, first = generate(timed, 'required', '--require-timing')
        flagged, second = generate(timed, 'flagged', '--instrument-timing', '--instrument-call-timing')
        self.assertEqual((required.returncode, flagged.returncode), (0, 0), required.stderr + flagged.stderr)
        self.assertEqual({p.name: p.read_text() for p in first.iterdir()},
                         {p.name: p.read_text() for p in second.iterdir()})
        for name, code, site in (('rom', {**timed, 0x200: '4eb900fff200' '4e71' '60fe'}, '$000206: nop'),
                                 ('ram', {**timed, 0x300: '4e71' '4e75'}, '$FFF200: nop')):
            with self.subTest(name):
                run, output = generate(code, name, '--require-timing')
                self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                self.assertIn(site, run.stderr)
                self.assertIn('no nominal timing rule', run.stderr)
                self.assertNotIn('Traceback', run.stderr)
                self.assertFalse(output.exists())
        # Transactional: a failure leaves earlier output exactly as it was.
        before = {p.name: p.read_text() for p in first.iterdir()}
        run, _ = generate({**timed, 0x200: '4eb900fff200' '4e71' '60fe'}, 'required', '--require-timing')
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertEqual({p.name: p.read_text() for p in first.iterdir()}, before)

    def test_ram_clear_loop_forms_are_timed_only_under_the_pilot_flag(self):
        """Fire Shark $944 loop (raw words 4258 / B1FC00FF2CCA / 65F6): CLR.W (An)+ 12 cycles with its one
        write beat inside, CMPA.L #imm,An 14, BCS.B 10 taken / 8 not taken. Default emission is untouched
        and neighbouring forms (CLR.L, CLR.W (An), CMPA.W) stay unbracketed."""
        def translated(mnemonic, operands, raw, labels=None, at=0x944, **flags):
            translator = M68KTranslator(None, labels or {}, **flags)
            return chr(10).join(translator.translate_instruction(
                at, mnemonic, operands, raw, 0x944, 0x960))

        clr = bytes.fromhex('4258')
        cmpa = bytes.fromhex('b1fc00ff2cca')
        bcs = bytes.fromhex('65f6')
        for mnemonic, operands, raw in (('clr.w', '(a0)+', clr), ('cmpa.l', '#$ff2cca, a0', cmpa),
                                        ('bcs.b', '$944', bcs)):
            with self.subTest(mnemonic=mnemonic, form='default'):
                self.assertNotIn('bus_insn', translated(mnemonic, operands, raw, {0x944: 'loc_000944'}))
        timed = translated('clr.w', '(a0)+', clr, instrument_timing=True)
        self.assertTrue(timed.strip().startswith('bus_insn_begin(func_table_logical_pc(2372));'))
        self.assertIn('bus_write16(_ea, 0); g_m68k.a[0] += 2;', timed)
        self.assertTrue(timed.strip().endswith('bus_insn_end(func_table_logical_pc(2374), 8u);'))   # 12 cycles - 1 beat x 4
        self.assertEqual(timed.count('bus_write16'), 1)   # one emitted write: the dummy read is a separate, known gap
        self.assertNotIn('bus_read', timed)
        timed = translated('cmpa.l', '#$ff2cca, a0', cmpa, instrument_timing=True)
        self.assertTrue(timed.strip().endswith('bus_insn_end(func_table_logical_pc(2378), 14u);'))
        self.assertNotIn('bus_read', timed)
        local = {0x944: 'loc_000944'}
        # The BCS sits at $94C as in the ROM; its raw displacement $F6 targets $944.
        code = translated('bcs.b', '$944', bcs, local, at=0x94C, instrument_timing=True)
        self.assertEqual(code.strip(),
            'bus_insn_begin(func_table_logical_pc(2380)); if (M68K_CC_CS) { bus_insn_end(func_table_logical_pc(0x00000944u), 10u); '
            'goto loc_000944; } bus_insn_end(func_table_logical_pc(2382), 8u);')
        self.assertEqual(translated('bcs.b', '$944', bcs, local, at=0x94C, instrument_call_timing=True).strip(),
                         'if (M68K_CC_CS) goto loc_000944;')
        for mnemonic, operands, raw in (('clr.l', '(a0)+', bytes.fromhex('4298')), ('clr.w', '(a0)', bytes.fromhex('4250')),
                                        ('clr.w', '-(a0)', bytes.fromhex('4260')),
                                        ('cmpa.w', '#$2cca, a0', bytes.fromhex('b0fc2cca')),
                                        ('cmpa.l', 'd1, a0', bytes.fromhex('b1c1'))):
            with self.subTest(mnemonic=mnemonic, operands=operands, form='untimed neighbour'):
                self.assertNotIn('bus_insn', translated(mnemonic, operands, raw, local, instrument_timing=True))

    def test_trace_timing_adds_one_marker_before_each_instruction_under_every_timing_flag(self):
        """Trace each instruction attempt, including privilege retries, before its operation."""
        at = 0x200
        labels = {at: 'loc_000200', 0x206: 'loc_000206'}
        forms = (
            ('nop', '', '4e71'), ('moveq', '#$1, d0', '7001'), ('move.l', '(a0), (a1)', '2290'),
            ('move.w', '(a0), d0', '3010'), ('add.w', '(a0)+, d0', 'd058'), ('clr.w', '(a0)+', '4258'),
            ('bne.b', '$206', '6604'), ('bne.w', '$300', '660000fe'), ('beq.b', '$201', '67ff'),
            ('bne.b', '$201', '66ff'), ('bra.b', '$206', '6004'), ('bra.w', '$300', '600000fe'),
            ('dbra', 'd0, $200', '51c8fffe'), ('dbeq', 'd0, $200', '57c8fffe'),
            ('bsr.w', '$300', '610000fe'), ('jsr', '$1000.l', '4eb900001000'), ('jsr', '(a0)', '4e90'),
            ('jmp', '(a0)', '4ed0'), ('rts', '', '4e75'), ('rte', '', '4e73'), ('rtr', '', '4e77'),
            ('trap', '#$0', '4e40'), ('illegal', '', '4afc'), ('move.w', 'd0, sr', '46c0'),
        )
        call = 'genrecomp_timing_trace_instruction(func_table_logical_pc(0x000200u));'
        begin = 'bus_insn_begin(func_table_logical_pc(512)); '
        for instrument_timing, instrument_call_timing in ((False, False), (True, False), (False, True), (True, True)):
            for mnemonic, operands, raw in forms:
                for known in (labels, {}):
                    with self.subTest(mnemonic=mnemonic, operands=operands, labelled=bool(known),
                                      timing=instrument_timing, call=instrument_call_timing):
                        flags = dict(instrument_timing=instrument_timing,
                                     instrument_call_timing=instrument_call_timing)
                        plain, traced = (
                            M68KTranslator(None, known, **flags, **extra).translate_instruction(
                                at, mnemonic, operands, bytes.fromhex(raw), at, 0x210)
                            for extra in ({}, {'trace_timing': True}))
                        self.assertNotIn('timing_trace', '\n'.join(plain))
                        code = plain[-1]
                        if 'bus_insn_begin(' in code:
                            self.assertIn(begin, code)
                            expected = plain[:-1] + [code.replace(begin, f'{begin}{call} ', 1)]
                        elif raw in ('4e73', '46c0'):
                            retry = 'for (;;) { '
                            self.assertIn(retry, code)
                            expected = plain[:-1] + [code.replace(retry, f'{retry}{call} ', 1)]
                        else:
                            expected = plain[:-1] + [f'    {call}', code]
                        self.assertEqual(traced, expected)

    # Reset code at $200 (run plain and through an $AB alias): a DBRA loop, BSR to a routine that
    # leaves by a cross-function BRA, a JSR into declared RAM code, both sides of the final BNE
    # layout (not taken here), and a TRAP whose handler RTEs. The last write ends the program.
    TRACE_CODE = {
        0x200: '7002' '5241' '51c8fffc' '61000026' '4eb900fff200' '7400' '6602' '4e71' '4e40'
               '33fc000100fffffe' '60fe',
        0x230: '4e71' '6000000c',
        0x240: '4e75',
        0x260: '5244' '4e73',
        0x300: '7605' '4e75',   # RAM code source
    }
    TRACE_CONFIG = {'ram_code': [{'source': ['300', '304'], 'ram': 'FFF200', 'entries': {'FFF200': 'ram_entry'}}]}
    TRACE_TIMING_FLAGS = ((), ('--instrument-timing',), ('--instrument-call-timing',),
                          ('--instrument-timing', '--instrument-call-timing'))

    def trace_generate(self, rom, name, flags):
        config = self.root / 'trace.json'
        config.write_text(json.dumps(self.TRACE_CONFIG))
        output = self.root / name
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')), str(rom),
                              '-o', str(output), '-c', str(config), *flags], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return output

    def test_trace_timing_cli_covers_rom_and_ram_code_and_changes_nothing_else(self):
        rom = self.image(self.TRACE_CODE, {32: 0x260})
        call = r'genrecomp_timing_trace_instruction\(func_table_logical_pc\(0x(\w{6})u\)\);'
        marker = re.compile(call)
        added = re.compile(rf'^    {call}\n|{call} ', re.M)     # own line, or inline after bus_insn_begin
        include = '#include <genrecomp/timing_trace.h>\n'
        for index, flags in enumerate(self.TRACE_TIMING_FLAGS):
            with self.subTest(flags=flags):
                plain = self.trace_generate(rom, f'plain{index}', flags)
                traced = self.trace_generate(rom, f'traced{index}', (*flags, '--trace-timing'))
                names = sorted(p.name for p in plain.iterdir())
                self.assertEqual(sorted(p.name for p in traced.iterdir()), names)
                self.assertTrue(any(name.startswith('recomp_ramcode_') for name in names))
                marked = set()
                for name in names:
                    before, after = (plain / name).read_text(), (traced / name).read_text()
                    self.assertNotIn('timing_trace', before)
                    self.assertEqual(after.count(include), 1 if name == 'recomp_funcs.h' else 0, name)
                    # Removing the opt-in text restores the default output exactly.
                    self.assertEqual(added.sub('', after).replace(include, ''), before, name)
                    # Each emitted body holds one marker per instruction it translates.
                    for body in re.split(r'^(?:static )?void \w+\(void\) \{$', after, flags=re.M)[1:]:
                        found = marker.findall(body.split('\n}', 1)[0])
                        self.assertEqual(len(found), len(set(found)), name)
                        marked.update(int(a, 16) for a in found)
                self.assertEqual(marked, {
                    0x200, 0x202, 0x204, 0x208, 0x20C, 0x212, 0x214, 0x216, 0x218, 0x21A, 0x222,
                    0x230, 0x232, 0x240, 0x260, 0x262, 0xFFF200, 0xFFF202})

    def test_trace_timing_executes_in_guest_order_without_changing_results(self):
        """Runtime marker sequence (logical PCs) and final state, for every timing flag combination."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Timing-trace execution regression requires GCC or Clang')
        rom = self.image(self.TRACE_CODE, {32: 0x260})
        repo = Path(__file__).resolve().parents[2]
        harness = r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include "recomp_funcs.h"
static uint8_t ram[0x10000];
/* Recorder in place of src/timing_trace.c; the signature comes from the real header. */
void genrecomp_timing_trace_instruction(uint32_t pc) { printf("T %08X\n", (unsigned)pc); }
uint8_t bus_read8(uint32_t a) { a &= 0xFFFFFF; return a >= 0xFF0000 ? ram[a & 0xFFFF] : 0; }
uint16_t bus_read16(uint32_t a) {
    if ((a & 0xFFFFFF) == 0x80) return 0;
    if ((a & 0xFFFFFF) == 0x82) return 0x260;           /* TRAP #0 vector */
    return (uint16_t)(bus_read8(a) << 8 | bus_read8(a + 1));
}
uint32_t bus_read32(uint32_t a) { return (uint32_t)bus_read16(a) << 16 | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { a &= 0xFFFFFF; if (a >= 0xFF0000) ram[a & 0xFFFF] = v; }
void bus_write16(uint32_t a, uint16_t v) {
    if ((a & 0xFFFFFF) == 0xFFFFFE) {
        printf("DONE %u %u %u %u %u SR=%04X SP=%08X\n", (unsigned)g_m68k.d[0], (unsigned)g_m68k.d[1],
               (unsigned)g_m68k.d[2], (unsigned)g_m68k.d[3], (unsigned)g_m68k.d[4],
               (unsigned)m68k_get_sr(), (unsigned)g_m68k.a[7]);
        exit(0);
    }
    bus_write8(a, (uint8_t)(v >> 8)); bus_write8(a + 1, (uint8_t)v);
}
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, (uint16_t)(v >> 16)); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { printf("B %08X\n", (unsigned)pc); }
void bus_insn_advance(unsigned cycles) { (void)cycles; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
void bus_verify_ram_code(const char *name, uint32_t ram_addr, uint32_t rom_source, const uint8_t *expected,
                         uint32_t length) {
    (void)name; (void)ram_addr; (void)rom_source; (void)expected; (void)length;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    func_table_init(); m68k_address_error_reset(); recomp_register_all();
    m68k_set_sr(0x2700); g_m68k.a[7] = g_m68k.ssp = 0xFF8000;
    func_table_call((uint32_t)strtoul(argv[1], NULL, 16) + 0x200);
    return 3;
}
'''
        loop = [0x202, 0x204] * 3
        for index, flags in enumerate(self.TRACE_TIMING_FLAGS):
            executables = []
            # Instructions whose interval is opened by a func_table_*_timed helper.
            helpers = {0x208, 0x20C, 0x240, 0xFFF202} if '--instrument-call-timing' in flags else set()
            for traced in (False, True):
                output = self.trace_generate(rom, f'exec{index}_{int(traced)}',
                                             (*flags, *(('--trace-timing',) if traced else ())))
                source = output / 'harness.c'
                source.write_text(harness)
                exe = output / ('trace.exe' if sys.platform == 'win32' else 'trace')
                build = subprocess.run(
                    [compiler, '-std=c17', '-O1', '-I', str(repo / 'include'),
                     *map(str, sorted(output.glob('*.c'))),
                     str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                     str(repo / 'src/address_error.c'), '-o', str(exe)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
                executables.append(exe)
            for base in (0, 0xAB000000):
                with self.subTest(flags=flags, base=hex(base)):
                    plain, traced = (subprocess.run([str(exe), f'{base:X}'], capture_output=True,
                                                    text=True, timeout=15) for exe in executables)
                    self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
                    self.assertEqual(traced.returncode, 0, traced.stdout + traced.stderr)
                    lines = traced.stdout.splitlines()
                    self.assertEqual([l for l in lines if not l.startswith('T ')], plain.stdout.splitlines())
                    self.assertRegex(lines[-1], r'^DONE 65535 3 0 5 1 ')
                    # Absolute JSR and the vector fetch replace the logical alias; returns restore it.
                    expected = ([base + a for a in [0x200, *loop, 0x208, 0x230, 0x232, 0x240, 0x20C]]
                                + [0xFFF200, 0xFFF202]
                                + [base + a for a in (0x212, 0x214, 0x216, 0x218)]
                                + [0x260, 0x262, base + 0x21A])
                    self.assertEqual([int(l[2:], 16) for l in lines if l.startswith('T ')], expected)
                    # Inline intervals open just before their marker; helper intervals just after.
                    begins = [i for i, line in enumerate(lines) if line.startswith('B ')]
                    self.assertEqual(bool(begins), bool(flags))
                    seen = set()
                    for i in begins:
                        physical = int(lines[i][2:], 16) & 0xFFFFFF
                        seen.add(physical)
                        self.assertEqual(lines[i - 1 if physical in helpers else i + 1], 'T ' + lines[i][2:])
                    self.assertLessEqual(helpers, seen)
                    self.assertEqual(bool(seen - helpers), '--instrument-timing' in flags)

    def test_conditional_fall_through_requires_the_next_guest_instruction(self):
        for flags in ({}, {'instrument_timing': True}):
            with self.subTest(**flags):
                instructions = {0x200: ('bne.w', '$300', 4, bytes.fromhex('660000fe')),
                                0x300: ('rts', '', 2, bytes.fromhex('4e75'))}
                generator = self.generator(instructions)
                generator.translator = M68KTranslator(None, generator.analyzer.labels, **flags)
                generator.analyzer.functions[0x200]['has_return'] = False
                generator.output_dir = str(self.root / 'gap')
                with self.assertRaisesRegex(GenerationError, r'expected \$000204, found \$000300'):
                    self.generate(generator)
                self.assertFalse(Path(generator.output_dir).exists())
                instructions[0x204] = ('rts', '', 2, bytes.fromhex('4e75'))
                generator = self.generator(instructions)
                generator.translator = M68KTranslator(None, generator.analyzer.labels, **flags)
                generator.analyzer.functions[0x200]['has_return'] = False
                self.generate(generator)
                source = (Path(generator.output_dir) / 'recomp_000200_000204.c').read_text()
                self.assertIn('func_table_tail(func_table_logical_pc(0x00000300u));', source)
                self.assertIn('func_table_rts_checked(', source)  # Untaken path reaches the adjacent RTS.

    def test_internal_gap_and_final_fall_through_fail(self):
        for addresses in ([0x200, 0x206], [0x200]):
            with self.subTest(addresses=addresses):
                generator = self.generator({0x200: ('nop', '', 2, b'\x4e\x71'),
                                            0x206: ('rts', '', 2, b'\x4e\x75')})
                functions = generator.analyzer.functions
                del functions[0x206]
                functions[0x200].update(insn_addrs=addresses, has_return=len(addresses) > 1)
                with self.assertRaisesRegex(GenerationError, r'fall-through at \$000200: expected \$000202'):
                    self.generate(generator)

    def test_static_targets_cannot_escape_registration_checks(self):
        for target in (0, 0x400, 0xFFF200):
            with self.subTest(target=target):
                for timed in (False, True):
                    generator = self.generator({0x200: ('jsr', f'${target:x}.l', 6,
                                                         struct.pack('>HI', 0x4EB9, target))})
                    generator.translator.instrument_call_timing = timed
                    with self.assertRaisesRegex(GenerationError, rf'\${target:06X} \(from \$000200\)'):
                        self.generate(generator)

    def test_static_odd_target_emits_fault_instead_of_requiring_an_entry(self):
        run, output = self.run_cli(self.image({0x200: '66ff' '4e75'}), {})  # BNE.B $201; RTS
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        emitted = ''.join(p.read_text() for p in output.glob('*.c'))
        self.assertIn('if (M68K_CC_NE)', emitted)
        self.assertIn('m68k_address_error(func_table_logical_pc(0x00000201u), true, true)', emitted)
        self.assertNotIn('func_table_tail(func_table_logical_pc(0x00000201u))', emitted)

    def test_winuae_odd_target_frames_and_rte(self):
        """Compare the full frame and exercise real RTE with or without editing its saved PC."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('Odd-target frame execution requires GCC or Clang')
        # All bodies start at physical $200. Relative fault addresses carry the
        # entry bias; An-based addresses retain their own raw upper byte.
        cases = [
            ('56c90003', 0x205, True, 0x12340002, 0x8315, False),
            ('56c90003', 0x205, True, 0x12340000, 0x8315, False),  # Zero count, still faults first.
            ('56c9fdfd', 0xFFFFFFFF, True, 0x12340000, 0x8315, False),  # Stacked PC wraps.
            ('4ea80001', 0xCD003001, False, 0x12340002, 0x8315, False),
            ('4eb01001', 0xCD003003, False, 0x12340002, 0x8315, False),
            ('4eba0003', 0x205, True, 0x12340002, 0x8315, False),
            ('4ebb1001', 0x205, True, 0x12340002, 0x8315, False),
            ('56c90003', 0x205, True, 0x12340002, 0x8311, True),  # NE true, no fetch/decrement.
        ]
        bodies, rows = [], []
        for i, (raw, target, relative, d1, sr, no_fault) in enumerate(cases):
            code = self._translate_raw(raw, 0x200)
            bodies.append(f'static void operation_{i}(void) {{\n{code}\n    fell_through++;\n}}')
            rows.append(f'{{operation_{i}, 0x{raw[:4]}u, 0x{target:X}u, 0x{d1:X}u, 0x{sr:X}u, '
                        f'{int(relative)}, {int(no_fault)}}},')
        bodies.append(f'static void guest_rte(void) {{\n{self._translate_raw("4e73", 0x800)}\n}}')
        (self.root / 'odd-target-ops.h').write_text('\n'.join(bodies + [
            'static const struct { void (*operation)(void); uint16_t opcode; uint32_t target, d1; '
            'uint16_t sr; bool relative, no_fault; } cases[] = {', *rows, '};\n']), encoding='utf-8')
        repo = Path(__file__).resolve().parents[2]
        exe = self.root / ('odd-target.exe' if sys.platform == 'win32' else 'odd-target')
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), '-I', str(self.root),
                                str(Path(__file__).with_name('test_odd_target_frames.c')),
                                *(str(repo / 'src' / unit) for unit in ('m68k.c', 'func_table.c', 'address_error.c')),
                                '-o', str(exe)], capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        for i, (raw, *_) in enumerate(cases):
            for alias in ('0', 'AB000000'):
                for mode in ('edit', 'keep'):
                    with self.subTest(raw=raw, case=i, alias=alias, mode=mode):
                        run = subprocess.run([str(exe), str(i), alias, mode], capture_output=True,
                                             text=True, timeout=10)
                        if mode == 'keep' and raw.startswith('4e'):
                            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                            self.assertEqual(run.stdout.strip(), 'checked JSR frame before unedited RTE')
                            self.assertIn('RTE continuation has no registered entry', run.stderr)
                            self.assertIn(f'${int(alias, 16) + 0x202:08X}', run.stderr)
                        else:
                            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                            self.assertEqual(run.stdout.strip(), 'odd target ok')

    def test_overlapping_instructions_fail_before_emission(self):
        generator = self.generator({0x200: ('bra.w', '$202', 4, bytes.fromhex('60000000')),
                                    0x202: ('rts', '', 2, b'\x4e\x75')})
        with self.assertRaisesRegex(GenerationError, r'overlapping decoded instruction at \$000202'):
            self.generate(generator)

    def test_inventory_records_static_and_unresolved_indirect_sites(self):
        generator = self.generator({0x200: ('bra.w', '$300', 4, bytes.fromhex('600000fe')),
                                    0x300: ('jmp', '(a0)', 2, b'\x4e\xd0')})
        self.generate(generator)
        sites = json.loads((Path(generator.output_dir) / 'recomp_control_flow.json').read_text())['sites']
        self.assertEqual([(s['site'], s['kind'], s['targets']) for s in sites], [
            ('0x000200', 'static', [{'address': '0x000300', 'status': 'registered-rom'}]),
            ('0x000300', 'unresolved-indirect', []),
        ])

    def test_cli_exits_nonzero_without_partial_output(self):
        rom = bytearray(0x400)
        struct.pack_into('>II', rom, 0, 0xFFFE00, 0x200)
        rom[0x200:0x204] = bytes.fromhex('4e704e75')  # Unsupported RESET, then RTS.
        path = self.root / 'unsupported.bin'
        path.write_bytes(rom)
        output = self.root / 'output'
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')),
                              str(path), '-o', str(output)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn('generation failed: $000200: reset', run.stderr)
        self.assertNotIn('Traceback', run.stderr)
        self.assertFalse(output.exists())
    # ---- omit_vectors: synthetic ROM, vector 2 and 3 point at $4848 padding / code ----
    def vector_rom(self, vectors, code=b'', at=0x200, pad_at=0x300):
        rom = bytearray(0x400)
        struct.pack_into('>II', rom, 0, 0xFFFE00, 0x200)
        rom[0x200:0x204] = bytes.fromhex('4e75')       # reset: RTS
        rom[at:at + len(code)] = code
        rom[pad_at:pad_at + 4] = bytes.fromhex('48484848')
        for number, target in vectors.items():
            struct.pack_into('>I', rom, number * 4, target)
        path = self.root / f'vec{len(list(self.root.iterdir()))}.bin'
        path.write_bytes(rom)
        return path

    def run_cli(self, rom, config):
        cfg = self.root / f'cfg{len(list(self.root.iterdir()))}.json'
        cfg.write_text(__import__('json').dumps(config))
        output = self.root / f'out{len(list(self.root.iterdir()))}'
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')), str(rom),
                              '-o', str(output), '-c', str(cfg)], capture_output=True, text=True)
        return run, output

    # ---- authoritative roots and instructions cut by the end of the ROM ----
    def image(self, code, vectors=None, reset=0x200):
        rom = bytearray(0x400)
        struct.pack_into('>II', rom, 0, 0xFFFE00, reset)
        for number, target in (vectors or {}).items():
            struct.pack_into('>I', rom, number * 4, target)
        for address, text in code.items():
            raw = bytes.fromhex(text)
            rom[address:address + len(raw)] = raw
        self.assertEqual(len(rom), 0x400)
        path = self.root / f'image{len(list(self.root.iterdir()))}.bin'
        path.write_bytes(rom)
        return path

    def assert_no_output(self, rom, config, message):
        run, output = self.run_cli(rom, config)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn('generation failed: ', run.stderr)
        self.assertIn(message, run.stderr)
        self.assertNotIn('Traceback', run.stderr)
        self.assertFalse(output.exists())

    def test_undecodable_authoritative_root_fails_generation(self):
        rts, bad = '4e75', '37c00000'
        code = {0x200: rts, 0x300: bad}
        for label, rom, config in (
            ('reset', self.image({0x200: bad, 0x300: rts}, {30: 0x300}), {}),
            ('vector', self.image(code, {30: 0x300}), {}),
            ('seed', self.image(code), {'seeds': {'0x300': 'seeded'}}),
            ('offset table', self.image(code | {0x380: '00000300'}),
             {'offset_tables': [{'table': '380', 'count': 1, 'size': 4}]}),
            ('indexed 68020 encoding', self.image({0x200: rts, 0x300: 'e8f000000000'}, {30: 0x300}), {}),
        ):
            with self.subTest(label):
                address = '$000200' if label == 'reset' else '$000300'
                self.assert_no_output(rom, config, f'entry point(s) cannot be translated: {address}')
        run, output = self.run_cli(self.image(code, {30: 0x300}),
                                   {'omit_vectors': [{'vector': 30, 'target': '300'}]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn('000300', (output / 'recomp_funcs.h').read_text())

    def test_instruction_cut_by_the_rom_end_fails_generation(self):
        for text in ('4ee8', '4ea8', '3030', '4ef9' '0000', '23fc' '12345678' '00ff'):
            start = 0x400 - len(text) // 2
            code = {0x200: '4e75', start: text}
            with self.subTest(text=text, reached='vector'):
                self.assert_no_output(self.image(code, {30: start}), {}, f'${start:06X} (vector irq6_vblank)')
            with self.subTest(text=text, reached='fall-through'):
                self.assert_no_output(self.image({0x200: '4e75', start - 2: '4e71' + text}, {30: start - 2}), {},
                                      f'non-adjacent fall-through at ${start - 2:06X}')
        # The complete instruction in the last four bytes is unaffected.
        run, output = self.run_cli(self.image({0x200: '4e75', 0x3FC: '4ee80010'}, {30: 0x3FC}), {})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        emitted = ''.join(p.read_text() for p in output.glob('*.c'))
        self.assertIn('g_m68k.a[0] + 0x10', emitted)
        self.assertIn('func_table_tail(_j)', emitted)

    def test_heuristic_false_roots_do_not_fail_generation(self):
        rom = self.image({0x200: '41f900000300' '4e75', 0x300: '37c00000',
                          0x340: '00000300' '000003fe' '00000304', 0x304: 'e8f00000', 0x3FE: '48e7'})
        run, output = self.run_cli(rom, {})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        header = (output / 'recomp_funcs.h').read_text()
        self.assertEqual(re.findall(r'func_table_register\(0x(\w+)', header), ['000200'])

    def test_memory_sbcd_from_raw_word_translates_with_existing_emitter(self):
        # Fire Shark $003B96: 81 09 x4 then MOVE.L (A0),D2. Includes A7 source/destination pairs.
        for word, source, destination in ((0x8109, 1, 0), (0x8F0F, 7, 7), (0x810F, 7, 0), (0x8F08, 0, 7)):
            with self.subTest(word=hex(word)):
                rom = bytearray(0x400)
                struct.pack_into('>II', rom, 0, 0xFFFE00, 0x200)
                rom[0x200:0x20A] = struct.pack('>H', word) * 4 + bytes.fromhex('2410')
                rom[0x20A:0x20C] = bytes.fromhex('4e75')
                path = self.root / f'sbcd{word:04x}.bin'
                path.write_bytes(rom)
                run, output = self.run_cli(path, {})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                text = ''.join(p.read_text() for p in output.glob('*.c'))
                self.assertEqual(text.count('M68K_SBCD(_bcd_destination, _bcd_source)'), 4)
                step = lambda n: 2 if n == 7 else 1
                for n in {source, destination}:
                    expected = 4 * ((source == n) * 1 + (destination == n) * 1)
                    pattern = f'g_m68k.a[{n}] -= {step(n)};'
                    self.assertEqual(text.count(pattern), expected, (hex(word), pattern))

    def test_omitted_vector_at_padding_generates_and_default_is_unchanged(self):
        rom = self.vector_rom({2: 0x300, 3: 0x300})
        run, _ = self.run_cli(rom, {})
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn('$000300: dc.w', run.stderr)           # default: padding vectors still fail closed
        run, _ = self.run_cli(rom, {'omit_vectors': [{'vector': 2, 'target': '0x300'}]})
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)   # vector 3 still retained -> same address
        self.assertIn('$000300: dc.w', run.stderr)
        run, output = self.run_cli(rom, {'omit_vectors': [{'vector': 2, 'target': '00000300'},
                                                          {'vector': 3, 'target': '300', 'reason': 'padding'}]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        text = ''.join(p.read_text() for p in output.glob('*'))
        self.assertNotIn('000300', text)

    def test_omitted_vector_mismatch_reset_and_invalid_numbers_fail_generation(self):
        rom = self.vector_rom({2: 0x300})
        for entry, message in (
            ({'vector': 2, 'target': '0x302'}, 'raw ROM target is $00000300, config expected $00000302'),
            ({'vector': 2, 'target': '0x00FF0300'}, 'config expected $00FF0300'),    # raw 32 bits, not just low 24
            ({'vector': 1, 'target': '0x200'}, 'reset'),
            ({'vector': 0, 'target': '0xFFFE00'}, 'not a code-discovery vector'),
            ({'vector': 10, 'target': '0'}, 'not a code-discovery vector'),
            ({'vector': 256, 'target': '0'}, 'not a code-discovery vector'),
            ({'vector': True, 'target': '0x300'}, 'integer'),
            ({'vector': '2', 'target': '0x300'}, 'integer'),
            ({'vector': 2, 'target': 0x300}, 'hexadecimal string'),
            ({'vector': 2, 'target': 'zz'}, 'not hexadecimal'),
            ({'vector': 3, 'target': '0'}, 'does not seed discovery'),                # target 0: never a seed
            ({'vector': 2}, 'needs "vector" and "target"'),
            ({'vector': 2, 'target': '0x300', 'extra': 1}, 'needs "vector" and "target"'),
        ):
            with self.subTest(entry=entry):
                run, output = self.run_cli(rom, {'omit_vectors': [entry]})
                self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                self.assertIn('generation failed: omit_vectors:', run.stderr)
                self.assertIn(message, run.stderr)
                self.assertNotIn('Traceback', run.stderr)
                self.assertFalse(output.exists())
        run, _ = self.run_cli(rom, {'omit_vectors': [{'vector': 2, 'target': '300'}, {'vector': 2, 'target': '300'}]})
        self.assertIn('listed twice', run.stderr)
        run, _ = self.run_cli(rom, {'omit_vectors': {'vector': 2}})
        self.assertIn('expected a list', run.stderr)

    def test_omitted_vector_target_shared_with_real_code_is_still_analysed_and_translated(self):
        # $300 is real code (RTS). Vector 2 is omitted; a retained vector, an explicit seed or a branch
        # reachable from reset each reach the same address, which must be analysed and translated normally.
        bra_300 = bytes.fromhex('6000') + struct.pack('>h', 0x300 - 0x202)
        for label, vectors, code, seeds in (
            ('retained vector', {2: 0x300, 3: 0x300}, b'', None),
            ('explicit seed', {2: 0x300}, b'', {'0x300': 'shared'}),
            ('real branch', {2: 0x300}, bra_300, None),
        ):
            with self.subTest(label):
                rom = self.vector_rom(vectors, code=code)
                data = bytearray(rom.read_bytes())
                data[0x300:0x304] = bytes.fromhex('4e754e71')       # real code at the shared target
                rom.write_bytes(data)
                config = {'omit_vectors': [{'vector': 2, 'target': '0x300'}]}   # vector 3 stays enabled
                if seeds:
                    config['seeds'] = seeds
                run, output = self.run_cli(rom, config)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                text = ''.join(p.read_text() for p in output.glob('*'))
                self.assertIn('000300', text, label)

    def test_omitting_a_padding_vector_translates_nothing_at_its_target(self):
        # The omitted target is neither translated nor given a stand-in handler.
        rom = self.vector_rom({2: 0x300})
        run, output = self.run_cli(rom, {'omit_vectors': [{'vector': 2, 'target': '0x300'}]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        text = ''.join(p.read_text() for p in output.glob('*'))
        self.assertNotIn('000300', text)

    # ---- opt-in indexed dispatch tables ("dispatch_tables") ----
    # BSR to $210: move.w $c(a2),d0; add.w d0,d0; lea $21e(pc,d0.w),a1; adda.w (a1),a1; jmp (a1).
    # The table names the RTSes at $206/$208/$20A/$20C (only the first two are real), then an odd offset.
    DISPATCH_SOFT = {0x200: '6100000e 60fe 4e75 4e75 4e75 4e75',
                     0x210: '302a000c d040 43fb0006 d2d1 4ed1 ffe8 ffe8 ffe8 ffe8 ffff'}

    def test_dispatch_tables_generate_only_when_enabled_and_report_sites(self):
        rom = self.image(self.DISPATCH_SOFT)
        run, output = self.run_cli(rom, {})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn('dispatch tables', run.stdout)
        self.assertNotIn('dt_000206', ''.join(p.read_text() for p in output.glob('*')))
        on = {'dispatch_tables': True, 'code_ranges': []}
        run, output = self.run_cli(rom, on)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('deferred $00021C jmp (a1): rel16 table $00021E stops after 4 entries', run.stdout)
        self.assertNotIn('dt_000206', ''.join(p.read_text() for p in output.glob('*')))
        run, output = self.run_cli(rom, dict(on, dispatch_counts={'21c': 2}))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('resolved $00021C jmp (a1): 2 targets', run.stdout)
        text = ''.join(p.read_text() for p in output.glob('*'))
        self.assertIn('dt_000206', text)
        self.assertIn('dt_000208', text)
        self.assertNotIn('dt_00020A', text)

    def test_dispatch_config_errors_fail_generation(self):
        rom = self.image(self.DISPATCH_SOFT)
        for config, message in (
            ({'dispatch_tables': 'yes'}, 'dispatch_tables: expected true or false'),
            ({'dispatch_counts': {'21c': 2}}, 'dispatch_counts needs "dispatch_tables": true'),
            ({'dispatch_tables': True, 'dispatch_counts': {'21c': 5}},
             'declares 5 entries but the rel16 table at $00021E ends after 4'),
            ({'dispatch_tables': True, 'dispatch_counts': {'210': 2}}, '$000210: not a decoded indirect JSR/JMP'),
        ):
            with self.subTest(config=config):
                self.assert_no_output(rom, config, message)

    def test_default_code_defers_irq_across_rmw(self):
        """Default generated code defers IRQ delivery across RMW, delivers on SR unmask, and clears deferral on faults."""
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('RMW IRQ deferral regression requires GCC or Clang')
        # $0200: bset #0,(a0) ; rts
        # $0220: ori.b #$80,(a1) ; rte             (IRQ6 handler)
        # $0260: move.w #$2000,sr ; moveq #1,d0 ; rts
        # $0270: andi.w #$f8ff,sr ; moveq #1,d0 ; rts
        # $0280: move.w (a0),d0 ; rts              (odd address error when a0=$FF0011)
        # $02A0: addq.l #8,a7 ; rte                (vector 3 handler: skip 8-byte prefix and resume at $0282)
        # $02C0: divu.w (a0),d1 ; rts              (divide-by-zero when (a0)==0)
        # $02E0: rte                               (vector 5 handler)
        # $0300: trap #0 ; moveq #1,d0 ; rts       (TRAP handler unmasks saved SR and resumes inline)
        # $0320: andi.w #$f8ff,(a7) ; rte          (shared unmask-and-RTE handler for vectors 5, 6, 32)
        # $0340: chk.w d1,d0 ; moveq #1,d0 ; rts   (register CHK trap -> inline continuation)
        # $0350: divu.w d1,d0 ; moveq #1,d0 ; rts  (register DIVU zero trap -> inline continuation)
        # $0360: move.w #$2700,sr ; jmp $036A.l    (privileged MOVE to SR, retried after vector 8)
        # $0380: ori.w #$2000,(a7) ; andi.w #$f8ff,(a7) ; rte  (vector 8: grant S=1, unmask IRQ, retry)
        rom = self.image({
            0x200: '08d00000 4e75',
            0x220: '00110080 4e73',
            0x260: '46fc2000 7001 4e75',
            0x270: '027cf8ff 7001 4e75',
            0x280: '3010 4e75',
            0x2A0: '508f 4e73',
            0x2C0: '82d0 4e75',
            0x2E0: '4e73',
            0x300: '4e40 7001 4e75',
            0x320: '0257f8ff 4e73',
            0x340: '4181 7001 4e75',
            0x350: '80c1 7001 4e75',
            0x360: '46fc2700 4ef90000036a',
            0x36A: '4e75',
            0x380: '00572000 0257f8ff 4e73',
        }, vectors={3: 0x2A0, 5: 0x2E0, 6: 0x320, 8: 0x380, 30: 0x220, 32: 0x320})
        run, output = self.run_cli(rom, {
            'code_ranges': [],
            'seeds': {'260': 'sr_move', '270': 'sr_andi', '280': 'odd_read', '282': 'odd_resume',
                      '2c0': 'div_zero', '300': 'trap_unmask', '340': 'chk_unmask', '350': 'divu_reg_unmask',
                      '360': 'priv_retry'},
        })
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        harness = self.root / 'rmw_irq_harness.c'
        harness.write_text(r'''#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "recomp_funcs.h"

static uint8_t s_rom[0x10000], s_ram[0x10000];
static unsigned s_beats, s_arm_beat;
static bool s_delivering;
static uint8_t s_seen_in_irq;
static uint32_t s_d0_in_irq;
static unsigned s_irq_hits;
static bool s_defer_in_fault;

void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }

static void tick(void)
{
    s_beats++;
    if (s_arm_beat && s_beats == s_arm_beat)
    {
        s_arm_beat = 0;
        recomp_m68k_interrupt(6);
    }
    if (!s_delivering && !g_m68k_bus_critical && !g_m68k.insn_live && !g_m68k.insn_defer && !g_m68k.irq_deferred
        && recomp_m68k_irq_eligible(g_m68k_irq_pending))
    {
        s_delivering = true;
        recomp_m68k_deliver_irq(g_m68k_irq_pending);
        s_delivering = false;
    }
}

uint8_t bus_read8(uint32_t a)
{
    tick();
    a &= 0xFFFFFFu;
    return a >= 0xFF0000u ? s_ram[a & 0xFFFFu] : (a < sizeof s_rom ? s_rom[a] : 0xFF);
}
uint16_t bus_read16(uint32_t a)
{
    tick();
    a &= 0xFFFFFFu;
    uint8_t hi = a >= 0xFF0000u ? s_ram[a & 0xFFFFu] : (a < sizeof s_rom ? s_rom[a] : 0xFF);
    uint8_t lo = a >= 0xFF0000u ? s_ram[(a + 1u) & 0xFFFFu] : (a + 1u < sizeof s_rom ? s_rom[a + 1u] : 0xFF);
    return (uint16_t)((hi << 8) | lo);
}
uint32_t bus_read32(uint32_t a)
{
    uint32_t hi = bus_read16(a);
    return (hi << 16) | bus_read16(a + 2u);
}
void bus_write8(uint32_t a, uint8_t v)
{
    tick();
    a &= 0xFFFFFFu;
    if (a >= 0xFF0000u)
        s_ram[a & 0xFFFFu] = v;
}
void bus_write16(uint32_t a, uint16_t v)
{
    tick();
    a &= 0xFFFFFFu;
    if (a >= 0xFF0000u)
    {
        s_ram[a & 0xFFFFu] = (uint8_t)(v >> 8);
        s_ram[(a + 1u) & 0xFFFFu] = (uint8_t)v;
    }
}
void bus_write32(uint32_t a, uint32_t v)
{
    bus_write16(a, (uint16_t)(v >> 16));
    bus_write16(a + 2u, (uint16_t)v);
}

static void irq6_spy(void)
{
    s_irq_hits++;
    s_seen_in_irq = s_ram[0x0010];
    s_d0_in_irq = g_m68k.d[0];
    func_table_call(0x000220u);
}

static void vec3_spy(void)
{
    s_defer_in_fault = g_m68k.insn_defer;
    func_table_tail(0x0002A0u);
}

static void vec5_spy(void)
{
    s_defer_in_fault = g_m68k.insn_defer;
    func_table_tail(0x0002E0u);
}

static void priv_done(void)
{
}

static void put_vec(unsigned vec, uint32_t target)
{
    s_rom[vec * 4u + 0u] = (uint8_t)(target >> 24);
    s_rom[vec * 4u + 1u] = (uint8_t)(target >> 16);
    s_rom[vec * 4u + 2u] = (uint8_t)(target >> 8);
    s_rom[vec * 4u + 3u] = (uint8_t)target;
}

static void reset_case(uint16_t sr)
{
    memset(s_ram, 0, sizeof s_ram);
    memset(&g_m68k, 0, sizeof g_m68k);
    g_m68k_irq_pending = 0;
    s_beats = s_arm_beat = s_irq_hits = 0;
    s_seen_in_irq = 0;
    s_d0_in_irq = 0xFFFFFFFFu;
    s_defer_in_fault = true;
    m68k_address_error_reset();
    m68k_set_sr(sr);
    g_m68k.a[7] = g_m68k.ssp = 0x00FF7000u;
    g_m68k.a[0] = g_m68k.a[1] = 0x00FF0010u;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f || !fread(s_rom, 1, sizeof s_rom, f))
        return 2;
    fclose(f);
    put_vec(30, 0x000240u);
    put_vec(3, 0x0002A8u);
    put_vec(5, 0x0002E8u);
    func_table_init();
    m68k_address_error_reset();
    recomp_register_all();
    func_table_register(0x000240u, irq6_spy);
    func_table_register(0x0002A8u, vec3_spy);
    func_table_register(0x0002E8u, vec5_spy);
    func_table_register(0x00036Au, priv_done);

    /* 1. RMW lost update: IRQ6 becomes pending on beat 2 (bus_write8, before RAM write). */
    reset_case(0x2000u);
    s_arm_beat = 2;
    func_table_call(0x000200u);
    if (s_irq_hits != 1 || s_seen_in_irq != 0x01u || s_ram[0x0010] != 0x81u || g_m68k.insn_defer)
    {
        fprintf(stderr, "RMW FAIL: hits=%u seen=0x%02X final=0x%02X defer=%d\n",
                s_irq_hits, s_seen_in_irq, s_ram[0x0010], g_m68k.insn_defer);
        return 1;
    }

    /* 2. Pending IRQ6 becomes eligible immediately on MOVE #imm,SR and ANDI #imm,SR (before moveq #1,d0). */
    uint32_t sr_entries[2] = {0x000260u, 0x000270u};
    for (int i = 0; i < 2; i++)
    {
        reset_case(0x2700u);
        recomp_m68k_interrupt(6);
        if (s_irq_hits != 0 || g_m68k_irq_pending != 6)
        {
            fprintf(stderr, "SR MASK FAIL(%d): hits=%u pending=%u\n", i, s_irq_hits, g_m68k_irq_pending);
            return 1;
        }
        func_table_call(sr_entries[i]);
        if (s_irq_hits != 1 || s_d0_in_irq != 0u || g_m68k.d[0] != 1u || s_ram[0x0010] != 0x80u || g_m68k.insn_defer)
        {
            fprintf(stderr, "SR UNMASK FAIL(%d): hits=%u d0_in_irq=%u d0=%u byte=0x%02X defer=%d\n",
                    i, s_irq_hits, s_d0_in_irq, g_m68k.d[0], s_ram[0x0010], g_m68k.insn_defer);
            return 1;
        }
    }

    /* 3a. Faulting odd word read (vector 3) must clear insn_defer so later IRQ6 still delivers. */
    reset_case(0x2000u);
    g_m68k.a[0] = 0x00FF0011u;
    func_table_call(0x000280u);
    if (s_defer_in_fault || g_m68k.insn_defer)
    {
        fprintf(stderr, "VEC3 DEFER FAIL: in_fault=%d after=%d\n", s_defer_in_fault, g_m68k.insn_defer);
        return 1;
    }
    recomp_m68k_interrupt(6);
    if (s_irq_hits != 1 || s_ram[0x0010] != 0x80u)
    {
        fprintf(stderr, "VEC3 POST-IRQ FAIL: hits=%u byte=0x%02X\n", s_irq_hits, s_ram[0x0010]);
        return 1;
    }

    /* 3b. Faulting DIVU by zero (vector 5) must clear insn_defer so IRQ6 pending during fault delivers. */
    reset_case(0x2000u);
    s_arm_beat = 1; /* IRQ6 arrives on DIVU's divisor read before vector 5 fires */
    func_table_call(0x0002C0u);
    if (s_defer_in_fault || g_m68k.insn_defer || s_irq_hits != 1 || s_ram[0x0010] != 0x80u)
    {
        fprintf(stderr, "VEC5 DEFER FAIL: in_fault=%d after=%d hits=%u byte=0x%02X\n",
                s_defer_in_fault, g_m68k.insn_defer, s_irq_hits, s_ram[0x0010]);
        return 1;
    }

    /* 4. Synchronous exception handlers lowering saved SR mask: pending IRQ6 runs before inline continuation
     *    (TRAP #0, register CHK.W, register DIVU.W /0) and before a privilege-violation retry re-masks SR. */
    struct { const char *name; uint32_t entry, d0, d1; unsigned vec5; } inline_cases[3] = {
        {"TRAP", 0x000300u, 0u, 0u, 0x0002E8u},
        {"CHK",  0x000340u, 10u, 5u, 0x0002E8u},
        {"DIVU", 0x000350u, 10u, 0u, 0x000320u},
    };
    for (int i = 0; i < 3; i++)
    {
        put_vec(5, inline_cases[i].vec5);
        reset_case(0x2700u);
        g_m68k.d[0] = inline_cases[i].d0;
        g_m68k.d[1] = inline_cases[i].d1;
        recomp_m68k_interrupt(6);
        if (s_irq_hits != 0 || g_m68k_irq_pending != 6)
        {
            fprintf(stderr, "%s MASK FAIL: hits=%u pending=%u\n", inline_cases[i].name, s_irq_hits, g_m68k_irq_pending);
            return 1;
        }
        func_table_call(inline_cases[i].entry);
        if (s_irq_hits != 1 || s_d0_in_irq != inline_cases[i].d0 || g_m68k.d[0] != 1u || s_ram[0x0010] != 0x80u || g_m68k.insn_defer)
        {
            fprintf(stderr, "%s INLINE UNMASK FAIL: hits=%u d0_in_irq=%u d0=%u byte=0x%02X defer=%d\n",
                    inline_cases[i].name, s_irq_hits, s_d0_in_irq, g_m68k.d[0], s_ram[0x0010], g_m68k.insn_defer);
            return 1;
        }
    }

    /* 5. Privileged MOVE.W #$2700,SR retried after vector 8: IRQ6 must run before the retry re-masks SR to $2700. */
    reset_case(0x2700u);
    g_m68k.usp = 0x00FF6000u;
    g_m68k.ssp = 0x00FF7000u;
    m68k_set_sr(0x0700u); /* user mode, mask 7 */
    recomp_m68k_interrupt(6);
    if (s_irq_hits != 0 || g_m68k_irq_pending != 6)
    {
        fprintf(stderr, "PRIV MASK FAIL: hits=%u pending=%u\n", s_irq_hits, g_m68k_irq_pending);
        return 1;
    }
    func_table_call(0x000360u);
    if (s_irq_hits != 1 || s_ram[0x0010] != 0x80u || m68k_get_sr() != 0x2700u || g_m68k_irq_pending != 0 || g_m68k.insn_defer)
    {
        fprintf(stderr, "PRIV RETRY UNMASK FAIL: hits=%u byte=0x%02X sr=0x%04X pending=%u defer=%d\n",
                s_irq_hits, s_ram[0x0010], m68k_get_sr(), g_m68k_irq_pending, g_m68k.insn_defer);
        return 1;
    }
    return 0;
}
''', encoding='utf-8')
        exe = self.root / ('rmw_irq_harness.exe' if sys.platform == 'win32' else 'rmw_irq_harness')
        repo = Path(__file__).resolve().parents[2]
        gen_c = sorted(str(p) for p in output.glob('*.c'))
        build = subprocess.run([compiler, '-std=c17', '-O1', '-I', str(repo / 'include'), '-I', str(output),
                                str(harness), *gen_c, str(repo / 'src/m68k.c'), str(repo / 'src/func_table.c'),
                                str(repo / 'src/address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        run_exe = subprocess.run([str(exe), str(rom)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run_exe.returncode, 0, run_exe.stdout + run_exe.stderr)

if __name__ == '__main__':
    unittest.main()
