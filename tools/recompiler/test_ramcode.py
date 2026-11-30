"""Declared RAM-code ("ram_code" title config) tests. Run with the same Capstone PYTHONPATH as generate.py.

The execution tests compile the *emitted* C together with the real src/func_table.c dispatcher and a small
stub bus. The guard stub mirrors bus_verify_ram_code (the real one needs the GPGX work RAM and is exercised
by the Scratch fixture and the Altered Beast replay documented in docs/recompiler.md)."""
import contextlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from generate import GenerationError
import ramcode

ROOT = Path(__file__).resolve().parents[2]
SOURCE, RAM, LENGTH = 0x300, 0xFFF200, 0x16

# move.w $20(pc-relative probe),d0 ; lea probe(pc),a1 ; move.w d0,$FF0100 ; move.l a1,$FF0104 ; rts
# The probe word sits just past the executable bytes and exists only in RAM, so a ROM-relative translation
# (or a ROM read) cannot produce the expected 0x2222.
ROUTINE = bytes.fromhex('303a001e' '43fa001a' '33c000ff0100' '23c900ff0104' '4e75')
assert len(ROUTINE) == LENGTH


def synthetic_rom(code=ROUTINE, startup=bytes.fromhex('4e75')):
    rom = bytearray(0x400)
    struct.pack_into('>II', rom, 0, 0xFFFE00, 0x200)
    rom[0x200:0x200 + len(startup)] = startup
    rom[SOURCE:SOURCE + len(code)] = code
    return rom


class RamCodeTests(unittest.TestCase):
    def setUp(self):
        build = ROOT / 'build'
        build.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=build)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def declaration(self, **changes):
        item = {'source': [f'{SOURCE:X}', f'{SOURCE + LENGTH:X}'], 'ram': f'{RAM:X}',
                'entries': {f'{RAM:X}': 'probe_routine'}}
        item.update(changes)
        return item

    def generate(self, rom, cfg, name='out', flags=()):
        (self.root / f'{name}.bin').write_bytes(rom)
        (self.root / f'{name}.json').write_text(json.dumps(cfg))
        output = self.root / name
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('generate.py')),
                              str(self.root / f'{name}.bin'), '-o', str(output),
                              '-c', str(self.root / f'{name}.json'), *flags],
                             capture_output=True, text=True, encoding='utf-8')
        return run, output

    def assert_rejected(self, rom, cfg, message):
        run, output = self.generate(rom, cfg)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn(message, run.stderr)
        self.assertNotIn('Traceback', run.stderr)
        self.assertFalse(output.exists(), 'a rejected configuration must not publish output')

    # ---- configuration validation -------------------------------------------------------------------

    def test_invalid_declarations_are_rejected(self):
        rom = synthetic_rom()
        second = {'source': ['316', '320'], 'ram': 'FFF300', 'entries': {'FFF300': 'second'}}
        cases = (
            ({'ram_code': []}, 'non-empty list'),
            ({'ram_code': [self.declaration(extra=1)]}, "unknown key(s) ['extra']"),
            ({'ram_code': [{'ram': 'FFF200', 'entries': {'FFF200': 'x'}}]}, "missing key(s) ['source']"),
            ({'ram_code': [self.declaration(source=['316', '316'])]}, 'must satisfy'),
            ({'ram_code': [self.declaration(source=['100', '110'])]}, 'must satisfy'),
            ({'ram_code': [self.declaration(source=['300', '500'])]}, 'must satisfy'),
            ({'ram_code': [self.declaration(source=['301', '316'])]}, 'word aligned'),
            ({'ram_code': [self.declaration(ram='FFF201', entries={'FFF202': 'x'})]}, 'word aligned'),
            ({'ram_code': [self.declaration(ram='200000', entries={'200000': 'x'})]}, 'inside work RAM'),
            ({'ram_code': [self.declaration(ram='FFFFF0', entries={'FFFFF0': 'x'})]}, 'inside work RAM'),
            ({'ram_code': [self.declaration(entries={})]}, 'non-empty object'),
            ({'ram_code': [self.declaration(entries={'FFF300': 'x'})]}, 'outside the RAM span'),
            ({'ram_code': [self.declaration(entries={'FFF201': 'x'})]}, 'word aligned'),
            ({'ram_code': [self.declaration(entries={'FFF200': 'not valid'})]}, 'C identifier'),
            ({'ram_code': [self.declaration(entries={'FFF200': 'int'})]}, 'C identifier'),
            ({'ram_code': [self.declaration(entries={'FFF200': 'while'})]}, 'C identifier'),
            ({'ram_code': [self.declaration(entries={'FFF200': 'probe', 'FFF208': 'probe_expected'})]},
             "generated symbol 'probe_expected'"),
            ({'ram_code': [self.declaration(entries={'FFF200': 'probe', 'FFF208': 'probe_body'})]},
             "generated symbol 'probe_body'"),
            ({'ram_code': [self.declaration(), dict(second, entries={'FFF300': 'probe_routine_expected'})]},
             "generated symbol 'probe_routine_expected'"),
            ({'ram_code': [self.declaration(entries={'zz': 'x'})]}, 'not a hexadecimal'),
            ({'ram_code': [self.declaration(), dict(second, source=['308', '312'])]}, 'ROM source spans overlap'),
            ({'ram_code': [self.declaration(), dict(second, ram='FFF208', entries={'FFF208': 'second'})]},
             'RAM execution spans overlap'),
            ({'ram_code': [self.declaration(), dict(second, entries={'FFF300': 'probe_routine'})]},
             'not unique'),
            ({'ram_code': [self.declaration()], 'seeds': {'000308': 'seeded'}}, 'inside the ROM source span'),
        )
        for cfg, message in cases:
            with self.subTest(message=message, cfg=str(cfg)[:80]):
                self.assert_rejected(rom, cfg, message)

    def test_names_valid_in_c_but_not_c_keywords_are_kept(self):
        # Python keywords such as 'class' and 'pass' are ordinary C identifiers.
        for name in ('class', 'pass', 'probe_expected_2', 'body'):
            with self.subTest(name=name):
                run, output = self.generate(synthetic_rom(), {'ram_code': [self.declaration(
                    entries={f'{RAM:X}': name})]}, name=f'ok_{name}')
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn(f'void {name}(void) {{', (output / 'recomp_ramcode_FFF200_FFF216.c').read_text())

    def test_ordinary_code_may_not_run_into_a_declared_span(self):
        startup = bytes.fromhex('4e71') * 0x80       # NOPs from $200 straight into the span at $300
        self.assert_rejected(synthetic_rom(startup=startup), {'ram_code': [self.declaration()]},
                             'ROM code from $000200 reaches $000300, inside the ROM source span')

    def test_bad_span_contents_fail_generation(self):
        cases = (
            (bytes.fromhex('4e71' '4e71'), 'falls off the end of the span'),
            (bytes.fromhex('aaaa'), 'cannot decode'),
            (bytes.fromhex('4ef8' '0210'), 'neither a declared RAM entry nor an ordinary ROM function'),
            (bytes.fromhex('4eb9' '00fff206' '4e75'), 'inside this RAM span but not a declared entry'),
            (bytes.fromhex('4efb' '0000' '4e75'), 'PC-relative indexed JMP'),
        )
        for code, message in cases:
            with self.subTest(code=code.hex()):
                length = len(code)
                cfg = {'ram_code': [self.declaration(source=['300', f'{SOURCE + length:X}'])]}
                self.assert_rejected(synthetic_rom(code=code), cfg, message)

    def test_instruction_cut_by_the_span_end_is_rejected(self):
        # The ROM holds the whole instruction; only the declared span is short. JMP $10(A0) cut after its
        # opcode once generated successfully with an invented displacement.
        cases = ('4ee80010',                # JMP d16(A0)
                 '4ea80010',                # JSR d16(A0)
                 '30280010',                # MOVE.W d16(A0),D0
                 '4ef00010',                # JMP d8(A0,D0.W)
                 '4cb9000300ff0100',        # MOVEM.W abs.l,D0-D1
                 '23fc1234567800ff0100')    # MOVE.L #imm,abs.l: the longest 68000 instruction
        for text in cases:
            code = bytes.fromhex(text)
            for length in range(2, len(code), 2):
                with self.subTest(code=code.hex(), span=length):
                    cfg = {'ram_code': [self.declaration(source=['300', f'{SOURCE + length:X}'])]}
                    self.assert_rejected(synthetic_rom(code=code), cfg, 'runs past the end of the span')

    def test_instruction_cut_by_the_rom_end_inside_a_span_is_rejected(self):
        rom = synthetic_rom()
        rom[0x3FE:] = bytes.fromhex('4ee8')
        cfg = {'ram_code': [self.declaration(source=['3FE', '400'])]}
        self.assert_rejected(rom, cfg, 'cannot decode an instruction at $FFF200')

    def test_indirect_jump_that_ends_exactly_at_the_span_end_keeps_its_displacement(self):
        code = bytes.fromhex('4ee80010')
        run, output = self.generate(synthetic_rom(code=code), {'ram_code': [self.declaration(source=['300', '304'])]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        text = (output / 'recomp_ramcode_FFF200_FFF204.c').read_text()
        self.assertIn('g_m68k.a[0] + 0x10', text)
        self.assertIn('m68k_address_error(_j, true, true)', text)
        self.assertIn('func_table_tail(_j)', text)

    def test_jump_to_an_ordinary_rom_function_is_accepted(self):
        # JMP ($0200).W targets the ordinary startup function: a tail call through the dispatcher.
        code = bytes.fromhex('4ef8' '0200')
        run, output = self.generate(synthetic_rom(code=code),
                                    {'ram_code': [self.declaration(source=['300', '304'])]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('func_table_tail(0x00000200u)',
                      (output / 'recomp_ramcode_FFF200_FFF204.c').read_text())

    def test_rom_static_call_to_declared_ram_entry_is_reported(self):
        startup = bytes.fromhex('4eb900fff200' '4e75')
        run, output = self.generate(synthetic_rom(startup=startup),
                                    {'ram_code': [self.declaration()]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        sites = json.loads((output / 'recomp_control_flow.json').read_text())['sites']
        self.assertIn({'address': '0xFFF200', 'status': 'declared-ram'},
                      next(site for site in sites if site['site'] == '0x000200')['targets'])

    # ---- generated output -----------------------------------------------------------------------------

    def test_without_declaration_no_ram_code_is_emitted(self):
        run, output = self.generate(synthetic_rom(), {})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        text = ''.join(p.read_text() for p in sorted(output.iterdir()))
        for forbidden in ('ramcode', 'RAM code', 'bus_verify_ram_code'):
            self.assertNotIn(forbidden, text)
        self.assertEqual([p.name for p in output.iterdir() if 'ramcode' in p.name], [])

    def test_guard_precedes_translated_body_and_entry_is_registered(self):
        run, output = self.generate(synthetic_rom(), {'ram_code': [self.declaration()]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        source = (output / 'recomp_ramcode_FFF200_FFF216.c').read_text()
        header = (output / 'recomp_funcs.h').read_text()
        self.assertIn('func_table_register(0xFFF200, probe_routine);', header)
        self.assertIn('void probe_routine(void);', header)
        entry = source[source.index('void probe_routine(void) {'):]
        self.assertLess(entry.index('bus_verify_ram_code("probe_routine", 0xFFF200u, 0x000300u'),
                        entry.index('probe_routine_body();'))
        # Translated at the RAM execution address: PC-relative operands use $FFF2xx, never $0003xx.
        self.assertIn('func_table_logical_pc(0xfff220)', source)
        self.assertNotIn('func_table_logical_pc(0x000320', source.lower())
        self.assertIn(', '.join(f'0x{b:02X}' for b in ROUTINE[:12]), source)

    def test_timing_flags_reach_the_ram_code_translation(self):
        code = bytes.fromhex('7001' '4e75')                    # MOVEQ #1,D0 ; RTS
        cfg = {'ram_code': [self.declaration(source=['300', '304'])]}
        plain, out_plain = self.generate(synthetic_rom(code=code), cfg, name='plain')
        timed, out_timed = self.generate(synthetic_rom(code=code), cfg, name='timed', flags=('--instrument-timing',))
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(timed.returncode, 0, timed.stderr)
        self.assertNotIn('bus_insn_begin', (out_plain / 'recomp_ramcode_FFF200_FFF204.c').read_text())
        self.assertIn(f'bus_insn_begin(func_table_logical_pc({RAM}))',
                      (out_timed / 'recomp_ramcode_FFF200_FFF204.c').read_text())

    # ---- execution of the emitted C ---------------------------------------------------------------------

    HOST = r'''
#include <genrecomp/genrecomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "recomp_funcs.h"
M68kContext g_m68k;
static uint8_t ram[0x10000];
static unsigned guards;
static unsigned cell16(unsigned o) { return (ram[o] << 8) | ram[o + 1]; }
static uint32_t cell32(unsigned o) { return ((uint32_t)cell16(o) << 16) | cell16(o + 2); }
uint8_t bus_read8(uint32_t a) { return ram[a & 0xFFFF]; }
uint16_t bus_read16(uint32_t a) { return (uint16_t)((ram[a & 0xFFFF] << 8) | ram[(a + 1) & 0xFFFF]); }
uint32_t bus_read32(uint32_t a) { return ((uint32_t)bus_read16(a) << 16) | bus_read16(a + 2); }
void bus_write8(uint32_t a, uint8_t v) { ram[a & 0xFFFF] = v; }
void bus_write16(uint32_t a, uint16_t v) { bus_write8(a, v >> 8); bus_write8(a + 1, (uint8_t)v); }
void bus_write32(uint32_t a, uint32_t v) { bus_write16(a, v >> 16); bus_write16(a + 2, (uint16_t)v); }
void bus_insn_begin(uint32_t pc) { (void)pc; }
void bus_insn_end(uint32_t pc, unsigned extra) { (void)pc; (void)extra; }
void bus_verify_ram_code(const char *name, uint32_t ram_addr, uint32_t rom_source, const uint8_t *expected,
                         uint32_t length) {
    guards++;
    for (uint32_t i = 0; i < length; i++) {
        uint8_t live = ram[(ram_addr + i) & 0xFFFF];
        if (live == expected[i]) continue;
        fprintf(stderr, "RAM code mismatch: %s at $%06X: expected %02X (ROM source $%06X), live %02X\n",
                name, (ram_addr + i) & 0xFFFFFF, expected[i], rom_source + i, live);
        exit(1);
    }
}
static void state(const char *tag) {
    printf("%s guards=%u d0=%08X a1=%08X a7=%08X data=%04X lea=%08X\n", tag, guards, g_m68k.d[0], g_m68k.a[1],
           g_m68k.a[7], cell16(0x100), cell32(0x104));
}
static void at_exit(void) { state("exit"); }
int main(int argc, char **argv) {
    const uint8_t routine[] = { ROUTINE_BYTES };
    memcpy(ram + 0xF200, routine, sizeof routine);
    ram[0xF220] = 0x22; ram[0xF221] = 0x22;                 /* RAM-only probe word just past the code */
    if (argc > 1) ram[0xF200 + strtoul(argv[1], NULL, 0)] ^= 1;     /* stale-code mutation */
    memset(ram + 0x100, 0xDE, 8);                           /* sentinels: untouched unless the routine ran */
    g_m68k.a[7] = 0xFFFE00;
    g_m68k.d[0] = 0xAAAAAAAA; g_m68k.a[1] = 0xBBBBBBBB;
    func_table_init();
    recomp_register_all();
    atexit(at_exit);
    /* JSR ($FFFFF200).w: raw logical entry with the sign-extended upper byte, return word $0204. */
    func_table_jsr(0xFFFFF200u, 0x204);
    return 0;
}
'''

    def build_host(self, code=ROUTINE):
        compiler = shutil.which('gcc') or shutil.which('clang')
        if compiler is None:
            self.skipTest('emitted-C execution requires GCC or Clang')
        run, output = self.generate(synthetic_rom(code=code), {'ram_code': [self.declaration()]})
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        host = self.root / 'host.c'
        host.write_text(self.HOST.replace('ROUTINE_BYTES', ', '.join(f'0x{b:02X}' for b in ROUTINE)))
        exe = self.root / ('host.exe' if sys.platform == 'win32' else 'host')
        build = subprocess.run([compiler, '-std=gnu17', '-O2', '-Wall', '-I', str(ROOT / 'include'),
                                '-I', str(output), str(host), *sorted(str(p) for p in output.glob('recomp_*.c')),
                                str(ROOT / 'src' / 'func_table.c'), str(ROOT / 'src' / 'address_error.c'), '-o', str(exe)],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        return exe

    def test_emitted_ram_code_executes_at_its_ram_address(self):
        exe = self.build_host()
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        # low word of d0 = $2222 (RAM probe, not the zero byte at ROM $320); LEA gives the raw logical PC $FFFFF220;
        # the guard ran once; A7 is back at its pre-JSR value after RTS.
        self.assertIn('exit guards=1 d0=AAAA2222 a1=FFFFF220 a7=00FFFE00 data=2222 lea=FFFFF220', run.stdout)

    def test_stale_ram_byte_is_rejected_before_any_side_effect(self):
        exe = self.build_host()
        # Offsets: 0 first opcode, 9 inside MOVE.W d0,abs, 14 MOVE.L opcode, 21 last RTS byte.
        for offset in (0, 9, 14, 21):
            with self.subTest(offset=offset):
                run = subprocess.run([str(exe), str(offset)], capture_output=True, text=True, timeout=15)
                self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                self.assertIn(f'RAM code mismatch: probe_routine at ${RAM + offset:06X}', run.stderr)
                # d0/a1 unchanged, result cells still hold their sentinels, A7 holds only the caller's push.
                self.assertIn('exit guards=1 d0=AAAAAAAA a1=BBBBBBBB a7=00FFFDFC data=DEDE lea=DEDEDEDE', run.stdout)


if __name__ == '__main__':
    unittest.main()
