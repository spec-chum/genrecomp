"""Fail-closed generation tests. Run with the same Capstone PYTHONPATH as generate.py."""
import contextlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from generate import CodeGenerator, GenerationError, M68KTranslator, TranslationError
from analyze import GenesisROM, M68KAnalyzer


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
                         {'recomp_000200_000202.c', 'recomp_funcs.h', 'keep.txt'})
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

    def _check_memory_execution(self, cases):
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
        source.write_text('''#include <genrecomp/m68k.h>
#include <stdio.h>
#include <string.h>
M68kContext g_m68k;
static unsigned current, reads, writes, address_register;
static uint32_t address, cell;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "case=%u line=%d: %s\\n", current, __LINE__, #c); return 1; } } while (0)
#define BUS(bits) \\
static uint##bits##_t bus_read##bits(uint32_t a) { \\
    if (a != address || g_m68k.a[address_register] != address || reads || writes) reads += 100; \\
    reads++; return (uint##bits##_t)cell; \\
} \\
static void bus_write##bits(uint32_t a, uint##bits##_t v) { \\
    if (a != address || reads != 1 || writes) writes += 100; \\
    writes++; cell = v; \\
}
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
        CHECK(reads == 1 && writes == 1);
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
        self.assertIn('recomp_m68k_privilege_violation(0x000200)', source)
        self.assertNotIn('func_table_tail(', source)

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
_Noreturn void recomp_m68k_privilege_violation(uint32_t pc) { fault_address = pc; longjmp(fault, 1); }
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
        position = cases[current].first; end = cases[current].end; bad_access = fault_address = 0;
        if (!setjmp(fault)) execute(current);
        CHECK(fault_address == cases[current].fault_pc);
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
                                         str(source), '-o', str(executable)], capture_output=True, text=True, timeout=60)
        self.assertEqual(compile_result.returncode, 0, compile_result.stdout + compile_result.stderr)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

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


if __name__ == '__main__':
    unittest.main()
