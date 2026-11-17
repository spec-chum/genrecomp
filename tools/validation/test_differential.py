"""Black-box checks and generated-artifact negative controls for the GX probe."""
import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import check_differential as probe


def case(raw='d041', d=None, sr=0x271F, pc=0x1000):
    data = [0x12340000 + i for i in range(8)]
    data[0], data[1] = 0x1234FFFF, 1
    for register, value in (d or {}).items(): data[register] = value
    a = [0xFF8000 + i * 0x100 for i in range(8)]
    return dict(schema=1, bytes=raw, pc=pc, sr=sr,
                usp=0xFF4000 if sr & 0x2000 else a[7], ssp=a[7] if sr & 0x2000 else 0xFF9000, d=data, a=a)


class DifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which('gcc') or shutil.which('clang')
        if cls.cc is None: raise unittest.SkipTest('Requires GCC/Clang and the checked-out GPGX submodule')
        cls.repo = Path(__file__).resolve().parents[2]
        if not (cls.repo / 'ext/Genesis-Plus-GX/core/m68k/m68kcpu.c').is_file():
            raise unittest.SkipTest('GPGX submodule not checked out')
        (cls.repo / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(dir=cls.repo / 'build')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.output = Path(cls.temp.name)
        raw = [bytes.fromhex(value) for value in ('d041', '06807fffffff', 'd683', 'c1c1', '81c1', 'c101')]
        executable, cls.operations = probe.build_runner(cls.repo, cls.output, cls.cc, raw)
        cls.baseline = cls.output / ('baseline' + probe.EXE_SUFFIX)
        shutil.copy2(executable, cls.baseline)
        cls.header = cls.output / 'diff_operations.h'
        cls.original = cls.header.read_text()

    def mutant(self, original, replacement):
        self.assertEqual(self.original.count(original), 1)
        self.header.write_text(self.original.replace(original, replacement))
        return probe.compile_native(self.repo, self.output, self.cc)

    def run_one(self, value, executable=None):
        return probe.run_cases(executable or self.baseline, self.operations, [probe.validate_case(value)])[0]

    def test_independent_arithmetic_anchors_and_single_step_lengths(self):
        # Explicit expected values independent of both CPU implementations.
        fixtures = [
            (case(sr=0x001F, pc=0x1200), 0, 0x12340000, 0x15),
            (case('06807fffffff', {0: 1}), 0, 0x80000000, 0x0A),
            (case('d683', {3: 0x80000000}), 3, 0, 0x17),
            (case('c1c1', {0: 0xABCD8000, 1: 0xFFFFFFFF}, sr=0x2710), 0, 0x8000, 0x10),
            (case('81c1', {0: 0xFFFFFFF9, 1: 3}, sr=0x2710), 0, 0xFFFFFFFE, 0x18),
        ]
        results = probe.run_cases(self.baseline, self.operations, [value for value, *_ in fixtures])
        for (value, destination, expected, ccr), result in zip(fixtures, results):
            with self.subTest(raw=value['bytes']):
                self.assertNotIn('error', result)
                for backend in ('reference', 'actual'):
                    self.assertEqual(result[backend]['d'][destination], expected)
                    self.assertEqual(result[backend]['sr'] & 31, ccr)
                self.assertEqual(result['reference_steps'], 1)
                self.assertEqual(result['reference']['pc'], value['pc'] + len(bytes.fromhex(value['bytes'])))
                self.assertEqual(probe.compare(value, result)['status'], 'match')

    def test_defined_flag_and_untouched_register_mismatch_replay(self):
        original = 'M68K_ADD16(g_m68k.d[0], g_m68k.d[1]);'
        executable = self.mutant(original, original + ' g_m68k.d[7] ^= 1u; g_m68k.flag_C = !g_m68k.flag_C;')
        value = case()
        record = probe.compare(value, self.run_one(value, executable))
        self.assertEqual(record['status'], 'mismatch')
        self.assertEqual(record['defined_ccr_difference'], 1)
        self.assertEqual(record['register_differences'], [dict(register='D7', expected=value['d'][7], actual=value['d'][7] ^ 1)])
        self.assertEqual(record['instruction']['mnemonic'], 'add.w')
        record['defined_ccr_mask'] = 0  # A replay cannot suppress comparisons.
        replay = self.output / 'replay.jsonl'
        replay.write_text(json.dumps(record) + '\n')
        reports = self.output / 'replay-results'
        with mock.patch.object(probe, 'build_runner', return_value=(executable, self.operations)), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = probe.main(['--replay', str(replay), '--output', str(reports), '--cc', self.cc])
        self.assertEqual(status, 1)
        output = json.loads((reports / 'mismatches.jsonl').read_text())
        self.assertEqual(output['defined_ccr_mask'], 31)
        self.assertEqual(output['input'], value)
        self.assertEqual(output['register_differences'], record['register_differences'])

    def test_undefined_flags_are_reported_not_failures(self):
        original = 'M68K_ABCD(g_m68k.d[0], g_m68k.d[1]);'
        executable = self.mutant(original, original + ' g_m68k.flag_N = true; g_m68k.flag_V = true;')
        value = case('c101', {0: 0, 1: 0}, sr=0x2704)
        report = probe.compare(value, self.run_one(value, executable))
        self.assertEqual(report['defined_ccr_mask'], 0x15)
        self.assertEqual(report['status'], 'match')
        self.assertTrue(report['undefined_ccr_difference'])

    def test_division_masks_and_zero_exclusion(self):
        value = case('81c1', {0: 32768, 1: 1})
        self.assertEqual(probe.flag_policy(value, probe.decode(bytes.fromhex(value['bytes'])))[0], 0x13)
        value['d'][0] = 32767
        self.assertEqual(probe.flag_policy(value, probe.decode(bytes.fromhex(value['bytes'])))[0], 0x1F)
        unsigned = case('80c1', {0: 0xFFFFFFFF, 1: 1})
        self.assertEqual(probe.flag_policy(unsigned, probe.decode(bytes.fromhex('80c1')))[0], 0x13)
        unsigned['d'][0] = 65535
        self.assertEqual(probe.flag_policy(unsigned, probe.decode(bytes.fromhex('80c1')))[0], 0x1F)
        value['d'][1] = 0
        replay = self.output / 'zero.jsonl'; replay.write_text(json.dumps(value) + '\n')
        reports = self.output / 'zero-results'
        with mock.patch.object(probe, 'build_runner', side_effect=AssertionError('Must not execute exception cases')), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = probe.main(['--replay', str(replay), '--output', str(reports), '--cc', self.cc])
        self.assertEqual(status, 0)
        summary = json.loads((reports / 'summary.json').read_text())
        self.assertEqual(summary['executed'], 0)
        self.assertEqual(summary['counts'], {'skipped': 1})
        self.assertIn('divide-by-zero', json.loads((reports / 'skipped.jsonl').read_text())['flag_policy'])

    def test_input_validation_and_corpus_determinism(self):
        for value in (case('d050'), case('d0414e71'), case('c101', {0: 0xFA}), case(sr=0xA700), case(pc=0x1001)):
            with self.subTest(value=value):
                with self.assertRaises(ValueError): probe.validate_case(value)
        value = case(); value['a'][7] ^= 4
        with self.assertRaises(ValueError): probe.validate_case(value)
        first = probe.make_corpus(['ADD', 'ABCD'], 123, 1)
        self.assertEqual(first, probe.make_corpus(['ADD', 'ABCD'], 123, 1))
        self.assertNotEqual(first, probe.make_corpus(['ADD', 'ABCD'], 124, 1))
        for value in first: probe.validate_case(value)

    def test_native_operand_access_is_a_harness_error(self):
        original = 'M68K_ADD16(g_m68k.d[0], g_m68k.d[1]);'
        executable = self.mutant(original, original + ' (void)bus_read16(0x1000);')
        value = case()
        result = self.run_one(value, executable)
        self.assertIn('operand access', result['error'])
        self.assertEqual(probe.compare(value, result)['status'], 'harness_error')

    def test_hook_stops_before_second_instruction(self):
        source = self.output / 'overrun_reference.c'
        text = (probe.HERE / 'gpgx_reference.c').read_text()
        self.assertEqual(text.count('m68k_run(1);'), 1)
        source.write_text(text.replace('m68k_run(1);', 'm68k_run(1000);'))
        core = self.repo / 'ext/Genesis-Plus-GX/core'
        object_file = self.output / 'overrun.o'
        probe.compile_command([self.cc, '-std=c17', '-O2', *(['-DLSB_FIRST'] if sys.byteorder == 'little' else []),
            '-I', probe.HERE, '-I', core, '-I', core / 'm68k', '-I', core / 'debug', '-c', source, '-o', object_file], self.output)
        self.header.write_text(self.original)
        executable = probe.compile_native(self.repo, self.output, self.cc, object_file)
        result = self.run_one(case(), executable)
        self.assertIn('attempted a second instruction', result['error'])
        self.assertEqual(result['reference_dispatch_attempts'], 2)
        self.assertNotIn('actual', result)


if __name__ == '__main__':
    unittest.main()
