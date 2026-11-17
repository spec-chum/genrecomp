"""Synthetic-corpus checks for the WinUAE DIVS importer and three-way comparison."""
import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import check_differential as probe
import check_winuae as winuae

PROVENANCE = dict(producer='WinUAE cputest', source_revision=winuae.SOURCE_REVISION, data_version=16,
                  cpu_model=68000, extra=dict(note='synthetic', ordinal=1))


def record(d0=0xFFFFFFF9, d1=3, raw='81c1', sr=0x2710, expected_d=None, expected_sr=None):
    d = [0x12340000 + i for i in range(8)]
    d[0], d[1] = d0, d1
    a = [0xFF8000 + i * 0x100 for i in range(8)]
    case = dict(schema=1, bytes=raw, pc=0x1000, sr=sr, usp=0xFF4000, ssp=a[7], d=d, a=a)
    state = dict(d=list(expected_d or d), a=list(a), pc=0x1002, sr=sr if expected_sr is None else expected_sr,
                 usp=0xFF4000, ssp=a[7])
    return dict(schema=1, input=case, expected=state, exception=0, provenance=copy.deepcopy(PROVENANCE))


def _ordinary():
    value = record(expected_sr=0x2718)
    value['expected']['d'][0] = 0xFFFFFFFE
    return value


def write(path, *records):
    path.write_text(''.join((r if isinstance(r, str) else json.dumps(r)) + '\n' for r in records), encoding='utf-8')


def run(*argv):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return winuae.main(list(argv))


class ValidationTests(unittest.TestCase):
    def test_strict_corpus_validation_fails_closed(self):
        def edit(function):
            value = record(); function(value); return value
        bad = {
            'non-DIVS opcode': record(raw='d041'), 'DIVU': record(raw='80c1'),
            'immediate source': record(raw='81fc0001'), 'memory source': record(raw='81d0'),
            'zero divisor': record(d1=0), 'exception': edit(lambda v: v.update(exception=3)),
            'bool exception': edit(lambda v: v.update(exception=False)),
            'short expected d': edit(lambda v: v['expected']['d'].pop()),
            'negative expected': edit(lambda v: v['expected']['d'].__setitem__(0, -1)),
            'bool expected': edit(lambda v: v['expected']['d'].__setitem__(0, True)),
            'invalid input schema': edit(lambda v: v['input'].update(schema=True)),
            'overflow input sr': edit(lambda v: v['input'].update(sr=0x10000)),
            'missing expected key': edit(lambda v: v['expected'].pop('usp')),
            'wrong cpu': edit(lambda v: v['provenance'].update(cpu_model=68010)),
            'wrong data version': edit(lambda v: v['provenance'].update(data_version=15)),
            'missing provenance': edit(lambda v: v.pop('provenance')),
            'wrong producer': edit(lambda v: v['provenance'].update(producer='other')),
            'extra input key': edit(lambda v: v['input'].update(expected_d=[0] * 8)),
        }
        for name, value in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                winuae.validate_record(value)
        self.assertEqual(winuae.validate_record(record())['provenance']['extra'], PROVENANCE['extra'])


class CorpusRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which('gcc') or shutil.which('clang')
        cls.repo = Path(__file__).resolve().parents[2]
        if cls.cc is None or not (cls.repo / 'ext/Genesis-Plus-GX/core/m68k/m68kcpu.c').is_file():
            raise unittest.SkipTest('Requires GCC/Clang and the checked-out GPGX submodule')
        (cls.repo / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(dir=cls.repo / 'build')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        # Overflow: 65536 / 1 does not fit; WinUAE-style expected has arbitrary (undefined) Z.
        cls.overflow = record(d0=0x10000, d1=1, expected_sr=0x2716)
        cls.corpus = cls.root / 'ordinary.jsonl'
        write(cls.corpus, _ordinary(), cls.overflow)
        cls.out = cls.root / 'real'
        cls.status = run('--corpus', str(cls.corpus), '--output', str(cls.out), '--cc', cls.cc)

    def fake_build(self):
        return mock.patch.object(probe, 'build_runner', return_value=(self.out / ('differential' + probe.EXE_SUFFIX), [bytes.fromhex('81c1')]))

    def test_real_build_and_run_agrees_with_overflow_masks(self):
        self.assertEqual(self.status, 0)
        rows = [json.loads(line) for line in (self.out / 'results.jsonl').read_text().splitlines()]
        self.assertEqual([row['defined_ccr_mask'] for row in rows], [0x1F, 0x13])
        self.assertEqual([row['status'] for row in rows], ['match', 'match'])
        for row in rows:
            self.assertEqual(set(row['states']), {'winuae', 'reference', 'actual'})
            self.assertEqual(row['provenance'], PROVENANCE)
            self.assertEqual(set(row['comparisons']), {'winuae_vs_actual', 'winuae_vs_gpgx', 'gpgx_vs_actual'})
        self.assertEqual(rows[1]['states']['winuae']["sr"] & 31, 0x16)  # Imported value is retained verbatim.
        self.assertEqual((self.out / 'mismatches.jsonl').read_text(), '')
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertTrue(summary['completed'])
        self.assertEqual(len(summary['corpus']['sha256']), 64)
        self.assertIn('compiler', summary['provenance'])

    def test_expected_is_never_an_operand_and_wrong_expected_exits_1_reproducibly(self):
        wrong = _ordinary(); wrong['expected']['d'][0] ^= 1
        wrong['expected']['pc'] = 0xDEAD0  # Diagnostic only: must not decide the result.
        corpus = self.root / 'wrong.jsonl'; write(corpus, wrong)
        seen, outputs = [], []
        real = probe.run_cases
        def spy(executable, operations, cases):
            seen.extend(cases); return real(executable, operations, cases)
        for name in ('one', 'two'):
            with self.fake_build(), mock.patch.object(probe, 'run_cases', spy):
                self.assertEqual(run('--corpus', str(corpus), '--output', str(self.root / name), '--cc', self.cc), 1)
            outputs.append((self.root / name / 'results.jsonl').read_text())
        self.assertEqual(seen, [wrong['input']] * 2)
        self.assertEqual(outputs[0], outputs[1])
        report = json.loads((self.root / 'one/mismatches.jsonl').read_text())
        self.assertEqual(report['comparisons']['winuae_vs_actual']['status'], 'mismatch')
        self.assertEqual(report['comparisons']['gpgx_vs_actual']['status'], 'match')
        self.assertEqual(report['pc_diagnostic']['winuae'], 0xDEAD0)
        self.assertEqual(report['states']['winuae'], wrong['expected'])

    def test_critical_defined_disagreement_is_not_hidden(self):
        # Independent synthetic expectation, not claimed to be WinUAE data:
        # overflow preserves D0 and X, sets V and clears C; N/Z are excluded.
        values = [record(d0=0x80000000, d1=0xA5A5FFFF, sr=0x2700 | ccr,
                         expected_sr=0x2702 | (ccr & 0x10)) for ccr in range(32)]
        corpus = self.root / 'critical.jsonl'; write(corpus, *values)
        with self.fake_build():
            self.assertEqual(run('--corpus', str(corpus), '--output', str(self.root / 'critical'), '--cc', self.cc), 1)
        rows = [json.loads(line) for line in (self.root / 'critical/results.jsonl').read_text().splitlines()]
        self.assertEqual(len(rows), 32)
        for row in rows:
            self.assertEqual(row['defined_ccr_mask'], 0x13)
            self.assertEqual(row['comparisons']['winuae_vs_actual']['status'], 'match')
            self.assertEqual(row['comparisons']['winuae_vs_gpgx']['status'], 'mismatch')
            self.assertEqual(row['execution']['reference_steps'], 1)
            self.assertEqual(row['states']['actual']['d'][0], 0x80000000)

    def test_reference_disagreement_is_retained_as_evidence(self):
        value = _ordinary(); corpus = self.root / 'ref.jsonl'; write(corpus, value)
        good = probe.run_cases(self.out / ('differential' + probe.EXE_SUFFIX), [bytes.fromhex('81c1')], [value['input']])
        good[0]['reference']['d'][0] ^= 4  # Simulated GPGX disagreement.
        with self.fake_build(), mock.patch.object(probe, 'run_cases', return_value=good):
            self.assertEqual(run('--corpus', str(corpus), '--output', str(self.root / 'ref'), '--cc', self.cc), 1)
        report = json.loads((self.root / 'ref/mismatches.jsonl').read_text())
        self.assertEqual({n: c['status'] for n, c in report['comparisons'].items()},
                         dict(winuae_vs_actual='match', winuae_vs_gpgx='mismatch', gpgx_vs_actual='mismatch'))
        self.assertEqual(report['states']['reference']['d'][0], good[0]['reference']['d'][0])

    def test_invalid_input_and_harness_failures_exit_2(self):
        bad = self.root / 'bad.jsonl'
        for name, lines in (('empty', []), ('malformed', ['{not json']), ('zero', [record(d1=0)])):
            write(bad, *lines)
            with self.subTest(name), mock.patch.object(probe, 'build_runner', side_effect=AssertionError('no build')):
                self.assertEqual(run('--corpus', str(bad), '--output', str(self.root / name), '--cc', self.cc), 2)
                self.assertFalse(json.loads((self.root / name / 'summary.json').read_text())['completed'])
        self.assertEqual(run('--corpus', str(self.root / 'missing.jsonl'), '--output', str(self.root / 'm'), '--cc', self.cc), 2)
        with self.fake_build(), mock.patch.object(probe, 'run_cases', side_effect=RuntimeError('driver died')):
            self.assertEqual(run('--corpus', str(self.corpus), '--output', str(self.root / 'h'), '--cc', self.cc), 2)
        self.assertEqual(json.loads((self.root / 'h/summary.json').read_text())['error'], 'driver died')
        for result in ([], [None, None], [{'reference': {}, 'actual': {}}] * 2):
            with self.fake_build(), mock.patch.object(probe, 'run_cases', return_value=result):
                self.assertEqual(run('--corpus', str(self.corpus), '--output', str(self.root / 'bad-driver'), '--cc', self.cc), 2)


if __name__ == '__main__':
    unittest.main()
