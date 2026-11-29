"""Capstone decoder regressions and local build helper safety.

    python -m unittest test_capstone
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000, CS_MODE_M68K_010, CS_MODE_M68K_020

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze  # noqa: E402
import ramcode  # noqa: E402

HELPER = os.path.join(HERE, 'build-capstone-btst.ps1')
PATCH = os.path.join(HERE, 'capstone-5.0.6-btst.patch')


class FakeCs:
    """Stand-in decoder returning (mnemonic, offset, size) triples, or raising."""
    detail = False

    def __init__(self, insns=(), error=None):
        self.insns, self.error = insns, error

    def disasm(self, code, addr, count=0):
        if self.error:
            raise self.error
        return iter([SimpleNamespace(mnemonic=m, address=addr + off, size=size)
                     for m, off, size in self.insns])


STOCK = [('btst.l', 0, 6)]                         # stock 5.0.6: the NOP is swallowed
GOOD = [('btst.b', 0, 4), ('nop', 4, 2)]


class CapstoneBtstGate(unittest.TestCase):
    def test_installed_capstone_passes_and_decodes_nop_at_pc_plus_4(self):
        cs = analyze.new_disassembler()
        decoded = list(cs.disasm(analyze._BTST_PROBE, 0x1000))
        self.assertEqual([(i.mnemonic.split('.')[0], i.address) for i in decoded],
                         [('btst', 0x1000), ('nop', 0x1004)])

    def test_good_shape_is_accepted(self):
        fake = FakeCs(GOOD)
        self.assertIs(analyze.check_capstone_btst(fake), fake)

    def test_rejects_every_bad_shape(self):
        bad = {
            'stock six-byte decode': STOCK,
            'nothing': [],
            'wrong mnemonic': [('move.b', 0, 4), ('nop', 4, 2)],
            'btst but no following nop': [('btst.b', 0, 4)],
            'nop at +6': [('btst.b', 0, 4), ('nop', 6, 2)],
            'second insn not a nop': [('btst.b', 0, 4), ('rts', 4, 2)],
            'extra trailing insn': GOOD + [('nop', 6, 2)],
            'four bytes but nop size wrong': [('btst.b', 0, 4), ('nop', 4, 4)],
        }
        for name, insns in bad.items():
            with self.subTest(name):
                with self.assertRaisesRegex(analyze.CapstoneCompatibilityError,
                                            'capstone-5.0.6-btst.patch'):
                    analyze.check_capstone_btst(FakeCs(insns))

    def test_decoder_exception_is_rejected(self):
        with self.assertRaises(analyze.CapstoneCompatibilityError):
            analyze.check_capstone_btst(FakeCs(error=ValueError('boom')))

    def _with_stock_capstone(self):
        original = analyze.Cs
        analyze.Cs = lambda *args: FakeCs(STOCK)
        self.addCleanup(setattr, analyze, 'Cs', original)

    def test_analyzer_and_ramcode_refuse_a_stock_decoder(self):
        self._with_stock_capstone()
        with self.assertRaises(analyze.CapstoneCompatibilityError):
            analyze.M68KAnalyzer(object())
        span = ramcode.RamCodeSpan(0, 0x10, 0xFF0000, {0xFF0000: 'entry'})
        rom = SimpleNamespace(data=bytes(0x10))
        with self.assertRaises(analyze.CapstoneCompatibilityError):
            ramcode._decode_span(span, rom, ValueError)

    def test_ramcode_decodes_with_a_good_decoder(self):
        span = ramcode.RamCodeSpan(0, 0x4, 0xFF0000, {0xFF0000: 'entry'})
        rom = SimpleNamespace(data=bytes.fromhex('4E714E75'))   # nop ; rts
        instructions = ramcode._decode_span(span, rom, ValueError)
        self.assertEqual(sorted(instructions), [0xFF0000, 0xFF0002])


class CapstoneBranchFF(unittest.TestCase):
    def test_ff_is_byte_on_68000_and_68010_but_long_on_68020(self):
        mnemonics = ('bra', 'bsr', 'bhi', 'bls', 'bcc', 'bcs', 'bne', 'beq',
                     'bvc', 'bvs', 'bpl', 'bmi', 'bge', 'blt', 'bgt', 'ble')
        for cc, mnemonic in enumerate(mnemonics):
            opcode = bytes((0x60 | cc, 0xff))
            for mode in (CS_MODE_M68K_000, CS_MODE_M68K_010, CS_MODE_M68K_020):
                with self.subTest(mnemonic=mnemonic, mode=mode):
                    cs = Cs(CS_ARCH_M68K, mode)
                    if mode == CS_MODE_M68K_020:
                        stream = opcode + bytes.fromhex('00000004 4e71')
                        expected = [(0x1000, 6, mnemonic + '.l', '$1006'), (0x1006, 2, 'nop', '')]
                    else:
                        stream = opcode + bytes.fromhex('4e71')
                        expected = [(0x1000, 2, mnemonic + '.b', '$1001'), (0x1002, 2, 'nop', '')]
                    self.assertEqual(list(cs.disasm_lite(stream, 0x1000)), expected)


SYNTHETIC_STOCK = (
    '/* filler */\n\n'
    'static void d68000_btst_r(m68k_info *info)\n'
    '{\n'
    '\tbuild_re_1(info, M68K_INS_BTST, 4);\n'
    '}\n\n'
    'static void d68000_btst_s(m68k_info *info)\n'
    '{\n'
    '}\n'
)


@unittest.skipUnless(shutil.which('git'), 'git not available')
class PatchScope(unittest.TestCase):
    def apply_check(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'arch', 'M68K'))
            with open(os.path.join(tmp, 'arch', 'M68K', 'M68KDisassembler.c'), 'w', newline='\n') as f:
                f.write(text)
            subprocess.run(['git', 'init', '-q'], cwd=tmp, check=True)
            return subprocess.run(['git', 'apply', '--check', PATCH], cwd=tmp,
                                  capture_output=True, text=True).returncode == 0

    def test_patch_touches_one_file_one_hunk(self):
        with open(PATCH, encoding='utf-8') as f:
            lines = f.read().splitlines()
        self.assertEqual([l for l in lines if l.startswith(('--- ', '+++ '))],
                         ['--- a/arch/M68K/M68KDisassembler.c', '+++ b/arch/M68K/M68KDisassembler.c'])
        self.assertEqual(sum(l.startswith('@@') for l in lines), 1)

    def test_applies_to_stock_context(self):
        self.assertTrue(self.apply_check(SYNTHETIC_STOCK))

    def test_rejects_already_patched_and_other_source(self):
        patched = SYNTHETIC_STOCK.replace('M68K_INS_BTST, 4)', 'M68K_INS_BTST, 1)')
        self.assertFalse(self.apply_check(patched))
        self.assertFalse(self.apply_check(SYNTHETIC_STOCK.replace('d68000_btst_r', 'd68000_btst_x')))
        self.assertFalse(self.apply_check('int main(void) { return 0; }\n'))


def git(cwd, *args):
    subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', *args],
                   cwd=cwd, check=True, capture_output=True)


@unittest.skipUnless(shutil.which('git') and shutil.which('pwsh'), 'git and pwsh needed')
class HelperSafety(unittest.TestCase):
    INSIDE = 'equals, is inside, or contains'

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, 'repo')
        os.makedirs(self.repo)
        git(self.repo, 'init', '-q')
        with open(os.path.join(self.repo, 'f.txt'), 'w') as f:
            f.write('x')
        git(self.repo, 'add', 'f.txt')
        git(self.repo, 'commit', '-q', '-m', 'c')
        self.head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=self.repo, check=True,
                                   capture_output=True, text=True).stdout.strip()

    def run_helper(self, source, out, commit=None):
        args = ['pwsh', '-NoProfile', '-File', HELPER, '-Source', source, '-OutDir', out,
                '-ValidateOnly', '-ExpectedCommit', commit or self.head]
        proc = subprocess.run(args, capture_output=True, text=True)
        return proc.returncode, proc.stdout + proc.stderr

    def assertRejected(self, source, out, message, commit=None):
        code, output = self.run_helper(source, out, commit)
        self.assertNotEqual(code, 0, output)
        self.assertIn(message, output)

    def test_valid_source_passes_and_writes_nothing(self):
        out = os.path.join(self.tmp, 'out')
        code, output = self.run_helper(self.repo, out)
        self.assertEqual(code, 0, output)
        self.assertFalse(os.path.exists(out))

    def test_outdir_equal_or_inside_source_rejected(self):
        self.assertRejected(self.repo, self.repo, self.INSIDE)
        inside = os.path.join(self.repo, 'sub', 'out')
        self.assertRejected(self.repo, inside, self.INSIDE)
        self.assertFalse(os.path.exists(inside))
        self.assertRejected(self.repo, os.path.join(self.repo, 'sub', '..', 'x'), self.INSIDE)

    def test_source_inside_outdir_rejected(self):
        self.assertRejected(self.repo, self.tmp, self.INSIDE)

    def test_outdir_inside_source_through_a_link_rejected(self):
        link = os.path.join(self.tmp, 'link')
        made = subprocess.run(['cmd', '/c', 'mklink', '/J', link, self.repo],
                              capture_output=True, text=True) if os.name == 'nt' else None
        if made is None or made.returncode:
            try:
                os.symlink(self.repo, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest('cannot create a junction or symlink')
        self.assertRejected(self.repo, os.path.join(link, 'out'), self.INSIDE)
        self.assertRejected(link, os.path.join(self.repo, 'out'), self.INSIDE)

    def test_nonempty_outdir_rejected(self):
        out = os.path.join(self.tmp, 'out')
        os.makedirs(out)
        with open(os.path.join(out, 'keep'), 'w') as f:
            f.write('x')
        self.assertRejected(self.repo, out, 'not empty')

    def test_unverifiable_sources_rejected(self):
        plain = os.path.join(self.tmp, 'plain')
        os.makedirs(plain)
        self.assertRejected(plain, os.path.join(self.tmp, 'o1'), 'not a git checkout')
        self.assertRejected(self.repo, os.path.join(self.tmp, 'o2'), 'is not the pinned commit',
                            commit='0' * 40)
        sub = os.path.join(self.repo, 'subdir')
        os.makedirs(sub)
        self.assertRejected(sub, os.path.join(self.tmp, 'o3'), 'repository root')
        with open(os.path.join(self.repo, 'dirty.txt'), 'w') as f:
            f.write('x')
        self.assertRejected(self.repo, os.path.join(self.tmp, 'o4'), 'not clean')


if __name__ == '__main__':
    unittest.main()
