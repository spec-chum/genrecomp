"""Fail-closed generation tests. Run with the same Capstone PYTHONPATH as generate.py."""
import contextlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from generate import CodeGenerator, GenerationError, M68KTranslator, TranslationError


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
