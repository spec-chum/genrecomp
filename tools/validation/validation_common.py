"""Shared CLI and external-data loading for the CPU vector runners."""
import argparse
import importlib.util
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[2]
EXE_SUFFIX = '.exe' if sys.platform == 'win32' else ''


def arguments(description, output_name, families=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--cc', default='gcc', help='GCC/Clang-compatible compiler executable')
    parser.add_argument('--tests', type=Path, required=True,
                        help='External SingleStepTests/m68000 checkout containing decode.py and v1/')
    parser.add_argument('--genrecomp', type=Path, default=REPO,
                        help='genrecomp source checkout to validate (default: this checkout)')
    parser.add_argument('--output', type=Path, default=REPO / 'build/validation' / output_name,
                        help='Directory for generated test code, executables and results')
    if families:
        parser.add_argument('--families', nargs='+', choices=families, default=families)
    args = parser.parse_args()
    args.tests = args.tests.resolve()
    args.genrecomp = args.genrecomp.resolve()
    args.output = args.output.resolve()
    if not (args.tests / 'decode.py').is_file():
        parser.error('--tests must contain the SingleStepTests decode.py file')
    if not (args.genrecomp / 'include/genrecomp/m68k.h').is_file():
        parser.error('--genrecomp must point to a genrecomp source checkout')
    args.output.mkdir(parents=True, exist_ok=True)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.genrecomp / 'tools/recompiler'))
    return args


def load_decoder(tests):
    spec = importlib.util.spec_from_file_location('single_step_decode', tests / 'decode.py')
    decoder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(decoder)
    return decoder
