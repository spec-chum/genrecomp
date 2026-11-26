"""Shared CLI and external-data loading for the CPU vector runners."""
import argparse
import importlib.util
import os
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[2]
EXE_SUFFIX = '.exe' if sys.platform == 'win32' else ''


def arguments(description, output_name, families=None, default_families=None, suites=None,
              jobs=False):
    """Parse the shared runner options.

    families lists the legal --families values; default_families (else all of them) runs
    when none are named. suites maps a --suite name to (families, output directory name).
    """
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--cc', default='gcc', help='GCC/Clang-compatible compiler executable')
    parser.add_argument('--tests', type=Path, required=True,
                        help='External SingleStepTests/m68000 checkout containing decode.py and v1/')
    parser.add_argument('--genrecomp', type=Path, default=REPO,
                        help='genrecomp source checkout to validate (default: this checkout)')
    parser.add_argument('--output', type=Path,
                        help='Directory for generated test code, executables and results')
    if families:
        selection = parser.add_mutually_exclusive_group()
        selection.add_argument('--families', nargs='+', choices=families, metavar='FAMILY',
                               help=f'Vector file names; default: {" ".join(default_families or families)}')
        if suites:
            selection.add_argument('--suite', choices=suites, help='Run a preset list of families')
            if 'isa' in suites:
                selection.add_argument('--all', dest='suite', action='store_const', const='isa',
                                       help='Same as --suite isa')
    if jobs:
        parser.add_argument('--jobs', type=int, default=min(8, os.cpu_count() or 1),
                            help='Families to build and run in parallel')
    args = parser.parse_args()
    suite = getattr(args, 'suite', None)
    if suite:
        args.families, output_name = suites[suite]
    elif families and not args.families:
        args.families = default_families or families
    if jobs and args.jobs < 1:
        parser.error('--jobs must be at least 1')
    args.output = args.output or REPO / 'build/validation' / output_name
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
