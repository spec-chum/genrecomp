"""Standalone register-arithmetic differential probe: GPGX vs actual emitted C.

No game ROM or SingleStepTests data required. Disagreements are evidence, not
proof that either backend is correct. Exit 0: agreement; 1: defined mismatches;
2: build, input or harness error. See docs/cpu-validation.md for limitations.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import re
import shlex
import subprocess
import sys

from validation_common import REPO, EXE_SUFFIX

HERE = Path(__file__).resolve().parent
FAMILIES = ('ADD', 'SUB', 'CMP', 'ADDX', 'SUBX', 'ADDI', 'SUBI', 'CMPI',
            'ADDQ', 'SUBQ', 'NEG', 'NEGX', 'MULU', 'MULS', 'DIVU', 'DIVS',
            'ABCD', 'SBCD', 'NBCD')
UNARY = {'NEG', 'NEGX', 'NBCD'}
BCD = {'ABCD', 'SBCD', 'NBCD'}


def decode(raw):
    from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
    instruction = next(Cs(CS_ARCH_M68K, CS_MODE_M68K_000).disasm(raw, 0x1000, count=1), None)
    if instruction is None or instruction.size != len(raw):
        raise ValueError(f'Not exactly one decoded instruction: {raw.hex()}')
    family = instruction.mnemonic.split('.')[0].upper()
    operands = instruction.op_str.split(', ')
    if family not in FAMILIES or len(operands) != (1 if family in UNARY else 2):
        raise ValueError(f'Outside register-arithmetic scope: {raw.hex()} {instruction.mnemonic} {instruction.op_str}')
    if not all(re.fullmatch(r'd[0-7]', op) or (i == 0 and op.startswith('#$')) for i, op in enumerate(operands)):
        raise ValueError(f'Memory/address-register operands are not supported: {instruction.op_str}')
    if not re.fullmatch(r'd[0-7]', operands[-1]):
        raise ValueError('Destination must be D0-D7')
    source = None if family in UNARY else operands[0]
    if source and source.startswith('#$'):
        int(source[2:], 16)  # Validate the disassembler's immediate spelling.
    return dict(family=family, mnemonic=instruction.mnemonic, operands=instruction.op_str,
                source=source, destination=int(operands[-1][1]), bytes=raw.hex())


def signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def flag_policy(case, instruction):
    family = instruction['family']
    if family in BCD:
        return 0x15, 'BCD N/V are undefined; compare X/Z/C'
    if family in ('DIVU', 'DIVS'):
        source = instruction['source']
        divisor = case['d'][int(source[1])] if source.startswith('d') else int(source[2:], 16)
        divisor &= 0xFFFF
        if not divisor:
            return None, 'divide-by-zero exception is outside this probe'
        dividend = case['d'][instruction['destination']]
        if family == 'DIVS':
            dividend, divisor = signed(dividend, 32), signed(divisor, 16)
            quotient = abs(dividend) // abs(divisor)
            if (dividend < 0) != (divisor < 0): quotient = -quotient
            overflow = not -32768 <= quotient <= 32767
        else:
            overflow = dividend // divisor > 65535
        if overflow:
            return 0x13, 'division quotient overflow: N/Z undefined; compare X/V/C'
    return 0x1F, 'all five CCR flags defined (including preserved flags)'


def validate_case(value):
    case = {key: value[key] for key in ('bytes', 'pc', 'sr', 'usp', 'ssp', 'd', 'a')}
    if type(value.get('schema')) is not int or value['schema'] != 1 or not isinstance(case['bytes'], str):
        raise ValueError('Replay requires schema 1 and instruction bytes')
    raw = bytes.fromhex(case['bytes'])
    if len(raw) not in (2, 4, 6): raise ValueError('Expected 2, 4 or 6 instruction bytes')
    case['bytes'] = raw.hex()
    for name in ('d', 'a'):
        if not isinstance(case[name], list) or len(case[name]) != 8:
            raise ValueError(f'{name} must contain eight registers')
    for number in [case['pc'], case['sr'], case['usp'], case['ssp'], *case['d'], *case['a']]:
        if type(number) is not int or not 0 <= number <= 0xFFFFFFFF:
            raise ValueError('State values must be unsigned 32-bit integers')
    if case['sr'] & ~0x271F: raise ValueError('Trace/reserved SR bits are outside this probe')
    if case['pc'] < 8 or case['pc'] & 1 or case['pc'] + len(raw) + 4 > 65536:
        raise ValueError('PC must be even and leave room for code/prefetch in the isolated page')
    if case['a'][7] != case['ssp' if case['sr'] & 0x2000 else 'usp']:
        raise ValueError('A7 must equal the active stack bank')
    instruction = decode(raw)  # Reject unsupported instructions rather than silently skipping.
    if instruction['family'] in BCD:
        registers = {instruction['destination']}
        if instruction['source']: registers.add(int(instruction['source'][1]))
        if any(((case['d'][i] >> 4) & 15) > 9 or (case['d'][i] & 15) > 9 for i in registers):
            raise ValueError('Invalid packed-decimal digits are outside this initial BCD probe')
    return dict(schema=1, **case)


def operation_bytes(families):
    operations = []
    pairs = [(dst, src) for dst in range(8) for src in ((dst + 1) % 8, dst)]
    for family in families:
        if family in ('ADD', 'SUB', 'CMP', 'ADDX', 'SUBX'):
            base = {'ADD': 0xD000, 'SUB': 0x9000, 'CMP': 0xB000, 'ADDX': 0xD100, 'SUBX': 0x9100}[family]
            operations.extend((base | dst << 9 | size << 6 | src).to_bytes(2, 'big')
                              for size in range(3) for dst, src in pairs)
        elif family in ('ADDI', 'SUBI', 'CMPI'):
            base = {'ADDI': 0x0600, 'SUBI': 0x0400, 'CMPI': 0x0C00}[family]
            for size, immediate in enumerate((b'\x00\x7f', b'\x7f\xff', b'\x7f\xff\xff\xff')):
                operations.extend((base | size << 6 | dst).to_bytes(2, 'big') + immediate for dst in range(8))
        elif family in ('ADDQ', 'SUBQ'):
            base = 0x5000 if family == 'ADDQ' else 0x5100
            operations.extend((base | (amount & 7) << 9 | size << 6 | dst).to_bytes(2, 'big')
                              for size in range(3) for amount in (1, 8) for dst in range(8))
        elif family in ('NEG', 'NEGX'):
            base = 0x4400 if family == 'NEG' else 0x4000
            operations.extend((base | size << 6 | dst).to_bytes(2, 'big') for size in range(3) for dst in range(8))
        elif family == 'NBCD':
            operations.extend((0x4800 | dst).to_bytes(2, 'big') for dst in range(8))
        else:
            base = {'MULU': 0xC0C0, 'MULS': 0xC1C0, 'DIVU': 0x80C0, 'DIVS': 0x81C0,
                    'ABCD': 0xC100, 'SBCD': 0x8100}[family]
            operations.extend((base | dst << 9 | src).to_bytes(2, 'big') for dst, src in pairs)
    return operations


def make_corpus(families, seed, random_per_op):
    rng = random.Random(seed)
    cases = []
    edges = [(0, 0), (0xFFFFFFFF, 1), (0, 1), (0x7FFFFFFF, 1),
             (0x80000000, 0xFFFFFFFF), (0x7FFF, 1), (0x8000, 0xFFFF),
             (0x7F, 1), (0x80, 0xFF), (0xFF, 1)]
    bcd_edges = [(0, 0), (0x99, 1), (0, 1), (9, 1), (0x10, 1), (0x50, 0x50), (0x90, 9), (1, 0x99)]
    for raw in operation_bytes(families):
        instruction = decode(raw)
        if instruction['family'] not in families: raise ValueError('Corpus encoding/family disagreement')
        samples = [(dst, src, ccr) for dst, src in (bcd_edges if instruction['family'] in BCD else edges)
                   for ccr in (0, 0x1F, 1, 0x10)]
        samples.extend((rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(5)) for _ in range(random_per_op))
        for destination, source, ccr in samples:
            d = [rng.getrandbits(32) for _ in range(8)]
            dst = instruction['destination']
            d[dst] = destination
            operand = instruction['source']
            if operand and operand.startswith('d') and int(operand[1]) != dst: d[int(operand[1])] = source
            # Only valid packed-decimal input digits in this initial BCD pilot.
            if instruction['family'] in BCD:
                for register in {dst, int(operand[1]) if operand else dst}:
                    byte = d[register] & 255
                    if byte >> 4 > 9 or byte & 15 > 9:
                        decimal = byte % 100
                        d[register] = (d[register] & ~255) | (decimal // 10 << 4) | decimal % 10
            a = [0xFF8000 + i * 0x100 for i in range(8)]
            cases.append(dict(schema=1, bytes=raw.hex(), pc=0x1000, sr=0x2700 | ccr,
                              usp=0xFF4000, ssp=a[7], d=d, a=a))
    return cases


def compile_command(command, output):
    with (output / 'build.log').open('a', encoding='utf-8') as log:
        log.write(shlex.join(map(str, command)) + '\n'); log.flush()
        result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=120)
        log.write(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f'Compilation failed; see {output / "build.log"}\n{result.stderr[-4000:]}')


def compile_native(root, output, cc, reference_object=None):
    compile_command([cc, '-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-I', root / 'include',
                     '-I', HERE, '-I', output, '-c', HERE / 'differential_runner.c', '-o', output / 'native.o'], output)
    executable = output / ('differential' + EXE_SUFFIX)
    compile_command([cc, output / 'native.o', reference_object or output / 'reference.o', '-o', executable], output)
    return executable


def build_runner(root, output, cc, raw_codes):
    sys.path.insert(0, str(root / 'tools/recompiler'))
    from generate import M68KTranslator
    translator = M68KTranslator(None, {})
    operations = sorted(set(raw_codes))
    declarations, bodies = [], []
    for index, raw in enumerate(operations):
        instruction = decode(raw)
        code = '\n'.join(translator.translate_instruction(0x1000, instruction['mnemonic'], instruction['operands'],
                                                        raw, 0x1000, 0x1000 + len(raw)))
        declarations.append('{{' + ','.join(str(byte) for byte in raw) + '},' + str(len(raw)) + '}')
        bodies.append(f'case {index}: {{ {code} }} break;')
    (output / 'diff_operations.h').write_text(
        '/* Generated from synthetic opcodes; contains no expected results. */\n'
        'static const struct { uint8_t code[6]; unsigned length; } diff_instructions[] = {\n'
        + ',\n'.join(declarations) + '\n};\nstatic void diff_execute_generated(unsigned operation) { switch (operation) {\n'
        + '\n'.join(bodies) + '\n} }\n', encoding='utf-8')
    core = root / 'ext/Genesis-Plus-GX/core'
    (output / 'build.log').write_text('', encoding='utf-8')
    compile_command([cc, '-std=c17', '-O2', *(['-DLSB_FIRST'] if sys.byteorder == 'little' else []),
                     '-I', HERE, '-I', core, '-I', core / 'm68k', '-I', core / 'debug',
                     '-c', HERE / 'gpgx_reference.c', '-o', output / 'reference.o'], output)
    return compile_native(root, output, cc), operations


def run_cases(executable, operations, cases):
    indices = {raw.hex(): i for i, raw in enumerate(operations)}
    lines = []
    for case in cases:
        fields = [indices[case['bytes']], case['pc'], case['sr'], case['usp'], case['ssp'], *case['d'], *case['a']]
        lines.append(' '.join(f'{number:x}' for number in fields))
    result = subprocess.run([str(executable)], input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=60)
    if result.returncode: raise RuntimeError(f'Differential driver failed ({result.returncode}): {result.stderr}')
    results = [json.loads(line) for line in result.stdout.splitlines()]
    if len(results) != len(cases): raise RuntimeError('Driver output count differs from input count')
    return results


def compare(case, result):
    instruction = decode(bytes.fromhex(case['bytes']))
    mask, policy = flag_policy(case, instruction)
    report = dict(input=case, instruction=instruction, defined_ccr_mask=mask, flag_policy=policy, **result)
    if mask is None:
        report['status'] = 'skipped'
    elif 'error' in result or result.get('reference_steps') != 1:
        report['status'] = 'harness_error'
    else:
        reference, actual = result['reference'], result['actual']
        report['register_differences'] = [dict(register=f'D{i}', expected=ref, actual=got)
                                         for i, (ref, got) in enumerate(zip(reference['d'], actual['d'])) if ref != got]
        difference = (reference['sr'] ^ actual['sr']) & 31
        report['defined_ccr_difference'] = difference & mask
        report['undefined_ccr_difference'] = difference & (31 & ~mask)
        # Register-only arithmetic must not alter address registers, stack banks
        # or SR control bits on EITHER backend. Native PC is not maintained yet.
        report['unexpected_side_effects'] = [backend for backend in ('reference', 'actual')
            if result[backend]['a'] != case['a'] or result[backend]['usp'] != case['usp']
            or result[backend]['ssp'] != case['ssp'] or (result[backend]['sr'] ^ case['sr']) & ~31]
        report['status'] = 'mismatch' if (report['register_differences'] or report['defined_ccr_difference']
                                         or report['unexpected_side_effects']) else 'match'
    return report


def provenance(root, cc):
    import capstone
    core = root / 'ext/Genesis-Plus-GX/core'
    files = [core / 'm68k' / name for name in ('m68kcpu.c', 'm68kcpu.h', 'm68k.h', 'm68kconf.h',
             'm68kops.h', 'm68ki_cycles.h', 'm68ki_instruction_jump_table.h')]
    files += [core / 'macros.h', core / 'debug/cpuhook.h', core / 'm68k/readme.txt', root / 'include/genrecomp/m68k.h',
              root / 'tools/recompiler/generate.py', root / 'tools/recompiler/analyze.py']
    version = subprocess.run([cc, '--version'], capture_output=True, text=True, timeout=10, check=True).stdout.splitlines()[0]
    return dict(compiler=version, python=sys.version.split()[0], capstone=capstone.__version__,
                source_sha256={str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest() for path in files},
                harness_sha256={name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in
                                ('check_differential.py', 'differential.h', 'differential_runner.c', 'gpgx_reference.c')},
                reference='Unmodified GPGX Musashi, test-only HOOK_CPU adapter; non-commercial',
                comparison='D0-D7 and defined CCR; A/control/bank preservation invariants; no PC/timing equivalence')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--genrecomp', type=Path, default=REPO)
    parser.add_argument('--output', type=Path, default=REPO / 'build/validation/differential')
    parser.add_argument('--cc', default='gcc', help='GCC/Clang-compatible compiler (not MSVC CLI)')
    parser.add_argument('--families', nargs='+', choices=FAMILIES)
    parser.add_argument('--seed', type=lambda value: int(value, 0), default=0x68000)
    parser.add_argument('--random-per-op', type=int, default=8)
    parser.add_argument('--replay', type=Path, help='Replay inputs.jsonl or mismatch/undefined-flag records')
    args = parser.parse_args(argv)
    if args.random_per_op < 0: parser.error('--random-per-op cannot be negative')
    if args.replay and args.families: parser.error('--replay and --families are mutually exclusive')
    root, output = args.genrecomp.resolve(), args.output.resolve()
    try:
        output.mkdir(parents=True, exist_ok=True)
        # Read all replay inputs before opening output files, including in-place replay.
        cases = [validate_case(row.get('input', row)) for line in args.replay.read_text(encoding='utf-8').splitlines()
                 if line.strip() for row in [json.loads(line)]] if args.replay else make_corpus(args.families or FAMILIES, args.seed, args.random_per_op)
        if not cases: raise ValueError('No input cases')
        (output / 'summary.json').write_text('{"completed": false}\n', encoding='utf-8')
        (output / 'inputs.jsonl').write_text(''.join(json.dumps(case) + '\n' for case in cases), encoding='utf-8')
        instructions = [decode(bytes.fromhex(case['bytes'])) for case in cases]
        policies = [flag_policy(case, instruction) for case, instruction in zip(cases, instructions)]
        selected = [case for case, (mask, _) in zip(cases, policies) if mask is not None]
        operations, results = [], iter(())
        if selected:
            executable, operations = build_runner(root, output, args.cc, [bytes.fromhex(case['bytes']) for case in selected])
            results = iter(run_cases(executable, operations, selected))
        counts, families = Counter(), {}
        with (output / 'mismatches.jsonl').open('w', encoding='utf-8') as failures, \
             (output / 'undefined-flags.jsonl').open('w', encoding='utf-8') as undefined, \
             (output / 'skipped.jsonl').open('w', encoding='utf-8') as skipped:
            for index, (case, instruction, (mask, _)) in enumerate(zip(cases, instructions, policies)):
                report = compare(case, next(results) if mask is not None else {})
                report['case_index'] = index
                status = report['status']
                counts[status] += 1
                families.setdefault(instruction['family'], Counter())[status] += 1
                if report.get('undefined_ccr_difference'):
                    counts['undefined_flag_differences'] += 1
                    undefined.write(json.dumps(report) + '\n')
                if status in ('mismatch', 'harness_error'):
                    failures.write(json.dumps(report) + '\n')
                    if counts[status] <= 5:
                        detail = report.get('error', '')
                        if status == 'mismatch':
                            detail = '; '.join(f"{item['register']}: reference=${item['expected']:08X} actual=${item['actual']:08X}"
                                               for item in report['register_differences'])
                            detail += (f" CCR reference=${report['reference']['sr'] & 31:02X}"
                                       f" actual=${report['actual']['sr'] & 31:02X} mask=${mask:02X}")
                        print(f"{status} case={index} PC=${case['pc']:06X} [{case['bytes']}] "
                              f"{instruction['mnemonic']} {instruction['operands']}: {detail}", file=sys.stderr)
                elif status == 'skipped':
                    skipped.write(json.dumps(report) + '\n')
        summary = dict(completed=True, total=len(cases), attempted=len(selected),
                       executed=counts.get('match', 0) + counts.get('mismatch', 0), operations=len(operations),
                       counts=dict(counts), families=families, seed=args.seed, random_per_op=args.random_per_op,
                       provenance=provenance(root, args.cc))
        (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
        print(json.dumps({key: summary[key] for key in ('total', 'executed', 'operations', 'counts', 'families')}))
        print(f'Reports: {output}', file=sys.stderr)
        return 2 if counts['harness_error'] else 1 if counts['mismatch'] else 0
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'differential: {error}', file=sys.stderr)
        try:
            (output / 'summary.json').write_text(json.dumps(dict(completed=False, error=str(error))) + '\n', encoding='utf-8')
        except OSError:
            pass  # The original error is already reported, with a failing exit.
        return 2


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())
