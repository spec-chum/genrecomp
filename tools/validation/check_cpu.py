"""Memory-aware SingleStepTests runner for non-control-flow 68000 instructions, using actual emitted C.

Checks D/A registers, USP/SSP, defined flags and implemented SR bits, sparse memory
and operand access counts. Runs ABCD and DIVS by default; --suite isa (or --all)
sweeps every ordinary instruction family. Address-error, privilege-violation,
divide-by-zero and trace exception entry, PC/prefetch state, access order and cycles
remain out of scope. Memory TAS references write the byte back, which a Mega Drive does
not do: they are reported as platform_tas_writeback skips. All other
decoding/translation/coverage failures are errors.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

from validation_common import EXE_SUFFIX, arguments, load_decoder


def sized(sizes, *names):
    return {f'{name}.{size}': {name.lower()} for name in names for size in sizes}


# SingleStepTests file name -> base mnemonics its vectors may decode to. The upstream
# ADD/SUB/CMP/AND/OR/EOR files also hold the immediate, quick and CMPM forms.
FAMILIES = {name: {name.lower()} for name in ('ABCD', 'SBCD', 'NBCD', 'MULU', 'MULS', 'DIVU', 'DIVS')}
for base in ('ADD', 'SUB'):
    FAMILIES |= {f'{base}.{s}': {base.lower(), f'{base.lower()}i', f'{base.lower()}q'} for s in 'bwl'}
FAMILIES |= sized('wl', 'ADDA', 'SUBA') | sized('bwl', 'ADDX', 'SUBX', 'NEG', 'NEGX')
FAMILIES |= {f'CMP.{s}': {'cmp', 'cmpi', 'cmpm'} for s in 'bwl'}
FAMILIES |= sized('wl', 'CMPA') | sized('bwl', 'TST')
for base in ('AND', 'OR', 'EOR'):
    FAMILIES |= {f'{base}.{s}': {base.lower(), f'{base.lower()}i'} for s in 'bwl'}
FAMILIES |= sized('bwl', 'NOT')
FAMILIES |= {f'{base}Ito{target}': {f'{base.lower()}i'}
             for target in ('CCR', 'SR') for base in ('AND', 'OR', 'EOR')}
FAMILIES |= sized('bwl', 'ASL', 'ASR', 'LSL', 'LSR', 'ROL', 'ROR', 'ROXL', 'ROXR')
FAMILIES |= {name: {name.lower()} for name in ('BTST', 'BSET', 'BCLR', 'BCHG')}
FAMILIES |= sized('bwl', 'MOVE') | sized('wl', 'MOVEA', 'EXT', 'MOVEP', 'MOVEM') | sized('bwl', 'CLR')
FAMILIES |= {'MOVE.q': {'moveq'}, 'UNLINK': {'unlk'}}
FAMILIES |= {name: {name.lower()} for name in ('LEA', 'PEA', 'LINK', 'EXG', 'SWAP', 'NOP', 'TAS')}
FAMILIES['Scc'] = {f's{cc}' for cc in ('t', 'f', 'hi', 'ls', 'cc', 'cs', 'ne', 'eq',
                                       'vc', 'vs', 'pl', 'mi', 'ge', 'lt', 'gt', 'le')}
FAMILIES |= {name: {'move'} for name in
             ('MOVEfromSR', 'MOVEtoCCR', 'MOVEtoSR', 'MOVEfromUSP', 'MOVEtoUSP')}

# Families identified by a special-register operand: (operand position, register).
SPECIAL_OPERAND = {f'{base}Ito{target}': (1, target.lower())
                   for target in ('CCR', 'SR') for base in ('AND', 'OR', 'EOR')}
SPECIAL_OPERAND |= {'MOVEfromSR': (0, 'sr'), 'MOVEtoCCR': (1, 'ccr'), 'MOVEtoSR': (1, 'sr'),
                    'MOVEfromUSP': (0, 'usp'), 'MOVEtoUSP': (1, 'usp')}
PRIVILEGED = {'ANDItoSR', 'ORItoSR', 'EORItoSR', 'MOVEtoSR', 'MOVEfromUSP', 'MOVEtoUSP'}
# Writing SR/CCR makes the 68000 refill its prefetch queue, fetching the next word twice.
REFILLS_PREFETCH = {name for name, operand in SPECIAL_OPERAND.items()
                    if operand in ((1, 'sr'), (1, 'ccr'))}

DEFAULT_FAMILIES = ['ABCD', 'DIVS']
args = arguments(__doc__, 'cpu', families=list(FAMILIES), default_families=DEFAULT_FAMILIES,
                 suites={'isa': (list(FAMILIES), 'cpu-isa')}, jobs=True)
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
from generate import M68KTranslator, TranslationError
from analyze import check_capstone_btst, decode_instruction

decoder = load_decoder(args.tests)


def register_values(state):
    return [state[f'd{i}'] for i in range(8)] + [state[f'a{i}'] for i in range(7)] + [
        state['ssp'] if state['sr'] & 0x2000 else state['usp']]


def integers(values):
    return '{' + ','.join(f'0x{v:08X}u' for v in values) + '}'


def transaction_bytes(tx):
    address = tx[3] & 0xFFFFFF
    if tx[4] == '.w':
        return [address, (address + 1) & 0xFFFFFF]
    if tx[4] == '.b' and tx[6] != tx[7]:
        return [(address + (1 if tx[7] else 0)) & 0xFFFFFF]
    raise ValueError(f'Unexpected transaction width/lanes: {tx}')


def exception_reason(family, test):
    """Name of the out-of-scope exception the reference took, or None.

    Address errors are recognised separately from their re/we transactions."""
    vectors = {tx[3] for tx in test['transactions'] if tx[0] == 'r' and tx[2] == 5 and tx[4] == '.w'}
    def entered(vector):
        return {vector * 4, vector * 4 + 2} <= vectors and bool(test['final']['sr'] & 0x2000)
    if family in ('DIVU', 'DIVS') and entered(5):
        return 'divide_zero_exception'
    if family in PRIVILEGED and not test['initial']['sr'] & 0x2000 and entered(8):
        return 'privilege_violation'
    if test['initial']['sr'] & 0x8000 and entered(9):
        return 'trace_exception'
    return None


def operand_accesses(family, test, size, opcode):
    """Per-byte operand (reads, writes, omittable reads) Counters from the reference bus log."""
    initial, final = test['initial'], test['final']
    # Remove only the instruction-fetch reads used to refill the two-word
    # prefetch queue. Remaining reads/writes are operand accesses, including
    # PC-relative reads on the program function code. Counts are per byte,
    # not cycle-accurate ordering; aliases still contribute separate accesses.
    prefetch = Counter((initial['pc'] + n) & 0xFFFFFF for n in range(0, size, 2))
    if family in REFILLS_PREFETCH:
        prefetch[(final['pc'] - 4) & 0xFFFFFF] += 1
    read_log, write_log = [], []
    for tx in test['transactions']:
        if tx[0] == 'n':
            continue
        if tx[0] not in ('r', 'w'):
            raise ValueError(f'unsupported bus transaction kind: {tx[0]}')
        if tx[0] == 'r' and tx[2] in (2, 6) and tx[4] == '.w' and prefetch[tx[3]]:
            prefetch[tx[3]] -= 1
            continue
        (read_log if tx[0] == 'r' else write_log).append(tx)
    if any(prefetch.values()):
        raise ValueError('missing instruction prefetch')
    reads, writes = Counter(), Counter()
    for log, counter in ((read_log, reads), (write_log, writes)):
        for tx in log:
            counter.update(transaction_bytes(tx))

    # Documented 68000 dummy reads which the emitter does not perform. Each shape is
    # verified against the reference log before it may be relaxed.
    omitted = Counter()
    memory_destination = (opcode >> 3) & 7 != 0
    if (family.startswith('CLR.') or family in ('MOVEfromSR', 'Scc')) and memory_destination:
        # An aligned read of the destination precedes the write.
        if reads != writes:
            raise ValueError('reference dummy read does not match the destination write')
        omitted = Counter(reads)
    elif family.startswith('MOVEM.') and opcode & 0x0400:
        # Loads read one word beyond the last register transferred.
        words = initial['prefetch'][1].bit_count() * (2 if family.endswith('.l') else 1)
        if (write_log or len(read_log) != words + 1 or any(tx[4] != '.w' for tx in read_log)
                or (words and read_log[-1][3] != (read_log[-2][3] + 2) & 0xFFFFFF)):
            raise ValueError('reference MOVEM load lacks the expected trailing word read')
        omitted = Counter(transaction_bytes(read_log[-1]))
    return reads, writes, omitted


def check_tas_writeback(test, reads, writes):
    """Verify a memory TAS reference is a generic 68000 one: one byte read, then bit 7 written back.

    A Mega Drive drops that write, so generate.py emits none and these references cannot be
    compared. Any other shape is an error rather than a platform skip."""
    ram, after = dict(test['initial']['ram']), dict(test['final']['ram'])
    if sum(reads.values()) != 1 or reads != writes:
        raise ValueError('reference TAS is not one byte read and one byte write at the same address')
    address, = reads
    accesses = [tx for tx in test['transactions']
                if tx[0] != 'n' and tx[4] == '.b' and transaction_bytes(tx) == [address]]
    if [tx[0] for tx in accesses] != ['r', 'w']:
        raise ValueError('reference TAS does not read before it writes')
    read, written = ((tx[5] >> (0 if tx[7] else 8)) & 0xFF for tx in accesses)
    if address not in ram or read != ram[address] or written != read | 0x80:
        raise ValueError('reference TAS does not write back the original byte with bit 7 set')
    if {**ram, **after} != {**ram, address: written}:
        raise ValueError('reference TAS memory differs by more than the writeback')


def flag_mask(family, final):
    if family in ('ABCD', 'SBCD', 'NBCD'):  # N/V undefined
        return 0x15
    if family in ('DIVU', 'DIVS') and final['sr'] & 2:  # N/Z undefined on overflow
        return 0x13
    return 0x1F


def form_name(family, opcode):
    if family.split('.')[0] in ('ABCD', 'SBCD', 'ADDX', 'SUBX'):
        return 'memory' if opcode & 8 else 'register'
    mode, reg = (opcode >> 3) & 7, opcode & 7
    return f'ea_{mode}_{reg if mode == 7 else "n"}'


def shape(mnemonic, operands):
    """Instruction text with register numbers and constants removed, to group failures."""
    text = re.sub(r'#-?\$?[0-9a-fA-F]+', '#imm', operands)
    text = re.sub(r'-?\$[0-9a-fA-F]+', 'X', text)
    text = re.sub(r'\b([ad])[0-7]\b', lambda m: m.group(1).upper() + 'n', text)
    return f'{mnemonic} {text}'.strip()


def build_cases(family):
    data = (args.tests / 'v1' / f'{family}.json.bin').read_bytes()
    magic, total = struct.unpack_from('<II', data)
    if magic != 0x1A3F5D71:
        raise ValueError('Unrecognised SingleStep binary format')
    cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
    if family == 'BTST':  # stock Capstone 5.0.6 mis-decodes BTST Dn,#imm
        check_capstone_btst(cs)
    translator = M68KTranslator(None, {})
    position = 8
    built = SimpleNamespace(total=total, skips=Counter(), forms=Counter(), errors=[],
                            details=[], cases=[], cells=[], operations={}, tests={})
    for index in range(total):
        position, test = decoder.decode_test(data, position)
        initial, final = test['initial'], test['final']
        opcode = initial['prefetch'][0]

        def error(message):
            built.errors.append({'index': index, 'name': test['name'], 'opcode': f'{opcode:04X}',
                                 'prefetch': initial['prefetch'], 'error': message})

        if any(tx[0] in ('re', 'we') for tx in test['transactions']):
            built.skips['address_error'] += 1
            continue
        ram, after = dict(initial['ram']), dict(final['ram'])
        address = initial['pc'] - 4
        raw = struct.pack('>HH', *initial['prefetch']) + bytes(
            ram.get((initial['pc'] + n) & 0xFFFFFF, 0) for n in range(8))
        decoded = decode_instruction(cs, raw, address)
        if decoded is None:
            error('68000 instruction does not decode')
            continue
        mnemonic, operands, size, instruction_bytes = decoded
        if mnemonic.split('.')[0] not in FAMILIES[family]:
            error(f'unexpected mnemonic: {mnemonic} {operands}')
            continue
        if family in SPECIAL_OPERAND:
            position_in_list, register = SPECIAL_OPERAND[family]
            parts = translator._split_operands(operands)  # indexed EAs contain commas
            if len(parts) != 2 or parts[position_in_list] != register:
                error(f'unexpected operands: {mnemonic} {operands}')
                continue
        reason = exception_reason(family, test)
        if final['pc'] != initial['pc'] + size:
            if reason:
                built.skips[reason] += 1
            else:
                error(f'unexpected completion PC for {size}-byte {mnemonic} {operands}')
            continue
        if reason or (family in PRIVILEGED and not initial['sr'] & 0x2000):
            error(f'exception expected but PC completed normally: {reason or "privilege"}')
            continue
        try:
            code = '\n'.join(translator.translate_instruction(address, mnemonic, operands,
                instruction_bytes, address, address + size))
            reads, writes, omitted = operand_accesses(family, test, size, opcode)
            writeback = family == 'TAS' and (opcode >> 3) & 7 != 0
            if writeback:
                check_tas_writeback(test, reads, writes)
        except (TranslationError, ValueError) as problem:
            error(str(problem))
            continue
        if writeback:  # translated and verified, but never run or counted as a pass
            built.skips['platform_tas_writeback'] += 1
            continue
        addresses = sorted(set(ram) | set(after) | set(reads) | set(writes))
        offset = len(built.cells)
        for a in addresses:
            built.cells.append('{' + f'{a}u,{ram.get(a, 0)},{after.get(a, ram.get(a, 0))},'
                               f'{int(a in ram)},{reads[a]},{writes[a]},{omitted[a]}' + '}')
        mask = flag_mask(family, final)
        operation = built.operations.setdefault(code, len(built.operations))
        built.cases.append('{' + integers(register_values(initial)) + ',' + integers(register_values(final))
                           + ',' + f'{initial["sr"]},{final["sr"]},{mask},{opcode},{index},{operation},'
                           f'{offset},{len(addresses)},{initial["usp"]}u,{initial["ssp"]}u,'
                           f'{final["usp"]}u,{final["ssp"]}u' + '}')
        built.forms[form_name(family, opcode)] += 1
        built.details.append({'index': index, 'name': test['name'], 'mnemonic': mnemonic,
                              'operands': operands, 'bytes': instruction_bytes.hex(),
                              'flag_mask': mask, 'code': code})
        built.tests[index] = test
    skipped = sum(built.skips.values())
    if total != len(built.cases) + skipped + len(built.errors):
        raise RuntimeError(f'{family}: vector accounting does not add up')
    return built


def describe_failures(built, path):
    """Add instruction and reference state to the runner's records, and group them."""
    details = {d['index']: d for d in built.details}
    records, groups = [], {}
    for line in path.read_text(encoding='utf-8').splitlines():
        observed = json.loads(line)
        detail, test = details[observed['index']], built.tests[observed['index']]
        initial, final = test['initial'], test['final']
        expected = {k: v for k, v in final.items() if k not in ('ram', 'prefetch', 'pc')}
        active = 'ssp' if final['sr'] & 0x2000 else 'usp'
        expected['a7'] = final[active]
        record = detail | {
            'opcode': f'{initial["prefetch"][0]:04X}', 'categories': observed['categories'],
            'exception': observed['exception'],
            'initial': {k: v for k, v in initial.items() if k != 'prefetch'},
            'differences': {k: {'actual': v, 'expected': expected[k]}
                            for k, v in observed['actual'].items()
                            if (v != expected[k] if k != 'sr'
                                else (v ^ expected[k]) & (detail['flag_mask'] | 0xA700))},
            'memory': observed['memory'], 'access': observed['access'], 'stray': observed['stray'],
            'actual': observed['actual'], 'expected_ram': final['ram'],
            'transactions': test['transactions'],
        }
        records.append(record)
        key = (shape(detail['mnemonic'], detail['operands']), '+'.join(observed['categories']))
        group = groups.setdefault(key, {'instruction': key[0], 'categories': key[1], 'count': 0,
                                        'example_index': detail['index']})
        group['count'] += 1
    path.write_text(''.join(json.dumps(r) + '\n' for r in records), encoding='utf-8')
    return sorted(groups.values(), key=lambda g: (-g['count'], g['instruction']))


def run_family(family):
    output = args.output / family
    output.mkdir(parents=True, exist_ok=True)
    result = {'passed': 0, 'failed': 0, 'family': family, 'total': 0, 'selected': 0, 'forms': {},
              'skipped': {}, 'coverage_errors': 0, 'error_examples': [], 'family_error': None}
    # Never leave a previous run's evidence next to this run's summary.
    for name in ('cases.json', 'errors.json', 'cpu-cases.h', 'failures.log', 'failures.jsonl',
                 'summary.json', f'cpu-vectors{EXE_SUFFIX}'):
        (output / name).unlink(missing_ok=True)
    try:
        built = build_cases(family)
        (output / 'cases.json').write_text(json.dumps(built.details, indent=2) + '\n', encoding='utf-8')
        (output / 'errors.json').write_text(json.dumps(built.errors, indent=2) + '\n', encoding='utf-8')
        kinds = Counter(re.sub(r'^\$[0-9A-F]+: ', '', e['error']) for e in built.errors)
        result.update(total=built.total, selected=len(built.cases), forms=dict(built.forms),
                      skipped=dict(built.skips), coverage_errors=len(built.errors),
                      error_examples=built.errors[:10], distinct_errors=len(kinds))
        if built.cases:
            header = ('static const Cell initial_cells[] = {\n' + ',\n'.join(built.cells) + '\n};\n'
                      + 'static const Case cases[] = {\n' + ',\n'.join(built.cases) + '\n};\n'
                      + 'static void execute(unsigned operation) { switch(operation) {\n'
                      + '\n'.join(f'case {op}: {{ {code} }} break;'
                                  for code, op in built.operations.items())
                      + '\n} }\n')
            (output / 'cpu-cases.h').write_text(header, encoding='utf-8')
            executable = output / f'cpu-vectors{EXE_SUFFIX}'
            compiled = subprocess.run(
                [args.cc, '-O2', '-std=c17', '-I', str(args.genrecomp / 'include'),
                 '-I', str(output), str(Path(__file__).with_name('vector_runner.c')),
                 '-o', str(executable)], capture_output=True, text=True)
            (output / 'compile.log').write_text(compiled.stdout + compiled.stderr, encoding='utf-8')
            if compiled.returncode:
                raise RuntimeError(f'compile failed, see compile.log: {compiled.stderr[:2000]}')
            records = output / 'failures.jsonl'
            run = subprocess.run([str(executable), str(records)], capture_output=True, text=True,
                                 timeout=120)
            if run.returncode not in (0, 1):
                raise RuntimeError(f'runner crashed: {run.returncode}\n{run.stderr}')
            (output / 'failures.log').write_text(run.stderr, encoding='utf-8')
            result.update(json.loads(run.stdout))
            result['failure_groups'] = describe_failures(built, records)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as problem:
        result['family_error'] = f'{type(problem).__name__}: {problem}'
    (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def report(results):
    reasons = sorted({reason for r in results for reason in r['skipped']})
    columns = ['Family', 'Total', 'Passed', 'Failed', *(f'Skip: {r}' for r in reasons),
               'Coverage errors', 'Passed minus dummy read']
    rows = [[r['family'], r['total'], r['passed'], r['failed'],
             *(r['skipped'].get(reason, 0) for reason in reasons), r['coverage_errors'],
             r.get('passed_with_omitted_dummy_read', 0)] for r in results]
    totals = ['**All**', *(sum(row[n] for row in rows) for n in range(1, len(columns)))]
    lines = ['| ' + ' | '.join(map(str, row)) + ' |'
             for row in [columns, ['---'] + ['---:'] * (len(columns) - 1), *rows, totals]]
    broken = [f'- {r["family"]}: {r["family_error"]}' for r in results if r['family_error']]
    if broken:
        lines += ['', 'Families which did not run:', *broken]
    return '\n'.join(lines) + '\n', {
        'families': len(results), 'total': totals[1], 'passed': totals[2], 'failed': totals[3],
        'skipped': {reason: totals[4 + n] for n, reason in enumerate(reasons)},
        'coverage_errors': totals[-2], 'passed_with_omitted_dummy_read': totals[-1],
        'failing_families': [r['family'] for r in results if r['failed']],
        'families_with_coverage_errors': [r['family'] for r in results if r['coverage_errors']],
        'family_errors': [r['family'] for r in results if r['family_error']]}


def main():
    if not shutil.which(args.cc):
        sys.exit(f'compiler not found: {args.cc} (see --cc)')
    families = list(dict.fromkeys(args.families))
    results = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for result in pool.map(run_family, families):
            results.append(result)
            line = {k: v for k, v in result.items() if k != 'failure_groups'}
            print(json.dumps(line), flush=True)
    table, totals = report(results)
    (args.output / 'summary.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    (args.output / 'totals.json').write_text(json.dumps(totals, indent=2) + '\n', encoding='utf-8')
    (args.output / 'report.md').write_text(table, encoding='utf-8')
    print(f'totals: {json.dumps(totals)}', file=sys.stderr)
    return 1 if any(r['failed'] or r['coverage_errors'] or r['family_error'] for r in results) else 0


sys.exit(main())
