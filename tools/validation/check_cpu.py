"""Memory-aware SingleStepTests runner for ABCD and DIVS, using actual emitted C.

Checks D/A registers, defined flags, sparse memory and operand access counts.
Address-error/divide-zero exception entry, trace, PC/prefetch and cycles remain
out of scope. All other decoding/translation/coverage failures are errors.
"""
from collections import Counter
from pathlib import Path
import json
import struct
import subprocess
import sys
from types import SimpleNamespace

from validation_common import EXE_SUFFIX, arguments, load_decoder

args = arguments(__doc__, 'cpu', families=['ABCD', 'DIVS'])
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
from generate import M68KTranslator, TranslationError
from analyze import decode_div_brief

decoder = load_decoder(args.tests)
cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
translator = M68KTranslator(None, {})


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


results = []
for family in args.families:
    data = (args.tests / 'v1' / f'{family}.json.bin').read_bytes()
    magic, total = struct.unpack_from('<II', data)
    if magic != 0x1A3F5D71:
        raise ValueError('Unrecognised SingleStep binary format')
    position = 8
    skips, forms = Counter(), Counter()
    errors, details, cases, cells, operations = [], [], [], [], {}
    for index in range(total):
        position, test = decoder.decode_test(data, position)
        initial, final = test['initial'], test['final']
        opcode = initial['prefetch'][0]
        mode, reg = (opcode >> 3) & 7, opcode & 7
        if family == 'ABCD':
            size = 2
        else:
            size = 4 if mode in (5, 6) or mode == 7 else 2
            if mode == 7 and reg == 1:
                size = 6
        if any(tx[0] in ('re', 'we') for tx in test['transactions']):
            skips['address_error'] += 1
            continue
        if final['pc'] != initial['pc'] + size:
            if family == 'DIVS' and any(tx[0] == 'r' and tx[3] == 20 for tx in test['transactions']):
                skips['divide_zero_exception'] += 1
                continue
            errors.append({'index': index, 'name': test['name'], 'error': 'unexpected completion PC'})
            continue
        ram, after = dict(initial['ram']), dict(final['ram'])
        address = initial['pc'] - 4
        raw = struct.pack('>HH', *initial['prefetch']) + bytes(
            ram.get((initial['pc'] + n) & 0xFFFFFF, 0) for n in range(8))
        brief = decode_div_brief(raw, address) if family == 'DIVS' else None
        instruction = (SimpleNamespace(mnemonic=brief[0], op_str=brief[1], size=brief[2])
                       if brief else next(cs.disasm(raw, address, count=1), None))
        try:
            if instruction is None or instruction.size != size:
                raise ValueError('68000 instruction size/decode mismatch')
            if instruction.mnemonic.split('.')[0] != family.lower():
                raise ValueError(f'unexpected mnemonic: {instruction.mnemonic}')
            code = '\n'.join(translator.translate_instruction(address, instruction.mnemonic,
                instruction.op_str, raw[:size], address, address + size))
        except (TranslationError, ValueError) as error:
            errors.append({'index': index, 'name': test['name'], 'error': str(error)})
            continue
        # Remove only the instruction-fetch reads used to refill the two-word
        # prefetch queue. Remaining reads/writes are operand accesses, including
        # PC-relative reads on the program function code. Counts are per byte,
        # not cycle-accurate ordering; aliases still contribute separate accesses.
        prefetch = Counter((initial['pc'] + n) & 0xFFFFFF for n in range(0, size, 2))
        reads, writes = Counter(), Counter()
        for tx in test['transactions']:
            if tx[0] not in ('r', 'w'):
                continue
            if tx[0] == 'r' and tx[2] in (2, 6) and tx[4] == '.w' and prefetch[tx[3]]:
                prefetch[tx[3]] -= 1
                continue
            (reads if tx[0] == 'r' else writes).update(transaction_bytes(tx))
        if any(prefetch.values()):
            errors.append({'index': index, 'name': test['name'], 'error': 'missing instruction prefetch'})
            continue
        addresses = sorted(set(ram) | set(after) | set(reads) | set(writes))
        offset = len(cells)
        for a in addresses:
            cells.append('{' + f'{a}u,{ram.get(a, 0)},{after.get(a, ram.get(a, 0))},'
                         f'{int(a in ram)},{reads[a]},{writes[a]}' + '}')
        mask = 0x15 if family == 'ABCD' else (0x13 if final['sr'] & 2 else 0x1F)
        operation = operations.setdefault(code, len(operations))
        cases.append('{' + integers(register_values(initial)) + ',' + integers(register_values(final))
                     + ',' + f'{initial["sr"]},{final["sr"]},{mask},{opcode},{index},{operation},'
                     f'{offset},{len(addresses)},{initial["usp"]}u,{initial["ssp"]}u' + '}')
        form = ('memory' if opcode & 8 else 'register') if family == 'ABCD' else f'ea_{mode}_{reg if mode == 7 else "n"}'
        forms[form] += 1
        details.append({'index': index, 'name': test['name'], 'operands': instruction.op_str,
                        'flag_mask': mask, 'code': code})
    output = args.output / family
    output.mkdir(parents=True, exist_ok=True)
    (output / 'cases.json').write_text(json.dumps(details, indent=2) + '\n', encoding='utf-8')
    if not cases:
        raise RuntimeError(f'No translated cases in {family}: {errors[:5]}')
    header = ('static const Cell initial_cells[] = {\n' + ',\n'.join(cells) + '\n};\n'
              + 'static const Case cases[] = {\n' + ',\n'.join(cases) + '\n};\n'
              + 'static void execute(unsigned operation) { switch(operation) {\n'
              + '\n'.join(f'case {op}: {{ {code} }} break;' for code, op in operations.items())
              + '\n} }\n')
    (output / 'cpu-cases.h').write_text(header, encoding='utf-8')
    executable = output / f'cpu-vectors{EXE_SUFFIX}'
    subprocess.run([args.cc, '-O2', '-std=c17', '-I', str(args.genrecomp / 'include'),
                    '-I', str(output), str(Path(__file__).with_name('vector_runner.c')),
                    '-o', str(executable)], check=True)
    run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=30)
    if run.returncode not in (0, 1):
        raise RuntimeError(f'{family} runner crashed: {run.returncode}\n{run.stderr}')
    (output / 'failures.log').write_text(run.stderr, encoding='utf-8')
    result = json.loads(run.stdout)
    result.update(family=family, total=total, selected=len(cases), forms=dict(forms),
                  skipped=dict(skips), coverage_errors=len(errors), error_examples=errors[:10])
    results.append(result)
    (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result), flush=True)
args.output.mkdir(parents=True, exist_ok=True)
(args.output / 'summary.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
sys.exit(1 if any(r['failed'] or r['coverage_errors'] for r in results) else 0)
