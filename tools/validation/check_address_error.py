"""Validate ASL.W and DIVS read address errors using emitted C and the vector-3 runtime."""
from pathlib import Path
import json
import struct
import subprocess
import sys

from validation_common import EXE_SUFFIX, arguments, load_decoder


def c_values(values):
    return '{' + ','.join(f'0x{value:X}u' for value in values) + '}'


def state_row(state, pc):
    return ('{' + c_values(state[f'd{i}'] for i in range(8)) + ',' +
            c_values(state[f'a{i}'] for i in range(7)) + ',' +
            f'{state["usp"]}u,{state["ssp"]}u,{pc}u,{state["sr"]}u' + '}')


def main():
    args = arguments(__doc__, 'address-error', families=['ASL.w', 'DIVS'])
    from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000
    from analyze import decode_div_brief
    from generate import M68KTranslator

    decode = load_decoder(args.tests)
    cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
    translator = M68KTranslator(None, {})
    failed = False
    for family in args.families:
        data = (args.tests / 'v1' / f'{family}.json.bin').read_bytes()
        magic, count = struct.unpack_from('<II', data)
        if magic != 0x1A3F5D71:
            raise ValueError('Unrecognised SingleStep binary format')
        pos = 8
        rows, cells, operations, names = [], [], {}, {}
        for index in range(count):
            pos, case = decode.decode_test(data, pos)
            faults = [tx for tx in case['transactions'] if tx[0] in ('re', 'we')]
            if not faults:
                continue
            if len(faults) != 1 or faults[0][0] != 're':
                raise ValueError(f'{family} #{index}: expected exactly one read address error')
            initial, final = case['initial'], case['final']
            ram, after = dict(initial['ram']), dict(final['ram'])
            pc = (initial['pc'] - 4) & 0xFFFFFFFF
            raw = struct.pack('>HH', *initial['prefetch']) + bytes(
                ram.get((initial['pc'] + i) & 0xFFFFFF, 0) for i in range(2))
            brief = decode_div_brief(raw, pc) if family == 'DIVS' else None
            if brief:
                mnemonic, operands, size = brief[:3]
            else:
                insn = next(cs.disasm(raw, pc, count=1))
                mnemonic, operands, size = insn.mnemonic, insn.op_str, insn.size
            if mnemonic.split('.')[0] != family.split('.')[0].lower():
                raise ValueError(f'{family} #{index}: unexpected mnemonic {mnemonic}')
            code = '\n'.join(translator.translate_instruction(pc, mnemonic, operands, raw[:size], pc, pc + size))
            if 'm68k_insn_meta_phys(' not in code:
                raise ValueError(f'{family} #{index}: instruction has no checked operand')
            # The vector and input instruction must come from the original snapshot.
            bytes(ram[i] for i in range(12, 16))
            if bytes(ram[(pc + i) & 0xFFFFFF] for i in range(size)) != raw[:size]:
                raise ValueError(f'{family} #{index}: inconsistent input instruction')
            frame = [after[(final['ssp'] + i) & 0xFFFFFF] for i in range(14)]
            offset = len(cells)
            cells.extend(c_values((address, value)) for address, value in ram.items())
            op = operations.setdefault(code, len(operations))
            names[index] = case['name']
            rows.append('{' + state_row(initial, pc) + ',' + state_row(final, final['pc']) + ',' +
                        f'{index}u,{offset}u,{len(ram)}u,{op}u,' + c_values(frame) + '}')
        if pos != len(data) or not rows:
            raise ValueError(f'{family}: truncated, trailing or empty address-error coverage')
        output = args.output / family
        output.mkdir(parents=True, exist_ok=True)
        (output / 'address-error-cases.h').write_text(
            'static const Byte initial_ram[] = {\n' + ',\n'.join(cells) + '\n};\n' +
            'static const Case cases[] = {\n' + ',\n'.join(rows) + '\n};\n' +
            'static void execute(unsigned op) { switch (op) {\n' + '\n'.join(
                f'case {n}: {{ {code} }} break;' for code, n in operations.items()) + '\n} }\n', encoding='utf-8')
        (output / 'cases.json').write_text(json.dumps(names, indent=2) + '\n', encoding='utf-8')
        executable = output / f'address-error{EXE_SUFFIX}'
        subprocess.run([args.cc, '-O2', '-std=c17', '-I', str(args.genrecomp / 'include'), '-I', str(output),
                        str(Path(__file__).with_name('address_error_runner.c')),
                        str(args.genrecomp / 'src/func_table.c'), str(args.genrecomp / 'src/address_error.c'),
                        '-o', str(executable)], check=True)
        run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=30)
        (output / 'failures.log').write_text(run.stderr, encoding='utf-8')
        if run.returncode not in (0, 1) or not run.stdout:
            raise RuntimeError(f'{family}: runner aborted ({run.returncode}): {run.stderr}')
        result = json.loads(run.stdout)
        if result['passed'] + result['failed'] != len(rows) or bool(run.returncode) != bool(result['failed']):
            raise RuntimeError(f'{family}: runner counts/status inconsistent')
        result.update(family=family, selected=len(rows), non_address_error=count - len(rows))
        (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(result), flush=True)
        failed |= bool(result['failed'])
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
