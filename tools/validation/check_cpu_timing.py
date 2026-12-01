"""Check nominal fixed instruction times against external SingleStepTests vectors."""

import argparse
from collections import Counter
from pathlib import Path
import struct
import sys

from validation_common import load_decoder

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'recompiler'))
from timing import fixed_timing, pre_operand_cycles


FAMILIES = ('MOVE.b', 'MOVE.w', 'MOVE.l', 'LEA', 'EOR.w')


def check_file(path, decode):
    data = path.read_bytes()
    magic, count = struct.unpack_from('<II', data)
    if magic != 0x1A3F5D71 or not count:
        raise ValueError(f'{path}: invalid vector header')
    position = 8
    totals = Counter()
    for index in range(count):
        position, case = decode.decode_test(data, position)
        if any(access[0] in ('re', 'we') for access in case['transactions']):
            totals['address-error skip'] += 1
            continue
        opcode = case['initial']['prefetch'][0]
        model = fixed_timing(opcode)
        if model is None:
            totals['unmodelled skip'] += 1
            continue
        cycles, beats = model
        expected = case['length']
        mismatch = f'expected {expected} cycles, got {cycles}' if cycles != expected else None
        leading = pre_operand_cycles(opcode)
        if mismatch is None and leading:
            elapsed, access_times = 0, []
            for tx in case['transactions']:
                if tx[0] in ('r', 'w') and tx[2] & 3 == 1:  # data FC 1 or 5
                    access_times.append(elapsed)
                elapsed += tx[1]
            modeled = [leading + 4 * i for i in range(beats)]
            if access_times != modeled:
                mismatch = f'expected operand offsets {access_times}, got {modeled}'
            else:
                totals['operand schedule pass'] += 1
        if mismatch is None:
            totals['pass'] += 1
        else:
            if totals['fail'] < 10:
                print(f'{path.name}:{index}: opcode {opcode:04x}: {mismatch}', file=sys.stderr)
            totals['fail'] += 1
    if position != len(data):
        raise ValueError(f'{path}: {len(data) - position} unconsumed bytes')
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tests', type=Path, required=True, help='external checkout containing decode.py and v1/')
    parser.add_argument('--families', nargs='+', default=FAMILIES, choices=FAMILIES)
    args = parser.parse_args()
    try:
        decode = load_decoder(args.tests.resolve())
        failed = False
        for family in args.families:
            totals = check_file(args.tests / 'v1' / f'{family}.json.bin', decode)
            print(f'{family}: ' + ', '.join(f'{key}={totals[key]}' for key in
                                           ('pass', 'operand schedule pass', 'fail', 'address-error skip', 'unmodelled skip')))
            # Every non-faulting vector in these MOVE/LEA files should be covered.
            failed |= bool(totals['fail'] or not totals['pass'] or
                           (family != 'EOR.w' and totals['unmodelled skip']))
    except (OSError, ValueError, struct.error) as exc:
        print(f'CPU timing: {exc}', file=sys.stderr)
        return 2
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
