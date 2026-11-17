"""Three-way DIVS register comparison: WinUAE corpus vs emitted C vs GPGX.

Imports an external JSONL corpus (see read_corpus) and reuses the existing
differential runner, flag policy and comparison; nothing from the corpus is fed
to either backend except its schema-1 input. expected.pc is diagnostic only and
no timing or PC equivalence is checked. Exit 0: all selected defined
comparisons agree; 1: defined disagreement; 2: invalid corpus, build or harness
error. WinUAE is GPL; keep it and its data out of this (GPGX non-commercial)
binary: this tool only reads an offline corpus.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import check_differential as probe
from validation_common import REPO

SOURCE_REVISION = '025b999239800357e95065fe5b9a15ea5b300fa7'
DATA_VERSION, CPU_MODEL, PRODUCER = 16, 68000, 'WinUAE cputest'
PAIRS = (('winuae_vs_actual', 'winuae', 'actual'), ('winuae_vs_gpgx', 'winuae', 'reference'),
         ('gpgx_vs_actual', 'reference', 'actual'))
INPUT_KEYS = {'schema', 'bytes', 'pc', 'sr', 'usp', 'ssp', 'd', 'a'}


def is_int(value, low=0, high=0xFFFFFFFF):
    return type(value) is int and low <= value <= high


def validate_state(state, label):
    if not isinstance(state, dict) or set(state) != {'d', 'a', 'pc', 'sr', 'usp', 'ssp'}:
        raise ValueError(f'{label} must have exactly d, a, pc, sr, usp, ssp')
    for name in ('d', 'a'):
        if not isinstance(state[name], list) or len(state[name]) != 8 or not all(map(is_int, state[name])):
            raise ValueError(f'{label}.{name} must be eight unsigned 32-bit integers')
    if not all(is_int(state[name]) for name in ('pc', 'usp', 'ssp')) or not is_int(state['sr'], 0, 0xFFFF):
        raise ValueError(f'{label} pc/usp/ssp must be 32-bit and sr 16-bit unsigned integers')


def validate_record(row):
    """Return a normalised record, or raise ValueError; fails closed."""
    if not isinstance(row, dict) or set(row) != {'schema', 'input', 'expected', 'exception', 'provenance'}:
        raise ValueError('Record must have exactly schema, input, expected, exception, provenance')
    if type(row['schema']) is not int or row['schema'] != 1:
        raise ValueError('Record schema must be 1')
    if not isinstance(row['input'], dict) or set(row['input']) != INPUT_KEYS:
        raise ValueError('input must be a schema-1 differential input')
    case = probe.validate_case(row['input'])
    instruction = probe.decode(bytes.fromhex(case['bytes']))
    source = instruction['source']
    if instruction['family'] != 'DIVS' or not source.startswith('d'):
        raise ValueError('Only register-source, register-destination DIVS is supported')
    if probe.flag_policy(case, instruction)[0] is None:
        raise ValueError('Zero divisor is outside this comparison')
    if type(row['exception']) is not int or row['exception'] != 0:
        raise ValueError('exception must be integer 0')
    expected = row['expected']
    validate_state(expected, 'expected')
    provenance = row['provenance']
    if not isinstance(provenance, dict) or provenance.get('producer') != PRODUCER \
            or provenance.get('source_revision') != SOURCE_REVISION:
        raise ValueError('Missing or wrong provenance producer/source_revision')
    if type(provenance.get('data_version')) is not int or provenance['data_version'] != DATA_VERSION \
            or type(provenance.get('cpu_model')) is not int or provenance['cpu_model'] != CPU_MODEL:
        raise ValueError(f'Provenance must be 68000 data version {DATA_VERSION}')
    return dict(case=case, expected=expected, provenance=provenance)


def read_corpus(path):
    data = path.read_bytes()
    records = []
    for number, line in enumerate(data.decode('utf-8').splitlines(), 1):
        if line.strip():
            try:
                records.append(validate_record(json.loads(line)))
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f'{path}:{number}: {error}') from error
    if not records:
        raise ValueError('Corpus contains no records')
    return hashlib.sha256(data).hexdigest(), records


def compact(report):
    keys = ('status', 'register_differences', 'defined_ccr_difference', 'undefined_ccr_difference',
            'unexpected_side_effects', 'error')
    return {key: report[key] for key in keys if key in report}


def compare_all(record, result):
    if not isinstance(result, dict):
        raise ValueError('Runner result must be an object')
    if 'error' not in result:
        for backend in ('reference', 'actual'):
            validate_state(result.get(backend), f'runner.{backend}')
    case, states = record['case'], dict(winuae=record['expected'], **{k: result[k] for k in ('reference', 'actual') if k in result})
    comparisons, base = {}, {k: v for k, v in result.items() if k not in ('reference', 'actual')}
    for name, left, right in PAIRS:
        pair = dict(base)
        if 'error' not in pair:
            pair.update(reference=states[left], actual=states[right])
        comparisons[name] = probe.compare(case, pair)
    first = comparisons['winuae_vs_actual']
    statuses = {report['status'] for report in comparisons.values()}
    return dict(input=case, instruction=first['instruction'], defined_ccr_mask=first['defined_ccr_mask'],
                flag_policy=first['flag_policy'], provenance=record['provenance'], execution=base,
                states=dict(winuae=record['expected'], **{k: v for k, v in result.items()
                                                          if k in ('reference', 'actual')}),
                comparisons={name: compact(report) for name, report in comparisons.items()},
                pc_diagnostic=dict(input=case['pc'], winuae=record['expected']['pc'],
                                   gpgx=result.get('reference', {}).get('pc')),
                status='harness_error' if 'harness_error' in statuses else 'mismatch' if 'mismatch' in statuses else 'match')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, required=True, help='WinUAE-derived JSONL records')
    parser.add_argument('--genrecomp', type=Path, default=REPO)
    parser.add_argument('--output', type=Path, default=REPO / 'build/validation/winuae')
    parser.add_argument('--cc', default='gcc', help='GCC/Clang-compatible compiler (not MSVC CLI)')
    args = parser.parse_args(argv)
    root, output = args.genrecomp.resolve(), args.output.resolve()
    try:
        output.mkdir(parents=True, exist_ok=True)
        digest, records = read_corpus(args.corpus)
        (output / 'summary.json').write_text('{"completed": false}\n', encoding='utf-8')
        cases = [record['case'] for record in records]
        raw = [bytes.fromhex(case['bytes']) for case in cases]
        executable, operations = probe.build_runner(root, output, args.cc, raw)
        results = probe.run_cases(executable, operations, cases)  # Inputs only: expected never executes.
        if len(results) != len(records):
            raise RuntimeError('Driver output count differs from corpus count')
        counts, pairs = Counter(), {name: Counter() for name, *_ in PAIRS}
        with (output / 'results.jsonl').open('w', encoding='utf-8') as everything, \
             (output / 'mismatches.jsonl').open('w', encoding='utf-8') as failures:
            for index, (record, result) in enumerate(zip(records, results)):
                report = compare_all(record, result)
                report['case_index'] = index
                counts[report['status']] += 1
                for name, comparison in report['comparisons'].items():
                    pairs[name][comparison['status']] += 1
                    if comparison.get('undefined_ccr_difference'):
                        counts['undefined_flag_differences:' + name] += 1
                everything.write(json.dumps(report) + '\n')
                if report['status'] != 'match':
                    failures.write(json.dumps(report) + '\n')
                    if counts[report['status']] <= 5:
                        print(f"{report['status']} case={index} {report['instruction']['mnemonic']} "
                              f"{report['instruction']['operands']}: "
                              + ', '.join(f'{n}={c["status"]}' for n, c in report['comparisons'].items()), file=sys.stderr)
        runtime_provenance = probe.provenance(root, args.cc)
        runtime_provenance['harness_sha256']['check_winuae.py'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        summary = dict(completed=True, total=len(records), counts=dict(counts), pairs={k: dict(v) for k, v in pairs.items()},
                       corpus=dict(path=str(args.corpus), sha256=digest, records=len(records),
                                   identities=sorted({json.dumps({k: r['provenance'][k] for k in
                                                                  ('producer', 'source_revision', 'data_version', 'cpu_model')})
                                                      for r in records})),
                       operations=len(operations), provenance=runtime_provenance,
                       note='expected.pc diagnostic only; undefined flags reported separately, never fail the run')
        (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
        print(json.dumps({key: summary[key] for key in ('total', 'counts', 'pairs')}))
        print(f'Reports: {output}', file=sys.stderr)
        return 2 if counts['harness_error'] else 1 if counts['mismatch'] else 0
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'winuae: {error}', file=sys.stderr)
        try:
            (output / 'summary.json').write_text(json.dumps(dict(completed=False, error=str(error))) + '\n', encoding='utf-8')
        except OSError:
            pass  # The original error is already reported, with a failing exit.
        return 2


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())
