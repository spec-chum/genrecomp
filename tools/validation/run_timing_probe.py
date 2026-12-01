"""Run the H/V ROM in three builds and check the known register-loop timing."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from compare_timing import compare, read_trace, without_refresh


TRACE_LIMIT = 12000
CPU_LOOP_TICKS = 152 * 7


def launch(executable, rom, directory, side, *, vdp_timing=False, dma_slots=False, fifo_visibility=False):
    directory.mkdir()
    trace = directory / 'trace.jsonl'
    env = dict(os.environ, GENRECOMP_TIMING_TRACE=str(trace), GENRECOMP_TIMING_TRACE_LIMIT=str(TRACE_LIMIT),
               GENRECOMP_VDP_TIMING='1' if vdp_timing else '0', GENRECOMP_DMA_SLOTS='1' if dma_slots else '0',
               GENRECOMP_FIFO_VISIBILITY='1' if fifo_visibility else '0')
    with (directory / 'run.log').open('wb') as log:
        result = subprocess.run([str(executable.resolve()), '--headless', '--frames', '1',
                                 '--ram-dump', f'{directory}:1', str(rom)], env=env, timeout=45,
                                stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        raise ValueError(f'{executable}: exit {result.returncode}; see {directory / "run.log"}')
    if dma_slots or fifo_visibility:
        log_data = (directory / 'run.log').read_bytes()
        if any(f'{name} requires'.encode() in log_data for name in ('GENRECOMP_DMA_SLOTS', 'GENRECOMP_FIFO_VISIBILITY')):
            raise ValueError('slot probes require a runtime built with -DGENRECOMP_BUILD_DMA_SLOTS=ON')
    records = read_trace(trace)
    _, begin = next(records, (0, {}))
    if (begin.get('event'), begin.get('schema'), begin.get('side')) != ('trace_begin', 1, side):
        raise ValueError(f'{trace}: missing or wrong trace header')
    count = 0
    end = {}
    for _, end in records:
        count += 1
    if end.get('event') != 'trace_end' or end.get('events') != count - 1:
        raise ValueError(f'{trace}: missing or invalid trace footer')
    return trace


def samples(directory):
    data = (directory / 'ram_000000.bin').read_bytes()
    # The CMake backend builds GPGX with LSB_FIRST on Windows/Linux x86-64.
    loop_count, marker = struct.unpack_from('<HH', data)
    if (loop_count, marker) != (10, 0x600D):
        raise ValueError(f'{directory}: fixture incomplete: count={loop_count}, marker={marker:#06x}')
    result = struct.unpack_from('<8H', data, 0x10)
    if any(a >> 8 == b >> 8 for a, b in zip(result, result[1:])):
        raise ValueError(f'{directory}: duplicate adjacent V-counter samples')
    return result


def loop_ticks(trace, labels, *, nominal=False):
    start = None
    events = read_trace(trace)
    for _, event in without_refresh(events) if nominal else events:
        if event['event'] != 'insn':
            continue
        if start is None and event['pc'] == labels['cycle_start']:
            start = event['tick']
        elif start is not None and event['pc'] == labels['cycle_end']:
            return event['tick'] - start
    raise ValueError(f'{trace}: missing loop anchors')


def vdp_burst(trace, labels):
    start = elapsed = last_write = None
    waits = []
    for _, event in read_trace(trace):
        if event['event'] == 'insn':
            if event['pc'] == labels['dma_trigger'] and start is None:
                start = event['tick']
            elif event['pc'] == labels['dma_return'] and start is not None:
                elapsed = event['tick'] - start
            elif event['pc'] == labels['cycle_start'] and elapsed is not None:
                return elapsed, waits
        elif elapsed is not None and event['event'] == 'w16' and event.get('addr') == 0xC00000:
            last_write = event
        elif elapsed is not None and event['event'] == 'cpu_wait' and event.get('src') == 'vdp_fifo':
            if (last_write is None or event['pc'] != last_write['pc'] or
                    event['tick'] - last_write['tick'] != event['mclk'] or event['mclk'] <= 0):
                raise ValueError(f'{trace}: FIFO wait is not paired with its data write')
            waits.append(event['mclk'])
            last_write = None
    raise ValueError(f'{trace}: missing DMA/FIFO burst anchors')


def cpu_dma_result(trace, labels):
    trigger = labels['dma_trigger']
    bus_tick = None
    span = None
    for _, event in read_trace(trace):
        if event['pc'] != trigger:
            continue
        if event['event'] == 'w16' and event.get('addr') == 0xC00004 and event.get('value') == 0x80:
            bus_tick = event['tick']
        elif event['event'] == 'cpu_wait' and event.get('src') == 'vdp_dma68k':
            span = event['mclk']
            if bus_tick is None or span != event['tick'] - bus_tick or span < 3420:
                raise ValueError(f'{trace}: unexpected slotted DMA wait: {event}')
            break
    if span is None:
        raise ValueError(f'{trace}: missing slotted DMA wait')
    state = (trace.parent / 'ram_000000.bin').read_bytes()
    if struct.unpack_from('<32H', state, 0x10120) != tuple(range(0x100, 0x120)):
        raise ValueError(f'{trace}: no expected ROM-to-VRAM payload')
    return span


def fifo_result(trace):
    writes = {}
    commits = []
    for _, event in read_trace(trace):
        value = event.get('value', -1)
        if event['event'] == 'w16' and event.get('addr') == 0xC00000 and 0x1200 <= value < 0x120C:
            writes[value] = event['tick']
        elif event['event'] == 'fifo_commit':
            index = len(commits)
            slot = event['slot_tick']
            if ((event['code'], event['addr'], value) != (1, 0x200 + index * 2, 0x1200 + index) or
                    not writes.get(value, slot) < slot <= event['tick'] or (commits and slot <= commits[-1])):
                raise ValueError(f'{trace}: inconsistent FIFO commit: {event}')
            commits.append(slot)
    if len(commits) != 12:
        raise ValueError(f'{trace}: expected 12 FIFO commits, got {len(commits)}')
    state = (trace.parent / 'ram_000000.bin').read_bytes()
    if struct.unpack_from('<12H', state, 0x10120 + 0x200) != tuple(range(0x1200, 0x120C)):
        raise ValueError(f'{trace}: final VRAM does not contain the FIFO burst')
    return commits[0] - writes[0x1200], commits[-1] - writes[0x120B]


def local_dma_result(trace, labels, *, busy):
    state = (trace.parent / 'ram_000000.bin').read_bytes()
    statuses = struct.unpack_from('<2H', state, 0x20)
    if any(bool(status & 2) != busy for status in statuses):
        raise ValueError(f'{trace}: expected initial fill/copy busy={busy}, got {statuses}')
    # Native GPGX dump: 64K RAM, 32 regs, 128 CRAM, 128 VSRAM, then raw VRAM.
    vram = 0x10120
    expected = b'\x5a\xa5' + b'\xa5\x00' * 47
    for offset in (0x800, 0xA00):
        if state[vram + offset:vram + offset + len(expected)] != expected:
            raise ValueError(f'{trace}: unexpected final fill/copy bytes at VRAM ${offset:04X}')

    marks = {labels[f'{kind}_{where}']: (kind, where)
             for kind in ('fill', 'copy') for where in ('trigger', 'done')}
    ticks = {}
    for _, event in read_trace(trace):
        if event['event'] == 'insn' and event['pc'] in marks:
            ticks.setdefault(marks[event['pc']], event['tick'])
        if len(ticks) == 4:
            return tuple(ticks[kind, 'done'] - ticks[kind, 'trigger'] for kind in ('fill', 'copy'))
    raise ValueError(f'{trace}: missing fill/copy instruction anchors')


def startup_phase(trace):
    first = None
    for _, event in read_trace(trace):
        if event['event'] == 'insn' and first is None:
            first = event
        if event['event'] == 'r16' and event.get('addr') == 0xC00008 and first is not None:
            return first, event
    raise ValueError(f'{trace}: missing startup instruction or initial H/V read')


def poll_ticks(trace, labels):
    start = data_tick = None
    for _, event in read_trace(trace):
        if start is None:
            if event['event'] == 'insn' and event.get('pc') == labels['hv_poll']:
                start = event['tick']
        elif event['event'] == 'r16' and event.get('addr') == 0xC00008 and data_tick is None:
            data_tick = event['tick']
        elif event['event'] == 'insn':
            if data_tick is not None:
                return data_tick - start, event['tick'] - start
            break
    raise ValueError(f'{trace}: missing first poll instruction or H/V read')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path, help='output directory of make_timing_rom.py')
    parser.add_argument('--reference', type=Path, required=True, help='trace-capable genrecomp_ref')
    parser.add_argument('--legacy', type=Path, required=True, help='emitted probe, trace on, instruction timing off')
    parser.add_argument('--timed', type=Path, required=True, help='emitted probe with trace and timing on')
    parser.add_argument('--verify-repeat', action='store_true', help='also check byte-for-byte trace determinism')
    parser.add_argument('--verify-slots', action='store_true', help='capture the experimental slot mode for --local-dma')
    parser.add_argument('--verify-fifo', action='store_true', help='capture deferral of the --vdp-burst data writes')
    parser.add_argument('--verify-cpu-dma', action='store_true', help='capture slotted ROM-to-VRAM DMA in --vdp-burst')
    args = parser.parse_args()
    try:
        fixture = args.fixture.resolve()
        labels = json.loads((fixture / 'labels.json').read_text(encoding='utf-8'))
        if args.verify_slots and 'fill_trigger' not in labels:
            raise ValueError('--verify-slots requires a fixture built with --local-dma')
        if (args.verify_fifo or args.verify_cpu_dma) and 'dma_trigger' not in labels:
            raise ValueError('--verify-fifo/--verify-cpu-dma require a fixture built with --vdp-burst')
        rom = fixture / 'timing-hv.bin'
        output = Path(tempfile.mkdtemp(prefix='run-', dir=fixture))
        print(f'artifacts: {output}', flush=True)
        traces = {}
        loop = {}
        polls = {}
        origins = {}
        for name in ('reference', 'legacy', 'timed'):
            directory = output / name
            executable = getattr(args, name)
            side = 'ref' if name == 'reference' else 'runtime'
            trace = launch(executable, rom, directory, side)
            traces[name] = trace
            raw_ticks = loop_ticks(trace, labels)
            loop[name] = loop_ticks(trace, labels, nominal=True)
            values = ' '.join(f'{value:04X}' for value in samples(directory))
            polls[name] = poll_ticks(trace, labels)
            origin, hv = startup_phase(trace)
            origins[name] = origin['tick'], origin['line'], origin['hclk']
            print(f'{name:9}: {raw_ticks:4d} master clocks ({loop[name]:4d} nominal); '
                  f'initial H/V ${hv["value"]:04X} at line {hv["line"]}, hclk {hv["hclk"]}; '
                  f'first poll +{polls[name][0]} mclk; samples {values}')
            if args.verify_repeat:
                repeat = launch(executable, rom, output / f'{name}-repeat', side)
                if repeat.read_bytes() != trace.read_bytes():
                    raise ValueError(f'{name}: repeated trace was not identical')

        if len(set(origins.values())) != 1:
            print(f'FAIL: first instruction tick/line/hclk differs after reset: {origins}', file=sys.stderr)
            return 1
        print(f'PASS: same reset tick/line/hclk {origins["reference"]}')

        window = dict(events=('insn',), start_pc=labels['cycle_start'], stop_pc=labels['cycle_end'],
                      relative=True, ignore_refresh=True)
        count, mismatch = compare(read_trace(traces['reference']), read_trace(traces['timed']), **window)
        _, negative = compare(read_trace(traces['reference']), read_trace(traces['legacy']), **window)
        if loop != {'reference': CPU_LOOP_TICKS, 'legacy': 0, 'timed': CPU_LOOP_TICKS} or mismatch or not negative:
            print(f'FAIL: nominal loop comparison: {mismatch}; negative control: {negative}', file=sys.stderr)
            return 1
        print(f'PASS: {count} register-loop instruction times match; timing-off negative control diverges')
        # MOVE.W abs.L,Dn: 8 cycles of leading fetch time, 4 for the operand, 4 trailing.
        if polls['legacy'] != (28, 28) or polls['timed'] != (84, 112):
            print(f'FAIL: unexpected H/V read / instruction-end placement: {polls}', file=sys.stderr)
            return 1
        print('PASS: timed H/V read completes at +84 mclk, instruction ends at +112 mclk')

        if 'dma_trigger' in labels or 'fill_trigger' in labels:
            trace = launch(args.timed, rom, output / 'timed-vdp', 'runtime', vdp_timing=True)
            samples(trace.parent)
            if args.verify_repeat:
                repeat = launch(args.timed, rom, output / 'timed-vdp-repeat', 'runtime', vdp_timing=True)
                if repeat.read_bytes() != trace.read_bytes():
                    raise ValueError('timed-vdp: repeated trace was not identical')
            if 'fill_trigger' in labels:
                reference = local_dma_result(traces['reference'], labels, busy=True)
                legacy = local_dma_result(traces['timed'], labels, busy=False)
                timed = local_dma_result(trace, labels, busy=True)
                if any(on - off < 3420 for on, off in zip(timed, legacy)):
                    raise ValueError(f'expected multi-line fill and copy: off {legacy}, on {timed}')
                print(f'PASS: fill/copy busy and final VRAM; trigger-to-done {legacy} -> {timed} mclk '
                      f'(reference {reference})')
                if args.verify_slots:
                    slots = launch(args.timed, rom, output / 'timed-slots', 'runtime', dma_slots=True)
                    samples(slots.parent)
                    slotted = local_dma_result(slots, labels, busy=True)
                    if any(on - off < 3420 for on, off in zip(slotted, legacy)):
                        raise ValueError(f'expected multi-line slot results: off {legacy}, slots {slotted}')
                    if args.verify_repeat:
                        repeat = launch(args.timed, rom, output / 'timed-slots-repeat', 'runtime', dma_slots=True)
                        if repeat.read_bytes() != slots.read_bytes():
                            raise ValueError('timed-slots: repeated trace was not identical')
                    print(f'PASS: experimental fill/copy slot mode; trigger-to-done {slotted} mclk')
            else:
                reference, _ = vdp_burst(traces['reference'], labels)
                legacy, _ = vdp_burst(traces['timed'], labels)
                timed, waits = vdp_burst(trace, labels)
                if timed - legacy < 3420 or not waits:
                    raise ValueError(f'expected a multi-line DMA stall and positive FIFO waits: {legacy}, {timed}, {waits}')
                print(f'PASS: DMA trigger duration {legacy} -> {timed} mclk (reference {reference}); '
                      f'{len(waits)} FIFO waits ({sum(waits)} mclk total)')
                if args.verify_fifo:
                    fifo = launch(args.timed, rom, output / 'timed-fifo', 'runtime', vdp_timing=True,
                                  fifo_visibility=True)
                    samples(fifo.parent)
                    first, last = fifo_result(fifo)
                    if args.verify_repeat:
                        repeat = launch(args.timed, rom, output / 'timed-fifo-repeat', 'runtime', vdp_timing=True,
                                        fifo_visibility=True)
                        if repeat.read_bytes() != fifo.read_bytes():
                            raise ValueError('timed-fifo: repeated trace was not identical')
                    print(f'PASS: 12 ordered FIFO commits; first/last write-to-slot {first}/{last} mclk')
                if args.verify_cpu_dma:
                    slot_dma = launch(args.timed, rom, output / 'timed-cpu-dma', 'runtime', dma_slots=True,
                                      fifo_visibility=args.verify_fifo)
                    samples(slot_dma.parent)
                    wait = cpu_dma_result(slot_dma, labels)
                    if args.verify_fifo:
                        fifo_result(slot_dma)
                    if args.verify_repeat:
                        repeat = launch(args.timed, rom, output / 'timed-cpu-dma-repeat', 'runtime', dma_slots=True,
                                        fifo_visibility=args.verify_fifo)
                        if repeat.read_bytes() != slot_dma.read_bytes():
                            raise ValueError('timed-cpu-dma: repeated trace was not identical')
                    trigger_ticks, _ = vdp_burst(slot_dma, labels)
                    print(f'PASS: slotted ROM-to-VRAM DMA, {wait} mclk wait, {trigger_ticks} mclk trigger duration')
    except (OSError, ValueError, KeyError, struct.error, subprocess.TimeoutExpired) as exc:
        print(f'timing probe: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
