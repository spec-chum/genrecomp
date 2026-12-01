"""Compare bounded genrecomp timing traces in event order, not by frame number."""

import argparse
import json
from pathlib import Path
import sys


# Capture-specific annotations (for example PC provenance) are deliberately not
# identity keys. Use --ignore pc only when comparing a hook that lacks guest PC.
IDENTITY = ('event', 'pc', 'addr', 'value', 'level')
PHASE = ('line', 'hclk')
METADATA = ('trace_begin', 'trace_end')


def read_trace(path):
    previous = None
    with path.open(encoding='utf-8') as file:
        for line, raw in enumerate(file, 1):
            try:
                event = json.loads(raw)
                if not isinstance(event, dict) or not isinstance(event.get('event'), str):
                    raise ValueError('expected an object with a string event name')
                tick = event.get('tick')
                if type(tick) is not int or tick < 0:
                    raise ValueError('expected a non-negative integer tick')
                if previous is not None and tick < previous:
                    raise ValueError(f'tick moved backwards ({previous} -> {tick})')
                for key in (*IDENTITY[1:], *PHASE):
                    if key in event and event[key] is not None and type(event[key]) is not int:
                        raise ValueError(f'expected integer or null {key}')
            except ValueError as exc:
                raise ValueError(f'{path}:{line}: {exc}') from exc
            previous = tick
            yield line, event


def without_refresh(events):
    """Nominal instruction clock, subtracting only explicitly traced GPGX refresh waits."""
    waits = 0
    for line, event in events:
        if event['event'] == 'cpu_wait' and event.get('src') == 'refresh':
            clocks = event.get('mclk')
            if type(clocks) is not int or clocks <= 0:
                raise ValueError(f'line {line}: invalid refresh wait')
            waits += clocks
        else:
            yield line, dict(event, raw_tick=event['tick'], tick=event['tick'] - waits)


def select(events, names, start_pc=None, stop_pc=None):
    started = start_pc is None
    for line, event in events:
        if event['event'] in METADATA:
            continue
        instruction = event['event'] == 'insn'
        if not started:
            if not instruction or event.get('pc') != start_pc:
                continue
            started = True
        stop = instruction and stop_pc is not None and event.get('pc') == stop_pc
        if stop or not names or event['event'] in names:
            yield line, event, stop
        if stop:
            return
    if not started:
        raise ValueError(f'start instruction ${start_pc:08X} not found')
    if stop_pc is not None:
        raise ValueError(f'stop instruction ${stop_pc:08X} not found')


def compare(left, right, *, events=(), ignore=(), start_pc=None, stop_pc=None,
            relative=False, phase=False, ignore_ticks=False, ignore_refresh=False):
    """Return the selected event count and the first difference (or None)."""
    fields = tuple(key for key in (*IDENTITY, *(PHASE if phase else ())) if key not in ignore)
    streams = [select(without_refresh(trace) if ignore_refresh else iter(trace), events, start_pc, stop_pc)
               for trace in (left, right)]
    origins = None
    matched = 0
    while True:
        pair = [next(stream, None) for stream in streams]
        if all(entry is None for entry in pair):
            if not matched:
                raise ValueError('no matching event selection in either trace')
            return matched, None
        if any(entry is None for entry in pair):
            return matched, ('one trace ended before the other', pair)
        (_, a, ended_a), (_, b, ended_b) = pair
        # Always include and time the stop instruction, even when the caller
        # filtered out instruction events.
        if ended_a != ended_b:
            return matched, ('stop instruction reached at different events', pair)
        if origins is None:
            origins = (a['tick'], b['tick']) if relative else (0, 0)
        ta, tb = a['tick'] - origins[0], b['tick'] - origins[1]
        for key in fields:
            if a.get(key) != b.get(key):
                return matched, (f'{key}: {a.get(key)!r} != {b.get(key)!r}', pair)
        if ta != tb and not ignore_ticks:
            return matched, (f'{"relative " if relative else ""}tick: {ta} != {tb} (delta {tb - ta:+d})', pair)
        matched += 1


def pc_arg(value):
    pc = int(value, 0)
    if not 0 <= pc <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError('PC must fit in 32 bits')
    return pc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    parser.add_argument('actual', type=Path)
    parser.add_argument('--events', nargs='+', metavar='EVENT', help='compare only these event names')
    parser.add_argument('--ignore', nargs='+', choices=IDENTITY[1:])
    parser.add_argument('--ignore-ticks', action='store_true', help='compare event order/values only')
    parser.add_argument('--ignore-refresh', action='store_true', help='subtract explicit refresh waits for nominal CPU comparisons')
    parser.add_argument('--start-pc', type=pc_arg, help='begin at this guest instruction marker')
    parser.add_argument('--stop-pc', type=pc_arg, help='end after this guest instruction marker')
    parser.add_argument('--relative', action='store_true', help='zero the clock at the first selected event')
    parser.add_argument('--phase', action='store_true', help='also compare H/V phase when recorded')
    args = parser.parse_args()
    try:
        count, difference = compare(read_trace(args.reference), read_trace(args.actual),
                                    events=args.events or (), ignore=args.ignore or (),
                                    start_pc=args.start_pc, stop_pc=args.stop_pc,
                                    relative=args.relative, phase=args.phase, ignore_ticks=args.ignore_ticks,
                                    ignore_refresh=args.ignore_refresh)
    except (OSError, ValueError) as exc:
        print(f'timing trace: {exc}', file=sys.stderr)
        return 2
    if difference is None:
        print(f'{count} timing events match')
        return 0
    reason, pair = difference
    print(f'first divergence after {count} matching events: {reason}', file=sys.stderr)
    for label, entry in zip(('reference', 'actual'), pair):
        detail = 'end of trace' if entry is None else f'line {entry[0]}: {json.dumps(entry[1], sort_keys=True)}'
        print(f'  {label}: {detail}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
