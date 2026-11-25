"""Statically declared ROM-to-work-RAM code (opt-in title config key "ram_code").

Some titles copy a routine from ROM into work RAM and run it there (Altered Beast's DMA routines at
$FFF200). The routine is translated from the immutable ROM source bytes *at its RAM execution address*, so
PC-relative operands and branches resolve against the address the CPU really executes from.

    "ram_code": [{
        "source":  ["450E", "456E"],               // ROM span [lo, hi): the bytes that get copied
        "ram":     "FFF200",                       // work-RAM address the span executes from
        "entries": {"FFF200": "ram_dma_registers", // explicit entry points: RAM address -> C name
                    "FFF214": "ram_dma_transfer"}
    }]

Scope, deliberately narrow: nothing is discovered automatically. Decoding starts only at the declared
entries and never leaves the span. Branches inside the span are local; calls to other span entries and to
ordinary ROM functions go through the dispatcher; any other static target is a generation error.

Every entry is emitted as a guard registered at the entry's RAM address. Before the translated body runs, the
guard compares the live RAM bytes of the entry's region with the ROM source bytes (bus_verify_ram_code: no
guest bus cycles) and the program exits with a clear message if they differ. The body is the ordinary
translation, so the raw 32-bit logical PC, call/return handling and the shadow stack behave as for ROM code.
Without a "ram_code" key none of this runs and output is byte-for-byte unchanged.
"""

import re
from types import SimpleNamespace

from analyze import (new_disassembler, decode_asl_brief, decode_div_brief, decode_chk_brief, decode_sbcd_memory,
                     decode_control_target)

WORK_RAM_LO, WORK_RAM_HI = 0xFF0000, 0x1000000
TERMINATORS = {'bra', 'jmp', 'rts', 'rte', 'rtr'}
SPAN_KEYS = {'source', 'ram', 'entries'}
IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
# C17 keywords (6.4.1). Names starting with an underscore are rejected separately, which also covers _Bool etc.
C_KEYWORDS = frozenset('''auto break case char const continue default do double else enum extern float for goto if
    inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void
    volatile while'''.split())
# Each entry N emits the global N plus N_body and N_expected. The header declares every N in every generated
# file, so all of these symbols share one scope across all spans.
GENERATED_SUFFIXES = ('', '_body', '_expected')


class RamCodeSpan:
    def __init__(self, source_lo, source_hi, ram, entries):
        self.source_lo, self.source_hi, self.ram = source_lo, source_hi, ram
        self.entries = entries                      # RAM address -> C name
        self.length = source_hi - source_lo
        self.ram_hi = ram + self.length

    @property
    def label(self):
        return f'${self.ram:06X}'

    def __str__(self):
        return f'ROM ${self.source_lo:06X}-${self.source_hi:06X} at ${self.ram:06X}'


def _hex(value, what, error):
    if not isinstance(value, str):
        raise error(f'ram_code {what}: expected a hexadecimal string, got {value!r}')
    try:
        return int(value, 16)
    except ValueError:
        raise error(f'ram_code {what}: not a hexadecimal address: {value!r}') from None


def parse_ram_code(cfg, rom_size, error):
    """Validate the "ram_code" config and return a list of RamCodeSpan (empty when undeclared).
    ``error`` is the exception class to raise (GenerationError)."""
    declared = cfg.get('ram_code')
    if declared is None:
        return []
    if not isinstance(declared, list) or not declared:
        raise error('ram_code must be a non-empty list of span declarations')
    spans = []
    for index, item in enumerate(declared):
        where = f'ram_code[{index}]'
        if not isinstance(item, dict):
            raise error(f'{where}: expected an object')
        unknown = sorted(set(item) - SPAN_KEYS)
        missing = sorted(SPAN_KEYS - set(item))
        if unknown or missing:
            raise error(f'{where}: ' + '; '.join(
                part for part in (f'unknown key(s) {unknown}' if unknown else '',
                                  f'missing key(s) {missing}' if missing else '') if part))
        source = item['source']
        if not isinstance(source, list) or len(source) != 2:
            raise error(f'{where}: source must be [lo, hi] hexadecimal strings')
        lo, hi = _hex(source[0], f'{where} source lo', error), _hex(source[1], f'{where} source hi', error)
        ram = _hex(item['ram'], f'{where} ram', error)
        if not 0x200 <= lo < hi <= rom_size:
            raise error(f'{where}: ROM source ${lo:06X}-${hi:06X} must satisfy $000200 <= lo < hi <= '
                        f'ROM size ${rom_size:06X}')
        if lo & 1 or hi & 1:
            raise error(f'{where}: ROM source ${lo:06X}-${hi:06X} must be word aligned')
        if ram & 1:
            raise error(f'{where}: RAM execution address ${ram:06X} must be word aligned')
        if not (WORK_RAM_LO <= ram and ram + (hi - lo) <= WORK_RAM_HI):
            raise error(f'{where}: RAM execution span ${ram:06X}-${ram + hi - lo:06X} must lie inside work '
                        f'RAM ${WORK_RAM_LO:06X}-${WORK_RAM_HI - 1:06X}')
        raw_entries = item['entries']
        if not isinstance(raw_entries, dict) or not raw_entries:
            raise error(f'{where}: entries must be a non-empty object of RAM address -> C name')
        entries = {}
        for key, name in raw_entries.items():
            address = _hex(key, f'{where} entry', error)
            if address & 1:
                raise error(f'{where}: entry ${address:06X} must be word aligned')
            if not ram <= address < ram + (hi - lo):
                raise error(f'{where}: entry ${address:06X} is outside the RAM span '
                            f'${ram:06X}-${ram + hi - lo:06X}')
            if address in entries:
                raise error(f'{where}: entry ${address:06X} declared twice')
            if (not isinstance(name, str) or not IDENTIFIER.match(name) or name in C_KEYWORDS
                    or name.startswith('_')):
                raise error(f'{where}: entry ${address:06X} name {name!r} is not a usable C identifier')
            entries[address] = name
        spans.append(RamCodeSpan(lo, hi, ram, entries))
    names = [n for span in spans for n in span.entries.values()]
    for name in sorted(set(names)):
        if names.count(name) > 1:
            raise error(f'ram_code: entry name {name!r} is not unique')
    owner = {}
    for name in names:
        for suffix in GENERATED_SUFFIXES:
            symbol = name + suffix
            if symbol in owner and owner[symbol] != name:
                other = owner[symbol]
                raise error(f'ram_code: generated symbol {symbol!r} ({suffix[1:] or "entry"} of {name!r}) collides '
                            f'with the generated symbol of entry {other!r}; rename one of them')
            owner[symbol] = name
    for i, a in enumerate(spans):
        for b in spans[i + 1:]:
            if a.source_lo < b.source_hi and b.source_lo < a.source_hi:
                raise error(f'ram_code: ROM source spans overlap: {a} and {b}')
            if a.ram < b.ram_hi and b.ram < a.ram_hi:
                raise error(f'ram_code: RAM execution spans overlap: {a} and {b}')
    return spans


def check_not_seeded(spans, cfg, error):
    """Ordinary seeds, offset-table targets and code ranges stay out of RAM-code source spans."""
    for key in cfg.get('seeds', {}):
        seed = int(key, 16) & 0xFFFFFF
        for span in spans:
            if span.source_lo <= seed < span.source_hi:
                raise error(f'seed ${seed:06X} is inside the ROM source span of RAM code {span}')


def _is_control(base):
    """Instructions with a static control target: BRA/BSR/Bcc/DBcc/JMP/JSR (not the BTST family)."""
    return base in ('jmp', 'jsr') or base.startswith('db') or (
        base.startswith('b') and base not in ('btst', 'bset', 'bclr', 'bchg'))


def _decode_span(span, rom, error):
    """Recursive descent from the declared entries only, confined to the span.
    Returns (instructions, local_targets): instructions addr -> (mnemonic, op_str, size, bytes)."""
    cs = new_disassembler()
    image = bytes(rom.data[span.source_lo:span.source_hi])
    instructions, work = {}, sorted(span.entries)
    while work:
        addr = work.pop()
        while True:
            if addr in instructions:
                break
            if not span.ram <= addr < span.ram_hi or addr & 1:
                raise error(f'RAM code {span}: control reaches ${addr:06X}, outside the span or misaligned')
            offset = addr - span.ram
            code = image[offset:offset + 10]
            decoded = (decode_asl_brief(code) or decode_div_brief(code, addr)
                       or decode_chk_brief(code, addr) or decode_sbcd_memory(code))
            if decoded is None:
                found = list(cs.disasm(code, addr, count=1))
                if not found:
                    raise error(f'RAM code {span}: cannot decode an instruction at ${addr:06X} '
                                f'(ROM ${span.source_lo + offset:06X}): [{code[:4].hex(" ").upper()}]')
                insn = found[0]
                decoded = (insn.mnemonic.lower(), insn.op_str, insn.size, bytes(code[:insn.size]))
            mnemonic, op_str, size, raw = decoded
            if addr + size > span.ram_hi:
                raise error(f'RAM code {span}: instruction at ${addr:06X} runs past the end of the span')
            instructions[addr] = decoded
            base = mnemonic.split('.')[0]
            if base == 'jmp' and '(pc,' in op_str.replace(' ', '').lower():
                raise error(f'RAM code {span}: PC-relative indexed JMP at ${addr:06X} is not supported')
            if _is_control(base):
                target = decode_control_target(raw, addr)
                if target is not None and span.ram <= target < span.ram_hi and base not in ('bsr', 'jsr'):
                    work.append(target)
            if base in TERMINATORS:
                break
            addr += size
            if addr >= span.ram_hi:
                raise error(f'RAM code {span}: ${addr - size:06X} falls off the end of the span; '
                            f'end each path with RTS/RTE/RTR/BRA/JMP')
    ordered = sorted(instructions)
    for a, b in zip(ordered, ordered[1:]):
        if a + instructions[a][2] > b:
            raise error(f'RAM code {span}: decoded instructions at ${a:06X} and ${b:06X} overlap')
    return instructions


def _build_functions(span, instructions, labels):
    starts = sorted(span.entries)
    for entry in starts:
        if entry not in instructions:
            raise ValueError(f'entry ${entry:06X} was not decoded')
    functions = {}
    addrs = sorted(instructions)
    for i, entry in enumerate(starts):
        limit = starts[i + 1] if i + 1 < len(starts) else span.ram_hi
        insn_addrs = [a for a in addrs if entry <= a < limit]
        last = insn_addrs[-1]
        last_mnemonic, _, last_size, _ = instructions[last]
        name = span.entries[entry]
        functions[entry] = {
            'name': f'{name}_body', 'entry_name': name, 'start': entry, 'end': last + last_size,
            'size': last + last_size - entry, 'insn_count': len(insn_addrs), 'insn_addrs': insn_addrs,
            'calls': [], 'has_return': last_mnemonic in ('rts', 'rte', 'rtr'), 'local_labels': [],
        }
        labels[entry] = name
    return functions


def _label_targets(span, instructions, labels):
    """Label in-span branch targets the way ordinary analysis does (entries keep their declared name)."""
    for addr, (mnemonic, _, _, raw) in instructions.items():
        base = mnemonic.split('.')[0]
        if base not in ('jsr', 'bsr') and _is_control(base):
            target = decode_control_target(raw, addr)
            if target is not None and span.ram <= target < span.ram_hi:
                labels.setdefault(target, f'loc_{target:06X}')


def generate_span(span, rom, generator_class, translator_class, translator_options,
                  rom_function_starts, ordinary_names, error):
    """Return source text, registration entries and control-flow sites for one span."""
    instructions = _decode_span(span, rom, error)
    labels = {}
    _label_targets(span, instructions, labels)
    functions = _build_functions(span, instructions, labels)
    for function in functions.values():
        for name in (function['entry_name'], function['name'], function['entry_name'] + '_expected'):
            if name in ordinary_names:
                raise error(f'RAM code {span}: name {name!r} collides with an ordinary generated function')
    translator = translator_class(rom, labels, **translator_options)
    translator.pc_switches = {}
    analyzer = SimpleNamespace(functions=functions, instructions=instructions, labels=labels)
    generator = generator_class(rom, analyzer, translator, None)
    generator.title = f'RAM code {span}'

    ordered = [functions[a] for a in sorted(functions)]
    regions = generator_class._fallthrough_regions(ordered, instructions)
    following = {ordered[i]['start']: ordered[i + 1] for i in range(len(ordered) - 1)}

    image = bytes(rom.data[span.source_lo:span.source_hi])
    bodies, guards = [], []
    for function in ordered:
        region = regions[function['start']]
        next_func = following.get(region[-1]['start'])
        lines = generator._generate_function(function, next_func, region)
        header = f'void {function["name"]}(void) {{'
        index = lines.index(header)
        lines[index] = f'static {header}'
        bodies.extend(lines + [''])
        low, high = region[0]['start'], region[-1]['end']
        expected = image[low - span.ram:high - span.ram]
        name = function['entry_name']
        guards.extend([
            f'/* Guard for the RAM-resident entry ${function["start"]:06X}: bytes ${low:06X}-${high - 1:06X} '
            f'must equal ROM ${span.source_lo + low - span.ram:06X}-${span.source_lo + high - span.ram - 1:06X}. */',
            f'static const uint8_t {name}_expected[] = {{',
            *(f'    {", ".join(f"0x{b:02X}" for b in expected[i:i + 12])},'
              for i in range(0, len(expected), 12)),
            '};',
            f'void {name}(void) {{',
            f'    bus_verify_ram_code("{name}", 0x{low:06X}u, 0x{span.source_lo + low - span.ram:06X}u, '
            f'{name}_expected, {len(expected)}u);',
            f'    {function["name"]}();',
            '}',
            '',
        ])

    for target in sorted(generator.cross_func_targets):
        if target in functions or target in rom_function_starts:
            continue
        where = 'inside this RAM span but not a declared entry' if span.ram <= target < span.ram_hi \
            else 'neither a declared RAM entry nor an ordinary ROM function'
        raise error(f'RAM code {span}: static control target ${target:06X} is {where}')

    text = '\n'.join([
        f'/* Generated by genrecomp tools/recompiler: RAM code, {span}. Do not commit. */',
        f'/* Translated at its RAM execution address; guards compare live RAM with the ROM source bytes. */',
        '',
        '#include <genrecomp/genrecomp.h>',
        '#include "recomp_funcs.h"',
        '',
        *bodies, *guards,
    ])
    return text, [(a, functions[a]['entry_name']) for a in sorted(functions)], generator.control_sites
