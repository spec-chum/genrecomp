#!/usr/bin/env python3
"""
genrecomp 68K analyzer: finds the code in a Genesis ROM and splits it into
functions for generate.py.

Recursive descent from the vector table (reset, interrupts, TRAPs) and the
title's seeds, then heuristic scans (address tables, address loads, function
prologues) over whatever descent did not decode. Opt-in "dispatch_tables" also
resolves indexed JSR/JMP through ROM tables before the scans. See docs/recompiler.md.

Standalone, it prints statistics or a disassembly for debugging. Anything it
writes is derived from the ROM: keep it out of every repo.

Usage:
    python analyze.py <rom> [--config recomp.json] [--stats] [--disasm]
"""

import re
import struct
import json
import sys
import os
from collections import defaultdict
from capstone import Cs, CS_ARCH_M68K, CS_MODE_M68K_000

class CapstoneCompatibilityError(RuntimeError):
    """The loaded Capstone lacks the BTST immediate-length fix (see docs/recompiler.md)."""


# Dynamic BTST Dn,#imm (013C) takes one extension word, so the instruction is 4 bytes and the
# NOP behind it starts at +4. Stock 5.0.6 swallows the NOP as a six-byte instruction.
_BTST_PROBE = bytes.fromhex('013CAB014E71')


def check_capstone_btst(cs):
    """Fail closed unless `cs` decodes the probe as a four-byte btst then a NOP at +4."""
    try:
        decoded = list(cs.disasm(_BTST_PROBE, 0x1000))
    except Exception as error:  # a broken or mismatched Capstone must not pass silently
        raise CapstoneCompatibilityError(f'Capstone BTST probe failed to decode: {error}') from error
    shape = [(i.mnemonic.split('.')[0], i.address - 0x1000, i.size) for i in decoded]
    if shape != [('btst', 0, 4), ('nop', 4, 2)]:
        got = ', '.join(f'{m} at +{a} ({n} bytes)' for m, a, n in shape) or 'nothing'
        raise CapstoneCompatibilityError(
            f'Capstone decodes 013C AB01 4E71 as [{got}], expected a 4-byte btst then nop at +4. '
            'Apply tools/recompiler/capstone-5.0.6-btst.patch (see docs/recompiler.md, "Capstone setup").')
    return cs


def new_disassembler(detail=False):
    """The only way tools in this directory should build a Capstone M68K disassembler."""
    cs = Cs(CS_ARCH_M68K, CS_MODE_M68K_000)
    cs.detail = detail
    return check_capstone_btst(cs)


class VectorOmissionError(ValueError):
    """Invalid per-title "omit_vectors" declaration."""


class ExclusionConflict(ValueError):
    """Certain code (vectors, seeds, what they reach) runs into a declared RAM-code source span."""


class UnresolvedRootError(ValueError):
    """An authoritative entry point (reset, retained vector or seed) has no decodable instruction."""


class DispatchConfigError(ValueError):
    """Invalid "dispatch_tables"/"dispatch_counts" declaration, or a declared count the ROM contradicts."""


class DispatchConflict(ValueError):
    """Storage of an accepted dispatch table was also decoded as code."""


def decode_control_operand(code, addr):
    """Decode a static BRA/BSR/Bcc/DBcc/JSR/JMP target from the instruction bytes.

    Returns ``(relative, raw)`` or None for an indirect/invalid EA. ``raw`` is
    the unmasked 32-bit result: for PC-relative forms ``addr + 2 + displacement``
    wrapped to 32 bits in physical coordinates (add a logical-PC bias to get the
    architectural PC), for absolute forms the operand itself (absolute-short
    sign-extended). Mask with 0xFFFFFF only to select a label/entry key.

    Decode the actual instruction, not Capstone's operand union: its ``imm``
    field also exists for register/indexed operands and is not a static target.
    """
    if len(code) < 2:
        return None
    opcode = int.from_bytes(code[:2], 'big')
    if opcode & 0xF000 == 0x6000:  # BRA/BSR/Bcc: base is the opcode PC + 2.
        displacement = int.from_bytes(code[1:2], 'big', signed=True)
        if displacement == 0:
            if len(code) < 4:
                return None
            displacement = int.from_bytes(code[2:4], 'big', signed=True)
        return True, (addr + 2 + displacement) & 0xFFFFFFFF
    if opcode & 0xF0F8 == 0x50C8:  # DBcc
        if len(code) < 4:
            return None
        return True, (addr + 2 + int.from_bytes(code[2:4], 'big', signed=True)) & 0xFFFFFFFF
    if opcode & 0xFFC0 not in (0x4E80, 0x4EC0):  # JSR/JMP
        return None
    mode, register = (opcode >> 3) & 7, opcode & 7
    if mode != 7:
        return None
    if register == 0 and len(code) >= 4:
        return False, int.from_bytes(code[2:4], 'big', signed=True) & 0xFFFFFFFF
    if register == 1 and len(code) >= 6:
        return False, int.from_bytes(code[2:6], 'big')
    if register == 2 and len(code) >= 4:
        return True, (addr + 2 + int.from_bytes(code[2:4], 'big', signed=True)) & 0xFFFFFFFF
    return None  # PC-relative indexing is computed, not a static target.


def decode_control_target(code, addr):
    """Physical 24-bit label/entry key of a static control target, or None."""
    decoded = decode_control_operand(code, addr)
    return None if decoded is None else decoded[1] & 0xFFFFFF


# ============================================================
# ROM parsing
# ============================================================

class GenesisROM:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self.data = f.read()
        self.size = len(self.data)
        self._parse_header()
        self._parse_vectors()

    def _parse_header(self):
        self.console = self.data[0x100:0x110].decode('ascii', errors='replace').strip()
        self.copyright = self.data[0x110:0x120].decode('ascii', errors='replace').strip()
        self.title_domestic = self.data[0x120:0x150].decode('ascii', errors='replace').strip()
        self.title_overseas = self.data[0x150:0x180].decode('ascii', errors='replace').strip()
        self.serial = self.data[0x180:0x18E].decode('ascii', errors='replace').strip()
        self.checksum = struct.unpack('>H', self.data[0x18E:0x190])[0]
        self.rom_start = struct.unpack('>I', self.data[0x1A0:0x1A4])[0]
        self.rom_end = struct.unpack('>I', self.data[0x1A4:0x1A8])[0]
        self.region = self.data[0x1F0:0x1F3].decode('ascii', errors='replace').strip()

    # Vector number -> name for the vectors that seed code discovery.
    VECTOR_NAMES = {
        2: 'bus_error', 3: 'address_error', 4: 'illegal_insn',
        5: 'div_zero', 6: 'chk', 7: 'trapv',
        8: 'privilege_violation', 9: 'trace',
        25: 'irq1', 26: 'irq2', 27: 'irq3',
        28: 'irq4', 29: 'irq5', 30: 'irq6_vblank', 31: 'irq7',
        **{32 + n: f'trap{n}' for n in range(16)},
    }

    def _parse_vectors(self):
        self.initial_sp = struct.unpack('>I', self.data[0x00:0x04])[0]
        self.initial_pc = struct.unpack('>I', self.data[0x04:0x08])[0]
        self.vectors = {}
        vector_names = self.VECTOR_NAMES
        self.vector_raw = {}
        for idx, name in vector_names.items():
            raw = struct.unpack('>I', self.data[idx*4:(idx+1)*4])[0]
            self.vector_raw[idx] = raw
            addr = raw & 0xFFFFFF
            if addr != 0 and addr < self.size:
                self.vectors[name] = addr

    def read8(self, addr):
        if addr < self.size:
            return self.data[addr]
        return 0

    def read16(self, addr):
        if addr + 1 < self.size:
            return struct.unpack('>H', self.data[addr:addr+2])[0]
        return 0

    def read32(self, addr):
        if addr + 3 < self.size:
            return struct.unpack('>I', self.data[addr:addr+4])[0]
        return 0

    def print_info(self):
        print(f"Title:     {self.title_domestic}")
        print(f"Copyright: {self.copyright}")
        print(f"Serial:    {self.serial}")
        print(f"ROM size:  {self.size} bytes ({self.size//1024} KB)")
        print(f"Entry PC:  ${self.initial_pc:06X}")
        print(f"Initial SP:${self.initial_sp:06X}")
        print(f"Checksum:  ${self.checksum:04X}")
        print(f"Region:    {self.region}")


# ============================================================
# Recursive descent disassembler + function finder
# ============================================================

def decode_sbcd_memory(code):
    """Decode SBCD -(Ay),-(Ax) (opcode 1000 xxx1 0000 1yyy) from the raw word.

    The pinned Capstone reports some of these as four-byte instructions with a bogus immediate operand,
    consuming the next instruction. The opcode is always two bytes. Only this exact mask is recognised: the
    register form (8100..) and neighbouring OR encodings (8110.., 8118..) are left to Capstone.
    """
    if len(code) < 2:
        return None
    opcode = int.from_bytes(code[:2], 'big')
    if (opcode & 0xF1F8) != 0x8108:
        return None
    return ('sbcd', f'-(a{opcode & 7}), -(a{(opcode >> 9) & 7})', 2, bytes(code[:2]))


def _ea_extension_bytes(mode, register, long):
    """Extension bytes of one 68000 EA field, or None if the field names no 68000 mode."""
    if mode < 5:
        return 0
    if mode < 7:
        return 2
    if register == 4:  # immediate
        return 4 if long else 2
    return {0: 2, 1: 4, 2: 2, 3: 2}.get(register)


def indexed_layout(opcode):
    """Where a 68000 instruction keeps its d8(An,Xn) / d8(PC,Xn) extension words.

    Returns ``(offsets, length)``: the byte offset of each brief extension word and the length of
    the whole instruction. None means `opcode` is not a legal 68000 instruction with an indexed EA.
    """
    line = opcode >> 12
    mode, register = (opcode >> 3) & 7, opcode & 7
    memory = mode == 6                            # d8(An,Xn): legal wherever an EA is written
    indexed = memory or (mode, register) == (7, 3)  # sources and control EAs also take d8(PC,Xn)
    if line in (1, 2, 3):  # MOVE/MOVEA: source extension words, then destination extension words
        dst_mode, dst_register = (opcode >> 6) & 7, (opcode >> 9) & 7
        source = _ea_extension_bytes(mode, register, line == 2)
        if source is None or (line == 1 and 1 in (mode, dst_mode)) or (dst_mode == 7 and dst_register > 1):
            return None
        offsets = ((2,) if indexed else ()) + ((2 + source,) if dst_mode == 6 else ())
        destination = _ea_extension_bytes(dst_mode, dst_register, line == 2)
        return (offsets, 2 + source + destination) if offsets else None
    if not indexed:
        return None
    size = (opcode >> 6) & 3
    preceding = 0  # immediate, bit-number or register-mask words between the opcode and the EA's word
    legal = False
    if line == 0:
        group = (opcode >> 9) & 7
        if opcode & 0x0100:   # BTST/BCHG/BCLR/BSET Dn,<ea>; only BTST reads
            legal = memory or size == 0
        elif group == 4:      # the same with a bit-number word
            preceding, legal = 2, memory or size == 0
        elif group != 7:      # ORI/ANDI/SUBI/ADDI/EORI/CMPI
            preceding, legal = (4 if size == 2 else 2), memory and size != 3
    elif line == 4:
        group = (opcode >> 9) & 7
        if opcode & 0x0100:   # LEA, CHK.W
            legal = (opcode & 0x01C0) in (0x01C0, 0x0180)
        elif (opcode & 0xFB80) == 0x4880:  # MOVEM: only loads may be PC-relative
            preceding, legal = 2, memory or bool(opcode & 0x0400)
        elif group == 0:      # NEGX; MOVE from SR
            legal = memory
        elif group == 1:      # CLR
            legal = memory and size != 3
        elif group in (2, 3):  # NEG, NOT; MOVE to CCR, MOVE to SR
            legal = memory or size == 3
        elif group == 4:      # NBCD; PEA
            legal = size == 1 or (size == 0 and memory)
        elif group == 5:      # TST; TAS
            legal = memory
        elif group == 7:      # JSR, JMP
            legal = size >= 2
    elif line == 5:           # ADDQ, SUBQ, Scc
        legal = memory
    elif line in (8, 9, 0xB, 0xC, 0xD):  # <ea>,Dn/An reads; Dn,<ea> (opmodes 4-6) writes
        legal = memory or ((opcode >> 6) & 7) not in (4, 5, 6)
    elif line == 0xE:         # memory shifts and rotates
        legal = memory and (opcode & 0xF8C0) == 0xE0C0
    return ((2 + preceding,), 4 + preceding) if legal else None


# An index register with its size, as Capstone prints it. The lookbehind keeps an absolute address
# such as "$a0.w" from counting as one.
_INDEX_OPERAND = re.compile(r'(?<![$\w])[ad][0-7]\.[wl]\b')
# Zero bytes appended for Capstone only: more than any 68000 instruction (10 bytes) can lack.
_DECODE_PADDING = bytes(32)


def decode_instruction(cs, code, addr):
    """Decode one 68000 instruction: ``(mnemonic, op_str, size, bytes)`` or None.

    The 68000 has only the one-word brief index extension and ignores its bits 10-8. Capstone applies
    68020 rules to them even in 68000 mode: it adds a scale, drops d8 or consumes the following
    instructions. So those bits are cleared in a private copy before Capstone sees them; the returned
    bytes are always the original ones. Anything that does not decode with exactly the indexed operands
    and length that indexed_layout() expects is rejected rather than interpreted.

    An instruction longer than `code` is rejected too. Capstone would otherwise invent the missing
    operand bytes and report a length that fits, so it decodes a zero-padded copy and the length it
    then reports is checked against the real input.
    """
    special = decode_sbcd_memory(code)
    if special:
        return special
    layout = indexed_layout(int.from_bytes(code[:2], 'big')) if len(code) >= 2 else None
    offsets, length = layout if layout else ((), None)
    visible = bytearray(code)
    if layout:
        if len(code) < length:
            return None
        for offset in offsets:
            visible[offset] &= 0xF8
    insn = next(cs.disasm(bytes(visible) + _DECODE_PADDING, addr, count=1), None)
    if insn is None or insn.size > len(code):
        return None
    if (len(_INDEX_OPERAND.findall(insn.op_str)) != len(offsets) or '*' in insn.op_str or '[' in insn.op_str
            or (layout and insn.size != length)):
        return None
    # Capstone resolves every PC-relative operand from the opcode address + 2. Where another word comes
    # first (BTST #n, MOVEM) that printed target is 2 low, so those emitters use the raw bytes instead.
    # Capstone also drops the space after "(pc," only when d8 is zero.
    op_str = insn.op_str.replace('(pc,d', '(pc, d').replace('(pc,a', '(pc, a')
    return insn.mnemonic.lower(), op_str, insn.size, bytes(code[:insn.size])


# Abstract values for the dispatch dataflow (M68KAnalyzer._dispatch_*):
#   ('unk',) / ('amb',)             unknown / different on merging paths
#   ('const', c)
#   ('idx', lo, hi, stride, wide)   non-negative index, hi None = unbounded, wide = upper word known
#   ('addr', base, disp, idx)       base ('c', addr) or ('t', load); idx None for a fixed address
#   ('load', kind, addr)            kind 'abs32' (longword), 'rel16' (word + its own address), 'word'
_UNK = ('unk',)
_AMB = ('amb',)
_DREGS = {f'd{i}' for i in range(8)}
_AREGS = {f'a{i}' for i in range(8)}
_REGS = _DREGS | _AREGS


def _imm(text):
    text = text.strip()
    sign = -1 if text.startswith('-') else 1
    text = text.lstrip('-')
    return sign * (int(text[1:], 16) if text.startswith('$') else int(text or '0'))


def _split_operands(ops):
    out, depth, cur = [], 0, ''
    for ch in ops:
        depth += (ch == '(') - (ch == ')')
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    return out + [cur.strip()] if cur.strip() else out


def _registers_in(operand):
    """Registers named by a register or register-list operand (not memory operands)."""
    if '(' in operand or not operand:
        return set()
    regs = set()
    for part in operand.lower().split('/'):
        m = re.fullmatch(r'([ad])([0-7])(?:-([ad])([0-7]))?', part.strip())
        if not m:
            return set()
        if m.group(3):
            lo, hi = int(m.group(2)) + 8 * (m.group(1) == 'a'), int(m.group(4)) + 8 * (m.group(3) == 'a')
            regs |= {('d', 'a')[n // 8] + str(n % 8) for n in range(lo, hi + 1)}
        else:
            regs.add(m.group(1) + m.group(2))
    return regs


def _addr_plus(base, disp, index):
    if base[0] == 'const':
        return ('addr', ('c', (base[1] + disp) & 0xFFFFFF), 0, index)
    if base[0] == 'addr' and (base[3] is None or index is None):
        return ('addr', base[1], base[2] + disp, base[3] if index is None else index)
    if base[0] == 'load':
        return ('addr', ('t', base), disp, index)
    return None


def _join(a, b):
    out = {}
    for reg in set(a) | set(b):
        x, y = a.get(reg, _UNK), b.get(reg, _UNK)
        if x == y:
            out[reg] = x
        elif x[0] == 'idx' and y[0] == 'idx':
            hi = None if x[2] is None or y[2] is None else max(x[2], y[2])
            out[reg] = ('idx', min(x[1], y[1]), hi, min(x[3], y[3]), x[4] and y[4])
        else:
            out[reg] = _UNK if _UNK in (x, y) else _AMB
    return out


def _upper_word_zero(value):
    return ((value[0] == 'const' and not value[1] & 0xFFFF0000)
            or (value[0] == 'idx' and value[4] and value[2] is not None and value[2] <= 0xFFFF))


def _byte_dest_zero(old):
    """Return (bits_15_8_zero, bits_31_16_zero) for a MOVE.B destination register."""
    if old[0] == 'const':
        return not (old[1] & 0xFF00), not (old[1] & 0xFFFF0000)
    if old[0] == 'idx' and old[2] is not None and old[2] <= 0xFF:
        return True, old[4]
    return False, False


def _narrow_move(value, old, size):
    """MOVE.W/.B into a data register: only the low word/byte changes; the rest keeps its old value."""
    value = _as_index(value)
    if size == 'b':
        hi_byte_zero, upper_zero = _byte_dest_zero(old)
        if not hi_byte_zero:
            return _UNK
        if value[0] == 'const':
            v = value[1] & 0xFF
            if old[0] == 'const':
                return ('const', (old[1] & 0xFFFFFF00) | v)
            return ('idx', v, v, 1, upper_zero)
        if value[0] == 'idx' and value[2] is not None and value[2] <= 0xFF:
            return ('idx', value[1], value[2], value[3], upper_zero)
        return ('idx', 0, 0xFF, 1, upper_zero)
    if value[0] == 'const':
        v = value[1] & 0xFFFF
        if old[0] == 'const':
            return ('const', (old[1] & 0xFFFF0000) | v)
        return ('idx', v, v, 1, _upper_word_zero(old))
    if value[0] == 'idx' and value[2] is not None and value[2] <= 0xFFFF:
        return ('idx', value[1], value[2], value[3], _upper_word_zero(old))
    return _UNK


def _as_index(value):
    """A word loaded from memory used as a number: any value 0-$FFFF."""
    return ('idx', 0, 0xFFFF, 1, False) if value[0] == 'load' and value[1] == 'word' else value


def _describe(value):
    if value[0] == 'load':
        return f'a {value[1]} load'
    return {'unk': 'unknown', 'amb': 'ambiguous (different values on merging paths)', 'const': 'a constant',
            'idx': 'an index', 'addr': 'an address without a table load'}[value[0]]


class M68KAnalyzer:
    CALL_MNEMONICS = {'bsr', 'jsr'}
    UNCONDITIONAL_ENDS = {'bra', 'jmp', 'rts', 'rte', 'rtr'}
    BIT_MNEMONICS = {'btst', 'bset', 'bclr', 'bchg'}

    def __init__(self, rom):
        self.rom = rom
        self.cs = new_disassembler(detail=True)

        self.visited = set()
        self.instructions = {}          # addr -> (mnemonic, op_str, size, bytes)
        self.functions = {}             # addr -> dict
        self.call_graph = defaultdict(set)
        self.xrefs_to = defaultdict(set)
        self.labels = {}
        self.jump_tables = {}           # addr -> list of target addrs
        self._jump_table_words = set()  # storage of accepted tables, not code roots
        self.pc_switches = {}           # JMP addr -> case targets (see _pc_switch)
        # ROM source spans of declared RAM code ((lo, hi, label) tuples, hi exclusive). Ordinary
        # discovery never decodes into them; see tools/recompiler/ramcode.py.
        self.excluded = []
        self._strict_exclusion = False  # True while descending from certain code (vectors and seeds)
        self.excluded_stops = 0         # guessed blocks stopped at a span
        self.omitted_vectors = set()    # vector names not used as discovery seeds (see load_config)
        # Opt-in indexed dispatch discovery ("dispatch_tables"); see _discover_dispatch().
        self.dispatch_tables = False
        self.dispatch_counts = {}       # JSR/JMP addr -> declared entries per final-level table
        self.dispatch_sites = {}        # JSR/JMP addr -> report dict (status, reason, tables, targets)
        self._dispatch_storage = {}     # word addr -> (kind, entry addr) of accepted table storage
        self._dispatch_code = set()     # instructions decoded only because of dispatch targets
        self._entry_marks = set()       # addresses with control entries descent cannot see

    # Per-title settings; see load_config(). Seeds are entry points descent
    # can't reach (targets of computed jumps, pointers stored in data).
    # Code ranges bound where the heuristic scans look.
    EXPLICIT_SEEDS = {}
    CODE_RANGES = [(0x200, 0x1000000)]

    def load_config(self, cfg):
        self.EXPLICIT_SEEDS = {int(k, 16) & 0xFFFFFF: v for k, v in cfg.get('seeds', {}).items()}
        # Dispatch tables the scans can't recognise: count entries of 'size'
        # bytes (2 or 4, signed) at 'table', each an offset from 'base'
        # (0 for absolute addresses). Every target becomes an entry point.
        for t in cfg.get('offset_tables', []):
            table, base = int(t['table'], 16), int(t.get('base', '0'), 16)
            size, fmt = int(t.get('size', 4)), {2: '>h', 4: '>i'}[int(t.get('size', 4))]
            for i in range(int(t['count'])):
                off = struct.unpack(fmt, self.rom.data[table + size * i: table + size * (i + 1)])[0]
                tgt = (base + off) & 0xFFFFFF
                self.EXPLICIT_SEEDS.setdefault(tgt, f'sub_{tgt:06X}')
        self.omitted_vectors = self.parse_omit_vectors(cfg)
        if 'code_ranges' in cfg:
            self.CODE_RANGES = [(int(lo, 16), int(hi, 16)) for lo, hi in cfg['code_ranges']]
        self.dispatch_tables, self.dispatch_counts = self.parse_dispatch_config(cfg)

    def parse_dispatch_config(self, cfg):
        """Validate "dispatch_tables" (bool, default false) and "dispatch_counts" ({"HEX": count}).

        A count bounds every final-level table of the indexed JSR/JMP at that address. It needs
        "dispatch_tables": true. Keys must name distinct even ROM addresses and counts must be integers
        from 1 to DISPATCH_MAX_ENTRIES. Whether the site exists and agrees is checked during analysis.
        """
        err = DispatchConfigError
        enabled = cfg.get('dispatch_tables', False)
        if not isinstance(enabled, bool):
            raise err(f'dispatch_tables: expected true or false, got {enabled!r}')
        declared = cfg.get('dispatch_counts')
        if declared is None:
            return enabled, {}
        if not enabled:
            raise err('dispatch_counts needs "dispatch_tables": true')
        if not isinstance(declared, dict):
            raise err('dispatch_counts: expected an object of {"HEX site": count}')
        counts = {}
        for key, count in declared.items():
            try:
                site = int(key, 16)
            except (TypeError, ValueError):
                raise err(f'dispatch_counts: site is not hexadecimal: {key!r}') from None
            if site & 1 or not 0x200 <= site < self.rom.size:
                raise err(f'dispatch_counts: site ${site:06X} is odd or outside ROM code ($000200-${self.rom.size:06X})')
            if site in counts:
                raise err(f'dispatch_counts: site ${site:06X} listed twice')
            if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= self.DISPATCH_MAX_ENTRIES:
                raise err(f'dispatch_counts: ${site:06X} count must be an integer 1-{self.DISPATCH_MAX_ENTRIES}: {count!r}')
            counts[site] = count
        return enabled, counts

    def parse_omit_vectors(self, cfg):
        """Validate "omit_vectors" and return the set of vector names to leave out as discovery seeds.

        Each entry is {"vector": N, "target": "HEX"} (optional "reason" is documentation). `target` is the
        expected raw 32-bit ROM longword at N*4, so a revision mismatch is an error. Only vectors that would
        otherwise seed discovery (GenesisROM.VECTOR_NAMES, target nonzero and inside the ROM) can be omitted;
        reset (1) and the initial SP (0) never can. This only drops the seed: the ROM, runtime vector lookup
        and any other path to the same address are untouched.
        """
        declared = cfg.get('omit_vectors')
        if declared is None:
            return set()
        err = VectorOmissionError
        if not isinstance(declared, list):
            raise err('omit_vectors: expected a list')
        names = set()
        for entry in declared:
            if not isinstance(entry, dict) or not {'vector', 'target'} <= set(entry) <= {'vector', 'target', 'reason'}:
                raise err(f'omit_vectors: each entry needs "vector" and "target" (and optionally "reason"): {entry!r}')
            num = entry['vector']
            if isinstance(num, bool) or not isinstance(num, int):
                raise err(f'omit_vectors: vector number must be an integer: {num!r}')
            if num == 1:
                raise err('omit_vectors: vector 1 (reset) cannot be omitted')
            if num not in self.rom.VECTOR_NAMES:
                raise err(f'omit_vectors: vector {num} is not a code-discovery vector '
                          f'(valid: {sorted(self.rom.VECTOR_NAMES)})')
            target = entry['target']
            if not isinstance(target, str):
                raise err(f'omit_vectors: vector {num} target must be a hexadecimal string: {target!r}')
            try:
                expected = int(target, 16)
            except ValueError:
                raise err(f'omit_vectors: vector {num} target is not hexadecimal: {target!r}') from None
            raw = self.rom.vector_raw[num]
            if expected != raw:
                raise err(f'omit_vectors: vector {num} raw ROM target is ${raw:08X}, config expected ${expected:08X}')
            name = self.rom.VECTOR_NAMES[num]
            if name not in self.rom.vectors:
                raise err(f'omit_vectors: vector {num} (${raw:08X}) does not seed discovery, nothing to omit')
            if name in names:
                raise err(f'omit_vectors: vector {num} listed twice')
            names.add(name)
        return names

    def analyze(self):
        """Find code: recursive descent from the vectors and seeds first, then
        heuristic scans (address tables, address loads, prologues) over the
        bytes descent did not decode.

        Descent is certain; the scans are guesses. Running the guesses first
        let a longword inside an instruction's operand seed a "function" in
        the middle of that instruction, splitting real code (General Chaos,
        $000330). So a guessed target must be an instruction start or lie in
        undecoded bytes.
        """
        reset_target = self.rom.initial_pc & 0xFFFFFF
        entry_points = {reset_target}
        for name, addr in self.rom.vectors.items():
            if name in self.omitted_vectors:
                continue
            entry_points.add(addr)
            self.labels.setdefault(addr, f"vec_{name}")
        self.labels[reset_target] = "entry_point"
        for addr, name in self.EXPLICIT_SEEDS.items():
            addr &= 0xFFFFFF
            entry_points.add(addr)
            self.labels[addr] = name
        print(f"{len(entry_points)} entry points from vectors and seeds")

        for lo, hi, label in self.excluded:
            inside = sorted(a for a in entry_points if lo <= a < hi)
            if inside:
                raise ExclusionConflict(f'seed or vector ${inside[0]:06X} is inside the ROM source span '
                                        f'${lo:06X}-${hi:06X} of RAM code {label}')

        all_func_entries = set(entry_points)
        self._strict_exclusion = True
        try:
            self._descend(entry_points, all_func_entries)
        finally:
            self._strict_exclusion = False
        self._require_decoded_roots(entry_points)

        sources = [entry_points]
        # Resolve chained pushes before the broader guesses, so the code they
        # uncover can supply references for the table scan.
        pushed = set()
        while True:
            guesses = self._pushed_rts_targets() - pushed
            if not guesses:
                break
            pushed.update(guesses)
            all_func_entries.update(guesses)
            self._descend(guesses, all_func_entries)
        sources.append(pushed)
        if self.dispatch_tables:
            # Own rank between pushed continuations and the broad scans.
            sources.append(self._discover_dispatch(all_func_entries, pushed))
        for scan in (self._scan_jump_tables, self._scan_address_loads, self._scan_prologues):
            guesses = {t for t in scan() if self._plausible(t)}
            print(f"  {scan.__name__}: {len(guesses)} plausible targets")
            all_func_entries.update(guesses)
            self._descend(guesses, all_func_entries)
            sources.append(guesses)

        dropped = self._resolve_overlaps(sources)
        if self.dispatch_tables:
            self._check_dispatch_storage()
        all_func_entries -= dropped
        self._build_functions(all_func_entries)
        print(f"Disassembled {len(self.instructions)} instructions")
        print(f"Found {len(self.functions)} functions")
        print(f"Found {len(self.xrefs_to)} cross-references")

    def _require_decoded_roots(self, roots):
        """Fail unless every reset, retained vector and seed address decoded.

        A root that descent cannot decode gets no function, so without this check generation would
        succeed and silently leave it out. Heuristic scan targets are guesses, not roots: they are
        still dropped quietly.
        """
        failures = []
        for addr in sorted(roots - self.instructions.keys()):
            origins = ['reset'] if addr == self.rom.initial_pc & 0xFFFFFF else []
            origins += [f'vector {name}' for name, target in self.rom.vectors.items()
                        if target == addr and name not in self.omitted_vectors]
            origins += [f'seed {name}' for seed, name in self.EXPLICIT_SEEDS.items() if seed & 0xFFFFFF == addr]
            if addr >= self.rom.size:
                reason = f'outside the ${self.rom.size:06X}-byte ROM'
            elif addr & 1:
                reason = 'odd address'
            elif addr < 0x200:
                reason = 'below $000200, inside the vector table'
            else:
                reason = f'no complete 68000 instruction [{self.rom.data[addr:addr + 4].hex(" ").upper()}]'
            failures.append(f'${addr:06X} ({", ".join(origins)}): {reason}')
        if failures:
            raise UnresolvedRootError(
                'entry point(s) cannot be translated: ' + '; '.join(failures) + '. Correct the seed or '
                'offset table, or drop a known-unused vector with "omit_vectors" (reset cannot be omitted).')

    def _resolve_overlaps(self, sources):
        """Drop instructions that overlap better-founded ones.

        Two decoded instructions that overlap can't both be code. Each gets
        the rank of the best source that reaches it through control flow:
        0 for vectors and seeds, then one per heuristic scan. The worse one
        goes, with any function entry on it. (General Chaos: an address
        table "entry" at $001870, inside a MULS at $00186E, turned the
        multiply into garbage and a loop count into a stack overrun.)
        """
        succ = {}
        for tgt, froms in self.xrefs_to.items():
            for f in froms:
                succ.setdefault(f, []).append(tgt)
        for a, cases in self.pc_switches.items():
            succ.setdefault(a, []).extend(cases)
        ENDS = ('bra', 'jmp', 'rts', 'rte', 'rtr')
        rank = {}
        for r, starts in enumerate(sources):
            work = [a for a in starts if a in self.instructions and a not in rank]
            for a in work:
                rank[a] = r
            while work:
                a = work.pop()
                mnem, _, size, _ = self.instructions[a]
                nxt = list(succ.get(a, []))
                if mnem.split('.')[0] not in ENDS:
                    nxt.append(a + size)
                for b in nxt:
                    if b in self.instructions and b not in rank:
                        rank[b] = r
                        work.append(b)

        dropped = set()
        addrs = sorted(self.instructions)
        for a in addrs:
            if a in dropped:
                continue
            size = self.instructions[a][2]
            for b in range(a + 2, a + size, 2):
                if b in self.instructions and b not in dropped:
                    ra, rb = rank.get(a, 99), rank.get(b, 99)
                    if ra != rb:
                        dropped.add(b if rb > ra else a)
        for a in dropped:
            del self.instructions[a]
        if dropped:
            print(f"  dropped {len(dropped)} instructions overlapping better-founded code")
        return dropped

    def _covered(self):
        """Byte addresses inside decoded instructions (excluding their starts)."""
        cov = set()
        for addr, (_, _, size, _) in self.instructions.items():
            cov.update(range(addr + 1, addr + size))
        return cov

    def _hits_excluded(self, addr, size=2):
        for lo, hi, label in self.excluded:
            if addr < hi and addr + size > lo:
                return lo, hi, label
        return None

    def _plausible(self, t):
        if not (0x200 <= t < self.rom.size) or (t & 1):
            return False
        if self._hits_excluded(t):
            return False
        if t in self.instructions:
            return True
        if t in self._jump_table_words or t in self._dispatch_storage:
            return False
        if not hasattr(self, '_cov_cache') or self._cov_n != len(self.instructions):
            self._cov_cache, self._cov_n = self._covered(), len(self.instructions)
        return t not in self._cov_cache and self._in_code_range(t)

    def _in_code_range(self, t):
        return any(lo <= t < hi for lo, hi in self.CODE_RANGES)

    def _descend(self, starts, all_func_entries):
        work = list(starts)
        while work:
            new_work = []
            for addr in work:
                if addr in self.visited or addr >= self.rom.size or addr < 0x200 or (addr & 1):
                    continue
                for target, is_call in self._disassemble_block(addr):
                    if target not in self.visited and 0x200 <= target < self.rom.size and not (target & 1):
                        new_work.append(target)
                        if is_call:
                            all_func_entries.add(target)
            work = new_work

    def _pushed_rts_targets(self):
        """Guess continuations from MOVE.L #imm,-(A7) and a reachable RTS.

        Require at least one RTS and rule out calls, explicit stack accesses
        and unmodelled exits on all decoded paths. A new root must be in
        code_ranges. This is evidence, not a proof against writes through
        aliases. Runtime RTS still pops and validates the live target.
        """
        targets = set()
        for addr, (_, _, size, raw) in self.instructions.items():
            if size != 6 or raw[:2] != b'\x2f\x3c':
                continue
            target = int.from_bytes(raw[2:], 'big')
            if self._plausible(target) and self._has_stack_preserving_rts(addr + size):
                self.labels.setdefault(target, f"sub_{target:06X}")
                targets.add(target)
        return targets

    def _has_stack_preserving_rts(self, start):
        pending, seen = [start], set()
        found_rts = False
        while pending:
            addr = pending.pop()
            if addr in seen:
                continue
            if len(seen) >= 1024 or addr not in self.instructions:
                return False
            seen.add(addr)
            mnemonic, operands, size, raw = self.instructions[addr]
            base = mnemonic.split('.')[0]
            if base == 'rts':
                found_rts = True
                continue
            if (base in ('bsr', 'jsr', 'pea', 'link', 'unlk', 'rte', 'rtr', 'trap', 'trapv',
                         'illegal', 'stop', 'reset')
                    or re.search(r'\b(?:a7|sp|sr)\b', operands)):
                return False
            opcode = int.from_bytes(raw[:2], 'big')
            if base == 'jmp' or opcode >> 12 == 6 or (opcode & 0xF0F8) == 0x50C8:
                branch = decode_control_target(raw, addr)
                if branch is None:
                    return False
                pending.append(branch)
            if base not in ('bra', 'jmp'):
                pending.append(addr + size)
        return found_rts

    # ---- Opt-in indexed dispatch discovery ("dispatch_tables") -----------------------------------
    #
    # For an indirect JSR/JMP in decoded code, interpret the decoded code just before it to find a
    # one- to three-level table load, then bound each table from the ROM. Accepted targets are guesses
    # with their own overlap rank. See docs/recompiler.md, "Indexed dispatch tables".
    DISPATCH_WINDOW = 0x80        # bytes of decoded code before a site that are interpreted
    DISPATCH_MAX_ENTRIES = 256    # entries read per table
    DISPATCH_TRIAL_INSNS = 48     # straight-line decode budget for a candidate target
    # An inferred table needs a structural stop. Invalid targets, non-slot instructions, the scan cap
    # and end of ROM are soft stops unless the address is decoded code or pointed to by the same dispatch.
    _DISPATCH_SOFT = ('invalid target', 'not a slot', 'cap', 'end of ROM')
    _DISPATCH_FLAG_KEEPERS = ('lea', 'movea', 'adda', 'suba', 'pea', 'nop', 'jmp')
    _DISPATCH_NO_WRITE = ('cmp', 'cmpi', 'cmpa', 'cmpm', 'tst', 'btst', 'chk', 'pea', 'nop', 'jmp')

    def _discover_dispatch(self, all_func_entries, pushed):
        """Resolve indexed JSR/JMP sites to a fixed point and return their targets (one overlap rank).

        Each round re-examines every site not yet accepted, then descends into the new targets.
        Pushed-RTS continuations found in the newly decoded code join the same rank. Code decoded
        here is never evidence for the broad scans that follow.
        """
        before = set(self.instructions)
        self._entry_marks = all_func_entries
        found = set()
        while True:
            guesses = self._dispatch_round()
            guesses |= self._pushed_rts_targets() - pushed
            guesses -= found
            if not guesses:
                break
            found |= guesses
            all_func_entries.update(guesses)
            self._descend(guesses, all_func_entries)
        self._dispatch_code = set(self.instructions) - before
        missing = sorted(site for site in self.dispatch_counts
                         if self.dispatch_sites.get(site, {}).get('status') != 'resolved')
        if missing:
            details = []
            for site in missing:
                rep = self.dispatch_sites.get(site)
                details.append(f'${site:06X}: ' + (f"{rep['status']}, {rep['reason']}" if rep
                                                   else 'not a decoded indirect JSR/JMP'))
            raise DispatchConfigError('dispatch_counts: ' + '; '.join(details))
        self._report_dispatch()
        return found

    def _dispatch_round(self):
        cov = self._covered()
        found = set()
        for addr in sorted(self.instructions):
            mnemonic, ops, _, raw = self.instructions[addr]
            if mnemonic.split('.')[0] not in ('jsr', 'jmp') or decode_control_target(raw, addr) is not None:
                continue
            if addr in self.pc_switches or self.dispatch_sites.get(addr, {}).get('status') == 'resolved':
                continue
            rep = self._dispatch_site(addr, mnemonic, ops.strip().lower(), cov)
            self.dispatch_sites[addr] = rep
            if rep['status'] != 'resolved':
                continue
            self._dispatch_storage.update(rep.pop('storage'))
            for t in rep['targets']:
                self.labels.setdefault(t, f'dt_{t:06X}')
            found.update(rep['targets'])
        return found

    def _dispatch_site(self, addr, mnemonic, ops, cov):
        rep = {'insn': f'{mnemonic} {ops}', 'status': 'unresolved', 'reason': '', 'tables': [], 'targets': []}
        count = self.dispatch_counts.get(addr)
        areg = re.fullmatch(r'\((a[0-7])\)', ops)
        pcrel = re.fullmatch(r'(-?\$[0-9a-f]+)\(pc, (d[0-7])\.w\)', ops)
        if not areg and not pcrel:
            rep.update(status='unsupported', reason='operand form not modelled (only (An) and T(pc,Dn.w))')
            return rep
        st = self._dispatch_state_at(addr)
        if areg:
            value = st.get(areg.group(1), _UNK)
            if value[0] == 'load':
                res = self._dispatch_resolve(value, cov, count)
            elif value[0] == 'addr' and value[1][0] == 'c' and value[3] is not None:
                res = self._dispatch_slots(value, cov, count)
            else:
                res = f'{areg.group(1)} is {_describe(value)}, not a table load'
        else:
            table, reg = _imm(pcrel.group(1)) & 0xFFFFFF, pcrel.group(2)
            value = st.get(reg, _UNK)
            if (value[0] == 'load' and value[1] == 'word' and value[2][1] == ('c', table)
                    and value[2][2] == 0 and value[2][3] is not None):
                res = self._dispatch_resolve(('load', 'base16', value[2]), cov, count)
            else:
                res = f'{reg} is {_describe(value)}, not a word from the table at ${table:06X}'
        if isinstance(res, str):
            rep['reason'] = res
            return rep
        rep['tables'] = res['tables']
        clash = [t for t in res['tables'] if t['stop'] == 'other table' and t['count'] == 0]
        if clash:
            rep.update(status='ambiguous', reason=f"table at ${clash[0]['start']:06X} starts inside other "
                                                  f"accepted table storage of a different shape")
            return rep
        final_level = max(t['level'] for t in res['tables'])
        for t in res['tables']:
            consumed = t.get('slots', t['count'])
            if count is not None and t['level'] == final_level and consumed < count and not (
                    t['count'] == 0 and t['stop'] == 'code'):
                raise DispatchConfigError(
                    f"dispatch_counts: ${addr:06X} declares {count} entries but the {t['kind']} table at "
                    f"${t['start']:06X} ends after {consumed} at ${t['end']:06X} ({t['stop']})")
            if (t['stop'] in self._DISPATCH_SOFT and t['end'] not in res['pointed']
                    and t['end'] not in self.instructions and rep['status'] != 'deferred'):
                rep.update(status='deferred', reason=(
                    f"{t['kind']} table ${t['start']:06X} stops after {t['count']} entries at ${t['end']:06X} "
                    f"({t['stop']}) with no structural end; bound it with \"dispatch_counts\""))
        if rep['status'] == 'deferred':
            return rep
        if not res['values']:
            rep['reason'] = 'tables have no valid entries'
            return rep
        rep.update(status='resolved', reason='declared count' if count is not None else '',
                   targets=sorted(res['values']), storage=res['storage'])
        return rep

    def _dispatch_slots(self, value, cov, count):
        """`lea T(pc,Dn.w),An; jmp (An)` into an array of equal-sized BRA/JMP slots."""
        _, (_, base), disp, index = value
        lo, hi, stride = index[1], index[2], index[3]
        if stride < 4:
            return f'jump into ${(base + disp) & 0xFFFFFF:06X} with index stride {stride}, not a slot array'
        start = (base + disp + lo) & 0xFFFFFF
        limit = None if hi is None else (hi - lo) // stride + 1
        stop = 'cap' if limit is None else 'index bound'
        if count is not None and (limit is None or count <= limit):
            limit, stop = count, 'declared count'
        slots, a = [], start
        while len(slots) < (self.DISPATCH_MAX_ENTRIES if limit is None else limit):
            if a + stride > self.rom.size:
                stop = 'end of ROM'
                break
            known = self.instructions.get(a)
            if a in cov or any(x in self.instructions or (known is None and x in cov)
                               for x in range(a + 1, a + stride)):
                stop = 'code'
                break
            if self._hits_excluded(a, stride):
                stop = 'excluded'
                break
            if any(x in self._dispatch_storage for x in range(a, a + stride, 2)):
                stop = 'other table'
                break
            decoded = known or decode_instruction(self.cs, bytes(self.rom.data[a:a + 10]), a)
            if (decoded is None or decoded[2] != stride or decoded[0].split('.')[0] not in ('bra', 'jmp')
                    or decode_control_target(decoded[3], a) is None):
                stop = 'code' if known else 'not a slot'
                break
            slots.append(a)
            a += stride
        if not slots:
            return f'no decoded {stride}-byte BRA/JMP slot at ${start:06X}'
        table = {'start': start, 'end': a, 'kind': 'slots', 'level': 1, 'count': len(slots), 'stop': stop}
        return {'values': set(slots), 'tables': [table], 'level': 1, 'pointed': set(), 'storage': {}}

    def _dispatch_resolve(self, load, cov, count, final=True, depth=0):
        """Bound the table(s) behind ('load', kind, addr); return a result dict or a reason string."""
        _, kind, ea = load
        if kind == 'word':
            return 'a word loaded from memory is not a code address'
        if depth > 2:
            return 'more than three table levels'
        _, base, disp, index = ea
        esz = 4 if kind == 'abs32' else 2
        if index is None:
            return 'load from a fixed address, not an indexed table'
        lo, hi, stride = index[1], index[2], index[3]
        if stride == 1 and esz == 2 and not (disp | lo) & 1:
            # A word read from an even table base at an odd index is an address error, so on any path
            # that reaches the jump the index is even.
            stride = 2
        if stride != esz:
            return f'index stride {stride} does not match {esz}-byte entries'
        inner = None
        if base[0] == 'c':
            bases = [base[1]]
        elif base[0] == 't':
            inner = self._dispatch_resolve(base[1], cov, None, final=False, depth=depth + 1)
            if isinstance(inner, str):
                return inner
            bases = sorted(inner['values'])
        else:
            return 'table base is not a constant or a table entry'
        if any(b & 1 for b in bases):
            return 'odd table base'
        level = 1 if inner is None else inner['level'] + 1
        starts = sorted({(b + disp + lo) & 0xFFFFFF for b in bases})
        origin = (bases[0] + disp) & 0xFFFFFF   # base16 offsets are from the table base
        limit = None if hi is None else (hi - lo) // stride + 1
        if final and count is not None:
            limit = count if limit is None else min(limit, count)
        gaps = {b - a for a, b in zip(starts, starts[1:])}
        tiled = len(starts) >= 3 and len(gaps) == 1 and next(iter(gaps)) % esz == 0
        skip = level == 1 and lo == 0 and kind != 'base16'
        # Pass 1 collects every address this level points to; pass 2 ends each table before the first
        # of them, since a target of a sibling table is not table storage either.
        pointed = set()
        for s in starts:
            entries, _, _ = self._dispatch_bound(kind, s, origin, limit, cov, starts, skip, final, set())
            pointed.update(t for _, t in entries)
        tables, values, storage = [], set(), {}
        for s in starts:
            n, stride_cap = limit, False
            if tiled and s == starts[-1]:
                gap = next(iter(gaps)) // esz   # the same size as its equally spaced siblings
                stride_cap = n is None or gap < n
                n = gap if n is None else min(gap, n)
            entries, stop, end = self._dispatch_bound(kind, s, origin, n, cov, starts, skip, final, pointed)
            if stop == 'index bound' and stride_cap:
                stop = 'sibling stride'
            elif stop == 'index bound' and final and count is not None:
                stop = 'declared count'
            tables.append({'start': entries[0][0] if entries else s, 'end': end, 'kind': kind,
                           'level': level, 'count': len(entries), 'slots': (end - s) // esz, 'stop': stop})
            values.update(t for _, t in entries)
            for e, _ in entries:
                for w in range(e, e + esz, 2):
                    storage[w] = (kind, e)
        result = {'values': values, 'level': level, 'tables': tables, 'storage': storage,
                  'pointed': pointed | values | set(starts)}
        if inner:
            result['tables'] = inner['tables'] + tables
            result['storage'] = {**inner['storage'], **storage}
            result['pointed'] |= inner['pointed']
        return result

    def _dispatch_bound(self, kind, start, origin, limit, cov, siblings, skip_code, code_targets, pointed):
        """Read entries from `start`; return (entries [(addr, target)], stop reason, stop address)."""
        esz = 4 if kind == 'abs32' else 2
        a = start
        if skip_code:  # a biased base: leading slots that are code cannot be entries (SoR2 $DDF0)
            for _ in range(8):
                if not any(x in cov or x in self.instructions for x in range(a, a + esz)):
                    break
                a += esz
            else:
                return [], 'code', start
            if limit is not None:
                limit -= (a - start) // esz   # the skipped slots are part of the index range
        entries, first_target = [], None
        stop = 'cap' if limit is None else 'index bound'
        while len(entries) < (self.DISPATCH_MAX_ENTRIES if limit is None else limit):
            if a + esz > self.rom.size:
                stop = 'end of ROM'
                break
            if any(x in cov or x in self.instructions for x in range(a, a + esz)):
                stop = 'code'
                break
            if self._hits_excluded(a, esz):
                stop = 'excluded'
                break
            if entries and (a in siblings or a in pointed or (first_target is not None and a >= first_target)):
                stop = 'sibling' if a in siblings else 'pointed'
                break
            owners = {self._dispatch_storage.get(w) for w in range(a, a + esz, 2)} - {None}
            if owners and owners != {(kind, a)}:
                stop = 'other table'
                break
            if kind == 'abs32':
                target = struct.unpack_from('>I', self.rom.data, a)[0]
                if target >= self.rom.size:
                    stop = 'non-pointer'   # cannot address the ROM at all
                    break
            else:
                offset = struct.unpack_from('>h', self.rom.data, a)[0]
                target = ((a if kind == 'rel16' else origin) + offset) & 0xFFFFFF
            valid = self._dispatch_code_ok(target, cov) if code_targets else self._dispatch_data_ok(target, cov)
            if not valid or start <= target < a + esz:
                stop = 'invalid target'
                break
            entries.append((a, target))
            if target > a:
                first_target = target if first_target is None else min(first_target, target)
            a += esz
        return entries, stop, a

    def _dispatch_data_ok(self, t, cov):
        """A subtable pointer: an even ROM address that does not split an instruction."""
        return not t & 1 and 0x200 <= t < self.rom.size and t not in cov and not self._hits_excluded(t)

    def _dispatch_code_ok(self, t, cov):
        """A target: decodes straight to a terminator or known code, splitting nothing."""
        if not self._dispatch_data_ok(t, cov) or t in self._dispatch_storage or t in self._jump_table_words:
            return False
        a = t
        for _ in range(self.DISPATCH_TRIAL_INSNS):
            if a in self.instructions:
                return True
            if a in cov or a in self._dispatch_storage or a >= self.rom.size:
                return False
            decoded = decode_instruction(self.cs, bytes(self.rom.data[a:a + 10]), a)
            if decoded is None or self._hits_excluded(a, decoded[2]):
                return False
            base = decoded[0].split('.')[0]
            if base in ('illegal', 'stop', 'reset'):
                return False
            if base in ('bra', 'jmp', 'rts', 'rte', 'rtr'):
                return True
            a += decoded[2]
        return True

    def _dispatch_state_at(self, use):
        """Abstract registers just before `use`, from the decoded code in the window before it.

        States join at merges; a different value on another path becomes 'ambiguous'. A point entered
        from outside the window (a branch from elsewhere, a call or another known entry) starts with
        nothing known.
        """
        region = sorted(a for a in self.instructions if use - self.DISPATCH_WINDOW <= a < use)
        inside = set(region) | {use}
        preds = defaultdict(list)
        for a in region:
            mnemonic, _, size, raw = self.instructions[a]
            base = mnemonic.split('.')[0]
            if base not in ('bra', 'jmp', 'rts', 'rte', 'rtr') and a + size in inside:
                preds[a + size].append((a, False))
            if (base != 'bsr' and base not in self.BIT_MNEMONICS
                    and (base.startswith('b') or base.startswith('db'))):
                target = decode_control_target(raw, a)
                if target in inside:
                    preds[target].append((a, True))
        first = region[0] if region else use
        out = {}
        for a in region + [use]:
            modelled = {f for f, _ in preds[a]}
            outside = a in self._entry_marks or any(f not in modelled for f in self.xrefs_to.get(a, ()))
            st = {} if a == first or outside else None
            flags = {}
            for f, taken in preds[a]:
                if f not in out:
                    st, flags = {}, {}
                    continue
                fst, fflags = out[f]
                fst = self._dispatch_refine(fst, fflags, self.instructions[f][0].split('.')[0], taken)
                st = fst if st is None else _join(st, fst)
                flags = dict(fflags) if len(preds[a]) == 1 and not outside else {}
            st = dict(st or {})
            if a == use:
                return st
            mnemonic, ops, _, _ = self.instructions[a]
            self._dispatch_step(st, flags, mnemonic, ops.strip().lower())
            out[a] = (st, flags)
        return {}

    @staticmethod
    def _dispatch_refine(st, flags, branch, taken):
        """Narrow an index on a conditional edge after CMPI #k,Dn or a flag-setting write of Dn."""
        reg = flags.get('reg')
        if not reg:
            return st
        # A compared memory word ('m:d(An)', see _dispatch_step) starts as any unsigned word.
        cur = st.get(reg, ('idx', 0, 0xFFFF, 1, False) if reg.startswith('m:') else _UNK)
        if cur[0] != 'idx':
            return st
        _, lo, hi, s, wide = cur
        branch = {'blo': 'bcs', 'bhs': 'bcc'}.get(branch, branch)
        kind = flags.get('kind')
        if kind == 'cmp':
            # A byte compare says nothing about the word. A long compare of a value whose upper word is
            # unknown bounds it only from above (full < k implies low word < k, not the converse).
            size = flags.get('size')
            raises_lo = (branch == 'bcc') == taken if branch in ('bcc', 'bcs') else (branch == 'bhi') == taken
            if size not in ('w', 'l') or (size == 'l' and not wide and raises_lo):
                return st
        if kind == 'cmp' and branch in ('bcc', 'bcs'):
            if (branch == 'bcc') == taken:      # unsigned >= k
                lo = max(lo, -(-flags['k'] // s) * s)
            else:                               # unsigned < k
                hi = flags['k'] - 1 if hi is None else min(hi, flags['k'] - 1)
        elif kind == 'cmp' and branch in ('bhi', 'bls'):
            if (branch == 'bhi') == taken:      # unsigned > k
                lo = max(lo, -(-(flags['k'] + 1) // s) * s)
            else:                               # unsigned <= k
                hi = flags['k'] if hi is None else min(hi, flags['k'])
        elif kind == 'zero' and branch in ('beq', 'bne') and (branch == 'bne') == taken:
            size = flags.get('size')
            # A nonzero long can still have a zero low word unless the upper word is known zero.
            if size not in ('b', 'w') and not (size == 'l' and wide and hi is not None and hi <= 0xFFFF):
                return st
            lo = max(lo, s)                     # nonzero
        else:
            return st
        st = dict(st)
        st[reg] = ('idx', lo, hi, s, wide)
        return st

    def _dispatch_step(self, st, flags, mnemonic, ops):
        """Apply one instruction to the abstract registers (unmodelled writes become unknown).

        Besides registers, the state may hold 'm:d(An)' facts: the range of a memory word learnt from
        CMPI.W #k,d(An) and a conditional branch (SoR2 $0049DC-$0049EC). A fact is dropped by any
        memory write, any change to that An and any call. Interrupt handlers writing the same word
        between the compare and the reload are not modelled.
        """
        self._dispatch_step_registers(st, flags, mnemonic, ops)
        pending = flags.get('reg', '')
        facts = [k for k in st if k.startswith('m:')] + ([pending] if pending.startswith('m:') else [])
        if not facts:
            return
        written, writes_memory = self._dispatch_written(mnemonic, ops)
        for key in facts:
            if writes_memory or written & set(re.findall(r'a[0-7]', key)):
                st.pop(key, None)
                if key == pending:
                    flags.clear()

    def _dispatch_written(self, mnemonic, ops):
        """(address registers an instruction writes, whether it may write memory), from its syntax."""
        base = mnemonic.split('.')[0]
        operands = _split_operands(ops)
        dst = operands[-1] if operands else ''
        src = operands[0] if len(operands) == 2 else ''
        is_branch = base.startswith('db') or (base.startswith('b') and base not in self.BIT_MNEMONICS)
        if base in ('bsr', 'jsr', 'trap', 'trapv'):
            return set(_AREGS), True
        written = {m.group(2) for m in re.finditer(r'(-?)\((a[0-7])\)(\+?)', ops) if m.group(1) or m.group(3)}
        if not is_branch and base not in self._DISPATCH_NO_WRITE:
            written |= _registers_in(dst) | (_registers_in(src) if base == 'exg' else set())
        if base == 'pea':
            written.add('a7')
        if base in ('link', 'unlk'):
            written |= {'a7'} | _registers_in(src or dst)
        writes_memory = base in ('pea', 'link') or (
            not is_branch and base not in self._DISPATCH_NO_WRITE and base not in ('lea', 'jsr', 'bsr')
            and ('(' in dst or re.fullmatch(r'\$[0-9a-f]+(\.[wl])?', dst) is not None))
        return written & _AREGS, writes_memory

    def _dispatch_step_registers(self, st, flags, mnemonic, ops):
        base, _, size = mnemonic.partition('.')
        operands = _split_operands(ops)
        dst = operands[-1] if operands else ''
        src = operands[0] if len(operands) == 2 else ''
        is_branch = base.startswith('db') or (base.startswith('b') and base not in self.BIT_MNEMONICS)
        for m in re.finditer(r'(-?)\((a[0-7])\)(\+?)', ops):
            if m.group(1) or m.group(3):
                st[m.group(2)] = _UNK   # predecrement / postincrement
        if base not in self._DISPATCH_FLAG_KEEPERS and not is_branch:
            flags.clear()
        if base in ('bsr', 'jsr', 'trap', 'trapv'):
            st.clear()
            return
        if base.startswith('db') and is_branch:
            st[operands[0]] = _UNK
            return
        if base in self._DISPATCH_NO_WRITE or is_branch:
            if base in ('cmp', 'cmpi') and src.startswith('#') and dst in _DREGS and size in ('b', 'w', 'l'):
                mask = {'b': 0xFF, 'w': 0xFFFF, 'l': 0xFFFFFFFF}[size]
                flags.update(kind='cmp', reg=dst, k=_imm(src[1:]) & mask, size=size)
            elif (base in ('cmp', 'cmpi') and src.startswith('#') and size == 'w'
                  and re.fullmatch(r'(-?\$[0-9a-f]+)?\(a[0-7]\)', dst)):
                flags.update(kind='cmp', reg='m:' + dst, k=_imm(src[1:]) & 0xFFFF, size='w')
            elif base == 'tst' and dst in _DREGS:
                flags.update(kind='zero', reg=dst, size=size)
            return
        value = _UNK
        if base == 'moveq':
            value = ('const', _imm(src[1:]))
        elif base == 'clr' and dst in _DREGS and size in ('w', 'l'):
            if size == 'l':
                value = ('const', 0)
            else:
                old = st.get(dst, _UNK)
                value = (('const', old[1] & 0xFFFF0000) if old[0] == 'const'
                         else ('idx', 0, 0, 1, _upper_word_zero(old)))
        elif base == 'ext' and dst in _DREGS and size in ('w', 'l'):
            cur = _as_index(st.get(dst, _UNK))
            if size == 'w':
                if cur[0] == 'const':
                    b = cur[1] & 0xFF
                    w = (b | 0xFF00) if b & 0x80 else b
                    value = ('const', (cur[1] & 0xFFFF0000) | w)
                elif cur[0] == 'idx' and cur[2] is not None and cur[2] <= 0x7F:
                    value = ('idx', cur[1], cur[2], cur[3], _upper_word_zero(cur))
                elif not (cur[0] == 'idx' and cur[1] > 0x7F and cur[2] is not None and cur[2] <= 0xFF):
                    # Sign-extended byte: non-negative paths are 0..$7F, without inventing a hard bound of 128.
                    value = ('idx', 0, 0xFFFF, 1, False)
            else:
                if cur[0] == 'const':
                    w = cur[1] & 0xFFFF
                    value = ('const', (w | 0xFFFF0000) if w & 0x8000 else w)
                elif cur[0] == 'idx':
                    if cur[2] is not None and cur[2] <= 0x7FFF:
                        value = ('idx', cur[1], cur[2], cur[3], True)
                    elif cur[2] is not None and cur[2] <= 0xFFFF:
                        if cur[1] <= 0x7FFF:
                            value = ('idx', cur[1], None, cur[3], False)
                    elif cur[3] <= 0x8000:
                        # Range may cross a 16-bit boundary (e.g. $10000 -> 0): drop any 32-bit lower bound.
                        value = ('idx', 0, None, cur[3], False)
        elif base == 'move' and size == 'w' and dst in _DREGS and st.get('m:' + src, _UNK)[0] == 'idx':
            value = st['m:' + src]   # reload of a compared memory word
        elif base in ('move', 'movea') and dst in _REGS:
            if (src in _REGS or src.startswith('#')) and size in ('w', 'b') and base == 'move':
                value = _narrow_move(st.get(src, _UNK) if src in _REGS else ('const', _imm(src[1:])),
                                     st.get(dst, _UNK), size)
            elif src in _REGS:
                value = st.get(src, _UNK)
            elif src.startswith('#'):
                value = ('const', _imm(src[1:]) & 0xFFFFFFFF)
            else:
                ea = self._dispatch_ea(st, src)
                if ea is not None and size == 'l':
                    value = ('load', 'abs32', ea)
                elif ea is not None and size == 'w' and dst in _DREGS:
                    value = ('load', 'word', ea)
                elif size == 'w' and dst in _DREGS:
                    value = ('idx', 0, 0xFFFF, 1, False)
                elif size == 'b' and dst in _DREGS:
                    hi_byte_zero, upper_zero = _byte_dest_zero(st.get(dst, _UNK))
                    if hi_byte_zero:
                        value = ('idx', 0, 0xFF, 1, upper_zero)
            if base == 'movea' and size == 'w':
                if value[0] == 'const':
                    word = value[1] & 0xFFFF
                    value = ('const', word | 0xFFFF0000 if word & 0x8000 else word)
                else:
                    value = _UNK
        elif base == 'lea':
            value = self._dispatch_ea(st, src) or _UNK
        elif base == 'adda' and dst in _AREGS:
            cur = st.get(dst, _UNK)
            if size == 'w' and src == f'({dst})' and cur[0] == 'addr':
                value = ('load', 'rel16', cur)
            elif src.startswith('#') and size == 'l':
                k = _imm(src[1:])
                if cur[0] == 'idx':
                    index = self._dispatch_index(cur, 'l')
                    value = _UNK if index is None else ('addr', ('c', k & 0xFFFFFF), 0, index)
                elif cur[0] == 'addr':
                    value = ('addr', cur[1], cur[2] + k, cur[3])
                elif cur[0] == 'const':
                    value = ('const', (cur[1] + k) & 0xFFFFFFFF)
        elif base in ('andi', 'and') and src.startswith('#') and dst in _DREGS:
            mask, cur = _imm(src[1:]), _as_index(st.get(dst, _UNK))
            if size != 'b' or (cur[0] == 'idx' and cur[2] is not None and cur[2] <= 0xFF):
                hi = min(mask, cur[2]) if cur[0] == 'idx' and cur[2] is not None else mask
                stride = max(mask & -mask or 1, cur[3] if cur[0] == 'idx' else 1)
                wide = (size == 'l' or (cur[0] == 'idx' and cur[4])
                        or (cur[0] == 'const' and not (cur[1] & 0xFFFFFFFF) >> 16))
                value = ('idx', 0, hi, stride, wide)
        elif base in ('addi', 'addq', 'add', 'subi', 'subq', 'sub') and src.startswith('#') and dst in _DREGS:
            # Word add/subtract of a constant keeps a bounded index only if it provably cannot wrap.
            k, cur = _imm(src[1:]), _as_index(st.get(dst, _UNK))
            k = -k if base.startswith('sub') else k
            if size == 'w' and cur[0] == 'idx' and cur[2] is not None and cur[1] + k >= 0 and cur[2] + k <= 0xFFFF:
                value = ('idx', cur[1] + k, cur[2] + k, cur[3] if k % cur[3] == 0 else 1, cur[4])
        elif base in ('add', 'lsl', 'asl') and dst in _DREGS and size in ('w', 'l'):
            shift = None
            if base == 'add' and src == dst:
                shift = 1
            elif base != 'add' and src.startswith('#'):
                shift = _imm(src[1:])
            cur = _as_index(st.get(dst, _UNK))
            if shift is not None and cur[0] == 'idx' and cur[3] << shift <= 0x8000:
                lo, hi = cur[1] << shift, None if cur[2] is None else cur[2] << shift
                if (size == 'w' or not cur[4]) and (hi is None or hi > 0xFFFF):
                    lo, hi = 0, 0xFFFF   # the low word may wrap
                value = ('idx', lo, hi, cur[3] << shift, cur[4])
            elif shift is not None and cur[0] == 'const':
                c = cur[1] & 0xFFFFFFFF
                value = ('const', (c << shift) & 0xFFFFFFFF if size == 'l'
                         else (c & 0xFFFF0000) | ((c << shift) & 0xFFFF))
            elif shift is not None:
                value = ('idx', 0, None, 1 << shift, False)   # unknown, but a multiple of 2**shift
        if base in ('move', 'moveq', 'clr', 'ext', 'andi', 'and', 'add', 'addi', 'addq', 'sub', 'subi', 'subq',
                    'lsl', 'asl') and dst in _DREGS:
            flags.update(kind='zero', reg=dst, size='l' if base == 'moveq' else size)
        for reg in _registers_in(dst) | (_registers_in(src) if base == 'exg' else set()):
            st[reg] = _UNK
        if dst in _REGS:
            st[dst] = value

    def _dispatch_ea(self, st, ea):
        """Abstract address ('addr', base, disp, index) of a memory operand, or None."""
        m = re.fullmatch(r'(-?\$[0-9a-f]+)?\((pc|a[0-7]), ([ad][0-7])\.([wl])\)', ea)
        if m:
            disp = _imm(m.group(1) or '0')
            index = self._dispatch_index(st.get(m.group(3), _UNK), m.group(4))
            if index is None:
                return None
            if m.group(2) == 'pc':   # Capstone prints the resolved absolute base
                return ('addr', ('c', disp & 0xFFFFFF), 0, index)
            return _addr_plus(st.get(m.group(2), _UNK), disp, index)
        m = re.fullmatch(r'(-?\$[0-9a-f]+)?\((pc|a[0-7])\)', ea)
        if m:
            disp = _imm(m.group(1) or '0')
            if m.group(2) == 'pc':
                return ('addr', ('c', disp & 0xFFFFFF), 0, None)
            return _addr_plus(st.get(m.group(2), _UNK), disp, None)
        m = re.fullmatch(r'\$([0-9a-f]+)\.([wl])', ea)
        if m:
            v = int(m.group(1), 16)
            if m.group(2) == 'w' and v & 0x8000:
                v -= 0x10000
            return ('addr', ('c', v & 0xFFFFFF), 0, None)
        return None

    @staticmethod
    def _dispatch_index(value, size):
        """An index range usable as Xn.size, assumed non-negative, or None if unknown."""
        value = _as_index(value)
        if value[0] == 'const':
            v = value[1] & (0xFFFF if size == 'w' else 0xFFFFFFFF)
            return ('idx', v, v, 1, True) if v < 0x8000 or size == 'l' else None
        if value[0] != 'idx':
            return None
        _, lo, hi, stride, wide = value
        if size == 'w' and lo > 0x7FFF:
            return None   # every value is negative as a sign-extended word
        if (size == 'l' and not wide) or (size == 'w' and hi is not None and hi > 0x7FFF):
            hi = None   # unbounded: the upper word or the sign is unknown
        return ('idx', lo, hi, stride, wide)

    def _report_dispatch(self):
        sites = self.dispatch_sites
        by = defaultdict(list)
        for addr in sorted(sites):
            by[sites[addr]['status']].append(addr)
        targets = {t for a in by['resolved'] for t in sites[a]['targets']}
        print(f"  dispatch tables: {len(by['resolved'])} sites resolved ({len(targets)} targets), "
              f"{len(by['deferred'])} deferred, {len(by['ambiguous'])} ambiguous, "
              f"{len(by['unresolved'])} unresolved, {len(by['unsupported'])} unsupported")
        for status in ('resolved', 'deferred', 'ambiguous', 'unresolved', 'unsupported'):
            for addr in by[status]:
                rep = sites[addr]
                tables = ', '.join(f"{t['kind']} ${t['start']:06X} L{t['level']} x{t['count']} {t['stop']}"
                                   for t in rep['tables'][:4]) + (', ...' if len(rep['tables']) > 4 else '')
                if status == 'resolved':
                    detail = f"{len(rep['targets'])} targets [{tables}]"
                else:
                    detail = rep['reason'] + (f' [{tables}]' if tables else '')
                print(f"    {status} ${addr:06X} {rep['insn']}: {detail}")

    def _check_dispatch_storage(self):
        """Fail closed if accepted table storage was also decoded as code."""
        cov = self._covered() | self.instructions.keys()
        clash = sorted(w for w in self._dispatch_storage if w in cov or w + 1 in cov)
        if clash:
            raise DispatchConflict(f'dispatch table storage at {", ".join(f"${w:06X}" for w in clash[:8])} '
                                   f'was also decoded as code; bound the site with "dispatch_counts" or '
                                   f'disable "dispatch_tables"')

    def _jump_table_bases(self):
        """Find table bases referenced by code discovered before the heuristic scans.

        Code decoded only through dispatch tables is not evidence for the broad scans.
        """
        for addr, (mnemonic, operands, _, _) in self.instructions.items():
            if addr in self._dispatch_code:
                continue
            base = mnemonic.split('.')[0]
            if base in ('lea', 'pea') or mnemonic in ('move.l', 'movea.l'):
                target = self._parse_absolute_addr(operands)
                if target is not None:
                    yield target
                elif mnemonic in ('move.l', 'movea.l'):
                    # Capstone prints the resolved base before the PC and index register.
                    match = re.match(r'\$([0-9a-f]+)\(pc,', operands, re.I)
                    if match:
                        yield int(match.group(1), 16) & 0xFFFFFF
                    elif mnemonic == 'movea.l':
                        match = re.match(r'#\$([0-9a-f]+),', operands, re.I)
                        if match:
                            yield int(match.group(1), 16) & 0xFFFFFF

    def _scan_jump_tables(self):
        """Look for consecutive longword code pointers at referenced ROM addresses.

        A run of ROM-sized numbers alone is not evidence of code: graphics and
        other data produce thousands of these runs in large ROMs. Require a
        reference to the base, and do not read through known code or RAM-code data.
        """
        rom = self.rom
        code = self._covered() | self.instructions.keys()
        candidates = {}
        for base in sorted(set(self._jump_table_bases())):
            if not 0x200 <= base <= rom.size - 12 or base & 1:
                continue
            addrs = []
            end = base
            while end + 4 <= rom.size:
                if (any(a in code or a in self._dispatch_storage for a in range(end, end + 4))
                        or self._hits_excluded(end, 4)):
                    break
                val, = struct.unpack_from('>I', rom.data, end)
                # Only untagged, plausible targets. Explicit tables may alias.
                if not self._in_code_range(val) or not self._plausible(val):
                    break
                addrs.append(val)
                end += 4
            if len(addrs) >= 3 and not any(base <= a < end for a in addrs):
                candidates[base] = addrs

        # Table storage isn't an address-load/prologue root. A pointer into
        # another candidate table is not reliable evidence of code either.
        self.jump_tables.update(candidates)
        for base, addrs in candidates.items():
            self._jump_table_words.update(range(base, base + 4 * len(addrs), 2))
        targets = {a for addrs in candidates.values() for a in addrs if a not in self._jump_table_words}
        for a in targets:
            self.labels.setdefault(a, f"jt_{a:06X}")
        print(f"Found {len(self.jump_tables)} jump tables with {len(targets)} unique targets")
        return targets

    def _scan_address_loads(self):
        """Scan disassembled code for LEA/MOVE.L #addr patterns that reference code.

        Code decoded only through dispatch tables is not evidence: its data pointers would
        otherwise become code roots (Sonic 1 special-stage tables).
        """
        targets = set()
        for addr, (mnemonic, op_str, size, raw) in self.instructions.items():
            if addr in self._dispatch_code:
                continue
            if mnemonic.split('.')[0] in ('lea', 'pea'):
                # Look for absolute addresses in operand
                target = self._parse_absolute_addr(op_str)
                if target and 0x200 <= target < self.rom.size and not (target & 1):
                    targets.add(target)
            elif mnemonic == 'move.l' and '#$' in op_str:
                if raw[:2] == b'\x2f\x3c':
                    # A stack argument looks like a pointer as well. Only the
                    # stack-pushed continuation pass interprets these pushes.
                    continue
                # move.l #$XXXXXX, ...
                try:
                    imm_str = op_str.split('#$')[1].split(',')[0].strip()
                    val = int(imm_str, 16)
                    # An arbitrary immediate is not an authoritative pointer.
                    if 0x200 <= val < self.rom.size and not (val & 1):
                        targets.add(val)
                except (ValueError, IndexError):
                    pass
        return targets

    def _scan_prologues(self):
        """Scan unvisited ROM for common function prologue patterns.

        Guess LINK A5/A6 only when it allocates an even-sized local frame
        (zero is allowed). A positive or odd displacement is legal code but
        not credible prologue evidence on its own. Also look for MOVEM.L
        regs,-(SP). Authoritative discovery is not restricted by these rules.
        """
        targets = set()
        rom = self.rom
        code = self._covered() | self.instructions.keys()
        for i in range(0x200, rom.size - 3, 2):
            if i in self.visited or i in code or not self._in_code_range(i):
                continue
            word = rom.read16(i)
            if word not in (0x4E55, 0x4E56, 0x48E7):
                continue
            if (i + 2 in code or self._hits_excluded(i, 4)
                    or i in self._jump_table_words or i + 2 in self._jump_table_words
                    or i in self._dispatch_storage or i + 2 in self._dispatch_storage):
                continue
            if word in (0x4E55, 0x4E56):
                displacement = rom.read16(i + 2)
                if displacement & 1 or 0 < displacement < 0x8000:
                    continue
            targets.add(i)
            self.labels.setdefault(i, f"sub_{i:06X}")
        return targets

    def _parse_absolute_addr(self, op_str):
        """Address in an absolute or PC-relative source operand, else None.

        Capstone resolves PC-relative operands to absolute ones ("$ff148(pc)").
        Register-based displacements ("$e(a3)") are not addresses.
        """
        m = re.match(r'\s*\(?\$([0-9a-fA-F]+)\)?(?:\(pc\)|\.([lw]))?\s*(?:,|$)', op_str, re.I)
        if not m:
            return None
        value = int(m.group(1), 16)
        if m.group(2) and m.group(2).lower() == 'w':
            value &= 0xFFFF
            if value & 0x8000:
                value -= 0x10000
        return value & 0xFFFFFF

    def _disassemble_block(self, start_addr):
        """Disassemble a basic block. Returns list of (target, is_call)."""
        targets = []
        addr = start_addr
        max_insns = 10000  # safety limit

        for _ in range(max_insns):
            if addr >= self.rom.size or addr in self.visited:
                break
            if addr & 1:
                break

            self.visited.add(addr)
            code = bytes(self.rom.data[addr:min(addr+10, self.rom.size)])
            decoded = decode_instruction(self.cs, code, addr)

            if decoded is None:
                break

            mnemonic, op_str, size, raw = decoded
            if self._stop_at_excluded(start_addr, addr, size):
                break
            if self._dispatch_storage and any(w in self._dispatch_storage for w in range(addr, addr + size, 2)):
                break  # accepted dispatch table storage is data
            base = mnemonic.split('.')[0]

            self.instructions[addr] = decoded

            if base in self.CALL_MNEMONICS:
                target = decode_control_target(raw, addr)
                if target is not None:
                    self.xrefs_to[target].add(addr)
                    self.call_graph[start_addr].add(target)
                    targets.append((target, True))
                    if target not in self.labels:
                        self.labels[target] = f"sub_{target:06X}"
                addr += size
                continue

            elif base == 'jmp' and '(pc,' in op_str.replace(' ', '').lower():
                # Computed jump through a PC-relative index: a switch table
                cases = self._pc_switch(addr, op_str)
                if cases:
                    self.pc_switches[addr] = cases
                    for t in cases:
                        self.xrefs_to[t].add(addr)
                        targets.append((t, False))
                        self.labels.setdefault(t, f"loc_{t:06X}")
                break

            elif base in ('bra', 'jmp'):
                target = decode_control_target(raw, addr)
                if target is not None:
                    self.xrefs_to[target].add(addr)
                    targets.append((target, False))
                break

            elif mnemonic in ('rts', 'rte', 'rtr'):
                break

            elif mnemonic.startswith('b') and base not in self.BIT_MNEMONICS:
                target = decode_control_target(raw, addr)
                if target is not None:
                    self.xrefs_to[target].add(addr)
                    targets.append((target, False))
                    if target not in self.labels:
                        self.labels[target] = f"loc_{target:06X}"
                addr += size
                continue

            elif mnemonic.startswith('db'):
                target = decode_control_target(raw, addr)
                if target is not None:
                    self.xrefs_to[target].add(addr)
                    targets.append((target, False))
                    if target not in self.labels:
                        self.labels[target] = f"loc_{target:06X}"
                addr += size
                continue

            else:
                addr += size

        return targets

    def _stop_at_excluded(self, block, addr, size):
        """True if the instruction at addr touches a RAM-code source span. Certain code that does so is
        a configuration conflict; a guessed block simply stops there."""
        hit = self._hits_excluded(addr, size)
        if hit is None:
            return False
        lo, hi, label = hit
        if self._strict_exclusion:
            raise ExclusionConflict(f'ROM code from ${block:06X} reaches ${addr:06X}, inside the ROM source '
                                    f'span ${lo:06X}-${hi:06X} of RAM code {label}')
        self.excluded_stops += 1
        return True

    def _pc_switch(self, addr, op_str):
        """Case targets of a compiled switch: 'jmp T(pc,dN.w)' after
        'move.w T(pc,dM.l),dN', with a table of signed word offsets from T
        right after the JMP. The table ends where the first case begins.
        """
        m = re.match(r'\s*\$([0-9a-fA-F]+)\(pc', op_str)
        if not m:
            return None
        base = int(m.group(1), 16)
        prev = self.instructions.get(addr - 4)
        if not prev or not prev[0].startswith('move.w') or f'${base:x}(pc' not in prev[1].replace(' ', ''):
            return None
        cases, i, end = [], base, None
        while i + 2 <= self.rom.size and (end is None or i < end) and len(cases) < 256:
            t = base + struct.unpack('>h', self.rom.data[i:i + 2])[0]
            if t & 1 or not (base < t < base + 0x10000):
                break
            cases.append(t)
            end = t if end is None else min(end, t)
            i += 2
        return cases or None

    def _build_functions(self, func_entries):
        """Build function objects from discovered entry points."""
        all_addrs = sorted(self.instructions.keys())
        if not all_addrs:
            return

        sorted_entries = sorted(func_entries & set(all_addrs))

        for i, entry in enumerate(sorted_entries):
            next_entry = sorted_entries[i + 1] if i + 1 < len(sorted_entries) else self.rom.size

            insn_addrs = []
            for addr in all_addrs:
                if addr < entry:
                    continue
                if addr >= next_entry:
                    break
                insn_addrs.append(addr)

            if not insn_addrs:
                continue

            end_addr = insn_addrs[-1]
            last_mnem = self.instructions[end_addr][0]
            last_size = self.instructions[end_addr][2]

            name = self.labels.get(entry, f"sub_{entry:06X}")

            # Collect all branch targets within this function (for local labels)
            local_labels = set()
            for ia in insn_addrs:
                for ref_from in self.xrefs_to.get(ia, set()):
                    if entry <= ref_from < next_entry:
                        local_labels.add(ia)

            self.functions[entry] = {
                'name': name,
                'start': entry,
                'end': end_addr + last_size,
                'size': (end_addr + last_size) - entry,
                'insn_count': len(insn_addrs),
                'insn_addrs': insn_addrs,
                'calls': sorted(self.call_graph.get(entry, set())),
                'has_return': last_mnem in ('rts', 'rte', 'rtr'),
                'local_labels': sorted(local_labels),
            }

    def get_disassembly(self, start=None, end=None):
        """Get formatted disassembly text."""
        lines = []
        addrs = sorted(self.instructions.keys())
        if start is not None:
            addrs = [a for a in addrs if a >= start]
        if end is not None:
            addrs = [a for a in addrs if a <= end]

        for addr in addrs:
            mnemonic, op_str, size, raw = self.instructions[addr]
            hex_bytes = ' '.join(f'{b:02X}' for b in raw)

            label = ""
            if addr in self.labels:
                label = f"\n{self.labels[addr]}:\n"

            xref = ""
            if addr in self.xrefs_to and len(self.xrefs_to[addr]) > 0:
                refs = ', '.join(f'${r:06X}' for r in sorted(self.xrefs_to[addr])[:5])
                xref = f"  ; xref: {refs}"

            lines.append(f"{label}  {addr:06X}:  {hex_bytes:<24s}  {mnemonic:<8s} {op_str}{xref}")

        return '\n'.join(lines)

    def export_json(self, path):
        """Export function map to JSON."""
        output = {
            'rom': {
                'title': self.rom.title_domestic,
                'serial': self.rom.serial,
                'size': self.rom.size,
                'entry_pc': self.rom.initial_pc,
                'initial_sp': self.rom.initial_sp,
                'checksum': self.rom.checksum,
            },
            'vectors': {name: f"0x{addr:06X}" for name, addr in self.rom.vectors.items()},
            'stats': {
                'total_instructions': len(self.instructions),
                'total_functions': len(self.functions),
                'total_xrefs': len(self.xrefs_to),
                'code_coverage_bytes': sum(self.instructions[a][2] for a in self.instructions),
            },
            'functions': {},
        }

        for addr in sorted(self.functions.keys()):
            func = self.functions[addr]
            output['functions'][f"0x{addr:06X}"] = {
                'name': func['name'],
                'start': f"0x{func['start']:06X}",
                'end': f"0x{func['end']:06X}",
                'size': func['size'],
                'insn_count': func['insn_count'],
                'calls': [f"0x{c:06X}" for c in func['calls']],
                'has_return': func['has_return'],
            }

        with open(path, 'w') as f:
            json.dump(output, f, indent=2)
        print(f"\nExported {len(self.functions)} functions to {path}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description='genrecomp 68K analyzer')
    parser.add_argument('rom', help='Path to Genesis ROM file')
    parser.add_argument('--output', '-o', help='Also write the function map as JSON (ROM-derived: never commit it)')
    parser.add_argument('--config', '-c', help='Title config JSON (seeds, code_ranges)')
    parser.add_argument('--disasm', '-d', action='store_true', help='Print full disassembly')
    parser.add_argument('--disasm-func', type=str, help='Disassemble specific function (hex addr)')
    parser.add_argument('--stats', action='store_true', help='Print statistics')
    args = parser.parse_args()

    rom = GenesisROM(args.rom)
    rom.print_info()

    analyzer = M68KAnalyzer(rom)
    if args.config:
        analyzer.load_config(json.load(open(args.config)))
    analyzer.analyze()

    if args.stats:
        print("\n=== Top 20 Largest Functions ===")
        funcs_by_size = sorted(analyzer.functions.values(), key=lambda f: f['insn_count'], reverse=True)
        for f in funcs_by_size[:20]:
            print(f"  {f['name']:<30s}  ${f['start']:06X}  {f['insn_count']:5d} insns  {f['size']:5d} bytes")

        print(f"\n=== Call Graph Stats ===")
        total_calls = sum(len(f['calls']) for f in analyzer.functions.values())
        print(f"  Total call edges: {total_calls}")
        leaf = sum(1 for f in analyzer.functions.values() if len(f['calls']) == 0)
        print(f"  Leaf functions (no calls): {leaf}")

        total_bytes = sum(analyzer.instructions[a][2] for a in analyzer.instructions)
        print(f"\n=== Coverage ===")
        print(f"  Code bytes discovered: {total_bytes} ({total_bytes/1024:.1f} KB)")
        print(f"  ROM utilization:       {total_bytes*100/rom.size:.1f}%")

    if args.disasm:
        print("\n=== Full Disassembly ===")
        print(analyzer.get_disassembly())

    if args.disasm_func:
        addr = int(args.disasm_func, 16)
        if addr in analyzer.functions:
            func = analyzer.functions[addr]
            print(f"\n=== {func['name']} (${func['start']:06X} - ${func['end']:06X}) ===")
            print(analyzer.get_disassembly(func['start'], func['end']))
        else:
            print(f"No function at ${addr:06X}")

    if args.output:
        analyzer.export_json(args.output)


if __name__ == '__main__':
    main()
