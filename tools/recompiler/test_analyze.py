"""Self-check for analyze.py on synthetic ROMs, with optional Titan ROM regressions.

    python tools/recompiler/test_analyze.py [--overdrive ROM] [--overdrive2 ROM]
"""
import argparse
import hashlib
import os
import struct
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402
import ramcode  # noqa: E402
from generate import M68KTranslator  # noqa: E402


def rom_with(code_at_200):
    rom = bytearray(0x400)
    struct.pack_into('>II', rom, 0, 0x00FFFE00, 0x200)   # SSP, reset -> $200
    rom[0x200:0x200 + len(code_at_200)] = code_at_200
    f = tempfile.NamedTemporaryFile(delete=False, suffix='.bin')
    f.write(rom)
    f.close()
    return f.name


def main():
    # Compiled switch: move.w $208(pc,d0.l),d0 ; jmp $208(pc,d0.w)
    # table of word offsets from $208 -> cases at $20C, $20E (both rts);
    # a jsr $214(pc) after the cases must be followed by descent.
    code = bytes.fromhex('303B0806' '4EFB0002' '00040006' '4E75' '4E75'
                         '4EBA0002' '4E75' '4E75')
    path = rom_with(code)
    try:
        rom = analyze.GenesisROM(path)
        a = analyze.M68KAnalyzer(rom)
        a.EXPLICIT_SEEDS = {0x210: 'caller'}
        a.analyze()
        assert a.pc_switches.get(0x204) == [0x20C, 0x20E], a.pc_switches
        assert 0x214 in a.instructions, 'PC-relative JSR target not followed'
        assert 0x208 not in a.instructions, 'switch table decoded as code'
    finally:
        os.unlink(path)

    # Some 68000 brief index extension words are misread by Capstone as
    # 68020 full format. The following RTS must stay at $204.
    for code in ('e1f08f164e75', 'e1f705fb4e75'):
        path = rom_with(bytes.fromhex(code))
        try:
            check = analyze.M68KAnalyzer(analyze.GenesisROM(path))
            check.analyze()
            assert check.instructions[0x200][0] == 'asl.w', check.instructions
            assert check.instructions[0x200][2] == 4, check.instructions
            assert check.instructions[0x204][0] == 'rts', check.instructions
        finally:
            os.unlink(path)

    p = a._parse_absolute_addr
    assert p('$df2a4(pc), a4') == 0xDF2A4
    assert p('$ffff0000.l, a3') == 0xFF0000
    assert p('$e(a3), a0') is None           # register displacement: not an address
    # ASL must retain arithmetic overflow semantics for every operand size,
    # including the one-bit memory form, rather than emitting LSL macros.
    translator = M68KTranslator(None, {})
    for mnemonic, operands, raw, expected in (
        ('asl.b', 'd1, d0', bytes.fromhex('e320'), 'M68K_ASL8'),
        ('asl.w', '#$1, d0', bytes.fromhex('e340'), 'M68K_ASL16'),
        ('asl.l', 'd1, d0', bytes.fromhex('e3a0'), 'M68K_ASL32'),
        ('asl.w', '(a0)', bytes.fromhex('e1d0'), 'M68K_ASL16'),
        ('asl.w', '(a7)+', bytes.fromhex('e1df'), 'g_m68k.a[7] += 2'),
        ('asl.w', '-(a7)', bytes.fromhex('e1e7'), 'g_m68k.a[7] -= 2'),
        ('asl.w', '$bd08.w', bytes.fromhex('e1f8bd08'), '0xFFFFBD08u'),
        ('asl.w', '(a7, a7.w)', bytes.fromhex('e1f7f11c'), '+ (28) +'),
    ):
        output = '\n'.join(translator.translate_instruction(0x200, mnemonic, operands, raw, 0x200, 0x200 + len(raw)))
        assert expected in output and 'M68K_LSL' not in output, output
    print('test_analyze: ok')


def vector_rom(vectors, code_200=b'\x4e\x75', code_300=b'\x48\x48\x48\x48'):
    rom = bytearray(0x400)
    struct.pack_into('>II', rom, 0, 0x00FFFE00, 0x200)
    rom[0x200:0x200 + len(code_200)] = code_200
    rom[0x300:0x300 + len(code_300)] = code_300
    for number, target in vectors.items():
        struct.pack_into('>I', rom, number * 4, target)
    f = tempfile.NamedTemporaryFile(delete=False, suffix='.bin')
    f.write(rom)
    f.close()
    return f.name


def analyse_vectors(vectors, omit=None, seeds=None, **rom_args):
    path = vector_rom(vectors, **rom_args)
    try:
        a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
        cfg = {}
        if omit is not None:
            cfg['omit_vectors'] = omit
        if seeds:
            cfg['seeds'] = seeds
        a.load_config(cfg)
        a.analyze()
        return a
    finally:
        os.unlink(path)


def test_omit_vectors():
    omit2 = [{'vector': 2, 'target': '0x300'}]
    # Default: a vector at padding seeds discovery (the padding is decoded).
    assert 0x300 in analyse_vectors({2: 0x300}).instructions
    # Omitted: padding never decoded; raw vector values stay for the runtime; reset still seeds.
    a = analyse_vectors({2: 0x300}, omit=omit2)
    assert 0x300 not in a.instructions and 0x300 not in a.functions and 0x200 in a.instructions
    assert a.rom.vectors['bus_error'] == 0x300 and a.rom.vector_raw[2] == 0x300
    # Retained vector, explicit seed and a real branch sharing the target are all analysed normally.
    real = dict(code_300=bytes.fromhex('4e75'))
    a = analyse_vectors({2: 0x300, 3: 0x300}, omit=omit2, **real)
    assert 0x300 in a.instructions and a.labels[0x300] == 'vec_address_error', a.labels
    a = analyse_vectors({2: 0x300}, omit=omit2, seeds={'0x300': 'shared'}, **real)
    assert 0x300 in a.instructions and a.labels[0x300] == 'shared'
    a = analyse_vectors({2: 0x300}, omit=omit2, code_200=bytes.fromhex('6000') + struct.pack('>h', 0x300 - 0x202), **real)
    assert 0x300 in a.instructions, 'real branch to an omitted vector target must still be analysed'
    # Rejections.
    for entries, text in (
        ([{'vector': 2, 'target': '0x302'}], 'raw ROM target is $00000300'),
        ([{'vector': 2, 'target': '0xFF000300'}], 'expected $FF000300'),
        ([{'vector': 1, 'target': '0x200'}], 'reset'),
        ([{'vector': 0, 'target': '0'}], 'not a code-discovery vector'),
        ([{'vector': 10, 'target': '0'}], 'not a code-discovery vector'),
        ([{'vector': -1, 'target': '0'}], 'not a code-discovery vector'),
        ([{'vector': 64, 'target': '0'}], 'not a code-discovery vector'),
        ([{'vector': True, 'target': '300'}], 'integer'),
        ([{'vector': 3, 'target': '0'}], 'does not seed discovery'),
        ([{'vector': 2, 'target': '300'}, {'vector': 2, 'target': '300'}], 'listed twice'),
        ([{'vector': 2}], 'needs "vector" and "target"'),
        ('2', 'expected a list'),
    ):
        try:
            analyse_vectors({2: 0x300}, omit=entries)
        except analyze.VectorOmissionError as error:
            assert text in str(error), (entries, str(error))
        else:
            raise AssertionError(f'accepted invalid omit_vectors {entries!r}')
    print('test_analyze omit_vectors: ok')


def test_sbcd_memory_decode():
    # Fire Shark $003B96: four consecutive 81 09 words, each a two-byte SBCD -(A1),-(A0), then andi/move.
    code = bytes.fromhex('81098109810981092410')          # four SBCDs, then MOVE.L (A0),D2 at +8
    path = rom_with(code)
    try:
        a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
        a.analyze()
        for addr in (0x200, 0x202, 0x204, 0x206):
            assert a.instructions[addr][:3] == ('sbcd', '-(a1), -(a0)', 2), (hex(addr), a.instructions.get(addr))
        assert a.instructions[0x208][0] == 'move.l', a.instructions.get(0x208)
        assert 0x20A not in a.instructions or a.instructions[0x208][2] == 2
    finally:
        os.unlink(path)
    # Every source/destination pair, including A7, decodes as two bytes with the next word still aligned.
    for ax in range(8):
        for ay in range(8):
            word = 0x8108 | (ax << 9) | ay
            raw = word.to_bytes(2, 'big') + bytes.fromhex('4e75')
            decoded = analyze.decode_sbcd_memory(raw)
            assert decoded == ('sbcd', f'-(a{ay}), -(a{ax})', 2, raw[:2]), (hex(word), decoded)
            path = rom_with(raw)
            try:
                a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
                a.analyze()
                assert a.instructions[0x200][:3] == ('sbcd', f'-(a{ay}), -(a{ax})', 2), hex(word)
                assert a.instructions[0x202][0] == 'rts', hex(word)
            finally:
                os.unlink(path)
    # Neighbours are not claimed: register-form SBCD (8100..8107 | Dx) and OR encodings (8110.., 8118.., 8128..).
    for word in [0x8100 | (x << 9) | y for x in range(8) for y in range(8)] + [
            0x8110, 0x8118, 0x8120, 0x8128, 0x8130, 0x8139, 0x8000, 0x8010, 0x8100 | 0x0010, 0x8108 | 0x0010,
            0xC108, 0xC100, 0x9108, 0x9100, 0x8148, 0x8188, 0x81C8]:
        if (word & 0xF1F8) == 0x8108:
            continue
        assert analyze.decode_sbcd_memory(word.to_bytes(2, 'big') + b'\x00\x00') is None, hex(word)
    assert analyze.decode_sbcd_memory(b'\x81') is None
    # Register-form SBCD and an OR keep their Capstone decoding through the analyser.
    path = rom_with(bytes.fromhex('8300' '8110' '4e75'))      # sbcd d0,d1 ; or.b d0,(a0) ; rts
    try:
        a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
        a.analyze()
        assert a.instructions[0x200][0] == 'sbcd.b' and a.instructions[0x200][1] == 'd0, d1', a.instructions[0x200]
        assert a.instructions[0x202][0].startswith('or.b'), a.instructions[0x202]
        assert a.instructions[0x204][0] == 'rts'
    finally:
        os.unlink(path)
    print('test_analyze sbcd memory: ok')


def test_chk_brief_decode():
    # (code, operands): CHK.W indexed with extension bits 10-8 set, which Capstone reads as 68020 forms.
    # Each is four bytes, keeps d8 and takes no scale, so the following RTS stays at $204.
    cases = (
        ('43b00010', '$10(a0, d0.w), d1'),
        ('43b00110', '$10(a0, d0.w), d1'),           # full-format bit: Capstone drops d8
        ('43b00120', '$20(a0, d0.w), d1'),           # Capstone consumes the next word as a displacement
        ('43b09ffe', '-$2(a0, a1.l), d1'),
        ('4fb7f780', '-$80(a7, a7.w), d7'),
        ('43bb0004', '$206(pc, d0.w), d1'),
        ('43bb0204', '$206(pc, d0.w), d1'),          # Capstone adds a scale
        ('43bb0104', '$206(pc, d0.w), d1'),          # Capstone prints an unusable operand
        ('43bb97fc', '$1fe(pc, a1.w), d1'),
    )
    for code, operands in cases:
        raw = bytes.fromhex(code + '4e75')
        path = rom_with(raw)
        try:
            a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
            a.analyze()
            assert a.instructions[0x200] == ('chk.w', operands, 4, raw[:4]), (code, a.instructions[0x200])
            assert a.instructions[0x204][0] == 'rts', (code, a.instructions)
        finally:
            os.unlink(path)
        # RAM code has its own decode loop; PC-relative targets are in its run addresses.
        span = ramcode.RamCodeSpan(0, len(raw), 0xFF0000, {0xFF0000: 'entry'})
        found = ramcode._decode_span(span, SimpleNamespace(data=raw), ValueError)
        ram_operands = operands.replace('$206(pc', '$ff0006(pc').replace('$1fe(pc', '$fefffe(pc')
        assert found[0xFF0000] == ('chk.w', ram_operands, 4, raw[:4]), (code, found)
        assert found[0xFF0004][0] == 'rts', (code, found)
    # A truncated extension is rejected rather than guessed.
    cs = analyze.new_disassembler()
    assert analyze.decode_instruction(cs, b'\x43\xb0\x00', 0x200) is None
    # Every extension word: four bytes, and bits 10-8 never change the operand.
    for opcode in (0x43B0, 0x43BB):
        for extension in range(0x10000):
            decode = [analyze.decode_instruction(cs, struct.pack('>HH', opcode, e), 0x200)[1:3]
                      for e in (extension, extension & ~0x0700)]
            assert decode[0] == decode[1] and decode[0][1] == 4, (hex(opcode), hex(extension), decode)
    print('test_analyze chk brief: ok')


# One instruction per EA position and family: (opcode and preceding words, extension words, trailing words,
# mnemonic, operands). {x} marks a brief extension word; {pc} is the Capstone-resolved PC-relative target.
INDEXED_FAMILIES = (
    ('1030', 'move.b', '{x}(a0, d0.w), d0'),
    ('2070', 'movea.l', '{x}(a0, d0.w), a0'),
    ('31bc 1234', 'move.w', '#$1234, {x}(a0, d0.w)'),        # immediate source before the destination word
    ('23bc 12345678', 'move.l', '#$12345678, {x}(a1, d0.w)'),
    ('31a8 0010', 'move.w', '$10(a0), {x}(a0, d0.w)'),
    ('31b9 00ff0000', 'move.w', '$ff0000.l, {x}(a0, d0.w)'),
    ('0630 0012', 'addi.b', '#$12, {x}(a0, d0.w)'),
    ('0cb0 12345678', 'cmpi.l', '#$12345678, {x}(a0, d0.w)'),
    ('0830 0003', 'btst.b', '#$3, {x}(a0, d0.w)'),
    ('08b0 0003', 'bclr.b', '#$3, {x}(a0, d0.w)'),
    ('01f0', 'bset.b', 'd0, {x}(a0, d0.w)'),
    ('48b0 0003', 'movem.w', 'd0-d1, {x}(a0, d0.w)'),
    ('4cf0 0003', 'movem.l', '{x}(a0, d0.w), d0-d1'),
    ('41f0', 'lea.l', '{x}(a0, d0.w), a0'),
    ('4870', 'pea.l', '{x}(a0, d0.w)'),
    ('4270', 'clr.w', '{x}(a0, d0.w)'),
    ('4ab0', 'tst.l', '{x}(a0, d0.w)'),
    ('46f0', 'move.w', '{x}(a0, d0.w), sr'),
    ('40f0', 'move.w', 'sr, {x}(a0, d0.w)'),
    ('4830', 'nbcd.b', '{x}(a0, d0.w)'),
    ('5270', 'addq.w', '#$1, {x}(a0, d0.w)'),
    ('57f0', 'seq.b', '{x}(a0, d0.w)'),
    ('8070', 'or.w', '{x}(a0, d0.w), d0'),
    ('d1b0', 'add.l', 'd0, {x}(a0, d0.w)'),
    ('90f0', 'suba.w', '{x}(a0, d0.w), a0'),
    ('b130', 'eor.b', 'd0, {x}(a0, d0.w)'),
    ('c0f0', 'mulu.w', '{x}(a0, d0.w), d0'),
    ('e3f0', 'lsl.w', '{x}(a0, d0.w)'),
    ('4eb0', 'jsr', '{x}(a0, d0.w)'),
    ('4ef0', 'jmp', '{x}(a0, d0.w)'),
)


def test_indexed_families_decode():
    cs = analyze.new_disassembler()
    for prefix, mnemonic, operands in INDEXED_FAMILIES:
        head = bytes.fromhex(prefix)
        for high in range(8):  # extension bits 10-8
            code = head + bytes((high, 0x10)) + bytes.fromhex('4e754e714e71')
            found = analyze.decode_instruction(cs, code, 0x200)
            expected = (mnemonic, operands.replace('{x}', '$10'), len(head) + 2, code[:len(head) + 2])
            assert found == expected, (prefix, high, found, expected)
        # Every proper prefix is truncated.
        for length in range(2, len(head) + 2):
            assert analyze.decode_instruction(cs, code[:length], 0x200) is None, (prefix, length)
    # PC-relative sources, including behind a bit number and a MOVEM mask (Capstone resolves from opcode+2).
    for prefix, expected in (('303b', '$212(pc, d0.w), d0'), ('083b 0003', '#$3, $212(pc, d0.w)'),
                             ('013b', 'd0, $212(pc, d0.w)'), ('4cbb 0003', '$212(pc, d0.w), d0-d1'),
                             ('4efb', '$212(pc, d0.w)')):
        code = bytes.fromhex(prefix) + b'\x07\x10'
        found = analyze.decode_instruction(cs, code, 0x200)
        assert found[1:] == (expected, len(code), code), (prefix, found)
    # Both words of MOVE d8,d8 are independent; each position and register field survives bits 10-8.
    for source, destination in ((0x0000, 0x0700), (0x0700, 0x0000), (0x0100, 0x0600), (0x0700, 0x0700)):
        code = struct.pack('>HHH', 0x23B0, 0x9800 | source | 0xFE, 0x3000 | destination | 0x04)
        found = analyze.decode_instruction(cs, code, 0x200)
        assert found == ('move.l', '-$2(a0, a1.l), $4(a1, d3.w)', 6, code), (source, destination, found)
        pc = struct.pack('>HHH', 0x31BB, source | 0x10, destination | 0x20)
        assert analyze.decode_instruction(cs, pc, 0x200)[1:3] == ('$212(pc, d0.w), $20(a0, d0.w)', 6)
    print('test_analyze indexed families: ok')


def test_indexed_negative_controls():
    cs = analyze.new_disassembler()
    # Not legal 68000 instructions: PC-relative destinations, PC-relative CMPI/TST, CHK.L, CLR with size 3,
    # byte MOVEA, MOVEM store to PC, memory-shift bit 11 (68020 bit field), full-format-only MOVES.
    for code in ('0c3b00000700', '4a3b0700', '37c00700', '4330 0700', '42f00700', '10700700',
                 '48bb00030700', 'e8f000030700', '0e700700', '017b0700', '523b0700', 'd17b0700'):
        raw = bytes.fromhex(code.replace(' ', '')) + bytes.fromhex('4e714e714e71')
        found = analyze.decode_instruction(cs, raw, 0x200)
        assert analyze.indexed_layout(int.from_bytes(raw[:2], 'big')) is None, code
        assert found is None or found[0] == 'dc.w', (code, found)
    # Non-indexed instructions keep their bytes untouched: bits 10-8 matter in displacements and immediates.
    for code, operands in (('303c0700', '#$700, d0'), ('30280700', '$700(a0), d0'),
                           ('30390007 0700', '$70700.l, d0'), ('06400700', '#$700, d0')):
        raw = bytes.fromhex(code.replace(' ', ''))
        assert analyze.decode_instruction(cs, raw, 0x200)[1:] == (operands, len(raw), raw), code
    # Absolute addresses spelled like registers are not index operands.
    for address in (*range(0xA0, 0xA8), *range(0xD0, 0xD8)):
        for head, width in (('3038', 4), ('3039', 8), ('4cb80003', 4)):
            raw = bytes.fromhex(head + f'{address:0{width}x}')
            found = analyze.decode_instruction(cs, raw, 0x200)
            assert found and found[2:] == (len(raw), raw), (raw.hex(), found)
    # Fail closed when the decoder disagrees with the 68000 layout, in either direction.
    for insn in (('move.w', '(a0, d0.w * 2), d0', 4), ('move.w', '([a0, d0.w]), d0', 4),
                 ('move.w', '(a0, d0.w), d0', 6), ('move.w', '$10(a0), d0', 4)):
        fake = SimpleNamespace(disasm=lambda code, addr, count=0, i=insn: iter(
            [SimpleNamespace(mnemonic=i[0], op_str=i[1], size=i[2])]))
        assert analyze.decode_instruction(fake, bytes.fromhex('30300000 4e71'.replace(' ', '')), 0x200) is None, insn
    unexpected = SimpleNamespace(disasm=lambda code, addr, count=0: iter(
        [SimpleNamespace(mnemonic='move.w', op_str='(a0, d0.w), d0', size=2)]))
    assert analyze.decode_instruction(unexpected, b'\x30\x00', 0x200) is None
    # An undecodable instruction stops ROM discovery and is an error in declared RAM code.
    raw = bytes.fromhex('4a3b07004e75')
    span = ramcode.RamCodeSpan(0, len(raw), 0xFF0000, {0xFF0000: 'entry'})
    try:
        found = ramcode._decode_span(span, SimpleNamespace(data=raw), ValueError)
    except ValueError:
        pass
    else:
        assert found[0xFF0000][0] == 'dc.w', found  # generation rejects dc.w
    print('test_analyze indexed negative controls: ok')


def test_indexed_rom_and_ram_discovery():
    # Every instruction carries bits 10-8; the stream stays aligned and the final RTS is reached.
    raw = bytes.fromhex('31bc12340710' '083000030710' '4cb000030710' '23b007000702' '06b012345678 0710'
                        '30300120' '4eb00700' '4e75'.replace(' ', ''))
    starts = [0, 6, 12, 18, 24, 32, 36, 40]
    names = ['move.w', 'btst.b', 'movem.w', 'move.l', 'addi.l', 'move.w', 'jsr', 'rts']
    path = rom_with(raw)
    try:
        a = analyze.M68KAnalyzer(analyze.GenesisROM(path))
        a.analyze()
        assert sorted(a.instructions) == [0x200 + s for s in starts], sorted(map(hex, a.instructions))
        assert [a.instructions[0x200 + s][0] for s in starts] == names, a.instructions
        assert b''.join(a.instructions[0x200 + s][3] for s in starts) == raw
    finally:
        os.unlink(path)
    span = ramcode.RamCodeSpan(0, len(raw), 0xFF0000, {0xFF0000: 'entry'})
    found = ramcode._decode_span(span, SimpleNamespace(data=raw), ValueError)
    assert sorted(found) == [0xFF0000 + s for s in starts], sorted(map(hex, found))
    assert b''.join(found[0xFF0000 + s][3] for s in starts) == raw
    print('test_analyze indexed rom and ram discovery: ok')


def test_truncated_instructions_are_rejected():
    # Every opcode this decoder accepts, cut at every shorter byte length (extension words fixed at $0003;
    # 68000 instruction length depends on the opcode). Capstone alone invents the missing bytes.
    cs = analyze.new_disassembler()
    accepted = 0
    for opcode in range(0x10000):
        code = opcode.to_bytes(2, 'big') + bytes.fromhex('0003000300030003')
        whole = analyze.decode_instruction(cs, code, 0x200)
        if not whole or whole[0] == 'dc.w':
            continue
        accepted += 1
        size = whole[2]
        assert analyze.decode_instruction(cs, code[:size], 0x200) == whole, (hex(opcode), whole)
        for length in range(size):
            found = analyze.decode_instruction(cs, code[:length], 0x200)
            assert found is None or found[0] == 'dc.w', (hex(opcode), length, size, found)
    assert accepted > 40000, accepted
    print('test_analyze truncated instructions: ok')


def analyse_image(code, vectors=None, reset=0x200, seeds=None, omit=None, tables=None, code_ranges=None):
    """Analyse a $400-byte ROM; `code` maps addresses to hex. Returns (analyzer, error or None)."""
    rom = bytearray(0x400)
    struct.pack_into('>II', rom, 0, 0x00FFFE00, reset)
    for number, target in (vectors or {}).items():
        struct.pack_into('>I', rom, number * 4, target)
    for address, text in code.items():
        raw = bytes.fromhex(text)
        rom[address:address + len(raw)] = raw
    assert len(rom) == 0x400
    f = tempfile.NamedTemporaryFile(delete=False, suffix='.bin')
    f.write(rom)
    f.close()
    try:
        a = analyze.M68KAnalyzer(analyze.GenesisROM(f.name))
        cfg = {}
        if seeds:
            cfg['seeds'] = seeds
        if omit:
            cfg['omit_vectors'] = omit
        if tables:
            cfg['offset_tables'] = tables
        if code_ranges is not None:
            cfg['code_ranges'] = code_ranges
        a.load_config(cfg)
        try:
            a.analyze()
        except analyze.UnresolvedRootError as error:
            return a, str(error)
        return a, None
    finally:
        os.unlink(f.name)


def test_authoritative_roots_must_decode():
    rts, bad = '4e75', '37c00000'                  # $37C0: not a 68000 instruction
    code = {0x200: rts, 0x300: bad}
    cases = (
        (dict(code=code, vectors={30: 0x300}), '$000300 (vector irq6_vblank): no complete 68000 instruction'),
        (dict(code=code, vectors={32: 0x300}), '$000300 (vector trap0)'),
        (dict(code=code, vectors={30: 0x300}, reset=0x300), '$000300 (reset, vector irq6_vblank)'),
        (dict(code={0x300: rts, 0x200: bad}, vectors={30: 0x300}), '$000200 (reset)'),
        (dict(code=code, seeds={'0x300': 'seeded'}), '$000300 (seed seeded)'),
        (dict(code=code | {0x380: '00000300'}, tables=[{'table': '380', 'count': 1, 'size': 4}]),
         '$000300 (seed sub_000300)'),
        (dict(code={0x200: rts, 0x300: 'e8f000000000'}, vectors={30: 0x300}), '[E8 F0 00 00]'),
        (dict(code={0x200: rts, 0x3FE: '3030'}, vectors={30: 0x3FE}), '$0003FE (vector irq6_vblank)'),
        (dict(code={0x200: rts, 0x3FE: '4ee8'}, vectors={30: 0x3FE}), '$0003FE (vector irq6_vblank)'),
        (dict(code=code, vectors={30: 0x301}), '$000301 (vector irq6_vblank): odd address'),
        (dict(code=code, vectors={30: 0x100}), '$000100 (vector irq6_vblank): below $000200'),
        (dict(code=code, seeds={'0x400': 'past'}), '$000400 (seed past): outside the $000400-byte ROM'),
        (dict(code=code, reset=0x1000), '$001000 (reset): outside'),
        # Every failing root is reported at once.
        (dict(code=code, vectors={30: 0x300}, seeds={'0x302': 'a', '0x301': 'b'}), '$000301 (seed b)'),
    )
    for arguments, expected in cases:
        _, error = analyse_image(**arguments)
        assert error and expected in error, (arguments, error)
    # omit_vectors is the opt-out for a vector; a decodable root passes.
    _, error = analyse_image(code, vectors={30: 0x300}, omit=[{'vector': 30, 'target': '300'}])
    assert error is None, error
    a, error = analyse_image({0x200: rts, 0x300: rts}, vectors={30: 0x300})
    assert error is None and set(a.functions) == {0x200, 0x300}, (error, a.functions)
    # A dc.w root is left for generation to reject, as before (see test_generate's padding vectors).
    a, error = analyse_image({0x200: rts, 0x300: '48484848'}, vectors={30: 0x300})
    assert error is None and a.instructions[0x300][0] == 'dc.w', error
    print('test_analyze authoritative roots: ok')


def test_heuristic_false_roots_are_dropped_quietly():
    # LEA $300.L names bad bytes; a three-entry address table names $300, a MOVEM cut by the end of
    # the ROM and an indexed encoding that is not a 68000 instruction. All are guesses.
    code = {0x200: '41f900000300' '43f900000340' '4e75', 0x300: '37c00000', 0x304: 'e8f00000',
            0x340: '00000300' '000003fe' '00000304', 0x3FE: '48e7'}
    a, error = analyse_image(code)
    assert error is None, error
    assert {0x300, 0x304} <= {t for entries in a.jump_tables.values() for t in entries}, a.jump_tables
    assert {0x300, 0x304, 0x3FE} <= a.visited, 'the guesses must actually have been tried'
    assert set(a.functions) == {0x200} and set(a.instructions) == {0x200, 0x206, 0x20C}, (a.functions, a.instructions)
    # The same address fails as soon as something authoritative names it.
    for arguments in (dict(seeds={'0x3fe': 'named'}), dict(vectors={30: 0x300})):
        _, error = analyse_image(code, **arguments)
        assert error, arguments
    print('test_analyze heuristic false roots: ok')


def test_referenced_longword_tables():
    # Exercise absolute and PC-relative base loads and a direct indexed load, followed by JMP (A0).
    # The three entries end exactly at EOF and include a shared case.
    cases = {0x340: '7001 4e75', 0x344: '7002 4e75', 0x3F4: '00000340 00000344 00000340'}
    for dispatch in ('41f9000003f4 20700000 4ed0',  # LEA abs.L,A0; MOVEA.L (A0,D0.W),A0
                     '41fa0072 20700000 4ed0',      # LEA d(PC),A0; MOVEA.L (A0,D0.W),A0
                     '207b0072 4ed0',               # MOVEA.L d(PC,D0.W),A0
                     '207c000003f4 20700000 4ed0'):  # MOVEA.L #table,A0
        a, error = analyse_image(cases | {0x380: dispatch}, reset=0x380)
        assert error is None, error
        assert a.jump_tables == {0x3F4: [0x340, 0x344, 0x340]}, (dispatch, a.jump_tables)
        assert set(a.functions) == {0x340, 0x344, 0x380}, (dispatch, a.functions)
        assert all(addr < 0x3F4 for addr in a.instructions), a.instructions

    # Opaque consumers can still declare tables, even with no reference in decoded code.
    a, error = analyse_image(cases | {0x200: '4e75'}, tables=[{'table': '3f4', 'count': 3, 'size': 4}])
    assert error is None and set(a.functions) == {0x200, 0x340, 0x344}, (error, a.functions)
    assert not a.jump_tables, a.jump_tables
    print('test_analyze referenced and explicit longword tables: ok')


def test_jump_tables_respect_known_code():
    # $306 looks like a three-pointer run, beginning in the operand of JMP $340.L.
    code = {0x2F0: '207b0014 4ef900000304',
            0x304: '4ef900000340 00000344 00000348',
            0x340: '4e75', 0x344: '4e75', 0x348: '4e75'}
    a, error = analyse_image(code, reset=0x2F0)
    assert error is None and not a.jump_tables, (error, a.jump_tables)
    assert {0x304, 0x340} <= a.instructions.keys() and 0x344 not in a.instructions, a.instructions

    # A genuine table base does not make pointers into decoded operands safe.
    code = {0x200: '207b007e 4ef900000300', 0x280: '00000302 00000344 00000348',
            0x300: '203c00000340 4e75', 0x344: '4e75', 0x348: '4e75'}
    a, error = analyse_image(code)
    assert error is None and not a.jump_tables, (error, a.jump_tables)
    assert 0x300 in a.instructions and 0x302 not in a.instructions, a.instructions
    print('test_analyze tables respect known code: ok')


def test_unreferenced_pointer_runs():
    # Recreate the two failure shapes without shipping ROM data: a run points
    # into an undiscovered JSR operand and another into a TST operand.
    code = {0x200: '4e75', 0x23E: '4eb90000030a 4e75', 0x2A0: '4e75', 0x30A: '4e75',
            0x300: '00000240 00000242 000002a0', 0x320: '000002a0 000003e6 0000030a',
            0x3E2: '4a3900ff0416 67f8 4e75'}
    a, error = analyse_image(code)
    assert error is None, error
    assert not a.jump_tables and set(a.instructions) == {0x200}, (a.jump_tables, a.instructions)
    print('test_analyze unreferenced pointer runs: ok')


def test_link_prologue_displacements():
    code = {0x200: '4e75', 0x240: '4e56 4e55 5053', 0x260: '4e55 ffff 4e75',
            0x280: '4e56 fffc 4e75', 0x290: '4e55 0000 4e75',
            0x2A0: '4e55 0002 4e75'}
    a, error = analyse_image(code, seeds={'2a0': 'explicit_link'})
    assert error is None, error
    assert set(a.functions) == {0x200, 0x280, 0x290, 0x2A0}, a.functions
    assert {0x240, 0x242, 0x260}.isdisjoint(a.instructions), a.instructions
    print('test_analyze LINK prologue displacements: ok')


def test_chained_pushed_rts_targets():
    # First push enters a loop, then RTS enters the second push's block.
    code = {0x200: '2f3c00000280 7001 51c8fffe 4e75',
            0x280: '2f3c000002a0 4e75', 0x2A0: '4e75'}
    a, error = analyse_image(code)
    assert error is None and set(a.functions) == {0x200, 0x280, 0x2A0}, (error, a.functions)
    a, error = analyse_image(code, code_ranges=[['280', '282']])
    assert error is None and set(a.functions) == {0x200, 0x280}, (error, a.functions)
    for middle in ('588f', '2e80', '4eb9000002c0', '4ed0', '6704 4e75 4e71 588f'):
        code = {0x200: f'2f3c00000280 {middle} 4e75', 0x280: '4e75', 0x2C0: '4e75'}
        a, error = analyse_image(code)
        assert error is None and 0x280 not in a.instructions, (middle, error, a.instructions)
    for target in (0x207, 0x202, 0x100, 0x1000000):
        a, error = analyse_image({0x200: f'2f3c{target:08x} 4e75'})
        assert error is None and set(a.instructions) == {0x200, 0x206}, (target, error, a.instructions)
    print('test_analyze chained RTS continuations: ok')


def check_titan_rom(path, overdrive2):
    rom = analyze.GenesisROM(path)
    expected = ('f722fc342bbd7008a743b9970e9ccaa7f2891c4b841126cb98d5dad93da45611' if overdrive2 else
                '8c093b911a154d0fc8767724ca2bca16ed4c3383c2115b3fe366c471b6015f70')
    assert hashlib.sha256(rom.data).hexdigest() == expected, f'{path}: not the regression ROM revision'
    a = analyze.M68KAnalyzer(rom)
    if not overdrive2:
        # This exact ROM stores ASCII art in its TRAP vectors.
        cfg = {'omit_vectors': [{'vector': n, 'target': f'{rom.vector_raw[n]:08x}'}
                                for n in range(32, 48) if rom.VECTOR_NAMES[n] in rom.vectors]}
        a.load_config(cfg)
    a.analyze()
    bad = {0x3E6} if overdrive2 else {0x240, 0x242}
    assert bad.isdisjoint(t for entries in a.jump_tables.values() for t in entries), a.jump_tables
    assert bad.isdisjoint(a.instructions), (path, bad & a.instructions.keys())
    if overdrive2:
        # The false root is gone without losing the actual polling loop.
        assert a.instructions[0x3E2][:3] == ('tst.b', '$ff0416.l', 6)
    else:
        assert {0x14D7C0, 0x14D7C2}.isdisjoint(a.instructions)
        a = analyze.M68KAnalyzer(rom)
        # Scope heuristic discovery to the observed boot and sequencer entries
        # so unrelated data guesses do not obscure the stack-target regression.
        a.load_config(dict(cfg, code_ranges=[['303276', '303278'], ['30370a', '30370c']]))
        a.analyze()
        assert {0x303276, 0x30370A} <= a.functions.keys(), a.functions.keys()
        starts = sorted(a.instructions)
        assert all(p + a.instructions[p][2] <= q for p, q in zip(starts, starts[1:]))
    print(f'test_analyze Titan ROM regression: {path}: ok')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--overdrive', metavar='ROM', help='uncompressed PAL hardware V1.1 ROM')
    parser.add_argument('--overdrive2', metavar='ROM', help='uncompressed PAL/50 Hz ROM')
    args = parser.parse_args()
    main()
    test_omit_vectors()
    test_sbcd_memory_decode()
    test_chk_brief_decode()
    test_indexed_families_decode()
    test_indexed_negative_controls()
    test_indexed_rom_and_ram_discovery()
    test_truncated_instructions_are_rejected()
    test_authoritative_roots_must_decode()
    test_heuristic_false_roots_are_dropped_quietly()
    test_referenced_longword_tables()
    test_jump_tables_respect_known_code()
    test_unreferenced_pointer_runs()
    test_link_prologue_displacements()
    test_chained_pushed_rts_targets()
    if args.overdrive:
        check_titan_rom(args.overdrive, overdrive2=False)
    if args.overdrive2:
        check_titan_rom(args.overdrive2, overdrive2=True)
