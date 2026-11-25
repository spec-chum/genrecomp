"""Self-check for analyze.py on a synthetic ROM (no game data needed).

    python tools/recompiler/test_analyze.py
"""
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
    # Only word CHK with the two indexed EAs is claimed, and a truncated extension is left to Capstone.
    claimed = {word for word in range(0x10000)
               if analyze.decode_chk_brief(word.to_bytes(2, 'big') + b'\x00\x00', 0x200)}
    expected = {0x4180 | dn << 9 | ea for dn in range(8) for ea in (*range(0x30, 0x38), 0x3B)}
    assert claimed == expected, sorted(map(hex, claimed ^ expected))
    assert analyze.decode_chk_brief(b'\x43\xb0\x00', 0x200) is None
    # Every extension word: four bytes, and bits 10-8 never change the operand.
    for opcode in (0x43B0, 0x43BB):
        for extension in range(0x10000):
            decode = [analyze.decode_chk_brief(struct.pack('>HH', opcode, e), 0x200)[1:3]
                      for e in (extension, extension & ~0x0700)]
            assert decode[0] == decode[1] and decode[0][1] == 4, (hex(opcode), hex(extension), decode)
    print('test_analyze chk brief: ok')


if __name__ == '__main__':
    main()
    test_omit_vectors()
    test_sbcd_memory_decode()
    test_chk_brief_decode()
