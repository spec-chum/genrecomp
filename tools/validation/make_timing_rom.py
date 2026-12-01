"""Build an original, standalone TMSS-aware Mega Drive H/V timing probe.

No assembler or external ROM is required. The ROM records eight successive
V-counter changes in a blank display and then keeps the hardware clock running.
It is a measurement fixture, not a test for a particular VDP revision.
"""

import argparse
import json
from pathlib import Path
import struct


ENTRY = 0x200
ROM_SIZE = 0x4000
WORK_RAM = 0xFF0000
HV_PORT = 0xC00008


def build_rom(*, pal=False, h40=False, vdp_burst=False, local_dma=False):
    if vdp_burst and local_dma:
        raise ValueError('VDP fixtures are separate; select either vdp_burst or local_dma')
    rom = bytearray(ROM_SIZE)
    pc = ENTRY
    labels = {}
    branches = []

    def emit(*words):
        nonlocal pc
        struct.pack_into(f'>{len(words)}H', rom, pc, *words)
        pc += len(words) * 2

    def mark(name):
        labels[name] = pc

    def branch(opcode, label):
        branches.append((pc, opcode, label))
        emit(opcode)

    def header(lo, hi, text):
        rom[lo:hi] = text.ljust(hi - lo, b' ')

    struct.pack_into('>II', rom, 0, 0x00FFFE00, ENTRY)
    header(0x100, 0x110, b'SEGA MEGA DRIVE')
    header(0x110, 0x120, b'(C)GCMP 2026.DEC')
    header(0x120, 0x150, b'GENRECOMP H/V TIMING PROBE')
    header(0x150, 0x180, b'GENRECOMP H/V TIMING PROBE')
    header(0x180, 0x18E, b'GM 00000000-00')
    header(0x190, 0x1A0, b'J')
    struct.pack_into('>IIII', rom, 0x1A0, 0, ROM_SIZE - 1, WORK_RAM, 0xFFFFFF)
    header(0x1F0, 0x200, b'E' if pal else b'U')

    emit(0x1039, 0x00A1, 0x0001)             # move.b $a10001.l,d0 (hardware version)
    emit(0x0200, 0x000F)                     # andi.b #$0f,d0
    branch(0x6700, 'vdp_setup')              # beq.s (no TMSS)
    emit(0x23FC, 0x5345, 0x4741, 0x00A1, 0x4000)  # move.l #'SEGA',$a14000.l
    mark('vdp_setup')
    for value in (0x8004, 0x8104, 0x8C81 if h40 else 0x8C00):  # IRQs/display off, Mode 5, width
        emit(0x33FC, value, 0x00C0, 0x0004)  # move.w #value,$c00004.l

    if vdp_burst:
        # Active display, 32 words from ROM $000400 to VRAM, then 12 CPU writes.
        for value in (0x8154, 0x8F02, 0x9320, 0x9400, 0x9500, 0x9602, 0x9700, 0x4000):
            emit(0x33FC, value, 0x00C0, 0x0004)
        mark('dma_trigger')
        emit(0x33FC, 0x0080, 0x00C0, 0x0004)
        mark('dma_return')
        emit(0x33FC, 0x4200, 0x00C0, 0x0004, 0x33FC, 0, 0x00C0, 0x0004)
        for value in range(12):
            emit(0x33FC, 0x1200 + value, 0x00C0, 0x0000)
        emit(0x33FC, 0x8104, 0x00C0, 0x0004)  # blank again for H/V sampling

    if local_dma:
        # Fill every other byte, then copy the entire source range byte by byte.
        # Both run during active display while the CPU polls the VDP busy bit.
        for name, setup, trigger, reg_offset in (
                ('fill', (0x8154, 0x8F02, 0x9330, 0x9400, 0x9780, 0x4800, 0x0080),
                 (0xA55A, 0x0000), 0x20),
                ('copy', (0x8F01, 0x9360, 0x9400, 0x9500, 0x9608, 0x97C0, 0x4A00),
                 (0x00C0, 0x0004), 0x22)):
            for value in setup:
                emit(0x33FC, value, 0x00C0, 0x0004)
            mark(f'{name}_trigger')
            emit(0x33FC, trigger[0], 0x00C0, trigger[1])
            emit(0x3839, 0x00C0, 0x0004)  # move.w $c00004.l,d4
            emit(0x33C4, 0x00FF, reg_offset)  # preserve first status word
            mark(f'{name}_poll')
            emit(0x3839, 0x00C0, 0x0004, 0x0244, 0x0002)  # status; andi.w #2,d4
            branch(0x6600, f'{name}_poll')
            mark(f'{name}_done')
        emit(0x33FC, 0x8104, 0x00C0, 0x0004)

    mark('cycle_start')
    emit(0x7000, 0x7209)                     # moveq #0,d0; moveq #9,d1
    mark('cycle_loop')
    emit(0x5240, 0x51C9, 0xFFFC)             # addq.w #1,d0; dbra d1,cycle_loop
    mark('cycle_end')                        # first instruction after exactly 152 CPU cycles
    emit(0x33C0, 0x00FF, 0x0000)             # move.w d0,$ff0000.l (must be 10)

    emit(0x41F9, 0x00FF, 0x0010)             # lea $ff0010.l,a0 (samples)
    emit(0x7607)                             # moveq #7,d3 (eight changes)
    emit(0x3039, HV_PORT >> 16, HV_PORT & 0xFFFF)   # move.w $c00008.l,d0
    mark('hv_poll')
    emit(0x3239, HV_PORT >> 16, HV_PORT & 0xFFFF)   # move.w $c00008.l,d1
    emit(0x3401, 0xB142, 0x0242, 0xFF00)    # move.w d1,d2; eor.w d0,d2; andi.w #$ff00,d2
    branch(0x6700, 'hv_poll')                # beq.s hv_poll
    mark('hv_changed')
    emit(0x30C1, 0x3001)                     # move.w d1,(a0)+; move.w d1,d0
    branches.append((pc, 0x51CB, 'hv_poll'))  # dbra d3,hv_poll (word displacement)
    emit(0x51CB, 0)
    mark('sample_done')
    emit(0x33FC, 0x600D, 0x00FF, 0x0002)     # move.w #$600d,$ff0002.l
    mark('idle')
    emit(0x3039, HV_PORT >> 16, HV_PORT & 0xFFFF)   # move.w $c00008.l,d0
    branch(0x6000, 'idle')                   # bra.s idle (keeps time advancing even in legacy mode)
    end = pc
    if vdp_burst:
        assert end <= 0x400
        struct.pack_into('>32H', rom, 0x400, *range(0x100, 0x120))

    for address, opcode, label in branches:
        displacement = labels[label] - (address + 2)
        if opcode == 0x51CB:
            struct.pack_into('>h', rom, address + 2, displacement)
        else:
            assert -128 <= displacement <= 127 and displacement != 0
            struct.pack_into('>H', rom, address, opcode | (displacement & 0xFF))
    for vector in range(2, 64):
        struct.pack_into('>I', rom, 4 * vector, labels['idle'])
    checksum = sum(word for (word,) in struct.iter_unpack('>H', rom[ENTRY:])) & 0xFFFF
    struct.pack_into('>H', rom, 0x18E, checksum)
    config = {'title': 'H/V timing probe', 'code_ranges': [[f'{ENTRY:X}', f'{end:X}']]}
    return rom, config, labels


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pal', action='store_true', help='choose PAL/50 Hz in the ROM region header')
    parser.add_argument('--h40', action='store_true', help='select H40 instead of H32 in the VDP')
    vdp = parser.add_mutually_exclusive_group()
    vdp.add_argument('--vdp-burst', action='store_true', help='prepend an active-display DMA and FIFO burst')
    vdp.add_argument('--local-dma', action='store_true', help='prepend an active-display DMA fill and copy')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    rom, config, labels = build_rom(pal=args.pal, h40=args.h40, vdp_burst=args.vdp_burst, local_dma=args.local_dma)
    (args.output / 'timing-hv.bin').write_bytes(rom)
    (args.output / 'recomp.json').write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8')
    (args.output / 'labels.json').write_text(json.dumps(labels, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
