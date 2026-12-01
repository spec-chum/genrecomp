import json
from pathlib import Path
import struct
import tempfile
import unittest

from compare_timing import compare, read_trace
from make_timing_rom import build_rom, ENTRY, ROM_SIZE


def trace(*events):
    return [(i, dict(event=name, tick=tick, pc=pc)) for i, (name, tick, pc) in enumerate(events, 1)]


class CompareTimingTests(unittest.TestCase):
    def test_first_difference_and_relative_window(self):
        a = trace(('w16', 1, 0x190), ('insn', 400, 0x200),
                  ('insn', 428, 0x202), ('insn', 500, 0x204))
        b = trace(('insn', 300, 0x200), ('insn', 328, 0x202),
                  ('insn', 400, 0x204), ('r16', 405, 0x204))
        self.assertEqual(compare(a, b, start_pc=0x200, stop_pc=0x204, relative=True), (3, None))
        b[1][1]['tick'] -= 1
        count, difference = compare(a, b, start_pc=0x200, stop_pc=0x204, relative=True)
        self.assertEqual(count, 1)
        self.assertIn('delta -1', difference[0])
        self.assertEqual([entry[0] for entry in difference[1]], [3, 2])

    def test_event_identity_and_hv_phase(self):
        a = trace(('r16', 1, 0x200))
        b = trace(('r16', 1, 0x200))
        a[0][1].update(addr=0xC00008, value=0, hclk=3)
        b[0][1].update(addr=0xC00008, value=1, hclk=4)
        self.assertIn('value:', compare(a, b)[1][0])
        self.assertEqual(compare(a, b, ignore=['value']), (1, None))
        self.assertIn('hclk:', compare(a, b, ignore=['value'], phase=True)[1][0])
        count, difference = compare(a, [])
        self.assertEqual(count, 0)
        self.assertIn('ended', difference[0])

    def test_nominal_comparison_subtracts_only_explicit_refresh(self):
        a = trace(('insn', 800, 0x200), ('cpu_wait', 800, 0x200), ('insn', 842, 0x202))
        a[1][1].update(src='refresh', mclk=14)
        b = trace(('insn', 300, 0x200), ('insn', 328, 0x202))
        settings = dict(events=('insn',), relative=True)
        self.assertIn('delta -14', compare(a, b, **settings)[1][0])
        self.assertEqual(compare(a, b, ignore_refresh=True, **settings), (2, None))

    def test_terminal_marker_included_with_filter(self):
        a = trace(('r16', 1, 0x200), ('insn', 30, 0x202))
        b = trace(('r16', 1, 0x200), ('insn', 31, 0x202))
        count, difference = compare(a, b, events=['r16'], stop_pc=0x202)
        self.assertEqual(count, 1)
        self.assertIn('tick:', difference[0])

    def test_missing_marker_and_empty_selection(self):
        a = trace(('r16', 1, 0x200))
        with self.assertRaisesRegex(ValueError, 'start instruction'):
            compare(a, a, start_pc=0x200)
        with self.assertRaisesRegex(ValueError, 'stop instruction'):
            compare(a, a, stop_pc=0x202)
        with self.assertRaisesRegex(ValueError, 'no matching event'):
            compare(a, a, events=['w16'])

    def test_rejects_backwards_clock(self):
        events = trace(('insn', 15, 0x200), ('insn', 14, 0x202))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trace.jsonl'
            path.write_text(''.join(json.dumps(e) + '\n' for _, e in events), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, r':2: tick moved backwards'):
                list(read_trace(path))


class TimingRomTests(unittest.TestCase):
    def test_image_and_code_anchors(self):
        rom, config, labels = build_rom()
        self.assertEqual(len(rom), ROM_SIZE)
        self.assertEqual(rom[0x100:0x110], b'SEGA MEGA DRIVE ')
        self.assertEqual(struct.unpack_from('>I', rom, 4)[0], ENTRY)
        self.assertEqual(struct.unpack_from('>I', rom, 8)[0], labels['idle'])
        checksum = sum(word for (word,) in struct.iter_unpack('>H', rom[ENTRY:])) & 0xFFFF
        self.assertEqual(struct.unpack_from('>H', rom, 0x18E)[0], checksum)
        self.assertEqual(config['code_ranges'][0][0], f'{ENTRY:X}')
        self.assertEqual(rom[labels['cycle_start']:labels['cycle_end']].hex(), '70007209524051c9fffc')
        self.assertEqual(rom[labels['hv_poll']:labels['hv_poll'] + 6].hex(), '323900c00008')
        self.assertEqual(rom[labels['sample_done']:labels['sample_done'] + 8].hex(), '33fc600d00ff0002')

    def test_vdp_burst_anchors_and_dma_source(self):
        rom, config, labels = build_rom(vdp_burst=True)
        self.assertEqual(rom[labels['dma_trigger']:labels['dma_return']].hex(), '33fc008000c00004')
        self.assertLessEqual(int(config['code_ranges'][0][1], 16), 0x400)
        self.assertEqual(struct.unpack_from('>32H', rom, 0x400), tuple(range(0x100, 0x120)))

    def test_local_dma_trigger_and_poll_anchors(self):
        rom, _, labels = build_rom(local_dma=True)
        self.assertEqual(rom[labels['fill_trigger']:labels['fill_trigger'] + 8].hex(), '33fca55a00c00000')
        self.assertEqual(rom[labels['copy_trigger']:labels['copy_trigger'] + 8].hex(), '33fc00c000c00004')
        for kind in ('fill', 'copy'):
            self.assertLess(labels[f'{kind}_trigger'], labels[f'{kind}_poll'])
            self.assertLess(labels[f'{kind}_poll'], labels[f'{kind}_done'])
        with self.assertRaisesRegex(ValueError, 'separate'):
            build_rom(local_dma=True, vdp_burst=True)

    def test_pal_h40_variant(self):
        rom, _, labels = build_rom(pal=True, h40=True)
        self.assertEqual(rom[0x1F0:0x200].strip(), b'E')
        self.assertIn(bytes.fromhex('33fc8c8100c00004'), rom[ENTRY:labels['cycle_start']])


if __name__ == '__main__':
    unittest.main()
