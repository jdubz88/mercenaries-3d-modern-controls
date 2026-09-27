"""MODERN ZL/ZR act exactly like L/R: run the game's own HID->game remapper.

Azahar's default Auto Map binds the triggers to ZL/ZR, which the stock game
ignores. The patch merges the ir:rst ZL/ZR bits (14/15 of the current ring
entry) into the remapper's game mask as L 0x100 / R 0x200 before the native
held/pressed/released edges are derived (site 0x473EC0).

Oracle: executing the real remapper 0x473DEC (and its callee 0x329A98) on the
patched image with (hid, ZL/ZR) must leave every byte it can touch, every
register and NZCV exactly as the ORIGINAL image does with hid | L/R, in MODERN
with a live ir:rst mapping; otherwise ZL/ZR must be ignored. Static evidence
only; the build comes from the production pipeline.
"""
import itertools
import json
import os
from pathlib import Path
import struct
import unittest

from tests.arm_model import CPU
from tests.toolchain import require_arm_toolchain
from tools import build_menu_patch as builder
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
MGR, REC, SP0, RING, STATE, GLOBAL = 0x70000000, 0x7E000000, 0x7F000800, 0x13FFE000, 0x0092DA00, 0x008BE7D8
STOP = 0x7FFF0000
HID_L, HID_R = 0x200, 0x100
ZL, ZR = 0x4000, 0x8000
HIDS = [0, HID_L, HID_R, HID_L | HID_R, 0x40, 0x40 | HID_L, 0x1 | 0x2 | 0x400 | 0x800,
        0x10 | 0x20 | 0x80, 0x40000000 | 0x10000000, 0xF0003FFF, 0x8 | HID_R, 0x1000]
OLD = [0, 0x100, 0x200, 0x300, 0x2000, 0xF10FF3F9]
IRS = [0, ZL, ZR, ZL | ZR, 0x0F000000, ZL | 0x0F000000, ZR | 0x03000000]
FULL = os.environ.get('MERCS_FULL_TRIGGER_MATRIX') == '1'   # 54,936 cases; the default run samples every 7th


def setup(hid, raw, old_held, ir_bits, status, mapped, index, disabled=0, touch=0, counters_seed=0):
    mem = {}

    def area(start, size):
        mem.update({a: 0 for a in range(start, start + size)})

    def put(address, value, size=4):
        for i in range(size):
            mem[address + i] = (value >> (8 * i)) & 0xFF

    area(MGR, 0x300); area(REC, 0x40); area(SP0 - 0x400, 0x800); area(RING, 0x100)
    area(STATE, 0x40); area(GLOBAL, 4)
    put(GLOBAL, MGR)
    put(MGR + 0x2C + 6, disabled, 1)
    put(MGR + 0x8C, old_held)                     # previous held
    put(MGR + 0x20, 3)                            # frame ticks for repeat logic
    put(MGR + 0x48, 20, 2); put(MGR + 0x4A, 6, 2)  # repeat delay / interval
    for bit in range(32):                         # varied per-bit repeat counters
        put(MGR + 0x4C + 2 * bit, (counters_seed * 7 + bit * 5) % 40, 2)
    put(MGR + 0x138, 0)                           # simple touch path
    put(MGR + 0x147, raw, 1)                      # slot-0 raw control scheme (3 = MODERN)
    put(MGR + 0xD8 + 0x19, 0, 1)                  # normaliser mode 0
    put(MGR + 0xD8 + 18, 156, 2); put(MGR + 0xD8 + 12, 0, 2)
    put(REC, hid); put(REC + 12, 37, 2); put(REC + 14, (-90) & 0xFFFF, 2)
    put(REC + 0x10, 111, 2); put(REC + 0x12, 222, 2); put(REC + 0x14, touch, 1); put(REC + 0x18, touch, 1)
    put(STATE, status); put(STATE + 16, RING if mapped else 0)
    put(RING, 5); put(RING + 0x10, index)
    for entry in range(8):   # poison every non-selected entry with both triggers + junk
        put(RING + 0x18 + 16 * entry, ir_bits if entry == index else (ZL | ZR | 0x0F000000))
    return mem


def run(code, mem):
    cpu = CPU(code, mem, STOP)
    cpu.r = [0xA0000000 + i for i in range(16)]
    cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[13], cpu.r[14] = MGR, MGR + 0x2C, REC, SP0, STOP
    cpu.N, cpu.Z, cpu.C, cpu.V = True, False, True, False
    cpu.run(0x473DEC)
    return cpu


def snapshot(cpu):
    mem = dict(cpu.mem)
    for i in range(4):          # the input HID word differs by construction (it is the oracle's input)
        mem.pop(REC + i)
    return mem, tuple(cpu.r[:15]), (cpu.N, cpu.Z, cpu.C, cpu.V)


class TriggerAliasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original = ROOT / 'private/usa-rev1/code.bin'
        if not original.is_file():
            raise unittest.SkipTest('private original executable is not available')
        require_arm_toolchain()
        cls.original = original.read_bytes()
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        elf, versions = builder.compile_payload(ROOT / 'patch/menu_controls.S',
                                                builder.APPROVED_MANIFEST['ranges'], plan['definitions'])
        patch, report = builder.build_artifacts(cls.original, builder.APPROVED_MANIFEST, elf, plan['sites'], versions)
        cls.patched = core.apply_ips(cls.original, patch)
        cls.symbols = {f['section']: f['guest_va'] for f in report['fragments']}

    def test_zl_zr_are_exactly_l_r_in_modern_only(self):
        cases = fails = 0
        edges = set()
        matrix = itertools.product((0, 1, 2, 3, 4, 255), ((1, True), (0, False), (0xFFFFFFFF, False)), (0, 3, 7),
                                   HIDS, OLD, IRS, (0, 1), (0, 1))
        for number, (raw, (status, mapped), index, hid, old, ir, touch, disabled) in enumerate(matrix):
            if disabled and (index or touch or hid not in (0, HID_L) or old not in (0, 0x100)):
                continue
            live = raw == 3 and mapped and not disabled
            if not FULL and number % 7 and not (live and ir & (ZL | ZR)):
                continue
            equivalent = hid | (((HID_L if ir & ZL else 0) | (HID_R if ir & ZR else 0)) if live else 0)
            want = snapshot(run(self.original, setup(equivalent, raw, old, ir, status, mapped, index, disabled, touch, hid & 7)))
            got = snapshot(run(self.patched, setup(hid, raw, old, ir, status, mapped, index, disabled, touch, hid & 7)))
            cases += 1
            fails += got != want
            if live and ir & (ZL | ZR):
                pressed = int.from_bytes(bytes(got[0][MGR + 0x94 + i] for i in range(4)), 'little')
                released = int.from_bytes(bytes(got[0][MGR + 0x98 + i] for i in range(4)), 'little')
                edges.add((bool(pressed & 0x300), bool(released & 0x300)))
        self.assertEqual(fails, 0, f'{fails} of {cases} cases differ from the oracle')
        self.assertGreater(cases, 5000)
        self.assertIn((True, False), edges)   # a trigger press produces a native L/R pressed edge

    def helper_word(self, instruction_hex):
        start = 0x811CB4 - 0x100000
        body = self.patched[start:start + 844]
        needle = bytes.fromhex(instruction_hex)[::-1]
        offset = body.find(needle)
        self.assertGreaterEqual(offset, 0, f'{instruction_hex} not found in .text.main')
        self.assertEqual(body.find(needle, offset + 1), -1, f'{instruction_hex} is not unique')
        return start + offset

    def test_mutations_are_caught(self):
        # Removing the A/B/C gate ('movne r12,#0') must change type-B behaviour.
        bad = bytearray(self.patched)
        offset = self.helper_word('13a0c000')
        bad[offset:offset + 4] = bytes.fromhex('00f020e3')
        self.assertNotEqual(snapshot(run(bytes(bad), setup(0, 2, 0, ZL, 1, True, 3))),
                            snapshot(run(self.original, setup(0, 2, 0, ZL, 1, True, 3))))
        # Mapping ZL to R instead of L (shift 5 instead of 6) must be caught.
        bad = bytearray(self.patched)
        offset = self.helper_word('21855323')   # orrhs r5, r5, r3, lsr #6
        word = struct.unpack_from('<I', bad, offset)[0]
        struct.pack_into('<I', bad, offset, (word & ~(31 << 7)) | (5 << 7))
        self.assertNotEqual(snapshot(run(bytes(bad), setup(0, 3, 0, ZL, 1, True, 3))),
                            snapshot(run(self.original, setup(HID_L, 3, 0, 0, 1, True, 3))))

    def test_site_and_moved_stubs(self):
        site = 0x373EC0
        word = struct.unpack_from('<I', self.patched, site)[0]
        self.assertEqual(word >> 24, 0xEB)          # still an unconditional BL
        self.assertNotEqual(self.patched[site:site + 4], self.original[site:site + 4])
        for name, (va, capacity) in {'.text.zlr1': (0x312344, 8), '.text.zlr5': (0x34F714, 12)}.items():
            protection = struct.unpack_from('<I', self.patched, va - 4 - 0x100000)[0]
            target = va - 4 + 8 + ((protection & 0xFFFFFF) << 2)
            self.assertEqual(protection >> 24, 0xEA, name)             # the first NOP became a plain B...
            self.assertEqual(target, va + capacity, name)             # ...to the run's native branch
            self.assertEqual(self.original[va + capacity - 0x100000 + 3], 0xEA, name)


if __name__ == '__main__':
    unittest.main()
