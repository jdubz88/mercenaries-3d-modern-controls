"""Execute the actual small VFP movement helper; not a gameplay emulator."""
import math
from pathlib import Path
import struct
import tempfile
import unittest

from tests.toolchain import require_arm_toolchain
from tools import build_patch

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x811CB4
F32 = lambda x: struct.unpack('<f', struct.pack('<f', x))[0]


def run(payload, x, y, index):
    regs = [0] * 16
    regs[4], regs[14] = 0x50000000, 0xFFFFFFFF
    floats = [float(i + 10) for i in range(32)]
    memory = {regs[4] + 4: index, regs[4] + 8: F32(x), regs[4] + 12: F32(y)}
    pc, zero, ge = BASE, False, False
    for _ in range(80):
        if pc == regs[14]:
            return memory[regs[4] + 8], memory[regs[4] + 12]
        word = struct.unpack_from('<I', payload, pc - BASE)[0]
        regs[15] = pc + 8
        pc += 4
        cond = word >> 28
        if cond not in (0, 1, 10, 14):
            raise AssertionError(hex(word))
        if not (cond == 14 or cond == 0 and zero or cond == 1 and not zero or cond == 10 and ge):
            continue
        op = word & 0x0FFFFFFF
        if op == 0x012FFF1E:
            pc = regs[14]
        elif op & 0x0FF00000 == 0x05D00000:
            regs[(op >> 12) & 15] = memory[regs[(op >> 16) & 15] + (op & 4095)]
        elif op & 0x0FF00000 == 0x03500000:
            a, b = regs[(op >> 16) & 15], op & 255
            zero, ge = a == b, a >= b
        elif op & 0x0FFF0000 == 0x03A00000:
            regs[(op >> 12) & 15] = op & 255
        elif op & 0x0FE00000 == 0x00800000:
            regs[(op >> 12) & 15] = regs[(op >> 16) & 15] + (regs[op & 15] << ((op >> 7) & 31))
        elif op & 0x0FF00000 == 0x05900000:
            loc = regs[(op >> 16) & 15] + (op & 4095)
            regs[(op >> 12) & 15] = struct.unpack_from('<I', payload, loc - BASE)[0]
        elif op & 0x0F300F00 in (0x0D100A00, 0x0D000A00):
            dest = ((op >> 12) & 15) * 2 + ((op >> 22) & 1)
            loc = regs[(op >> 16) & 15] + (op & 255) * 4
            if op & 0x00100000:
                floats[dest] = struct.unpack_from('<f', payload, loc - BASE)[0] if BASE <= loc < BASE + len(payload) else memory[loc]
            else:
                memory[loc] = floats[dest]
        elif op == 0x0EF1FA10:  # VMRS APSR_nzcv, FPSCR; VFP comparison flags below
            pass
        else:
            d = ((op >> 12) & 15) * 2 + ((op >> 22) & 1)
            n = ((op >> 16) & 15) * 2 + ((op >> 7) & 1)
            m = (op & 15) * 2 + ((op >> 5) & 1)
            kind = op & 0x0FB00F50
            if kind == 0x0E200A00:
                floats[d] = F32(floats[n] * floats[m])
            elif kind == 0x0E000A00:
                floats[d] = F32(floats[d] + F32(floats[n] * floats[m]))
            elif kind == 0x0E300A40:
                floats[d] = F32(floats[n] - floats[m])
            elif kind == 0x0E800A00:
                floats[d] = F32(floats[n] / floats[m])
            elif op & 0x0FBF0FD0 == 0x0EB10AC0:
                floats[d] = F32(math.sqrt(floats[m]))
            elif op & 0x0FBF0FD0 == 0x0EB40A40:
                zero, ge = floats[d] == floats[m], floats[d] >= floats[m]
            else:
                raise AssertionError(f'unsupported helper instruction {word:08x}')
    raise AssertionError('movement helper did not return')


class MovementResponseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'test.S'
            p.write_text('.include "' + str(ROOT / 'patch/movement_response.S') + '"\n.global _start\n.set _start, modern_movement\n')
            elf, _ = build_patch.compile_payload(p, build_patch.APPROVED_USA_REV1_MANIFEST)
            cls.payload = build_patch.extract_exec_payload(elf, BASE, 844)

    def test_neutral_is_bit_exact(self):
        for index in (0, 4, 255):
            for x, y in ((0., -0.), (.13, -.27), (.6, .8), (1., 1.)):
                self.assertEqual(tuple(struct.pack('<f', v) for v in run(self.payload, x, y, index)),
                                 tuple(struct.pack('<f', v) for v in (x, y)))

    def test_zero_and_full_tilt_stay_stock(self):
        for index in range(4):
            for x, y in ((0., 0.), (1., 0.), (0., -1.), (.6, .8), (1., 1.)):
                result = run(self.payload, x, y, index)
                self.assertAlmostEqual(result[0], x, places=6)
                self.assertAlmostEqual(result[1], y, places=6)

    def test_response_matches_curve_and_preserves_direction(self):
        for index, gain in enumerate((1., .5, .75, 1.5)):
            for radius in (.01, .1, .3, .7, .95):
                for angle in (0, .3, 1.8, 3.3, 5.2):
                    x, y = radius * math.cos(angle), radius * math.sin(angle)
                    result = run(self.payload, x, y, index)
                    scale = gain / (1 + (gain - 1) * radius)
                    self.assertAlmostEqual(result[0], x * scale, places=6)
                    self.assertAlmostEqual(result[1], y * scale, places=6)
                    self.assertLessEqual(math.hypot(*result), 1)
