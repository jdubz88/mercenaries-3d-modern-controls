"""Staff-roll credit: run the game's own roll builder on the original and patched images.

The credits scene (init 0x4BF904) calls an unrolled builder at 0x4BD594 that
writes the roll as a script of signed u16 entries into a 650-slot buffer at
StaffRoll+0x184. IDs >= 0 are message IDs; negatives are opcodes: -11 header,
-12 name, -3/-4 delays, -21 n image, -5 end. Both the post-game ending (flag 1)
and the CREDITS menu (flag 0) use it. Static evidence only.
"""
import json
from pathlib import Path
import struct
import unittest

from tests.toolchain import require_arm_toolchain
from tools import build_menu_messages as messages
from tools import build_menu_patch as builder
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
BASE, BUILDER, SLOTS, FLAG = 0x100000, 0x4BD594, 650, 0x175
M32 = 0xFFFFFFFF


def run_builder(code: bytes, flag: int) -> list[int]:
    """Minimal A32 interpreter for the builder's instruction subset (raises on anything else)."""
    r, mem, pc = [0] * 16, {}, BUILDER
    this = 0x10000000
    r[0] = this
    flags = {'N': 0, 'Z': 0, 'C': 0, 'V': 0}

    def word(address):
        return struct.unpack_from('<I', code, address - BASE)[0]

    def passes(cond):
        n, z, c, v = flags['N'], flags['Z'], flags['C'], flags['V']
        return [z, not z, c, not c, n, not n, v, not v, c and not z, not c or z,
                n == v, n != v, not z and n == v, z or n != v, 1, 0][cond]

    def value(n):
        return pc + 8 if n == 15 else r[n]

    for _ in range(200000):
        ins = word(pc)
        if ins == 0xE12FFF1E:  # bx lr
            break
        if not passes(ins >> 28):
            pc += 4
            continue
        if (ins >> 25) & 7 == 5:
            if (ins >> 24) & 1:
                raise AssertionError(f'unexpected call at {pc:#x}')
            offset = ins & 0xFFFFFF
            pc += 8 + 4 * (offset - (1 << 24) if offset & 0x800000 else offset)
            continue
        if (ins & 0x0FF00000) == 0x09200000 or (ins & 0x0FFF0000) == 0x08BD0000:  # push/pop
            pc += 4
            continue
        if (ins & 0x0E0000F0) == 0x000000B0:  # strh
            p, u, i, w, load = ((ins >> s) & 1 for s in (24, 23, 22, 21, 20))
            if load or not i:
                raise AssertionError(f'unexpected halfword access at {pc:#x}')
            rn, rd = (ins >> 16) & 15, (ins >> 12) & 15
            offset = ((ins >> 8) & 15) << 4 | (ins & 15)
            base = value(rn)
            address = (base + offset if u else base - offset) & M32
            mem[address if p else base] = r[rd] & 0xFFFF
            if w or not p:
                r[rn] = address
            pc += 4
            continue
        if (ins >> 26) & 3 == 0:  # data processing
            immediate, op, rn, rd = (ins >> 25) & 1, (ins >> 21) & 15, (ins >> 16) & 15, (ins >> 12) & 15
            if immediate:
                rot, imm = ((ins >> 8) & 15) * 2, ins & 0xFF
                op2 = ((imm >> rot) | (imm << (32 - rot))) & M32 if rot else imm
            else:
                if (ins >> 4) & 1:
                    raise AssertionError(f'unexpected register shift at {pc:#x}')
                operand, kind, amount = value(ins & 15), (ins >> 5) & 3, (ins >> 7) & 31
                if kind == 0:
                    op2 = (operand << amount) & M32
                elif kind == 1:
                    op2 = operand >> amount if amount else 0
                elif kind == 2:
                    signed = operand - (1 << 32) if operand & 0x80000000 else operand
                    op2 = (signed >> (amount or 32)) & M32
                else:
                    op2 = ((operand >> amount) | (operand << (32 - amount))) & M32 if amount else operand
            a = value(rn)
            if op == 0xA:  # cmp
                result = (a - op2) & M32
                flags.update(N=result >> 31, Z=int(result == 0), C=int(a >= op2), V=((a ^ op2) & (a ^ result)) >> 31)
            else:
                r[rd] = {0: a & op2, 2: (a - op2) & M32, 4: (a + op2) & M32, 0xC: a | op2,
                         0xD: op2, 0xF: ~op2 & M32}[op]
            pc += 4
            continue
        if (ins >> 26) & 3 == 1 and (ins >> 20) & 1 and not (ins >> 25) & 1:  # ldr/ldrb immediate
            rn, rd, offset = (ins >> 16) & 15, (ins >> 12) & 15, ins & 0xFFF
            address = value(rn) + offset if (ins >> 23) & 1 else value(rn) - offset
            if rn == 15:
                r[rd] = word(address)
            elif (ins >> 22) & 1 and address == this + FLAG:
                r[rd] = flag
            else:
                raise AssertionError(f'unexpected load at {pc:#x}')
            pc += 4
            continue
        raise AssertionError(f'unmodelled instruction {ins:08x} at {pc:#x}')
    else:
        raise AssertionError('builder did not return')
    start = this + 0x184
    keys = sorted(mem)
    if keys != list(range(start, start + 2 * len(keys), 2)):
        raise AssertionError('script is not contiguous from StaffRoll+0x184')
    return [v - 0x10000 if v & 0x8000 else v for v in (mem[k] for k in keys)]


class StaffRollTests(unittest.TestCase):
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
        patch, _ = builder.build_artifacts(cls.original, builder.APPROVED_MANIFEST, elf, plan['sites'], versions)
        cls.patched = core.apply_ips(cls.original, patch)

    def test_stock_roll_ends_with_the_director_and_capcom_logo(self):
        for flag in (0, 1):
            script = run_builder(self.original, flag)
            self.assertEqual(len(script), 611 + flag)
            self.assertEqual(script[-10:], [1373, -3, -11, 1374, -12, 1375, -4, -21, 9, -5])

    def test_credit_follows_the_director_without_touching_capcom_entries(self):
        ids = messages.default_message_ids()
        credit = [ids['staff_roll_header'], ids['staff_roll_name']]
        for flag in (0, 1):
            stock, patched = run_builder(self.original, flag), run_builder(self.patched, flag)
            self.assertEqual(patched[:len(stock) - 4], stock[:-4])  # everything up to the message-1375 entry
            self.assertEqual(patched[len(stock) - 4:], [-3, -11, credit[0], -12, credit[1], -4, -21, 9, -5])
            self.assertLessEqual(len(patched), SLOTS)
            ours = [v for v in patched if v >= messages.STOCK_MESSAGE_COUNT]
            self.assertEqual(ours, credit)

    def test_credit_text(self):
        text = messages.DEFAULT_APPENDED
        self.assertEqual(text['staff_roll_header'], 'Modern Controls Mod')
        self.assertEqual(text['staff_roll_name'], 'Joshua Westad')
        self.assertEqual(messages.default_message_ids()['staff_roll_header'], 1393)
        # Each line at most as long as the longest stock name in the roll (32 characters).
        self.assertTrue(all(len(text[key]) <= 32 for key in text if key.startswith('staff_roll')))


if __name__ == '__main__':
    unittest.main()
