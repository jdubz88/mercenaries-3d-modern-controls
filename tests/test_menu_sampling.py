"""Execute the Modern-menu analog entry path word by word, including VFP.

A deliberately small A32/VFPv2 interpreter runs the linked `_start` hook, the
left-stick response helper and the exact resume branch. It decodes only the
encodings this payload uses and rejects everything else. The IR service
initializer is a stub; its IPC/kernel behavior is covered elsewhere. This is
machine-code evidence, not gameplay or timing evidence.
"""
import json
import math
from pathlib import Path
import struct
import unittest

from tests.test_modern_actions import elf_symbols
from tests.toolchain import require_arm_toolchain
from tools import build_menu_patch as builder

ROOT = Path(__file__).resolve().parents[1]
RESUME = 0x004D43E4
STATE = 0x0092DA00
GAINS = 0x008B62B0
CONTROL = 0x70000140
RING = 0x13FFE000
FPSCR_3DS = 0x03C00000  # default NaN, flush-to-zero, round toward zero
NORMALIZE = struct.unpack('<f', struct.pack('<I', 0x38000100))[0]


def f32(value, fpscr=FPSCR_3DS):
    if math.isnan(value) or math.isinf(value):
        return value
    nearest = struct.unpack('<f', struct.pack('<f', value))[0]
    if (fpscr >> 22) & 3 == 3 and abs(nearest) > abs(value):
        bits = struct.unpack('<I', struct.pack('<f', nearest))[0] - 1
        nearest = struct.unpack('<f', struct.pack('<I', bits))[0]
    return nearest


def load_image(elf):
    memory = {}
    shoff = struct.unpack_from('<I', elf, 32)[0]
    stride, count = struct.unpack_from('<HH', elf, 46)
    for index in range(count):
        section = struct.unpack_from('<10I', elf, shoff + stride * index)
        if section[1] == 1 and section[2] & 2:
            memory.update(enumerate(elf[section[4]:section[4] + section[5]], section[3]))
    return memory


class Machine:
    CONDITIONS = {
        0: lambda f: f['Z'], 1: lambda f: not f['Z'], 2: lambda f: f['C'], 3: lambda f: not f['C'],
        4: lambda f: f['N'], 5: lambda f: not f['N'], 8: lambda f: f['C'] and not f['Z'],
        9: lambda f: not f['C'] or f['Z'], 10: lambda f: f['N'] == f['V'],
        11: lambda f: f['N'] != f['V'], 12: lambda f: not f['Z'] and f['N'] == f['V'],
        13: lambda f: f['Z'] or f['N'] != f['V'], 14: lambda f: True,
    }

    def __init__(self, image, code, stubs):
        self.memory, self.code, self.stubs = dict(image), code, stubs
        self.regs = [0xC0000000 + 0x100 * i for i in range(16)]
        self.regs[13] = 0x7F000000
        self.flags = {'N': True, 'Z': False, 'C': True, 'V': False, 'Q': True}
        self.fpscr = FPSCR_3DS | 0x10000000
        self.s = [f32(1000.0 + i) for i in range(32)]
        self.s[16] = NORMALIZE
        self.calls = []

    def read(self, address, size=4):
        try:
            return int.from_bytes(bytes(self.memory[address + i] for i in range(size)), 'little')
        except KeyError as error:
            raise AssertionError(f'read of unmapped memory {address:#x}') from error

    def write(self, address, value, size=4):
        if address in self.code or address + size - 1 in self.code:
            raise AssertionError(f'payload wrote executable/read-only image at {address:#x}')
        self.memory.update(enumerate((value & ((1 << 8 * size) - 1)).to_bytes(size, 'little'), address))

    def sget(self, index):
        return struct.unpack('<f', struct.pack('<f', self.s[index]))[0]

    def sbits(self, index):
        return struct.unpack('<I', struct.pack('<f', self.s[index]))[0]

    def operand2(self, word):
        if word & 0x02000000:
            immediate, rotate = word & 255, ((word >> 8) & 15) * 2
            return ((immediate >> rotate) | (immediate << ((32 - rotate) % 32))) & 0xFFFFFFFF
        if word & 0x10 or (word >> 5) & 3:
            raise AssertionError(f'unsupported shifter operand {word:#010x}')
        return (self.regs[word & 15] << ((word >> 7) & 31)) & 0xFFFFFFFF

    def run(self, address, limit=400):
        pc = address
        for _ in range(limit):
            if pc == RESUME:
                return pc
            if pc in self.stubs:
                self.calls.append(pc)
                self.stubs[pc](self)
                pc = self.regs[14]
                continue
            if pc not in self.code:
                raise AssertionError(f'execution escaped the payload image at {pc:#x}')
            word = self.read(pc)
            self.regs[15] = pc + 8
            pc += 4
            if word >> 28 == 15 or not self.CONDITIONS[word >> 28](self.flags):
                if word >> 28 == 15:
                    raise AssertionError(f'unconditional-space instruction {word:#010x}')
                continue
            pc = self.execute(word, pc)
        raise AssertionError('payload did not reach the resume branch')

    def execute(self, word, pc):
        regs, rn, rd = self.regs, (word >> 16) & 15, (word >> 12) & 15
        if word & 0x0FFFFFF0 == 0x012FFF10:                          # BX
            return regs[word & 15]
        if word & 0x0E000000 == 0x0A000000:                          # B / BL
            delta = word & 0xFFFFFF
            delta -= 0x1000000 if delta & 0x800000 else 0
            if word & 0x01000000:
                regs[14] = pc
            return regs[15] + 4 * delta
        if word & 0x0FBF0FFF == 0x010F0000:                          # MRS APSR
            f = self.flags
            regs[rd] = f['N'] << 31 | f['Z'] << 30 | f['C'] << 29 | f['V'] << 28 | f['Q'] << 27
            return pc
        if word & 0x0FFFFFF0 == 0x0128F000:                          # MSR APSR_nzcvq
            value = regs[word & 15]
            self.flags = {name: bool(value >> bit & 1) for name, bit in
                          (('N', 31), ('Z', 30), ('C', 29), ('V', 28), ('Q', 27))}
            return pc
        if word & 0x0FFF0FFF == 0x0EF10A10:                          # VMRS
            if rd == 15:
                for name, bit in (('N', 31), ('Z', 30), ('C', 29), ('V', 28)):
                    self.flags[name] = bool(self.fpscr >> bit & 1)
            else:
                regs[rd] = self.fpscr
            return pc
        if word & 0x0FFF0FFF == 0x0EE10A10:                          # VMSR FPSCR
            self.fpscr = regs[rd]
            return pc
        if word & 0x0E000000 == 0x08000000:                          # LDM/STM
            listed = [r for r in range(16) if word >> r & 1]
            base, count = regs[rn], len(listed)
            up, before = bool(word & 0x00800000), bool(word & 0x01000000)
            start = base + (4 if before else 0) if up else base - 4 * count + (0 if before else 4)
            for index, register in enumerate(listed):
                if word & 0x00100000:
                    regs[register] = self.read(start + 4 * index)
                else:
                    self.write(start + 4 * index, regs[register])
            if word & 0x00200000:
                regs[rn] = (base + 4 * count if up else base - 4 * count) & 0xFFFFFFFF
            if word & 0x00100000 and 15 in listed:
                return regs[15]
            return pc
        if word & 0x0E000F00 == 0x0C000B00:                          # VPUSH/VPOP doubles
            first, count = ((word >> 22) & 1) << 4 | rd, (word & 255) // 2
            up, before = bool(word & 0x00800000), bool(word & 0x01000000)
            base = regs[rn]
            start = base - 8 * count if before and not up else base
            for index in range(2 * count):
                register = 2 * first + index
                if word & 0x00100000:
                    self.s[register] = struct.unpack('<f', struct.pack('<I', self.read(start + 4 * index)))[0]
                else:
                    self.write(start + 4 * index, self.sbits(register))
            if word & 0x00200000:
                regs[rn] = base + 8 * count if up else base - 8 * count
            return pc
        if word & 0x0F200F00 == 0x0D000A00:                          # VLDR/VSTR single
            register = rd << 1 | (word >> 22) & 1
            base = regs[rn] if rn != 15 else regs[15] & ~3
            address = base + (4 if word & 0x00800000 else -4) * (word & 255)
            if word & 0x00100000:
                self.s[register] = struct.unpack('<f', struct.pack('<I', self.read(address)))[0]
            else:
                self.write(address, self.sbits(register))
            return pc
        if word & 0x0FE00F7F == 0x0E000A10:                          # VMOV S<->R
            register = rn << 1 | (word >> 7) & 1
            if word & 0x00100000:
                regs[rd] = self.sbits(register)
            else:
                self.s[register] = struct.unpack('<f', struct.pack('<I', regs[rd]))[0]
            return pc
        d = rd << 1 | (word >> 22) & 1
        n = rn << 1 | (word >> 7) & 1
        m = (word & 15) << 1 | (word >> 5) & 1
        if word & 0x0FBF0FD0 == 0x0EB80AC0:                          # VCVT.F32.S32
            value = self.sbits(m)
            self.s[d] = f32(float(value - (1 << 32) if value & 0x80000000 else value), self.fpscr)
            return pc
        if word & 0x0FBF0FD0 == 0x0EB10AC0:                          # VSQRT
            self.s[d] = f32(math.sqrt(self.sget(m)), self.fpscr)
            return pc
        if word & 0x0FBF0FD0 == 0x0EB40A40:                          # VCMP
            a, b = self.sget(d), self.sget(m)
            nzcv = 3 if math.isnan(a) or math.isnan(b) else 6 if a == b else 8 if a < b else 2
            self.fpscr = (self.fpscr & 0x0FFFFFFF) | nzcv << 28
            return pc
        operations = {0x0E200A00: lambda a, b, c: b * c, 0x0E000A00: lambda a, b, c: a + f32(b * c, self.fpscr),
                      0x0E300A40: lambda a, b, c: b - c, 0x0E800A00: lambda a, b, c: b / c}
        if word & 0x0FB00F50 in operations:                          # VMUL/VMLA/VSUB/VDIV
            result = operations[word & 0x0FB00F50](self.sget(d), self.sget(n), self.sget(m))
            self.s[d] = f32(result, self.fpscr)
            return pc
        if word & 0x0FE000F0 == 0x00000090:                          # MUL
            regs[rn] = (regs[word & 15] * regs[(word >> 8) & 15]) & 0xFFFFFFFF
            return pc
        if word & 0x0F5000F0 == 0x005000F0:                          # LDRSH post-indexed immediate
            value = self.read(regs[rn], 2)
            regs[rd] = (value - 0x10000 if value & 0x8000 else value) & 0xFFFFFFFF
            regs[rn] += (((word >> 4) & 0xF0) | word & 15) * (1 if word & 0x00800000 else -1)
            return pc
        if word & 0x0E000000 == 0x04000000:                          # LDR/LDRB/STR immediate
            if word & 0x00200000 or not word & 0x01000000:
                raise AssertionError(f'unsupported writeback transfer {word:#010x}')
            base = regs[rn] if rn != 15 else regs[15]
            address = base + (word & 0xFFF) * (1 if word & 0x00800000 else -1)
            size = 1 if word & 0x00400000 else 4
            if word & 0x00100000:
                regs[rd] = self.read(address, size)
                return regs[rd] if rd == 15 else pc
            self.write(address, regs[rd], size)
            return pc
        if word & 0x0C000000:
            raise AssertionError(f'unsupported instruction {word:#010x}')
        operand, source, opcode = self.operand2(word), regs[rn], (word >> 21) & 15
        results = {0: source & operand, 2: source - operand, 3: operand - source, 4: source + operand,
                   10: source - operand, 12: source | operand, 13: operand, 15: ~operand}
        if opcode not in results:
            raise AssertionError(f'unsupported data operation {word:#010x}')
        value = results[opcode] & 0xFFFFFFFF
        if word & 0x00100000:
            self.flags['N'], self.flags['Z'] = bool(value >> 31), value == 0
            if opcode in (2, 10):
                self.flags['C'] = source >= operand
                self.flags['V'] = bool(((source ^ operand) & (source ^ value)) >> 31)
            elif opcode == 4:
                self.flags['C'] = source + operand > 0xFFFFFFFF
        if opcode != 10:
            regs[rd] = value
        return pc


class MenuSamplingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        ranges = builder.APPROVED_MANIFEST['ranges']
        cls.elf, _ = builder.compile_payload(ROOT / 'patch/menu_controls.S', ranges, plan['definitions'])
        builder.extract_fragments(cls.elf, ranges, builder.APPROVED_MANIFEST['entry_va'])
        cls.symbols = elf_symbols(cls.elf)
        cls.image = load_image(cls.elf)
        cls.code = set(cls.image)

    def machine(self, raw=3, speed=2, left=0, move=(0.25, -0.5), status=1, stick=(40, -80),
                ticks=(1, 0, 2, 0), index=3, mapped=True, init_result=None, gains=None):
        machine = Machine(self.image, self.code, {})
        memory = machine.memory
        gains = gains or [0.6, 0.8, 1.0, 1.2, 1.4]
        for i, gain in enumerate(gains):
            memory.update(enumerate(struct.pack('<f', gain), GAINS + 4 * i))
        control = bytearray(0x78)
        control[4], control[5], control[6], control[7] = left, 2 if raw == 3 else raw, speed, raw
        struct.pack_into('<6f', control, 8, *move, 11.0, 12.0, 13.0, 14.0)
        memory.update(enumerate(control, CONTROL))
        memory.update(enumerate(struct.pack('<5I', status, 0x111, 0x222, 0x333, RING if mapped else 0), STATE))
        ring = bytearray(0x20 + 8 * 0x10)
        struct.pack_into('<4IIxxxxxxxxxxxx', ring, 0, *ticks, index)
        for entry in range(8):
            # Every other ring entry holds a poison sample; only `index` is valid.
            values = stick if entry == index else (-7, 9)
            struct.pack_into('<hh', ring, 0x24 + entry * 0x10, *values)
        memory.update(enumerate(ring, RING))
        machine.regs[4] = CONTROL
        machine.regs[14] = 0xDEAD0000
        if init_result is not None:
            def init(m):
                m.regs[0] = init_result
                if init_result == 0:
                    m.write(STATE + 16, RING)
            machine.stubs[self.symbols['init_irrst']] = init
        machine.before = (list(machine.regs), dict(machine.flags), machine.fpscr, list(machine.s))
        return machine

    def visible(self, machine):
        # Everything except the hook's own balanced stack frame below SP.
        return {k: v for k, v in machine.memory.items() if not 0x7E000000 <= k < 0x7F000000}

    def fields(self, machine):
        return struct.unpack('<6f', bytes(machine.memory[CONTROL + 8 + i] for i in range(24)))

    def run_hook(self, machine):
        self.assertEqual(machine.run(self.symbols['_start']), RESUME)
        regs, flags, fpscr, floats = machine.before
        self.assertEqual(machine.regs[:15], regs[:15], 'general registers, SP and LR must be restored')
        self.assertEqual(machine.flags, flags, 'APSR NZCVQ must be restored')
        self.assertEqual(machine.fpscr, fpscr, 'FPSCR must be restored')
        self.assertEqual(machine.s[1:], floats[1:], 'scratch/callee VFP registers must be restored')
        self.assertEqual(machine.sbits(0), machine.read(CONTROL + 0x18), 'displaced vldr s0 replay')
        return self.fields(machine)

    def expected(self, sample, gain):
        base = f32(f32(float(sample * 210)) * NORMALIZE)
        return base, f32(base * gain)

    def test_stock_types_including_type_c_leave_every_field_and_ir_state_unchanged(self):
        for raw in (0, 1, 2):
            with self.subTest(raw=raw):
                machine = self.machine(raw=raw, left=3, status=0, init_result=0)
                before = self.visible(machine)
                self.run_hook(machine)
                self.assertEqual(self.visible(machine), before)
                self.assertEqual(machine.calls, [])

    def test_both_axes_come_from_the_selected_entry_with_look_gain_and_unscaled_aim(self):
        for speed, gain in ((0, 0.6), (1, 0.8), (2, 1.0), (3, 1.2), (4, 1.4), (5, 1.0), (255, 1.0)):
            for stick in ((40, -80), (-156, 156), (1, -1), (156, 0), (0, -156)):
                with self.subTest(speed=speed, stick=stick):
                    got = self.run_hook(self.machine(speed=speed, stick=stick))
                    rotation, aim = [11.0, 12.0], [13.0, 14.0]
                    for axis, sample in enumerate(stick):
                        if sample:
                            stored = struct.unpack('<f', struct.pack('<f', gain))[0]
                            aim[axis], rotation[axis] = self.expected(sample, stored)
                    self.assertEqual(got[2:], (*rotation, *aim))

    def test_invalid_or_centered_axis_is_rejected_independently(self):
        for stick in ((157, 40), (-157, 40), (40, 157), (32767, -32768), (0, 0)):
            with self.subTest(stick=stick):
                got = self.run_hook(self.machine(stick=stick))
                rotation, aim = [11.0, 12.0], [13.0, 14.0]
                for axis, sample in enumerate(stick):
                    if sample and -156 <= sample <= 156:
                        aim[axis], rotation[axis] = self.expected(sample, 1.0)
                self.assertEqual(got[2:], (*rotation, *aim))

    def test_unavailable_provider_and_unusable_ring_do_not_sample(self):
        cases = [dict(status=0xFFFFFFFF), dict(status=2), dict(mapped=False),
                 dict(ticks=(0, 0, 0, 0)), dict(index=8), dict(index=0xFFFFFFFF)]
        for case in cases:
            with self.subTest(case=case):
                machine = self.machine(**case)
                got = self.run_hook(machine)
                self.assertEqual(got[2:], (11.0, 12.0, 13.0, 14.0))
                self.assertEqual(machine.calls, [])

    def test_first_frame_initializes_once_and_fails_closed(self):
        machine = self.machine(status=0, init_result=0)
        got = self.run_hook(machine)
        self.assertEqual(machine.read(STATE), 1)
        self.assertEqual(len(machine.calls), 1)
        self.assertEqual(got[2:], (*[self.expected(v, 1.0)[1] for v in (40, -80)],
                                   *[self.expected(v, 1.0)[0] for v in (40, -80)]))
        failed = self.machine(status=0, init_result=1, mapped=False)
        got = self.run_hook(failed)
        self.assertEqual(failed.read(STATE), 0xFFFFFFFF, 'failure must not retry every frame')
        self.assertEqual(got[2:], (11.0, 12.0, 13.0, 14.0))

    def test_left_response_runs_first_even_without_the_ir_provider(self):
        for status in (1, 0xFFFFFFFF):
            for left, gain in ((0, 1.0), (1, 0.5), (2, 0.75), (3, 1.5), (4, 1.0), (200, 1.0)):
                with self.subTest(status=status, left=left):
                    x, y = 0.25, -0.5
                    got = self.run_hook(self.machine(left=left, status=status, move=(x, y)))
                    if gain == 1.0:
                        self.assertEqual(got[:2], (x, y))
                        continue
                    magnitude = f32(math.sqrt(f32(f32(x * x) + f32(y * y))))
                    scale = f32(f32(gain) / f32(1.0 + f32(f32(gain - 1.0) * magnitude)))
                    self.assertEqual(got[:2], (f32(x * scale), f32(y * scale)))

    def test_left_response_keeps_full_tilt_and_direction(self):
        for left in (1, 2, 3):
            for move in ((1.0, 0.0), (0.0, -1.0), (-0.75, 1.0), (0.9, 0.9), (1.0, 1.0)):
                with self.subTest(left=left, move=move):
                    got = self.run_hook(self.machine(left=left, move=move))
                    self.assertEqual(got[:2], tuple(f32(v) for v in move))


if __name__ == '__main__':
    unittest.main()
