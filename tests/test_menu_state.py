"""Execute the assembled menu helpers in a restricted A32 interpreter.

This verifies helper instructions, ABI, menu IDs and exact save mutations. It
does not substitute for a native emulator menu/save roundtrip.
"""
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_modern_actions import elf_symbols
from tests.toolchain import require_arm_toolchain
from tools.build_menu_messages import default_message_ids

ROOT = Path(__file__).resolve().parents[1]
IDS = default_message_ids()
LEFT_VALUES = [IDS['sensitivity_' + p] for p in ('100', '50', '75', '150')]
RIGHT_VALUES = [IDS['sensitivity_' + p] for p in ('60', '80', '100', '120', '140')]


def load_elf(elf):
    memory = {}
    shoff = struct.unpack_from('<I', elf, 32)[0]
    stride, count = struct.unpack_from('<HH', elf, 46)
    for i in range(count):
        section = struct.unpack_from('<10I', elf, shoff + stride * i)
        if section[1] == 1 and section[2] & 2:
            memory.update(enumerate(elf[section[4]:section[4] + section[5]], section[3]))
    return memory


class Machine:
    def __init__(self, memory):
        self.memory = memory.copy()
        self.regs = [0xA0000000 + i for i in range(16)]
        self.regs[13], self.regs[14] = 0x70008000, 0xFFFFFFFC
        self.zero, self.carry = False, False
        self.messages = []

    def read(self, address, size=4):
        return int.from_bytes(bytes(self.memory[address + i] for i in range(size)), 'little')

    def write(self, address, value, size=4):
        self.memory.update(enumerate((value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little'), address))

    def run(self, address, tails=()):
        pc = address
        for _ in range(300):
            if pc == 0xFFFFFFFC or pc in tails:
                self.regs[15] = pc
                return pc
            if pc == 0x4D225C:
                # A real AAPCS callee may destroy all scratch registers/flags.
                self.messages.append(tuple(self.regs[:4]))
                self.assert_aligned_call()
                for r in (0, 1, 2, 3, 12):
                    self.regs[r] = 0xB0000000 + r
                self.zero, self.carry = False, False
                pc = self.regs[14]
                continue
            word = self.read(pc)
            condition = word >> 28
            conditions = {0: self.zero, 1: not self.zero, 2: self.carry,
                          3: not self.carry, 8: self.carry and not self.zero,
                          9: not self.carry or self.zero, 14: True}
            if condition not in conditions:
                raise AssertionError(f'unsupported condition {word:#x}')
            self.regs[15] = pc + 8
            pc += 4
            if not conditions[condition]:
                continue
            if word & 0x0FFFFFF0 in (0x012FFF10, 0x012FFF30):
                target = self.regs[word & 15]
                if word & 0x20:
                    self.regs[14] = pc
                pc = target
                continue
            if word & 0x0E000000 == 0x0A000000:
                delta = word & 0xFFFFFF
                if delta & 0x800000:
                    delta -= 0x1000000
                if word & 0x01000000:
                    self.regs[14] = pc
                pc = self.regs[15] + 4 * delta
                continue
            if word & 0x0E000000 == 0x08000000:  # LDM/STM, push/pop
                selected = [r for r in range(16) if word & (1 << r)]
                rn = (word >> 16) & 15
                base, count = self.regs[rn], len(selected)
                up, pre = bool(word & 0x800000), bool(word & 0x1000000)
                start = base + (4 if pre else 0) if up else base - 4 * count + (0 if pre else 4)
                for index, r in enumerate(selected):
                    if word & 0x100000:
                        self.regs[r] = self.read(start + index * 4)
                    else:
                        self.write(start + index * 4, self.regs[r])
                if word & 0x200000:
                    self.regs[rn] = base + (4 * count if up else -4 * count)
                if word & 0x100000 and 15 in selected:
                    pc = self.regs[15]
                continue
            if word & 0x0C000000 == 0x04000000:
                rn, rd = (word >> 16) & 15, (word >> 12) & 15
                if word & 0x02000000:
                    if word & 0x70:
                        raise AssertionError('unsupported indexed memory shift')
                    offset = self.regs[word & 15] << ((word >> 7) & 31)
                else:
                    offset = word & 0xFFF
                if not word & 0x800000:
                    offset = -offset
                base = self.regs[rn]
                address = base + offset if word & 0x1000000 else base
                size = 1 if word & 0x400000 else 4
                if word & 0x100000:
                    self.regs[rd] = self.read(address, size)
                    if rd == 15:
                        pc = self.regs[15]
                else:
                    self.write(address, self.regs[rd], size)
                if word & 0x200000 or not word & 0x1000000:
                    self.regs[rn] = base + offset
                continue
            if word & 0x0FF000F0 == 0x01C000B0:  # immediate STRH
                offset = ((word >> 4) & 0xF0) | (word & 15)
                self.write(self.regs[(word >> 16) & 15] + offset,
                           self.regs[(word >> 12) & 15], 2)
                continue
            if word & 0x0C000000:
                raise AssertionError(f'unsupported instruction {word:#x}')
            if word & 0x02000000:
                immediate = word & 255
                rotate = ((word >> 8) & 15) * 2
                operand = ((immediate >> rotate) | (immediate << ((32 - rotate) % 32))) & 0xFFFFFFFF
            else:
                if word & 0x70:
                    raise AssertionError(f'unsupported operand shift {word:#x}')
                operand = self.regs[word & 15] << ((word >> 7) & 31) & 0xFFFFFFFF
            source = self.regs[(word >> 16) & 15]
            opcode = (word >> 21) & 15
            if opcode == 0:
                value = source & operand
            elif opcode in (2, 10):
                value = source - operand
            elif opcode == 3:
                value = operand - source
            elif opcode == 4:
                value = source + operand
            elif opcode == 12:
                value = source | operand
            elif opcode == 13:
                value = operand
            else:
                raise AssertionError(f'unsupported data operation {word:#x}')
            value &= 0xFFFFFFFF
            if word & 0x100000:
                self.zero = value == 0
                if opcode in (2, 10):
                    self.carry = source >= operand
            if opcode != 10:
                self.regs[(word >> 12) & 15] = value
        raise AssertionError('helper did not return within instruction bound')

    def assert_aligned_call(self):
        if self.regs[13] & 7:
            raise AssertionError('AAPCS call stack is not 8-byte aligned')


class MenuStateMachineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            script = directory / 'layout.ld'
            script.write_text('SECTIONS {\n' + '\n'.join(
                f'{section} {address:#x} : {{ *({section}) }}'
                for section, address in [('.text.sled1', 0x251A00), ('.text.sled2', 0x2634F8),
                                         ('.text.sled3', 0x2FD5CC), ('.text.sled4', 0x472538),
                                         ('.text.sled5', 0x64EA2C), ('.text.sled6', 0x660694),
                                         ('.rodata.menu', 0x8A9C6C)]) + '\n}\n')
            obj, elf = directory / 'state.o', directory / 'state.elf'
            subprocess.run(['clang', '--target=armv6k-none-eabi', '-march=armv6k', '-marm',
                            '-c', str(ROOT / 'patch/menu_state.S'), '-o', str(obj)], check=True, capture_output=True)
            definitions = json.loads((ROOT / 'patch/menu-sites.json').read_text())['definitions']
            subprocess.run(['ld.lld', '-m', 'armelf', '-e', 'menu_type_set', '-T', str(script),
                            *[f'--defsym={name}={value:#x}' for name, value in definitions.items()],
                            '-o', str(elf), str(obj)], check=True, capture_output=True)
            cls.image = elf.read_bytes()
        cls.symbols, cls.memory = elf_symbols(cls.image), load_elf(cls.image)

    def machine(self, symbol, args, extra=None, tails=()):
        machine = Machine(self.memory)
        if extra:
            machine.memory.update(extra)
        machine.regs[:len(args)] = args
        before = machine.regs.copy()
        machine.run(self.symbols[symbol], tails)
        self.assertEqual(machine.regs[4:12], before[4:12])
        self.assertEqual(machine.regs[13], before[13])
        return machine

    def test_setter_normalizes_only_modern_and_clamps_corruption_for_both_slots(self):
        manager = 0x70000000
        for slot in (0, 1):
            for raw in range(256):
                machine = self.machine('menu_type_set', [manager, slot, raw])
                value = min(raw, 3)
                base = manager + 0x140 + slot * 0x78
                self.assertEqual(machine.read(base + 7, 1), value)
                self.assertEqual(machine.read(base + 5, 1), 2 if value == 3 else value)
                touched = {k for k in machine.memory if k not in self.memory}
                self.assertEqual(touched, {base + 5, base + 7})
                got = self.machine('menu_type_get', [manager, slot], machine.memory)
                self.assertEqual(got.regs[0], value)

    def test_input_constructor_initializes_modern_shadow_byte(self):
        base = 0x70000140
        machine = self.machine('menu_input_init', [base, 2])
        self.assertEqual(machine.read(base + 5, 1), 2)
        self.assertEqual(machine.read(base + 7, 1), 3)

    def scheme_step(self, memory, new, base=0x70000000):
        machine = Machine(memory)
        machine.regs[0], machine.regs[4] = new, base
        before = machine.regs.copy()
        machine.run(self.symbols['menu_scheme_change'])
        self.assertEqual(machine.regs[2:15], before[2:15])
        touched = {k for k in machine.memory if machine.memory[k] != memory.get(k)}
        self.assertLessEqual(touched, {base + 0x2C5, base + 0x2C7, base + 0x2CA})
        return machine.memory

    def open_menu(self, raw, row2, base=0x70000000):
        memory = dict(self.memory)
        memory.update({base + 0x2C7: raw, base + 0x2C5: row2, base + 0x2CA: 0xA5})
        machine = Machine(memory)
        param = base + 0x2C0
        machine.regs[0], machine.regs[4] = raw, param
        machine.run(self.symbols['menu_copy_type'])
        self.assertEqual(machine.read(param + 7, 1), raw)
        self.assertEqual(machine.read(param + 0xA, 1), 0)
        return machine.memory

    def test_scheme_changes_park_the_other_sides_row2_value(self):
        base = 0x70000000
        row2 = lambda memory: memory[base + 0x2C5]
        # Reviewer scenario: C with INVERT Y -> MODERN -> A keeps INVERT Y.
        memory = self.open_menu(2, 1)
        memory = self.scheme_step(memory, 3)
        self.assertEqual(row2(memory), 0, 'MODERN shows LEFT STICK 100%, never inversion')
        memory = self.scheme_step(memory, 0)
        self.assertEqual(row2(memory), 1)
        # A <-> B <-> C never touches row2.
        for new in (1, 2, 1, 0):
            memory = self.scheme_step(memory, new)
            self.assertEqual(row2(memory), 1)
        # MODERN 150% -> A -> MODERN keeps 150%; A shows the parked inversion.
        memory = self.open_menu(3, 3)
        memory = self.scheme_step(memory, 0)
        self.assertEqual(row2(memory), 0)
        memory[base + 0x2C5] = 2        # user picks INVERT X while in A
        memory = self.scheme_step(memory, 3)
        self.assertEqual(row2(memory), 3)
        memory = self.scheme_step(memory, 2)
        self.assertEqual(row2(memory), 2)

    def test_every_single_step_swaps_only_across_modern_and_stays_in_range(self):
        base = 0x70000000
        for old in range(4):
            for new in ((old + 1) % 4, (old + 3) % 4):
                for value in range(4):
                    for parked in (0, 1, 2, 3, 0xFF, 0x86):
                        memory = dict(self.memory)
                        memory.update({base + 0x2C7: old, base + 0x2C5: value, base + 0x2CA: parked})
                        result = self.scheme_step(memory, new)
                        self.assertEqual(result[base + 0x2C7], new)
                        if 3 in (old, new):
                            self.assertEqual(result[base + 0x2C5], parked & 3)
                            self.assertEqual(result[base + 0x2CA], value)
                        else:
                            self.assertEqual(result[base + 0x2C5], value)
                            self.assertEqual(result[base + 0x2CA], parked)

    def test_raw_getter_bounds_uninitialized_shadow_bytes(self):
        manager = 0x70000000
        for slot in (0, 1):
            for value in range(256):
                got = self.machine('menu_type_get', [manager, slot],
                                   {manager + 0x140 + slot * 0x78 + 7: value})
                self.assertEqual(got.regs[0], min(value, 3))

    def save(self, symbol, data):
        pointer = 0x700020D5  # deliberately unaligned compact buffer
        machine = self.machine(symbol, [0x70004000, pointer], dict(enumerate(data, pointer)),
                               tails=(0x498850, 0x4983E0))
        return bytes(machine.memory[pointer + i] for i in range(len(data))), machine

    def test_first_install_migrates_only_six_settings_and_preserves_other_save_bytes(self):
        original = bytearray(range(19))
        expected = original.copy()
        for offset, value in {0: 0, 1: 2, 3: 3, 4: 0, 5: 2, 7: 3}.items():
            expected[offset] = value
        changed, machine = self.save('menu_save_read', original)
        self.assertEqual(changed, expected)
        self.assertEqual(machine.regs[15], 0x4983E0)
        self.assertEqual(machine.regs[:2], [0x70004000, 0x700020D5])

    def test_save_marker_does_not_overwrite_adjacent_native_word(self):
        original = bytearray(range(19))
        expected = original.copy()
        expected[12:15] = b'MC\x01'
        changed, machine = self.save('menu_save_write', original)
        self.assertEqual(changed, expected)
        self.assertEqual(machine.regs[15], 0x498850)

    def test_all_three_marker_bytes_are_required_before_preserving_old_selection(self):
        for index in range(3):
            data = bytearray([3, 4, 1, 0, 2, 1, 1, 1, 1, 0, 20, 20, 77, 67, 1, 91, 92, 93, 94])
            data[12 + index] ^= 1
            changed, _ = self.save('menu_save_read', data)
            self.assertEqual([changed[i] for i in (0, 1, 3, 4, 5, 7)], [0, 2, 3, 0, 2, 3])

    def test_initial_labels_change_only_for_modern(self):
        base = 0x70000000
        for control in range(4):
            for original in (861, 862):
                machine = self.machine('menu_initial_label', [base, 0x70100000, 10, original],
                                       {base + 0x2C7: control})
                modern = IDS['left_stick_label' if original == 861 else 'right_stick_label']
                self.assertEqual(machine.messages[0][3], modern if control == 3 else original)

    def test_marked_load_preserves_legal_values_and_bounds_invalid_sensitivity(self):
        for value in range(256):
            data = bytearray([value, value, 1, 0, value, value, 1, 3, 1, 0, 20, 20, 77, 67, 1, 91, 92, 93, 94])
            expected = data.copy()
            for offset in (0, 4):
                expected[offset] = value if value < 4 else 0
            for offset in (1, 5):
                expected[offset] = value if value < 5 else 2
            self.assertEqual(self.save('menu_save_read', data)[0], expected)

    def test_modern_menu_and_all_stock_choices_draw_consistent_labels_values_and_help(self):
        base = 0x70000000
        for control in (3, 0, 3, 1, 3, 2, 3):  # toggle Modern to each stock choice
            for side, count in (('left', 4), ('right', 5)):
                index_offset, native_label, native_value = (0x2C5, 861, 866) if side == 'left' else (0x2C6, 862, 870)
                values = LEFT_VALUES if side == 'left' else RIGHT_VALUES
                for index in range(count):
                    extra = {base + 0x2C7: control, base + index_offset: index}
                    machine = self.machine('menu_' + side + '_value', [base, 0x70100000, 11, native_value + index], extra)
                    label = IDS[side + '_stick_label'] if control == 3 else native_label
                    value = values[index] if control == 3 else native_value + index
                    self.assertEqual(machine.messages, [(base, 0x70100000, 10, label), (base, 0x70100000, 11, value)])
            for row, message in enumerate((881, 878, 879, 880)):
                extra = {base + 0x2C7: control, **dict(enumerate(struct.pack('<I', row), base + 0x2BC))}
                machine = self.machine('menu_row_help', [base, 0x70100000, 3, message], extra)
                modern = {879: IDS['left_stick_help'], 880: IDS['right_stick_help']}.get(message)
                self.assertEqual(machine.messages[0][3], modern if control == 3 and row >= 2 else message)

    def test_default_site_rewrites_create_speed_two_and_modern_without_changing_other_defaults(self):
        sites = json.loads((ROOT / 'patch/menu-sites.json').read_text())['sites']
        for kind in ('reset', 'ctor', 'allocator'):
            replacements = [s for s in sites if s['name'].startswith('modern_menu_default_' + kind)]
            machine = Machine(self.memory)
            pointer, pc = 0x70000000, 0x70001000
            machine.regs[0] = pointer
            for offset, site in enumerate(replacements):
                machine.write(pc + 4 * offset, int.from_bytes(bytes.fromhex(site['replacement_hex']), 'little'))
            machine.write(pc + 12, 0xE12FFF1E)
            machine.run(pc)
            self.assertEqual(machine.read(pointer + 6, 2), 0x0302)


if __name__ == '__main__':
    unittest.main()
