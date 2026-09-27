"""Pin every production hook/literal site and the helpers stock Type C executes.

The expected wiring below is written independently of patch/menu-sites.json,
so a swapped, reverted or relinked site fails even though the builder accepts
it. Checks run on the real IPS applied to the private original executable.
"""
import hashlib
import json
from pathlib import Path
import struct
import unittest

from tests.test_menu_state import Machine, load_elf
from tests.test_modern_actions import elf_symbols
from tests.toolchain import require_arm_toolchain
from tools import build_menu_messages as messages
from tools import build_menu_patch as builder

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x100000

# guest VA: (symbol, condition, link)
BRANCHES = {
    0x4D43E0: ('_start', 'al', False),
    0x4D4240: ('modern_direction_r2', 'al', True), 0x4D4370: ('modern_direction_r2', 'al', True),
    0x4D427C: ('modern_direction_r1', 'al', True), 0x4D43AC: ('modern_direction_r1', 'al', True),
    0x6F8988: ('modern_quick_turn', 'eq', False), 0x6F8B0C: ('modern_action_pressed', 'eq', False),
    0x6F9B3C: ('modern_action_held', 'eq', False), 0x6F9BB0: ('modern_reload_with_touch', 'eq', False),
    0x6F9C78: ('modern_heal', 'eq', False), 0x49CC60: ('modern_context_action', 'al', False),
    0x4D39BC: ('menu_type_set', 'al', False), 0x4D4044: ('menu_input_init', 'al', True),
    0x4988A4: ('menu_type_get', 'al', True), 0x4BACDC: ('menu_type_get', 'al', True),
    0x4E7A68: ('menu_save_write', 'al', True), 0x4E7CF8: ('menu_save_read', 'al', True),
    0x4B40B0: ('menu_initial_label', 'al', True), 0x4B40C4: ('menu_initial_label', 'al', True),
    0x4B485C: ('menu_left_value', 'al', True), 0x4B4878: ('menu_right_value', 'al', True),
    0x4B48C8: ('menu_row_help', 'al', True),
    0x4B4460: ('menu_scheme_change', 'al', True), 0x4B44BC: ('menu_scheme_change', 'al', True),
    0x4BACE0: ('menu_copy_type', 'al', True),
    # MODERN D-pad: native weapon cycle and emote queries (former Type D paths).
    0x6F8B70: ('modern_weapon_next', 'eq', False), 0x6F9250: ('modern_weapon_prev', 'eq', False),
    0x6F92E0: ('modern_taunt_arm', 'eq', False), 0x6F9118: ('modern_taunt_released', 'eq', False),
    0x6F8BF4: ('modern_comeon_released', 'eq', False),
    # MODERN ZL/ZR merged as L/R inside the native HID->game remapper (tests/test_menu_triggers.py).
    0x473EC0: ('modern_trigger_buttons', 'al', True),
}
IDS = messages.default_message_ids()
# guest VA: installed little-endian word (hex)
LITERALS = {
    0x100048: '40da9200',  # startup BSS zeroing end covers mod-owned IR state
    **{va: '0700d0e5' for va in (0x6F8954, 0x6F8AD8, 0x6F9B08, 0x6F9C5C)},  # ldrb r0,[r0,#7]
    0x6F9B8C: '0720d2e5',  # ldrb r2,[r2,#7]
    **{va: '033ca0e3' for va in (0x4BAB68, 0x4BADD8, 0x6F68F8)},  # mov r3,#0x300
    **{va: '023083e3' for va in (0x4BAB70, 0x4BADEC, 0x6F690C)},  # orr r3,r3,#2
    **{va: 'b630c0e1' for va in (0x4BAB74, 0x4BADF0, 0x6F6910)},  # strh r3,[r0,#6]
    0x4BAB78: '082080e5',  # str r2,[r0,#8]: DEFAULT also clears parked row2 value
    0x816F8C: struct.pack('<I', IDS['detail_look_label']).hex(),
    0x816F9C: struct.pack('<I', 888).hex(),                 # stock 'Move While Aiming'
    0x816FAC: struct.pack('<I', IDS['detail_look_input']).hex(),
    0x816FBC: struct.pack('<I', 268).hex(),                 # stock Circle Pad up glyph
    0x816FCC: struct.pack('<I', IDS['detail_fire_input']).hex(),
    0x816FDC: struct.pack('<I', IDS['detail_reload_input']).hex(),
    0x816FEC: struct.pack('<I', IDS['detail_move_aim_input']).hex(),
    0x4B4958: struct.pack('<I', 268).hex(),                 # initial Details draw agrees
    **{va: '0700d0e5' for va in (0x6F8B54, 0x6F9234, 0x6F92AC, 0x6F90E4)},  # weapon/taunt raw scheme
    **{va: '0720d0e5' for va in (0x6F8BC8, 0x6F9160, 0x6F9034, 0x6F8C68)},  # emote chord raw scheme
    **{va: '0d0000ea' for va in (0x6F918C, 0x6F9060, 0x6F8C94)},  # go/yes/wait: MODERN returns 0
}
CONDITIONS = {'eq': 0, 'al': 14}


STAFF_ROLL_VA = 0x4BF398


def staff_roll_tail_words() -> dict:
    """Assemble patch/staff_roll_tail.S independently of menu-sites.json."""
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory) / 'tail.o'
        subprocess.run(['clang', '--target=armv6k-none-eabi', '-march=armv6k', '-marm', '-c',
                        str(ROOT / 'patch/staff_roll_tail.S'), '-o', str(obj)], check=True, capture_output=True)
        data = obj.read_bytes()
    shoff, shentsize, shnum, shstrndx = (struct.unpack_from('<I', data, 0x20)[0],
                                         *struct.unpack_from('<HHH', data, 0x2E))
    sections = [struct.unpack_from('<IIIIII', data, shoff + i * shentsize) for i in range(shnum)]
    names = sections[shstrndx]
    text = next(sec for sec in sections if data[names[4] + sec[0]:].split(b'\0', 1)[0] == b'.text')
    body = data[text[4]:text[4] + text[5]]
    assert len(body) == 84, len(body)
    return {STAFF_ROLL_VA + i: body[i:i + 4].hex() for i in range(0, 84, 4)}


STOCK_IDENTICAL_TAIL_WORDS = (0x4BF398, 0x4BF39C, 0x4BF3DC, 0x4BF3E4, 0x4BF3E8)


class MenuWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        LITERALS.update({va: word for va, word in staff_roll_tail_words().items()
                         if va not in STOCK_IDENTICAL_TAIL_WORDS})
        cls.plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        ranges = builder.APPROVED_MANIFEST['ranges']
        cls.elf, versions = builder.compile_payload(ROOT / 'patch/menu_controls.S', ranges,
                                                    cls.plan['definitions'])
        cls.symbols = elf_symbols(cls.elf)
        original = ROOT / 'private/usa-rev1/code.bin'
        cls.original = original.read_bytes() if original.is_file() else None
        if cls.original is not None:
            patch, _ = builder.build_artifacts(cls.original, builder.APPROVED_MANIFEST, cls.elf,
                                               cls.plan['sites'], versions)
            cls.patched = builder.core.apply_ips(cls.original, patch)

    def require_original(self):
        if self.original is None:
            self.skipTest('private original executable is not available')

    def test_site_list_is_the_reviewed_production_list(self):
        builder.validate_production_sites(self.plan['sites'])
        changed = json.loads(json.dumps(self.plan['sites']))
        changed[0]['link'] = True
        with self.assertRaises(builder.core.PatchError):
            builder.validate_production_sites(changed)

    def test_every_site_is_accounted_for_independently(self):
        addresses = {site['file_offset'] + BASE for site in self.plan['sites']}
        self.assertEqual(addresses, set(BRANCHES) | set(LITERALS))
        self.assertEqual(len(addresses), len(self.plan['sites']))

    def test_installed_branches_have_the_expected_target_condition_and_link(self):
        self.require_original()
        for address, (symbol, condition, link) in BRANCHES.items():
            with self.subTest(address=hex(address), symbol=symbol):
                word = struct.unpack_from('<I', self.patched, address - BASE)[0]
                self.assertEqual(word & 0x0E000000, 0x0A000000)
                self.assertEqual(word >> 28, CONDITIONS[condition])
                self.assertEqual(bool(word & 0x01000000), link)
                delta = word & 0xFFFFFF
                delta -= 0x1000000 if delta & 0x800000 else 0
                self.assertEqual(address + 8 + 4 * delta, self.symbols[symbol])

    def test_installed_literals_are_exact(self):
        self.require_original()
        for address, word in LITERALS.items():
            with self.subTest(address=hex(address)):
                self.assertEqual(self.patched[address - BASE:address - BASE + 4].hex(), word)

    def test_nothing_else_in_the_executable_changes(self):
        self.require_original()
        allowed = set()
        for address in (*BRANCHES, *LITERALS):
            allowed.update(range(address - BASE, address - BASE + 4))
        for region in builder.APPROVED_MANIFEST['ranges']:
            guard = region['guard']
            allowed.update(range(guard['file_offset'], guard['file_offset'] + guard['size']))
        changed = {i for i, (a, b) in enumerate(zip(self.original, self.patched)) if a != b}
        self.assertEqual(len(self.original), len(self.patched))
        self.assertLessEqual(changed, allowed)

    def test_detail_text_matches_its_row(self):
        text = messages.DEFAULT_APPENDED
        self.assertIn('ZR', text['detail_fire_input'])     # 3DS/Thor names: triggers are ZL/ZR
        self.assertIn('Y', text['detail_reload_input'])    # reload is 3DS Y (left button)
        self.assertIn('Right', text['detail_look_input'])
        self.assertIn('Left', text['detail_move_aim_input'])
        self.assertEqual(text['detail_look_label'], 'Look')

    def test_ir_initializer_source_matches_the_gameplay_proven_copy(self):
        def block(path):
            source = path.read_text()
            start = source.index('.type init_irrst, %function')
            end = source.index('.ascii "ir:rst\\0\\0"')
            return [line.split('@')[0].strip() for line in source[start:end].splitlines()
                    if line.split('@')[0].strip()]
        self.assertEqual(block(ROOT / 'patch/menu_controls.S'), block(ROOT / 'patch/right_stick_yaw.S'))
        payload = bytes(load_elf(self.elf)[a] for a in range(0x811CB4, 0x811CB4 + 828))
        self.assertIn(b'ir:rst\0\0', payload)
        self.assertIn(struct.pack('<I', 0x00020080), payload)


class StockTypeCDirectionHelperTests(unittest.TestCase):
    """Stock Type C runs these four BL sites every frame; only raw 3 may differ."""

    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        elf, _ = builder.compile_payload(ROOT / 'patch/menu_controls.S',
                                         builder.APPROVED_MANIFEST['ranges'], plan['definitions'])
        cls.symbols, cls.memory = elf_symbols(elf), load_elf(elf)

    def run_helper(self, symbol, raw, held, pressed):
        control, sample = 0x70000140, 0x70100000
        memory = dict(self.memory)
        memory.update(enumerate(bytes([0, 0, 0, 0, 0, 2, 2, raw]), control))
        memory.update(enumerate(struct.pack('<I', held), sample + 0x8C))
        memory.update(enumerate(struct.pack('<I', pressed), sample + 0x94))
        machine = Machine(memory)
        machine.regs[1], machine.regs[4] = sample, control
        before = machine.regs.copy()
        machine.run(self.symbols[symbol])
        self.assertEqual(machine.regs[15], 0xFFFFFFFC, 'helper must return through LR')
        self.assertEqual(machine.memory, memory, 'helper must not write memory')
        return before, machine.regs

    def test_stock_types_load_the_native_held_mask_and_modern_loads_zero(self):
        for raw in (0, 1, 2, 3, 4, 255):
            for held, pressed in ((0x2000, 0x4000), (0xF10FF3F9, 0), (0, 0x8000)):
                expected = 0 if raw == 3 else held
                with self.subTest(raw=raw, held=hex(held)):
                    before, regs = self.run_helper('modern_direction_r2', raw, held, pressed)
                    self.assertEqual(regs[2], expected)
                    self.assertEqual(regs[3:15], before[3:15])
                    self.assertEqual(regs[:2], before[:2])
                    before, regs = self.run_helper('modern_direction_r1', raw, held, pressed)
                    self.assertEqual(regs[1], expected)
                    self.assertEqual(regs[3:15], before[3:15])
                    self.assertEqual(regs[0], before[0])


if __name__ == '__main__':
    unittest.main()
