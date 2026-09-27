"""MODERN D-pad: weapon cycle and emote queries executed from the real image.

Runs every native action/D-pad query through the restricted interpreter on the
private original and on the production IPS. Stock A/B/C must match the original
for every input combination tried; MODERN must implement the approved mapping:
D-down/D-up next/previous weapon (not while LT is held, so rifle zoom stays),
D-left taunt (arm on press, perform on release), D-right Come On on release
(press stays Wesker's native dash), D-down chords disabled. Static evidence
only; gameplay behaviour must still be observed at runtime.
"""
import hashlib
import json
from pathlib import Path
import unittest

from tests import test_menu_actions as actions
from tests.toolchain import require_arm_toolchain
from tools import build_menu_patch as builder
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
QUERIES = {
    'quick_turn': 0x6F8934, 'action_pressed': 0x6F8AB8, 'action_held': 0x6F9AE8,
    'reload': 0x6F9B68, 'heal': 0x6F9C40,
    'next': 0x6F8B38, 'prev': 0x6F9218, 'arm': 0x6F928C, 'release': 0x6F90C4,
    'come_on': 0x6F8BAC, 'go': 0x6F9144, 'yes': 0x6F9018, 'wait': 0x6F8C4C,
    'd_right': 0x6F8A4C,
}
MASKS = (0, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x1000, 0x2000, 0x4000, 0x8000,
         0x1040, 0x1020, 0x1010, 0x1080, 0x2040, 0x4040, 0x8040, 0x140, 0x110, 0x180,
         0xF10FF3F9)
RELEASED = (0, 0x20, 0x40, 0x80, 0x1000, 0xF10FF3F9)
PAYLOAD = [(r['guest_va'], r['guest_va'] + r['capacity']) for r in builder.APPROVED_MANIFEST['ranges']
           if r['permissions'] == 'rx']


_RUNNER = {}


def runner():
    if 'fn' not in _RUNNER:
        source = Path(actions.__file__).read_text()
        body = source[source.index('def run_query'):source.index('class MenuNativeActionTests')]
        old = '        if destination not in (0, 1, 2, 3):'
        assert body.count(old) == 1
        body = body.replace(old, '        if destination not in (0, 1, 2, 3) and not (\n'
                                 '                destination == 12 and not IN_PAYLOAD(pc - 4)):')
        namespace = {'struct': actions.struct, 'CODE_BASE': actions.CODE_BASE,
                     'IN_PAYLOAD': lambda pc: any(start <= pc < end for start, end in PAYLOAD)}
        exec(compile(body, 'run_query_r12', 'exec'), namespace)
        _RUNNER['fn'] = namespace['run_query']
    return _RUNNER['fn']


class MenuDpadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original = ROOT / 'private/usa-rev1/code.bin'
        if not original.is_file():
            raise unittest.SkipTest('private original executable is not available')
        require_arm_toolchain()
        cls.original = original.read_bytes()
        if hashlib.sha256(cls.original).hexdigest() != core.APPROVED_USA_REV1_MANIFEST['code_sha256']:
            raise AssertionError('private original executable has an unsupported identity')
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        elf, versions = builder.compile_payload(ROOT / 'patch/menu_controls.S',
                                                builder.APPROVED_MANIFEST['ranges'], plan['definitions'])
        patch, _ = builder.build_artifacts(cls.original, builder.APPROVED_MANIFEST, elf,
                                           plan['sites'], versions)
        cls.patched = core.apply_ips(cls.original, patch)

    def invoke(self, code, query, raw, held=0, pressed=0, released=0, slot=0, touch=0, active=1):
        base = 0x70000000
        memory = {base + offset: 0 for offset in range(0x400)}

        def write(address, value, width=4):
            for index in range(width):
                memory[address + index] = (value >> (8 * index)) & 255

        write(actions.MANAGER_GLOBAL, base)
        write(base + 0x2A8, active, 1)
        other = 1 - slot
        for offset in (0x8C, 0x94, 0x98):
            write(base + other * 0x90 + offset, 0xF10FF3F9)
        write(base + 0x140 + other * 0x78 + 5, 2, 1)
        write(base + 0x140 + other * 0x78 + 7, 3, 1)
        control = base + 0x140 + slot * 0x78
        write(control + 5, 2 if raw >= 3 else raw, 1)
        write(control + 7, raw, 1)
        write(control + 0x5D, touch, 1)
        write(base + slot * 0x90 + 0x8C, held)
        write(base + slot * 0x90 + 0x94, pressed)
        write(base + slot * 0x90 + 0x98, released)
        before = dict(memory)
        registers = [0xA0000000 + index for index in range(16)]
        registers[0], registers[1], registers[14] = base, slot, 0xFFFFFFFF
        result = runner()(code, QUERIES[query], registers, memory)
        self.assertEqual(memory, before, 'queries must not write memory')
        self.assertEqual(result[4:12], registers[4:12], 'r4-r11 must be preserved')
        self.assertEqual(result[13:15], registers[13:15], 'SP and LR must be preserved')
        self.assertIn(result[0], (0, 1))
        return result[0]

    def test_stock_a_b_c_match_the_original_for_every_dpad_and_face_combination(self):
        for raw in (0, 1, 2):
            for slot in (0, 1):
                for query in QUERIES:
                    for held in MASKS:
                        for pressed in MASKS:
                            for released in RELEASED:
                                want = self.invoke(self.original, query, raw, held, pressed, released, slot)
                                got = self.invoke(self.patched, query, raw, held, pressed, released, slot)
                                if got != want:
                                    self.fail(f'{query} raw={raw} slot={slot} held={held:#x} '
                                              f'pressed={pressed:#x} released={released:#x}: {got} != {want}')

    def test_stock_literal_cases_are_real(self):
        # Oracle sanity: the original really does these things.
        for query, raw, held, pressed, released, wanted in (
                ('next', 0, 0, 0x40, 0, 1), ('prev', 0, 0, 0x10, 0, 1),
                ('next', 2, 0, 0x40, 0, 0), ('prev', 2, 0, 0x10, 0, 0),
                ('arm', 2, 0, 0x40, 0, 1), ('release', 2, 0, 0, 0x40, 1),
                ('come_on', 2, 0x40, 0x2000, 0, 1), ('come_on', 0, 0x1000, 0x20, 0, 1),
                ('d_right', 2, 0, 0x20, 0, 1)):
            with self.subTest(query=query, raw=raw):
                self.assertEqual(self.invoke(self.original, query, raw, held, pressed, released), wanted)

    @staticmethod
    def modern_expected(query, held, pressed, released, touch):
        aiming = bool(held & 0x100)
        return {
            'next': int(bool(pressed & 0x40) and not aiming),
            'prev': int(bool(pressed & 0x10) and not aiming),
            'arm': int(bool(pressed & 0x80)),
            'release': int(bool(released & 0x80)),
            'come_on': int(bool(released & 0x20)),
            'go': 0, 'yes': 0, 'wait': 0,
            'd_right': int(bool(pressed & 0x20)),
            'quick_turn': int(bool(pressed & 0x4000)),
            'reload': 1 if touch else int(bool(pressed & 0x8000)),
            'heal': int(bool(pressed & 0x1000)),
            'action_pressed': int(bool(pressed & (0x200 if aiming else 0x2200))),
            'action_held': int(bool(held & (0x200 if aiming else 0x2200))),
        }[query]

    def test_modern_dpad_and_face_mapping(self):
        for slot in (0, 1):
            for query in QUERIES:
                for held in MASKS:
                    for pressed in MASKS:
                        for released in RELEASED:
                            for touch in ((0, 1, -1) if query == 'reload' else (0,)):
                                want = self.modern_expected(query, held, pressed, released, touch)
                                got = self.invoke(self.patched, query, 3, held, pressed, released, slot, touch)
                                if got != want:
                                    self.fail(f'{query} slot={slot} held={held:#x} pressed={pressed:#x} '
                                              f'released={released:#x} touch={touch}: {got} != {want}')

    def test_release_emotes_answer_only_their_own_dpad_bit(self):
        # The grid above never releases D-up, L/R or face buttons alone; a widened
        # release mask (e.g. taunt also on D-up) must still fail.
        for query, bit in (('release', 0x80), ('come_on', 0x20)):
            for slot in (0, 1):
                for background in (0, 0xF10FF3F9):
                    for shift in range(32):
                        released = 1 << shift
                        with self.subTest(query=query, slot=slot, released=hex(released),
                                          background=hex(background)):
                            self.assertEqual(self.invoke(self.patched, query, 3, background, background,
                                                         released, slot), int(released == bit))

    def test_disabled_input_manager_returns_nothing_in_every_scheme(self):
        for raw in (0, 1, 2, 3):
            for query in QUERIES:
                with self.subTest(raw=raw, query=query):
                    self.assertEqual(self.invoke(self.patched, query, raw, 0xF10FF3F9, 0xF10FF3F9,
                                                 0xF10FF3F9, 0, 1, active=0), 0)


if __name__ == '__main__':
    unittest.main()
