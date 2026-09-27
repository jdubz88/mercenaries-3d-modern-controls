"""Execute the Modern-menu payload's contextual gate in the restricted A32 helper.

The menu build keeps stock Type C intact: only the raw Modern choice (+7 == 3)
may change contextual prompts or input. This checks linked machine code, not
gameplay.
"""
import json
from pathlib import Path
import unittest

from tests.test_modern_actions import (CONTEXT_INPUT_RETURNS, CONTEXT_UI_RETURNS,
                                       NATIVE_BUTTON_UNION, elf_symbols, run_helper)
from tests.toolchain import require_arm_toolchain
from tools import build_menu_patch as builder

ROOT = Path(__file__).resolve().parents[1]
MAIN = 0x00811CB4
RESUME, POP = 0x0049CC64, 0x0049CC74


class MenuContextGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        ranges = builder.APPROVED_MANIFEST['ranges']
        cls.elf, _ = builder.compile_payload(ROOT / 'patch/menu_controls.S', ranges, plan['definitions'])
        fragments = builder.extract_fragments(cls.elf, ranges, MAIN)
        cls.payload = next(item['data'] for item in fragments if item['section'] == '.text.main')
        cls.symbols = elf_symbols(cls.elf)

    def context_action(self, raw, native, held=0, slot=0, return_pc=0x49D30C):
        base = 0x70000000
        control = base + 0x140 + slot * 0x78
        regs = [0xA0000000 + i for i in range(16)]
        regs[0], regs[1], regs[14] = base, slot, 0xFFFFFFFF
        memory = {control + 5: native, control + 7: raw,
                  base + slot * 0x90 + 0x8C: held, regs[13] + 12: return_pc}
        # Poison the other slot so a wrong slot stride is visible.
        other = base + 0x140 + (1 - slot) * 0x78
        memory.update({other + 5: 2, other + 7: 3 - raw if raw in (0, 3) else 3,
                       base + (1 - slot) * 0x90 + 0x8C: NATIVE_BUTTON_UNION})
        before = memory.copy()
        result = run_helper(self.payload, self.symbols['modern_context_action'], regs, memory,
                            tails=(RESUME, POP), scratch=(0, 1, 2, 3))
        self.assertEqual(memory, before)
        self.assertEqual(result[4:15], regs[4:15], 'active caller frame must stay intact')
        return result

    def test_stock_type_c_and_other_stock_types_resume_native_resolver_unchanged(self):
        # Native +5 is 2 for both stock Type C and Modern; only raw +7 decides.
        for raw, native in ((0, 0), (1, 1), (2, 2), (4, 2), (255, 2)):
            for return_pc in CONTEXT_UI_RETURNS + CONTEXT_INPUT_RETURNS:
                for slot in (0, 1):
                    for held in (0, 0x100, 0x40, 0x2000, NATIVE_BUTTON_UNION):
                        with self.subTest(raw=raw, return_pc=hex(return_pc), slot=slot, held=hex(held)):
                            result = self.context_action(raw, native, held, slot, return_pc)
                            self.assertEqual(result[:2], [0x70000000, slot])
                            self.assertEqual(result[15], RESUME)

    def test_modern_prompts_keep_a_glyph_and_input_yields_to_aim(self):
        for return_pc in CONTEXT_UI_RETURNS + CONTEXT_INPUT_RETURNS:
            for slot in (0, 1):
                for held in (0, 0x2000, 0x200, 0x100, 0x40, 0x2140, 0x80000180, NATIVE_BUTTON_UNION):
                    with self.subTest(return_pc=hex(return_pc), slot=slot, held=hex(held)):
                        result = self.context_action(3, 2, held, slot, return_pc)
                        blocked = return_pc in CONTEXT_INPUT_RETURNS and bool(held & 0x100)
                        self.assertEqual(result[0], 0xFFFFFFFF if blocked else 0x2000)
                        self.assertEqual(result[15], POP)

    def test_branch_exits_are_direct_and_exact(self):
        address = self.symbols['modern_context_action']
        words = [int.from_bytes(self.payload[address - MAIN + 4 * i:address - MAIN + 4 * i + 4], 'little')
                 for i in range(14)]
        exits = []
        for index, word in enumerate(words):
            if word & 0x0F000000 == 0x0A000000:
                delta = word & 0xFFFFFF
                delta -= 0x1000000 if delta & 0x800000 else 0
                exits.append((word >> 28, address + 4 * index + 8 + 4 * delta))
        self.assertEqual(exits, [(1, RESUME), (14, POP)])


class NativeTargetTests(unittest.TestCase):
    def test_production_definitions_are_the_pinned_native_instructions(self):
        original = ROOT / 'private/usa-rev1/code.bin'
        if not original.is_file():
            self.skipTest('private original executable is not available')
        base = original.read_bytes()
        definitions = json.loads((ROOT / 'patch/menu-sites.json').read_text())['definitions']
        builder.validate_definitions(base, definitions)
        # Regression: 0x809414 is a literal-pool word, not the srv helper.
        for name, wrong in (('get_service_handle', 0x809414), ('native_label_set', 0x4D2260)):
            with self.subTest(name=name), self.assertRaises(builder.core.PatchError):
                builder.validate_definitions(base, {**definitions, name: wrong})
        with self.assertRaises(builder.core.PatchError):
            builder.validate_definitions(base, {**definitions, 'extra': 0x100000})

    def test_linked_service_call_reaches_the_proven_helper(self):
        require_arm_toolchain()
        plan = json.loads((ROOT / 'patch/menu-sites.json').read_text())
        elf, _ = builder.compile_payload(ROOT / 'patch/menu_controls.S',
                                         builder.APPROVED_MANIFEST['ranges'], plan['definitions'])
        payload = next(item['data'] for item in builder.extract_fragments(
            elf, builder.APPROVED_MANIFEST['ranges'], MAIN) if item['section'] == '.text.main')
        start = elf_symbols(elf)['init_irrst'] - MAIN
        targets = []
        for offset in range(start, start + 0x100, 4):
            word = int.from_bytes(payload[offset:offset + 4], 'little')
            if word & 0x0F000000 == 0x0B000000:
                delta = word & 0xFFFFFF
                delta -= 0x1000000 if delta & 0x800000 else 0
                targets.append(MAIN + offset + 8 + 4 * delta)
        self.assertIn(builder.core.APPROVED_USA_REV1_MANIFEST['service_helper_va'], targets)
        self.assertEqual(builder.core.APPROVED_USA_REV1_MANIFEST['service_helper_va'], 0x809514)


if __name__ == '__main__':
    unittest.main()
