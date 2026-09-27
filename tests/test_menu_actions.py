"""Execute complete native action queries from the private original and menu IPS.

The retail fixture stays private. Missing retail code skips integration; missing
candidate sources/builders fail. The limited A32 interpreter rejects calls,
stores, stack changes, and unsupported instructions rather than approximating
them. These checks establish native query behavior, not gameplay correctness.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest

from tests.toolchain import require_arm_toolchain
from tools import build_patch as core


ROOT = Path(__file__).resolve().parents[1]
CODE_BASE = 0x00100000
MANAGER_GLOBAL = 0x008BE7D8
QUERIES = {
    "quick_turn": 0x006F8934,
    "action_pressed": 0x006F8AB8,
    "action_held": 0x006F9AE8,
    "reload": 0x006F9B68,
    "heal": 0x006F9C40,
}


def run_query(code, address, registers, memory):
    """Execute actual A32 words, allowing only the query/helper instruction set."""
    regs = registers.copy()
    pc, zero = address, False

    def read(location, size):
        if location in memory:
            try:
                return sum(memory[location + index] << (8 * index) for index in range(size))
            except KeyError as error:
                raise AssertionError(f"incomplete fixture read at {location:#x}") from error
        offset = location - CODE_BASE
        if 0 <= offset <= len(code) - size:
            return int.from_bytes(code[offset:offset + size], "little")
        raise AssertionError(f"query read unmapped memory at {location:#x}")

    def put(destination, value):
        if destination not in (0, 1, 2, 3):
            raise AssertionError(f"leaf query clobbered preserved r{destination}")
        regs[destination] = value & 0xFFFFFFFF

    for _ in range(256):
        if pc == registers[14]:
            regs[15] = pc
            return regs
        offset = pc - CODE_BASE
        if pc % 4 or not 0 <= offset <= len(code) - 4:
            raise AssertionError(f"query escaped original/patched executable at {pc:#x}")
        word = struct.unpack_from("<I", code, offset)[0]
        condition = word >> 28
        if condition not in (0, 1, 14):
            raise AssertionError(f"unsupported condition at {pc:#x}: {word:#x}")
        execute = condition == 14 or (condition == 0 and zero) or (condition == 1 and not zero)
        regs[15] = pc + 8
        pc += 4
        if not execute:
            continue
        if word & 0x0FFFFFFF == 0x0320F000:  # architectural NOP
            continue
        if word & 0x0FFFFFF0 == 0x012FFF10:  # BX
            pc = regs[word & 15]
            continue
        if word & 0x0E000000 == 0x0A000000:
            if word & 0x01000000:
                raise AssertionError("leaf query unexpectedly makes a call")
            delta = word & 0xFFFFFF
            if delta & 0x800000:
                delta -= 0x1000000
            pc = regs[15] + delta * 4
            continue
        if word & 0x0F7000F0 == 0x015000D0:  # immediate, preindexed LDRSB
            if not word & 0x01000000 or word & 0x00200000:
                raise AssertionError("unexpected LDRSB writeback")
            delta = ((word >> 4) & 0xF0) | (word & 15)
            location = regs[(word >> 16) & 15] + (delta if word & 0x00800000 else -delta)
            value = read(location, 1)
            put((word >> 12) & 15, value - 256 if value & 128 else value)
            continue
        if word & 0x0F300000 == 0x05100000:  # immediate LDR/LDRB, no writeback
            delta = word & 0xFFF
            location = regs[(word >> 16) & 15] + (delta if word & 0x00800000 else -delta)
            value = read(location, 1 if word & 0x00400000 else 4)
            destination = (word >> 12) & 15
            if destination == 15:
                pc = value
            else:
                put(destination, value)
            continue
        if word & 0x0C000000:
            raise AssertionError(f"unsupported instruction or memory store: {word:#x}")
        if word & 0x02000000:
            operand = word & 255
            rotation = ((word >> 8) & 15) * 2
            operand = ((operand >> rotation) | (operand << ((32 - rotation) % 32))) & 0xFFFFFFFF
        else:
            if word & 0x10:
                raise AssertionError(f"unsupported register-specified shift: {word:#x}")
            operand = regs[word & 15]
            shift, kind = (word >> 7) & 31, (word >> 5) & 3
            if kind == 0:
                operand = (operand << shift) & 0xFFFFFFFF
            elif kind == 1:
                operand >>= shift or 32
            else:
                raise AssertionError(f"unsupported shift kind: {word:#x}")
        source, opcode = regs[(word >> 16) & 15], (word >> 21) & 15
        if opcode in (0, 8):
            value = source & operand
        elif opcode in (2, 10):
            value = (source - operand) & 0xFFFFFFFF
        elif opcode == 3:
            value = (operand - source) & 0xFFFFFFFF
        elif opcode in (4, 11):
            value = (source + operand) & 0xFFFFFFFF
        elif opcode == 12:
            value = source | operand
        elif opcode == 13:
            value = operand
        elif opcode == 14:
            value = source & ~operand
        elif opcode == 15:
            value = ~operand & 0xFFFFFFFF
        else:
            raise AssertionError(f"unsupported data operation: {word:#x}")
        if word & 0x00100000:
            zero = value == 0
        if opcode not in (8, 10, 11):
            put((word >> 12) & 15, value)
    raise AssertionError("native query did not return within the instruction limit")


class MenuNativeActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original = ROOT / "private/usa-rev1/code.bin"
        if not original.is_file():
            raise unittest.SkipTest("private original executable is not available")
        require_arm_toolchain()
        cls.original = original.read_bytes()
        if hashlib.sha256(cls.original).hexdigest() != core.APPROVED_USA_REV1_MANIFEST["code_sha256"]:
            raise AssertionError("private original executable has an unsupported identity")
        cls.patched = None

    def candidate(self):
        cls = type(self)
        if cls.patched is None:
            builder_path = ROOT / "tools/build_menu_patch.py"
            source = ROOT / "patch/menu_controls.S"
            sites_path = ROOT / "patch/menu-sites.json"
            for path in (builder_path, source, sites_path):
                self.assertTrue(path.is_file(), f"menu candidate component is missing: {path.name}")
            spec = importlib.util.spec_from_file_location("menu_action_builder", builder_path)
            builder = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(builder)
            description = json.loads(sites_path.read_text())
            manifest = builder.APPROVED_MANIFEST
            elf, versions = builder.compile_payload(source, manifest["ranges"],
                                                    description["definitions"])
            patch, _ = builder.build_artifacts(cls.original, manifest, elf,
                                               description["sites"], versions)
            cls.patched = core.apply_ips(cls.original, patch)
        return cls.patched

    def invoke(self, code, query, raw_type, held=0, pressed=0, slot=0, touch=0, active=1):
        base = 0x70000000
        memory = {base + offset: 0 for offset in range(0x400)}

        def write(address, value, width=4):
            for index in range(width):
                memory[address + index] = (value >> (index * 8)) & 255

        write(MANAGER_GLOBAL, base)
        write(base + 0x2A8, active, 1)
        # Poison the other player's state so a wrong slot computation is visible.
        other = 1 - slot
        write(base + other * 0x90 + 0x8C, 0xF10FF3F9)
        write(base + other * 0x90 + 0x94, 0xF10FF3F9)
        write(base + 0x140 + other * 0x78 + 5, 2, 1)
        write(base + 0x140 + other * 0x78 + 7, 3, 1)
        control = base + 0x140 + slot * 0x78
        write(control + 5, 2 if raw_type == 3 else raw_type, 1)
        write(control + 7, raw_type, 1)
        write(control + 0x5D, touch, 1)
        write(base + slot * 0x90 + 0x8C, held)
        write(base + slot * 0x90 + 0x94, pressed)
        before = memory.copy()
        registers = [0xA0000000 + index for index in range(16)]
        registers[0], registers[1], registers[14] = base, slot, 0xFFFFFFFF
        result = run_query(code, QUERIES[query], registers, memory)
        self.assertEqual(memory, before, "action queries must not rewrite native/menu input")
        self.assertEqual(result[4:15], registers[4:15], "leaf ABI and LR must be preserved")
        self.assertIn(result[0], (0, 1))
        return result[0]

    def test_original_query_oracle_exercises_real_stock_buttons_and_touch(self):
        # Literal stock expectations independently checked in the native routines.
        cases = [
            ("quick_turn", 0, 0x40000, 0x4000, 0, 1),
            ("quick_turn", 0, 0, 0x4000, 0, 0),
            ("quick_turn", 2, 0, 0x10, 0, 1),
            ("action_pressed", 0, 0, 0x8000, 0, 1),
            ("action_pressed", 2, 0, 0x2000, 0, 0),
            ("action_pressed", 2, 0, 0x200, 0, 1),
            ("action_held", 2, 0x200, 0, 0, 1),
            ("reload", 0, 0x200, 0x4000, 0, 1),
            ("reload", 0, 0x100, 0x4000, 0, 0),
            ("reload", 2, 0, 0x80, 0, 1),
            ("reload", 2, 0, 0, -1, 1),
            ("heal", 0, 0, 0x2000, 0, 1),
            ("heal", 2, 0, 0x2000, 0, 0),
        ]
        for slot in (0, 1):
            for query, raw_type, held, pressed, touch, wanted in cases:
                with self.subTest(slot=slot, query=query, raw_type=raw_type, held=held,
                                  pressed=pressed, touch=touch):
                    self.assertEqual(self.invoke(self.original, query, raw_type, held,
                                                 pressed, slot, touch), wanted)

    def test_a_b_c_full_native_query_results_remain_identical_to_stock(self):
        patched = self.candidate()
        held_cases = (0, 0x10, 0x40, 0x80, 0x100, 0x200, 0x1000, 0x2000,
                      0x4000, 0x8000, 0x40000, 0x44000, 0x300, 0x2100,
                      0x2040, 0xF040, 0xF10FF3F9)
        pressed_cases = (0, 0x10, 0x40, 0x80, 0x100, 0x200, 0x1000, 0x2000,
                         0x4000, 0x8000, 0x2200, 0xF000, 0xF10FF3F9)
        for raw_type in (0, 1, 2):
            for slot in (0, 1):
                for query in QUERIES:
                    for held in held_cases:
                        for pressed in pressed_cases:
                            with self.subTest(raw_type=raw_type, slot=slot, query=query,
                                              held=hex(held), pressed=hex(pressed)):
                                want = self.invoke(self.original, query, raw_type, held, pressed, slot)
                                self.assertEqual(self.invoke(patched, query, raw_type, held,
                                                             pressed, slot), want)

    def test_modern_faces_are_distinct_and_use_native_pressed_edges(self):
        patched = self.candidate()
        assignments = (("action_pressed", 0x2000), ("quick_turn", 0x4000),
                       ("reload", 0x8000), ("heal", 0x1000))
        for slot in (0, 1):
            for query, button in assignments:
                for pressed in (0, 0x1000, 0x2000, 0x4000, 0x8000):
                    with self.subTest(slot=slot, query=query, pressed=hex(pressed)):
                        self.assertEqual(self.invoke(patched, query, 3, pressed, pressed, slot),
                                         int(pressed == button))
                self.assertEqual(self.invoke(patched, query, 3, button, 0, slot), 0)
        for slot in (0, 1):
            self.assertEqual(self.invoke(patched, "action_held", 3, 0x2000, 0, slot), 1)
            self.assertEqual(self.invoke(patched, "action_held", 3, 0, 0, slot), 0)

    def test_modern_ready_owns_a_and_dpad_no_longer_aliases_face_actions(self):
        # MODERN D-pad is weapons/emotes: D-down is no longer a face-chord
        # modifier, and the old D-up quick-turn / D-left reload shortcuts are gone.
        patched = self.candidate()
        for slot in (0, 1):
            for query in ("action_pressed", "action_held"):
                for held, pressed, wanted in ((0x2100, 0x2000, 0), (0x2040, 0x2000, 1),
                                              (0x300, 0x200, 1), (0x2240, 0x2200, 1),
                                              (0x2000, 0x2000, 1), (0, 0, 0)):
                    with self.subTest(slot=slot, query=query, held=hex(held)):
                        self.assertEqual(self.invoke(patched, query, 3, held, pressed, slot), wanted)
            for query, button in (("quick_turn", 0x4000), ("reload", 0x8000), ("heal", 0x1000)):
                self.assertEqual(self.invoke(patched, query, 3, button | 0x40, button, slot), 1)
                self.assertEqual(self.invoke(patched, query, 3, button | 0x100, button, slot), 1)
            self.assertEqual(self.invoke(patched, "quick_turn", 3, 0x10, 0x10, slot), 0)
            self.assertEqual(self.invoke(patched, "reload", 3, 0x80, 0x80, slot), 0)

    def test_native_touch_reload_and_disabled_manager_gate_survive_all_layouts(self):
        patched = self.candidate()
        for raw_type in (0, 1, 2, 3):
            for slot in (0, 1):
                for touch in (-128, -1, 0, 1, 127):
                    for held in (0, 0x40, 0x100, 0x200, 0xF10FF3F9):
                        with self.subTest(raw_type=raw_type, slot=slot, touch=touch, held=hex(held)):
                            want = (int(touch != 0) if raw_type == 3 else
                                    self.invoke(self.original, "reload", raw_type, held, 0, slot, touch))
                            self.assertEqual(self.invoke(patched, "reload", raw_type, held,
                                                         0, slot, touch), want)
                for query in QUERIES:
                    self.assertEqual(self.invoke(patched, query, raw_type, 0xF10FF3F9,
                                                 0xF10FF3F9, slot, touch=1, active=0), 0)


if __name__ == "__main__":
    unittest.main()
