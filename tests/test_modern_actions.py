"""Execute assembled action helpers in a deliberately small A32 test interpreter.

This checks the actual helper machine code, not gameplay, timing or the 3DS CPU.
The interpreter rejects stores, calls, stack modification and unsupported opcodes.
"""

import struct
import unittest
from pathlib import Path

from tests.toolchain import require_arm_toolchain
from tools import build_patch


ROOT = Path(__file__).resolve().parents[1]
ASSEMBLY = ROOT / "patch" / "modern_controls.S"
# All aligned direct callers of the resolver in the SHA-pinned USA Rev 1 image.
# The helper observes the original caller's saved return PC, not its current LR.
CONTEXT_UI_RETURNS = (0x49AEA8, 0x49B184)
CONTEXT_INPUT_RETURNS = (0x49CAF8, 0x49CB30, 0x49CB3C, 0x49CD70, 0x49CDB8,
                         0x49CDC4, 0x49CDD8, 0x49D30C, 0x49D358, 0x49D364, 0x49D378)
NATIVE_BUTTON_UNION = 0xF10FF3F9


def elf_symbols(elf):
    shoff = struct.unpack_from("<I", elf, 32)[0]
    stride, count = struct.unpack_from("<HH", elf, 46)
    sections = [struct.unpack_from("<10I", elf, shoff + stride * i) for i in range(count)]
    result = {}
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        table = elf[strings[4]:strings[4] + strings[5]]
        for offset in range(section[4], section[4] + section[5], section[9]):
            name, value, _, _, _, _ = struct.unpack_from("<IIIBBH", elf, offset)
            result[table[name:table.find(b"\0", name)].decode()] = value
    return result


def run_helper(payload, address, registers, memory, tails=(), scratch=(0, 1, 2)):
    """A32 AL/EQ/NE data processing, immediate LDR/LDRB, B and BX only."""
    regs = registers.copy()
    pc, zero = address, False
    cave = 0x00811CB4
    for _ in range(80):
        if pc == registers[14] or pc in tails:
            regs[15] = pc
            return regs
        if not cave <= pc <= cave + len(payload) - 4:
            raise AssertionError(f"helper escaped payload: {pc:#x}")
        word = struct.unpack_from("<I", payload, pc - cave)[0]
        condition = word >> 28
        if condition not in (0, 1, 14):
            raise AssertionError(f"unsupported condition: {word:#x}")
        execute = condition == 14 or (condition == 0 and zero) or (condition == 1 and not zero)
        regs[15] = pc + 8
        pc += 4
        if not execute:
            continue
        if word & 0x0FFFFFF0 == 0x012FFF10:
            pc = regs[word & 15]
            continue
        if word & 0x0E000000 == 0x0A000000:
            if word & 0x01000000:
                raise AssertionError("helper unexpectedly makes a call")
            offset = word & 0xFFFFFF
            offset -= 0x1000000 if offset & 0x800000 else 0
            pc = regs[15] + offset * 4
            continue
        if word & 0x0FF00000 in (0x05900000, 0x05D00000):
            location = regs[(word >> 16) & 15] + (word & 0xFFF)
            if cave <= location <= cave + len(payload) - 4:
                value = struct.unpack_from("<I", payload, location - cave)[0]
            else:
                value = memory[location]
            destination = (word >> 12) & 15
            regs[destination] = value & (255 if word & 0x00400000 else 0xFFFFFFFF)
            if destination == 15:
                pc = regs[15]
            continue
        if word & 0x0C000000:
            raise AssertionError(f"unsupported instruction or store: {word:#x}")
        if word & 0x02000000:
            operand = word & 255
            rotation = ((word >> 8) & 15) * 2
            operand = ((operand >> rotation) | (operand << ((32 - rotation) % 32))) & 0xFFFFFFFF
        else:
            if word & 0x70:
                raise AssertionError(f"unsupported register shift: {word:#x}")
            operand = (regs[word & 15] << ((word >> 7) & 31)) & 0xFFFFFFFF
        source = regs[(word >> 16) & 15]
        opcode = (word >> 21) & 15
        if opcode in (0, 8):
            value = source & operand
        elif opcode == 3:
            value = (operand - source) & 0xFFFFFFFF
        elif opcode == 4:
            value = (source + operand) & 0xFFFFFFFF
        elif opcode == 10:
            value = (source - operand) & 0xFFFFFFFF
        elif opcode == 12:
            value = source | operand
        elif opcode == 13:
            value = operand
        elif opcode == 15:
            value = operand ^ 0xFFFFFFFF
        else:
            raise AssertionError(f"unsupported data operation: {word:#x}")
        if word & 0x00100000:
            zero = value == 0
        if opcode not in (8, 10):
            destination = (word >> 12) & 15
            if destination not in scratch:
                raise AssertionError(f"helper clobbered preserved register r{destination}")
            regs[destination] = value
    raise AssertionError("helper did not return")


class ModernActionMachineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        source = ASSEMBLY if ASSEMBLY.exists() else ROOT / "patch" / "right_stick_yaw.S"
        cls.elf, _ = build_patch.compile_payload(source, build_patch.APPROVED_USA_REV1_MANIFEST)
        cls.payload = build_patch.extract_exec_payload(cls.elf, 0x00811CB4, 844)
        cls.symbols = elf_symbols(cls.elf)

    def invoke(self, symbol, held=0, pressed=0, slot=0):
        self.assertIn(symbol, self.symbols, "modern native-action helper is missing")
        base = 0x70000000
        sample = base + slot * 0x90
        memory = {0x008BE7D8: base, sample + 0x8C: held, sample + 0x94: pressed}
        before = memory.copy()
        regs = [0xA0000000 + i for i in range(16)]
        regs[0], regs[1], regs[14] = 0, sample, 0xFFFFFFFF
        if symbol == "modern_heal":
            regs[1] = slot
        result = run_helper(self.payload, self.symbols[symbol], regs, memory)
        self.assertEqual(memory, before, "native/menu input memory must remain unchanged")
        self.assertEqual(result[3:15], regs[3:15])
        self.assertIn(result[0], (0, 1))
        return result[0]

    def test_action_pressed_uses_edges_while_held_uses_level(self):
        self.assertEqual(self.invoke("modern_action_pressed", held=0x2000), 0)
        self.assertEqual(self.invoke("modern_action_held", held=0x2000), 1)
        self.assertEqual(self.invoke("modern_action_pressed", held=0x2000, pressed=0x2000), 1)
        self.assertEqual(self.invoke("modern_action_held"), 0)

    def test_ready_blocks_face_action_but_never_blocks_rt(self):
        for suffix in ("pressed", "held"):
            symbol = "modern_action_" + suffix
            for held, pressed, want in ((0x2100, 0x2000, 0), (0x300, 0x200, 1),
                                       (0x2300, 0x2200, 1), (0x100, 0, 0)):
                with self.subTest(symbol=symbol, held=held):
                    self.assertEqual(self.invoke(symbol, held, pressed), want)

    def test_dpad_down_owns_face_chords_without_blocking_rt(self):
        for suffix in ("pressed", "held"):
            self.assertEqual(self.invoke("modern_action_" + suffix, 0x2040, 0x2000), 0)
            self.assertEqual(self.invoke("modern_action_" + suffix, 0x2240, 0x2200), 1)
        for symbol, button in (("modern_reload", 0x8000), ("modern_quick_turn", 0x4000),
                               ("modern_heal", 0x1000)):
            self.assertEqual(self.invoke(symbol, 0x40 | button, button), 0)

    def test_each_face_action_is_distinct_and_edge_triggered(self):
        for symbol, button in (("modern_reload", 0x8000), ("modern_quick_turn", 0x4000),
                               ("modern_heal", 0x1000)):
            for candidate in (0, 0x1000, 0x2000, 0x4000, 0x8000):
                with self.subTest(symbol=symbol, candidate=candidate):
                    self.assertEqual(self.invoke(symbol, candidate, candidate), int(candidate == button))
            self.assertEqual(self.invoke(symbol, button, 0), 0)
            self.assertEqual(self.invoke(symbol, 0x100 | button, button), 1)

    def test_original_reload_and_quickturn_dpad_bindings_remain(self):
        self.assertEqual(self.invoke("modern_reload", 0x80, 0x80), 1)
        self.assertEqual(self.invoke("modern_quick_turn", 0x10, 0x10), 1)

    def test_heal_uses_requested_slot_and_releases_cleanly(self):
        self.assertEqual(self.invoke("modern_heal", 0x1000, 0x1000, slot=1), 1)
        self.assertEqual(self.invoke("modern_heal", 0, 0, slot=1), 0)

    def test_helpers_preserve_existing_analog_payload_and_fit_cave(self):
        self.assertIn("modern_action_pressed", self.symbols, "modern native-action helper is missing")
        elf, _ = build_patch.compile_payload(ROOT / "patch" / "right_stick_yaw.S",
                                              build_patch.APPROVED_USA_REV1_MANIFEST)
        original = build_patch.extract_exec_payload(elf, 0x00811CB4, 844)
        self.assertEqual(self.payload[:len(original)], original)
        self.assertGreater(len(self.payload), len(original))
        self.assertLessEqual(len(self.payload), 844)

    def context_action(self, control_type, held=0, slot=0, return_pc=0x49D30C):
        self.assertIn("modern_context_action", self.symbols,
                      "contextual action mask resolver helper is missing")
        base = 0x70000000
        regs = [0xA0000000 + i for i in range(16)]
        regs[0], regs[1], regs[14] = base, slot, 0xFFFFFFFF
        memory = {base + 0x140 + slot * 0x78 + 5: control_type,
                  base + slot * 0x90 + 0x8C: held, regs[13] + 12: return_pc}
        before = memory.copy()
        result = run_helper(self.payload, self.symbols["modern_context_action"], regs,
                            memory, tails=(0x0049CC64, 0x0049CC74), scratch=(0, 1, 2, 3))
        self.assertEqual(memory, before)
        self.assertEqual(result[4:15], regs[4:15], "active caller frame must stay intact")
        return result

    def test_context_action_returns_a_mask_to_original_pop_without_sampling_a(self):
        # The native caller owns pressed/held detection; this helper resolves a mask.
        for held in (0, 0x2000, 0x200):
            result = self.context_action(2, held)
            self.assertEqual(result[0], 0x2000)
            self.assertEqual(result[15], 0x0049CC74)

    def test_context_action_all_known_callers_keep_glyphs_and_suppress_owned_input(self):
        held_cases = (0, 0x2000, 0x100, 0x40, 0x2140, 0x80000180, NATIVE_BUTTON_UNION)
        for return_pc in CONTEXT_UI_RETURNS + CONTEXT_INPUT_RETURNS:
            self.assertEqual(bool(return_pc & 0x4000), return_pc in CONTEXT_INPUT_RETURNS)
            for slot in (0, 1):
                for held in held_cases:
                    with self.subTest(return_pc=hex(return_pc), slot=slot, held=hex(held)):
                        result = self.context_action(2, held, slot, return_pc)
                        blocked = return_pc in CONTEXT_INPUT_RETURNS and bool(held & 0x140)
                        self.assertEqual(result[0], 0xFFFFFFFF if blocked else 0x2000)
                        self.assertEqual(result[15], 0x0049CC74)
                        # Releasing the modifier restores A with the same saved caller PC.
                        self.assertEqual(self.context_action(2, 0x2000, slot, return_pc)[0], 0x2000)

    def test_blocked_context_mask_cannot_satisfy_native_hold_or_press_evaluator(self):
        # Producer 0x473DEC and its copy/OR history cannot create reserved bit 1.
        # Every subset of this union therefore fails the required full-mask match.
        self.assertEqual(NATIVE_BUTTON_UNION & 2, 0)
        for return_pc in CONTEXT_INPUT_RETURNS:
            mask = self.context_action(2, 0x100, return_pc=return_pc)[0]
            self.assertEqual(mask, 0xFFFFFFFF)
            self.assertTrue(mask & 2)
            for held in (0, 0x2000, 0x2140, 0x80000180, NATIVE_BUTTON_UNION):
                for pressed in (0, 0x2000, 0x80000080, NATIVE_BUTTON_UNION):
                    # 0x49CB3C hold and 0x49D364/0x49D378 press acceptance conditions.
                    self.assertFalse((held & mask) == mask)
                    self.assertFalse((held & mask) == mask and bool(pressed & mask))

    def test_context_action_other_types_resume_stock_with_unchanged_arguments(self):
        for return_pc in CONTEXT_UI_RETURNS + CONTEXT_INPUT_RETURNS:
            for control_type in (0, 1, 3, 255):
                for slot in (0, 1):
                    for held in (0, 0x100, 0x40, NATIVE_BUTTON_UNION):
                        with self.subTest(return_pc=hex(return_pc), control_type=control_type,
                                          slot=slot, held=hex(held)):
                            result = self.context_action(control_type, held, slot, return_pc)
                            self.assertEqual(result[:2], [0x70000000, slot])
                            self.assertEqual(result[15], 0x0049CC64)


if __name__ == "__main__":
    unittest.main()
