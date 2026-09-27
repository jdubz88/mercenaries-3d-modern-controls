"""Reference behavior and static contracts for the look/aim payload, not ARM execution."""

import copy
import hashlib
import json
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.toolchain import find_llvm_objdump, require_arm_toolchain
from tools import build_patch, yaw_model
from tools.yaw_model import choose_rotation_x


ROOT = Path(__file__).resolve().parents[1]
ASSEMBLY = ROOT / "patch" / "right_stick_yaw.S"


def fixture_base():
    """Synthetic bytes at the real layout; no title code is a test fixture."""
    manifest = copy.deepcopy(build_patch.APPROVED_USA_REV1_MANIFEST)
    base = bytearray(manifest["code_size"])
    base[0x3D426C:0x3D4270] = bytes.fromhex("106a00ee")  # previous yaw hook stays stock
    for name in ("hook", "bss_end"):
        guard = manifest[name]
        offset = guard["file_offset"]
        base[offset:offset + 4] = bytes.fromhex(guard["original_hex"])
    manifest["code_sha256"] = hashlib.sha256(base).hexdigest()
    manifest["cave"]["sha256"] = hashlib.sha256(bytes(844)).hexdigest()
    return bytes(base), manifest


def ips_records(patch):
    records = []
    cursor = 5
    while patch[cursor:cursor + 3] != b"EOF":
        offset = int.from_bytes(patch[cursor:cursor + 3], "big")
        size = int.from_bytes(patch[cursor + 3:cursor + 5], "big")
        records.append((offset, patch[cursor + 5:cursor + 5 + size]))
        cursor += 5 + size
    return records


class YawModelTests(unittest.TestCase):
    def test_centered_stick_preserves_stock_abxy(self):
        for stock in (-32767, 0, 32767):
            for inverted in (False, True):
                self.assertEqual(choose_rotation_x(stock, 0, True, inverted), stock)

    def test_unavailable_provider_preserves_stock(self):
        self.assertEqual(choose_rotation_x(-32767, 80, False, False), -32767)

    def test_cstick_is_linear_and_symmetric(self):
        for sample, expected in ((1, 210), (40, 8400), (80, 16800), (156, 32760)):
            self.assertEqual(choose_rotation_x(-32767, sample, True, False), expected)
            self.assertEqual(choose_rotation_x(32767, -sample, True, False), -expected)

    def test_existing_horizontal_inversion_is_honored(self):
        self.assertEqual(choose_rotation_x(0, 40, True, True), -8400)
        self.assertEqual(choose_rotation_x(0, -156, True, True), 32760)

    def test_invalid_sample_preserves_stock(self):
        for sample in (-32768, -157, 157, 32767):
            self.assertEqual(choose_rotation_x(-32767, sample, True, False), -32767)


class ControlsModelTests(unittest.TestCase):
    STOCK = (0.125, -0.25, 0.375, -0.5)

    def choose(self, x, y, ready=True, inversion=0, type_c=True):
        choose = getattr(yaw_model, "choose_controls", None)
        self.assertTrue(callable(choose), "four-field reference model is missing")
        return choose(self.STOCK, x, y, ready, inversion, type_c)

    def test_provider_and_type_gates_preserve_all_distinct_stock_fields(self):
        self.assertEqual(self.choose(80, -80, ready=False), self.STOCK)
        self.assertEqual(self.choose(80, -80, type_c=False), self.STOCK)

    def test_each_centered_or_invalid_axis_preserves_its_own_rotation_and_aim(self):
        positive = struct.unpack("<f", bytes.fromhex("0641833e"))[0]
        for invalid in (0, -32768, -157, 157, 32767):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.choose(invalid, 40), (0.125, positive, 0.375, positive))
                self.assertEqual(self.choose(-40, invalid), (-positive, -0.25, -positive, -0.5))
                self.assertEqual(self.choose(invalid, invalid), self.STOCK)

    def test_signed_magnitudes_and_diagonals_use_native_float32_normalization(self):
        # Hand-checked IEEE754 results for signed * 210 * float32(0x38000100).
        for sample, bits in ((1, "a401d23b"), (40, "0641833e"),
                             (80, "0641033f"), (156, "00f27f3f")):
            with self.subTest(sample=sample):
                value = struct.unpack("<f", bytes.fromhex(bits))[0]
                self.assertEqual(self.choose(sample, -sample), (value, -value, value, -value))
                self.assertEqual(self.choose(-sample, sample), (-value, value, -value, value))

    def test_inversion_bits_are_independent_and_ignore_other_bits(self):
        x = struct.unpack("<f", bytes.fromhex("0641833e"))[0]
        y = struct.unpack("<f", bytes.fromhex("0641033f"))[0]
        for inversion, expected in ((0, (x, y)), (1, (x, -y)),
                                    (2, (-x, y)), (3, (-x, -y)), (252, (x, y))):
            with self.subTest(inversion=inversion):
                self.assertEqual(self.choose(40, 80, inversion=inversion), expected * 2)


class PayloadContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_arm_toolchain()
        cls.base, cls.manifest = fixture_base()
        cls.elf, cls.versions = build_patch.compile_payload(ASSEMBLY, cls.manifest)
        cls.payload = build_patch.extract_exec_payload(cls.elf, 0x00811CB4, 0x34C)
        cls.patch, cls.report = build_patch.build_artifacts(
            cls.base, cls.manifest, cls.elf, cls.versions
        )
        cls.blocks = None
        objdump = find_llvm_objdump()
        if objdump is None:
            return
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "payload.elf"
            elf_path.write_bytes(cls.elf)
            cls.disassembly = subprocess.check_output(
                [objdump, "-d", "--no-show-raw-insn", str(elf_path)], text=True
            )
        cls.blocks = {}
        for line in cls.disassembly.splitlines():
            label = re.match(r"[0-9a-f]+ <([^>]+)>:", line)
            if label:
                block = cls.blocks.setdefault(label[1], [])
            instruction = re.match(r"\s*[0-9a-f]+:\s+([a-z].*)", line)
            if instruction:
                block.append(" ".join(instruction[1].split("@")[0].split()))

    def require_disassembly(self):
        if self.blocks is None:
            self.skipTest('llvm-objdump is not available (install LLVM)')

    def test_a32_entry_saves_gprs_flags_fpscr_and_scratch_before_type_gate(self):
        self.require_disassembly()
        self.assertEqual(struct.unpack_from("<I", self.elf, 24)[0], 0x00811CB4)
        self.assertEqual(self.payload[:4], bytes.fromhex("ff5f2de9"))
        start = self.blocks["_start"]
        self.assertEqual(start[1:7], [
            "mrs r0, apsr", "vmrs r1, fpscr", "push {r0, r1}", "vpush {d1}",
            "ldrb r0, [r4, #0x5]", "cmp r0, #2",
        ])
        self.assertRegex(start[7], r"^bne .* <finish>$")
        # 56 GPR bytes + 8 status bytes + 8 d1 bytes = 72, aligned at BL.
        self.assertEqual(start[8], "mov r5, r4")

    def test_finish_restores_context_before_replay_and_exact_resume(self):
        self.require_disassembly()
        finish = self.blocks["finish"]
        self.assertEqual(finish[:-1], [
            "vpop {d1}", "pop {r0, r1}", "vmsr fpscr, r1", "msr APSR_nzcvq, r0",
            "pop {r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, lr}",
            "vldr s0, [r4, #24]",
        ])
        self.assertEqual(finish[-1], "b 0x4d43e4 <resume_site>")

    def test_both_axes_share_selected_entry_and_original_r0_inversion(self):
        self.require_disassembly()
        sample = self.blocks["sample"]
        self.assertEqual(sample[-2:], [
            "add r6, r0, r1, lsl #4", "ldr r8, [sp, #0x10]",
        ])
        # Per-axis fallback must continue to Y rather than discard the other axis.
        x = self.blocks["sample_x"]
        y = self.blocks["sample_y"]
        self.assertEqual(x[:2], ["ldrsh r0, [r6, #36]", "cmp r0, #0"])
        self.assertRegex(x[2], r"^beq .* <sample_y>$")
        self.assertRegex(x[5], r"^bhi .* <sample_y>$")
        self.assertEqual(y[:2], ["ldrsh r0, [r6, #38]", "cmp r0, #0"])
        self.assertRegex(y[2], r"^beq .* <finish>$")
        self.assertRegex(y[5], r"^bhi .* <finish>$")
        for instructions, bit, offsets in ((x, 2, (16, 24)), (y, 1, (20, 28))):
            self.assertEqual(instructions[3:5], ["add r1, r0, #156", "cmp r1, #312"])
            self.assertEqual(instructions[-9:], [
                "mov r1, #210", "mul r0, r1, r0", f"tst r8, #{bit}",
                "rsbne r0, r0, #0", "vmov s2, r0", "vcvt.f32.s32 s2, s2",
                "vmul.f32 s2, s2, s16", f"vstr s2, [r5, #{offsets[0]}]",
                f"vstr s2, [r5, #{offsets[1]}]",
            ])

    def test_only_allocated_section_is_text_inside_cave(self):
        shoff = struct.unpack_from("<I", self.elf, 32)[0]
        shentsize, shnum = struct.unpack_from("<HH", self.elf, 46)
        allocated = []
        for index in range(shnum):
            section = struct.unpack_from("<IIIIIIIIII", self.elf, shoff + index * shentsize)
            if section[2] & 2:
                allocated.append(section)
        self.assertEqual(len(allocated), 1)
        text = allocated[0]
        self.assertEqual(text[2], 6)  # SHF_ALLOC | SHF_EXECINSTR
        self.assertEqual(text[3], 0x00811CB4)
        self.assertLessEqual(text[3] + text[5], 0x00812000)

    def test_payload_fits_and_contains_padded_service_name(self):
        self.assertLessEqual(len(self.payload), 0x34C)
        self.assertIn(b"ir:rst\x00\x00", self.payload)

    def test_patch_touches_only_three_records_with_exact_branch_target(self):
        records = ips_records(self.patch)
        self.assertEqual([offset for offset, _ in records], [0x48, 0x3D43E0, 0x711CB4])
        self.assertEqual(records[0][1], bytes.fromhex("40da9200"))
        branch = struct.unpack("<I", records[1][1])[0]
        self.assertEqual(branch >> 24, 0xEA)  # unconditional B, not BL
        self.assertEqual(0x004D43E0 + 8 + (branch & 0xFFFFFF) * 4, 0x00811CB4)
        self.assertEqual(records[2][1], self.payload)
        patched = build_patch.apply_ips(self.base, self.patch)
        self.assertEqual(patched[0x3D426C:0x3D4270], bytes.fromhex("106a00ee"))
        cursor = 0
        for offset, replacement in records:
            self.assertEqual(patched[cursor:offset], self.base[cursor:offset])
            cursor = offset + len(replacement)
        self.assertEqual(patched[cursor:], self.base[cursor:])

    def test_report_proves_input_signatures_toolchain_and_every_replacement(self):
        report = self.report
        self.assertEqual(report["input"], {
            "size": len(self.base), "sha256": hashlib.sha256(self.base).hexdigest()
        })
        self.assertEqual(report["original_signatures"], {
            "hook": "060a94ed", "bss_end": "f4d99200",
            "cave_sha256": hashlib.sha256(bytes(844)).hexdigest(),
        })
        self.assertIn("clang", report["tool_versions"]["clang"].lower())
        self.assertIn("lld", report["tool_versions"]["ld.lld"].lower())
        self.assertEqual(report["payload"], {
            "guest_va": 0x00811CB4, "size": len(self.payload),
            "sha256": hashlib.sha256(self.payload).hexdigest(),
        })
        self.assertEqual(report["record_count"], 3)
        for actual, (offset, replacement) in zip(report["records"], ips_records(self.patch)):
            self.assertEqual(actual, {
                "file_offset": offset, "size": len(replacement),
                "original_sha256": hashlib.sha256(self.base[offset:offset + len(replacement)]).hexdigest(),
                "replacement_sha256": hashlib.sha256(replacement).hexdigest(),
            })
        self.assertEqual(report["ips_sha256"], hashlib.sha256(self.patch).hexdigest())
        self.assertEqual(report["patched_code_sha256"], hashlib.sha256(
            build_patch.apply_ips(self.base, self.patch)
        ).hexdigest())

    def test_assembly_cli_keeps_production_destination_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.json"
            code = root / "code.bin"
            manifest.write_text(json.dumps(build_patch.APPROVED_USA_REV1_MANIFEST))
            code.write_bytes(b"protected code")
            with self.assertRaisesRegex(build_patch.PatchError, "approved artifact path"):
                build_patch.main([
                    "--manifest", str(manifest), "--code", str(code),
                    "--assembly", str(ASSEMBLY), "--output", str(root / "out.ips"),
                    "--report", str(root / "report.json"),
                ])
            self.assertEqual(code.read_bytes(), b"protected code")
            self.assertFalse((root / "out.ips").exists())
            self.assertFalse((root / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
