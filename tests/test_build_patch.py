import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.toolchain import require_arm_toolchain
from tools import build_patch

from tools.build_patch import (
    PatchError,
    apply_ips,
    encode_arm_branch,
    encode_ips,
    extract_exec_payload,
    main,
    validate_base,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_MANIFEST_PATH = PROJECT_ROOT / "patch" / "usa-rev1.json"


def production_manifest():
    return json.loads(PRODUCTION_MANIFEST_PATH.read_text(encoding="utf-8"))


def fixture_manifest(data, signatures=None):
    signatures = signatures or [(8, b"ABCD")]
    payload = bytearray(data)
    for offset, value in signatures:
        payload[offset : offset + len(value)] = value
    cave = bytes(payload[24:32])
    return {
        "title_id": "fixture",
        "code_size": len(payload),
        "code_sha256": hashlib.sha256(payload).hexdigest(),
        "text_base": 0x100000,
        "hook": {
            "guest_va": 0x100008,
            "file_offset": 8,
            "original_hex": signatures[0][1].hex(),
        },
        "bss_end": {
            "file_offset": 16,
            "original_hex": bytes(payload[16:20]).hex(),
            "replacement_hex": "01020304",
        },
        "cave": {
            "guest_va": 0x100018,
            "file_offset": 24,
            "capacity": len(cave),
            "sha256": hashlib.sha256(cave).hexdigest(),
        },
        "signatures": [
            {"file_offset": offset, "original_hex": value.hex()}
            for offset, value in signatures
        ],
        "resume_va": 0x10000C,
    }


def elf32_load(vaddr, payload, flags=5, memsz=None):
    offset = 0x100
    memsz = len(payload) if memsz is None else memsz
    ident = b"\x7fELF" + bytes([1, 1, 1]) + b"\x00" * 9
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        2,
        40,
        1,
        vaddr,
        52,
        0,
        0,
        52,
        32,
        1,
        0,
        0,
        0,
    )
    program = struct.pack(
        "<IIIIIIII",
        1,
        offset,
        vaddr,
        vaddr,
        len(payload),
        memsz,
        flags,
        0x1000,
    )
    return header + program + b"\x00" * (offset - len(header) - len(program)) + payload


def decode_arm_branch(source_va, encoded):
    instruction = struct.unpack("<I", encoded)[0]
    displacement = instruction & 0x00FFFFFF
    if displacement & 0x00800000:
        displacement -= 0x01000000
    return source_va + 8 + displacement * 4


def elf32_extra_load(file_offset, filesz, memsz, flags, vaddr=0x0092DA00):
    """One instruction plus a second load header; 116 bytes cover both headers."""
    elf = bytearray(elf32_load(0x00811CB4, bytes.fromhex("1eff2fe1")))
    struct.pack_into("<H", elf, 44, 2)
    struct.pack_into(
        "<IIIIIIII", elf, 84,
        1, file_offset, vaddr, vaddr, filesz, memsz, flags, 0x1000,
    )
    elf.extend(b"DATA")
    return bytes(elf)


class BaseValidationTests(unittest.TestCase):
    def test_accepts_exact_size_hash_and_guards(self):
        data = bytearray(b"\x00" * 64)
        manifest = fixture_manifest(data)
        validate_base(bytes(data[:8] + b"ABCD" + data[12:]), manifest)

    def test_rejects_wrong_size(self):
        data = bytearray(b"\x00" * 64)
        manifest = fixture_manifest(data)
        with self.assertRaisesRegex(PatchError, "size"):
            validate_base(bytes(data[:-1]), manifest)

    def test_rejects_wrong_hash_outside_guards(self):
        data = bytearray(b"\x00" * 64)
        manifest = fixture_manifest(data)
        data[8:12] = b"ABCD"
        data[40] = 1
        with self.assertRaisesRegex(PatchError, "SHA-256"):
            validate_base(bytes(data), manifest)

    def test_rejects_signature_mismatch_before_output(self):
        data = bytearray(b"\x00" * 64)
        manifest = fixture_manifest(data, signatures=[(8, b"ABCD")])
        data[8:12] = b"WXYZ"
        with self.assertRaisesRegex(PatchError, "signature"):
            validate_base(bytes(data), manifest)

    def test_rejects_cave_mismatch_before_hash(self):
        data = bytearray(b"\x00" * 64)
        manifest = fixture_manifest(data)
        data[8:12] = b"ABCD"
        data[24] = 1
        manifest["code_sha256"] = hashlib.sha256(data).hexdigest()
        with self.assertRaisesRegex(PatchError, "cave"):
            validate_base(bytes(data), manifest)


class ArmBranchTests(unittest.TestCase):
    def test_a32_branch_round_trips(self):
        encoded = encode_arm_branch(0x004D43E0, 0x00811CB4)
        self.assertEqual(decode_arm_branch(0x004D43E0, encoded), 0x00811CB4)

    def test_rejects_unaligned_addresses(self):
        with self.assertRaisesRegex(PatchError, "word-aligned"):
            encode_arm_branch(0x1001, 0x2000)

    def test_rejects_out_of_range_target(self):
        with self.assertRaisesRegex(PatchError, "out of range"):
            encode_arm_branch(0x100000, 0x2200000)


class ElfExtractionTests(unittest.TestCase):
    def test_extracts_only_the_requested_executable_load_segment(self):
        elf = elf32_load(0x00811CB4, b"payload")
        self.assertEqual(extract_exec_payload(elf, 0x00811CB4, 16), b"payload")

    def test_rejects_additional_data_executable_and_bss_loads(self):
        for flags, filesz, memsz in ((4, 4, 4), (6, 4, 4), (5, 4, 4), (6, 0, 16)):
            with self.subTest(flags=flags, filesz=filesz, memsz=memsz):
                elf = elf32_extra_load(0x104, filesz, memsz, flags)
                with self.assertRaisesRegex(PatchError, "additional PT_LOAD"):
                    extract_exec_payload(elf, 0x00811CB4, 16)

    def test_accepts_exact_read_only_elf_header_load(self):
        elf = elf32_extra_load(0, 116, 116, 4, vaddr=0x10000)
        self.assertEqual(extract_exec_payload(elf, 0x00811CB4, 16), bytes.fromhex("1eff2fe1"))

    def test_rejects_data_or_writable_memory_disguised_as_header_load(self):
        for offset, filesz, memsz, flags in (
            (0, 117, 117, 4), (0, 116, 117, 4), (1, 115, 115, 4),
            (0, 116, 116, 6), (0, 116, 116, 5),
        ):
            with self.subTest(offset=offset, filesz=filesz, memsz=memsz, flags=flags):
                elf = elf32_extra_load(offset, filesz, memsz, flags, vaddr=0x10000)
                with self.assertRaisesRegex(PatchError, "additional PT_LOAD"):
                    extract_exec_payload(elf, 0x00811CB4, 16)

    def test_accepts_empty_additional_load_without_dropping_payload_bytes(self):
        elf = elf32_extra_load(0x104, 0, 0, 6)
        self.assertEqual(extract_exec_payload(elf, 0x00811CB4, 16), bytes.fromhex("1eff2fe1"))

    def test_rejects_entry_that_cannot_be_reached_by_a32_cave_branch(self):
        cave_va = 0x00811CB4
        for entry_va in (cave_va + 4, cave_va | 1, 0):
            with self.subTest(entry_va=entry_va):
                elf = bytearray(elf32_load(cave_va, b"\xf0\x00\xf0\xe7\x00\x00\xa0\xe1"))
                struct.pack_into("<I", elf, 24, entry_va)
                with self.assertRaisesRegex(PatchError, "ELF entry.*address"):
                    extract_exec_payload(bytes(elf), cave_va, 8)

    def test_rejects_invalid_expected_guest_address(self):
        elf = elf32_load(0x00811CB4, b"payload")
        for expected_va in (-4, 0x100000000, 0x00811CB5):
            with self.subTest(expected_va=expected_va):
                with self.assertRaisesRegex(PatchError, "expected ELF address"):
                    extract_exec_payload(elf, expected_va, 16)

    def test_build_rejects_elf_entry_after_cave_start(self):
        base = bytearray(64)
        base[8:12] = b"ABCD"
        manifest = fixture_manifest(base)
        cave_va = manifest["cave"]["guest_va"]
        elf = bytearray(elf32_load(cave_va, b"\xf0\x00\xf0\xe7\x00\x00\xa0\xe1"))
        struct.pack_into("<I", elf, 24, cave_va + 4)

        with self.assertRaisesRegex(PatchError, "ELF entry.*address"):
            build_patch.build_artifacts(bytes(base), manifest, bytes(elf))

    def test_rejects_non_executable_or_mismatched_load_segment(self):
        with self.assertRaisesRegex(PatchError, "executable PT_LOAD"):
            extract_exec_payload(elf32_load(0x00811CB4, b"x", flags=4), 0x00811CB4, 16)
        with self.assertRaisesRegex(PatchError, "p_filesz"):
            extract_exec_payload(elf32_load(0x00811CB4, b"x", memsz=2), 0x00811CB4, 16)

    def test_rejects_wrong_elf_identity_or_machine(self):
        elf = bytearray(elf32_load(0x00811CB4, b"x"))
        elf[18:20] = struct.pack("<H", 3)
        with self.assertRaisesRegex(PatchError, "ARM"):
            extract_exec_payload(bytes(elf), 0x00811CB4, 16)
        with self.assertRaisesRegex(PatchError, "ELF32"):
            extract_exec_payload(b"not an elf", 0x00811CB4, 16)


class IpsTests(unittest.TestCase):
    def test_three_records_apply_exactly(self):
        patch = encode_ips([(0x08, b"AB"), (0x20, b"CD"), (0x30, b"EF")])
        result = apply_ips(b"\x00" * 64, patch)
        self.assertEqual(result[8:10] + result[32:34] + result[48:50], b"ABCDEF")

    def test_rejects_duplicate_or_overlapping_records(self):
        with self.assertRaisesRegex(PatchError, "overlap"):
            encode_ips([(8, b"AB"), (8, b"CD")])
        with self.assertRaisesRegex(PatchError, "overlap"):
            encode_ips([(8, b"ABCD"), (10, b"EF")])

    def test_rejects_records_that_run_past_the_base(self):
        patch = encode_ips([(63, b"AB")])
        with self.assertRaisesRegex(PatchError, "outside"):
            apply_ips(b"\x00" * 64, patch)

    def test_rejects_unsorted_empty_and_oversized_records(self):
        with self.assertRaisesRegex(PatchError, "sorted"):
            encode_ips([(9, b"A"), (8, b"B")])
        with self.assertRaisesRegex(PatchError, "nonempty"):
            encode_ips([(8, b"")])
        with self.assertRaisesRegex(PatchError, "65535"):
            encode_ips([(8, b"A" * 65536)])


class PayloadCompilationTests(unittest.TestCase):
    def test_assembly_include_resolves_beside_source_from_another_working_directory(self):
        require_arm_toolchain()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_dir = root / "source"
            source_dir.mkdir()
            working_dir = root / "other"
            working_dir.mkdir()
            assembly = source_dir / "wrapper.S"
            assembly.write_text('.include "body.S"\n', encoding="utf-8")
            (source_dir / "body.S").write_text(
                '.syntax unified\n.arm\n.section .text, "ax", %progbits\n'
                '.global _start\n_start:\n    bx lr\n',
                encoding="utf-8",
            )
            result = subprocess.run([
                sys.executable, "-c",
                "import json, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from tools.build_patch import compile_payload, extract_exec_payload\n"
                "manifest = json.loads(Path(sys.argv[3]).read_text())\n"
                "elf, _ = compile_payload(Path(sys.argv[2]), manifest)\n"
                "print(extract_exec_payload(elf, 0x00811CB4, 844).hex())\n",
                str(PROJECT_ROOT), str(assembly), str(PRODUCTION_MANIFEST_PATH),
            ], cwd=working_dir, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "1eff2fe1")


class CliTests(unittest.TestCase):
    def test_accepts_checked_in_manifest_and_rejects_previous_yaw_hook(self):
        current = production_manifest()
        build_patch.validate_production_manifest(current)
        current["hook"] = {"guest_va": 0x004D426C, "file_offset": 0x3D426C,
                           "original_hex": "106a00ee"}
        current["resume_va"] = 0x004D4270
        with self.assertRaisesRegex(PatchError, "approved USA Rev 1 manifest"):
            build_patch.validate_production_manifest(current)

    def test_invalid_base_leaves_no_output_or_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = root / "code.bin"
            manifest_path = root / "manifest.json"
            elf_path = root / "payload.elf"
            output = root / "out" / "patch.ips"
            report = root / "out" / "report.json"
            manifest = production_manifest()
            code.write_bytes(b"bad")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            elf_path.write_bytes(elf32_load(manifest["cave"]["guest_va"], b"x"))

            with self.assertRaises(PatchError):
                main([
                    "--manifest", str(manifest_path),
                    "--code", str(code),
                    "--elf", str(elf_path),
                    "--output", str(output),
                    "--report", str(report),
                ])

            self.assertFalse(output.exists())
            self.assertFalse(report.exists())

    def test_rejects_altered_production_manifest_fields_before_output(self):
        mutations = {
            "title_id": lambda manifest: manifest.__setitem__("title_id", "fixture"),
            "code_size": lambda manifest: manifest.__setitem__("code_size", 64),
            "code_sha256": lambda manifest: manifest.__setitem__("code_sha256", "0" * 64),
            "text_base": lambda manifest: manifest.__setitem__("text_base", 0),
            "hook": lambda manifest: manifest["hook"].__setitem__("guest_va", 0),
            "bss_end": lambda manifest: manifest["bss_end"].__setitem__("original_hex", "00000000"),
            "cave": lambda manifest: manifest["cave"].__setitem__("capacity", 843),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = root / "code.bin"
            elf_path = root / "payload.elf"
            code.write_bytes(b"bad")
            elf_path.write_bytes(elf32_load(0x00811CB4, b"x"))
            for field, mutate in mutations.items():
                with self.subTest(field=field):
                    manifest = production_manifest()
                    mutate(manifest)
                    manifest_path = root / f"{field}.json"
                    output = root / f"{field}.ips"
                    report = root / f"{field}.report.json"
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaisesRegex(PatchError, "approved USA Rev 1 manifest"):
                        main([
                            "--manifest", str(manifest_path),
                            "--code", str(code),
                            "--elf", str(elf_path),
                            "--output", str(output),
                            "--report", str(report),
                        ])
                    self.assertFalse(output.exists())
                    self.assertFalse(report.exists())

    def test_rejects_destination_alias_of_protected_input_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = root / "code.bin"
            manifest_path = root / "manifest.json"
            elf_path = root / "payload.elf"
            report = root / "report.json"
            output_alias = root / "output-alias.ips"
            code.write_bytes(b"original code")
            manifest_path.write_text(json.dumps(production_manifest()), encoding="utf-8")
            elf_path.write_bytes(b"elf")
            output_alias.symlink_to(code)

            with self.assertRaisesRegex(PatchError, "approved artifact path"):
                main([
                    "--manifest", str(manifest_path),
                    "--code", str(code),
                    "--elf", str(elf_path),
                    "--output", str(output_alias),
                    "--report", str(report),
                ])

            self.assertEqual(code.read_bytes(), b"original code")
            self.assertFalse(report.exists())

    def test_rejects_destinations_that_alias_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = root / "code.bin"
            manifest_path = root / "manifest.json"
            elf_path = root / "payload.elf"
            output = root / "patch.ips"
            report_alias = root / "report.json"
            code.write_bytes(b"code")
            manifest_path.write_text(json.dumps(production_manifest()), encoding="utf-8")
            elf_path.write_bytes(b"elf")
            report_alias.symlink_to(output)

            with self.assertRaisesRegex(PatchError, "approved artifact path"):
                main([
                    "--manifest", str(manifest_path),
                    "--code", str(code),
                    "--elf", str(elf_path),
                    "--output", str(output),
                    "--report", str(report_alias),
                ])

            self.assertFalse(output.exists())
            self.assertTrue(report_alias.is_symlink())

    def test_second_publication_failure_restores_prior_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "out" / "patch.ips"
            report = root / "out" / "report.json"
            output.parent.mkdir()
            output.write_bytes(b"old ips")
            report.write_bytes(b"old report")
            actual_replace = build_patch.os.replace
            calls = 0

            def fail_second_replace(source, destination):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("injected second publication failure")
                return actual_replace(source, destination)

            with mock.patch.object(build_patch.os, "replace", side_effect=fail_second_replace):
                with self.assertRaisesRegex(PatchError, "publication"):
                    build_patch._publish_pair(output, report, b"new ips", b"new report")

            self.assertEqual(output.read_bytes(), b"old ips")
            self.assertEqual(report.read_bytes(), b"old report")

    def test_rejects_destination_outside_approved_root_before_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code = root / "code.bin"
            manifest_path = root / "manifest.json"
            elf_path = root / "payload.elf"
            outside_output = root / "outside" / "code.ips"
            outside_report = root / "outside" / "build-report.json"
            code.write_bytes(b"protected code")
            manifest_path.write_text(json.dumps(production_manifest()), encoding="utf-8")
            elf_path.write_bytes(b"elf")

            with self.assertRaisesRegex(PatchError, "approved artifact path"):
                main([
                    "--manifest", str(manifest_path),
                    "--code", str(code),
                    "--elf", str(elf_path),
                    "--output", str(outside_output),
                    "--report", str(outside_report),
                ])

            self.assertEqual(code.read_bytes(), b"protected code")
            self.assertFalse(outside_output.exists())
            self.assertFalse(outside_report.exists())

    def test_rollback_failure_preserves_and_reports_ips_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "code.ips"
            report = root / "build-report.json"
            output.write_bytes(b"old ips")
            report.write_bytes(b"old report")
            actual_replace = build_patch.os.replace
            calls = 0

            def fail_report_publish_and_ips_restore(source, destination):
                nonlocal calls
                calls += 1
                if calls in (2, 3):
                    raise OSError("injected publication or IPS restoration failure")
                return actual_replace(source, destination)

            with mock.patch.object(build_patch.os, "replace", side_effect=fail_report_publish_and_ips_restore):
                with self.assertRaisesRegex(PatchError, "recovery path") as raised:
                    build_patch._publish_pair(output, report, b"new ips", b"new report")

            recovery_paths = [path for path in root.iterdir() if path.name.startswith(".code.ips.")]
            self.assertEqual(len(recovery_paths), 1)
            self.assertEqual(recovery_paths[0].read_bytes(), b"old ips")
            self.assertIn(str(recovery_paths[0]), str(raised.exception))


if __name__ == "__main__":
    unittest.main()
