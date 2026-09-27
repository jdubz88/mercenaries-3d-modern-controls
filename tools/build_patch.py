#!/usr/bin/env python3
"""Build a guarded IPS patch for the US Mercenaries revision 1 code binary."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path


class PatchError(ValueError):
    """Raised when an input cannot safely produce this version-locked patch."""


APPROVED_USA_REV1_MANIFEST = {
    "title_id": "0004000000035900",
    "code_size": 8216576,
    "code_sha256": "374f6878d5c032c9a40be8cd9d138aab4c47a5a70f5202c0e7afea8457fcea2b",
    "text_base": 1048576,
    "hook": {"guest_va": 5063648, "file_offset": 4015072, "original_hex": "060a94ed"},
    "bss_end": {"file_offset": 72, "original_hex": "f4d99200", "replacement_hex": "40da9200"},
    "cave": {
        "guest_va": 8461492,
        "file_offset": 7412916,
        "capacity": 844,
        "sha256": "c38ddce4c7d430b93408979c091f901ac3e5cbb112fdef114e87b683b09ef8ff",
    },
    "resume_va": 5063652,
    "state_va": 9624064,
    "map_va": 335536128,
    "service_helper_va": 8426772,
}
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_ARTIFACT_ROOT = (REPOSITORY_ROOT / "private" / "build" / "right-stick-yaw").resolve()


def validate_production_manifest(manifest: dict) -> None:
    """Reject every CLI manifest other than the approved USA Rev 1 guard set."""
    if manifest != APPROVED_USA_REV1_MANIFEST:
        raise PatchError("manifest is not the approved USA Rev 1 manifest")


def _hex_bytes(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise PatchError(f"manifest {field} must be hexadecimal text")
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise PatchError(f"manifest {field} is not valid hexadecimal") from error


def _slice(data: bytes, offset: object, size: int, field: str) -> bytes:
    if not isinstance(offset, int) or offset < 0 or offset + size > len(data):
        raise PatchError(f"{field} is outside the code file")
    return data[offset : offset + size]


def validate_base(data: bytes, manifest: dict) -> None:
    """Confirm that *data* is exactly the version guarded by *manifest*."""
    if not isinstance(manifest, dict):
        raise PatchError("manifest must be an object")
    if len(data) != manifest.get("code_size"):
        raise PatchError("code size does not match manifest")

    try:
        hook = manifest["hook"]
        bss_end = manifest["bss_end"]
        cave = manifest["cave"]
    except KeyError as error:
        raise PatchError(f"manifest is missing {error.args[0]}") from error
    if not all(isinstance(item, dict) for item in (hook, bss_end, cave)):
        raise PatchError("manifest guard entries must be objects")

    signatures = manifest.get("signatures", [])
    if not isinstance(signatures, list):
        raise PatchError("manifest signatures must be a list")
    guards = list(signatures) + [
        {"file_offset": hook.get("file_offset"), "original_hex": hook.get("original_hex")},
        {"file_offset": bss_end.get("file_offset"), "original_hex": bss_end.get("original_hex")},
    ]
    for guard in guards:
        if not isinstance(guard, dict):
            raise PatchError("manifest signature must be an object")
        expected = _hex_bytes(guard.get("original_hex"), "signature original_hex")
        actual = _slice(data, guard.get("file_offset"), len(expected), "signature")
        if actual != expected:
            raise PatchError("signature does not match manifest")

    capacity = cave.get("capacity")
    if not isinstance(capacity, int) or capacity < 1:
        raise PatchError("manifest cave capacity must be positive")
    cave_bytes = _slice(data, cave.get("file_offset"), capacity, "cave")
    expected_cave_hash = cave.get("sha256")
    if not isinstance(expected_cave_hash, str) or hashlib.sha256(cave_bytes).hexdigest() != expected_cave_hash:
        raise PatchError("cave does not match manifest")

    expected_hash = manifest.get("code_sha256")
    if not isinstance(expected_hash, str) or hashlib.sha256(data).hexdigest() != expected_hash:
        raise PatchError("code SHA-256 does not match manifest")


def encode_arm_branch(source_va: int, target_va: int, link: bool = False) -> bytes:
    """Encode an A32 B or BL instruction from *source_va* to *target_va*."""
    if not isinstance(source_va, int) or not isinstance(target_va, int):
        raise PatchError("A32 branch addresses must be integers")
    delta = target_va - (source_va + 8)
    if source_va % 4 or target_va % 4 or delta % 4:
        raise PatchError("A32 branch addresses must be word-aligned")
    if not -(1 << 25) <= delta < (1 << 25):
        raise PatchError("A32 branch target is out of range")
    opcode = 0xEB000000 if link else 0xEA000000
    return struct.pack("<I", opcode | ((delta >> 2) & 0x00FFFFFF))


def extract_exec_payload(elf: bytes, expected_va: int, max_size: int) -> bytes:
    """Extract the one executable ELF32 ARM load segment at *expected_va*."""
    if not isinstance(expected_va, int) or not 0 <= expected_va <= 0xFFFFFFFF or expected_va % 4:
        raise PatchError("expected ELF address must be a word-aligned 32-bit guest address")
    if not isinstance(max_size, int) or max_size < 1:
        raise PatchError("ELF cave capacity must be a positive integer")
    if len(elf) < 52:
        raise PatchError("ELF32 header is truncated")
    try:
        fields = struct.unpack_from("<16sHHIIIIIHHHHHH", elf)
    except struct.error as error:
        raise PatchError("ELF32 header is invalid") from error
    ident, elf_type, machine, _, entry_va, phoff, _, _, ehsize, phentsize, phnum, *_ = fields
    if ident[:4] != b"\x7fELF" or ident[4:7] != bytes((1, 1, 1)):
        raise PatchError("input is not a little-endian ELF32 file")
    if elf_type != 2:
        raise PatchError("ELF file is not ET_EXEC")
    if machine != 40:
        raise PatchError("ELF file is not ARM")
    if entry_va != expected_va or entry_va % 4:
        raise PatchError(
            f"ELF entry address {entry_va:#x} is incompatible with A32 cave address {expected_va:#x}"
        )
    if ehsize != 52 or phentsize != 32:
        raise PatchError("ELF32 program header layout is invalid")
    if phoff > len(elf) or phnum > (len(elf) - phoff) // phentsize:
        raise PatchError("ELF32 program headers are truncated")

    matches = []
    additional_loads = []
    for index in range(phnum):
        try:
            p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(
                "<IIIIIIII", elf, phoff + index * phentsize
            )
        except struct.error as error:
            raise PatchError("ELF32 program header is invalid") from error
        if p_type == 1 and p_vaddr == expected_va and p_flags & 1:
            matches.append((p_offset, p_filesz, p_memsz))
        elif p_type == 1:
            additional_loads.append((p_offset, p_filesz, p_memsz, p_flags))
    if len(matches) != 1:
        raise PatchError("expected exactly one executable PT_LOAD segment")
    header_end = phoff + phnum * phentsize
    for p_offset, p_filesz, p_memsz, p_flags in additional_loads:
        if p_filesz == p_memsz == 0:
            continue
        # ld.lld maps the contiguous ELF/program headers read-only. Those exact
        # bytes are metadata; any other load would silently lose data or BSS.
        if (p_offset == 0 and p_flags == 4 and phoff == ehsize
                and p_filesz == p_memsz == header_end):
            continue
        raise PatchError("additional PT_LOAD contains data or memory outside the payload")
    p_offset, p_filesz, p_memsz = matches[0]
    if p_filesz != p_memsz:
        raise PatchError("PT_LOAD p_filesz must equal p_memsz")
    if not 1 <= p_filesz <= max_size:
        raise PatchError("PT_LOAD payload size is outside the cave capacity")
    if p_offset > len(elf) or p_filesz > len(elf) - p_offset:
        raise PatchError("PT_LOAD payload is truncated")
    return elf[p_offset : p_offset + p_filesz]


def compile_payload(assembly: Path, manifest: dict) -> tuple[bytes, dict[str, str]]:
    """Compile the A32 source and link at the manifest's exact guest addresses."""
    def run(command: list[str]) -> str:
        try:
            return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as error:
            detail = error.stderr if isinstance(error, subprocess.CalledProcessError) else str(error)
            raise PatchError(f"payload tool failed ({command[0]}): {detail}") from error

    versions = {tool: run([tool, "--version"]) for tool in ("clang", "ld.lld")}
    with tempfile.TemporaryDirectory(prefix="mercenaries-arm-") as directory:
        obj = Path(directory) / "payload.o"
        elf = Path(directory) / "payload.elf"
        run([
            "clang", "--target=armv6k-none-eabi", "-march=armv6k", "-marm",
            "-I", str(assembly.parent), "-c", str(assembly), "-o", str(obj),
        ])
        run([
            "ld.lld", "-m", "armelf", f"-Ttext=0x{manifest['cave']['guest_va']:08X}",
            "--entry=_start", f"--defsym=resume_site=0x{manifest['resume_va']:08X}",
            f"--defsym=get_service_handle=0x{manifest['service_helper_va']:08X}",
            str(obj), "-o", str(elf),
        ])
        result = elf.read_bytes()
        extract_exec_payload(result, manifest["cave"]["guest_va"], manifest["cave"]["capacity"])
        return result, versions


def build_artifacts(
    base: bytes, manifest: dict, elf: bytes, tool_versions: dict[str, str] | None = None,
) -> tuple[bytes, dict]:
    """Build and dry-run the patch in memory; CLI publication stays version locked."""
    validate_base(base, manifest)
    cave, hook, bss_end = (manifest[name] for name in ("cave", "hook", "bss_end"))
    payload = extract_exec_payload(elf, cave["guest_va"], cave["capacity"])
    branch = encode_arm_branch(hook["guest_va"], cave["guest_va"], link=False)
    replacement = _hex_bytes(bss_end["replacement_hex"], "bss_end replacement_hex")
    records = sorted([
        (bss_end["file_offset"], replacement),
        (hook["file_offset"], branch),
        (cave["file_offset"], payload),
    ], key=lambda record: record[0])
    patch = encode_ips(records)
    patched = apply_ips(base, patch)
    for offset, expected in records:
        if patched[offset:offset + len(expected)] != expected:
            raise PatchError(f"internal IPS verification failed at {offset:#x}")
    digest = lambda data: hashlib.sha256(data).hexdigest()
    report = {
        "title_id": manifest.get("title_id"),
        "input": {"size": len(base), "sha256": digest(base)},
        "original_signatures": {
            "hook": _slice(base, hook["file_offset"], 4, "hook").hex(),
            "bss_end": _slice(base, bss_end["file_offset"], 4, "bss_end").hex(),
            "cave_sha256": digest(_slice(base, cave["file_offset"], cave["capacity"], "cave")),
        },
        "tool_versions": tool_versions if tool_versions is not None else {
            "provenance": "prebuilt ELF; compiler and linker versions unknown",
        },
        "payload": {"guest_va": cave["guest_va"], "size": len(payload), "sha256": digest(payload)},
        "record_count": len(records),
        "records": [
            {
                "file_offset": offset, "size": len(data),
                "original_sha256": digest(base[offset:offset + len(data)]),
                "replacement_sha256": digest(data),
            }
            for offset, data in records
        ],
        "ips_sha256": digest(patch),
        "patched_code_sha256": digest(patched),
    }
    return patch, report


def validate_records(records: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """Validate IPS record ordering and intrinsic IPS limits."""
    previous_end = -1
    checked = []
    for offset, payload in records:
        if not isinstance(offset, int) or not 0 <= offset <= 0xFFFFFF:
            raise PatchError("IPS record offset is outside the 24-bit range")
        if not isinstance(payload, bytes):
            raise PatchError("IPS record payload must be bytes")
        if not payload:
            raise PatchError("IPS record payload must be nonempty")
        if len(payload) > 0xFFFF:
            raise PatchError("IPS record payload cannot exceed 65535 bytes")
        if offset < previous_end:
            raise PatchError("IPS records overlap or are not sorted")
        previous_end = offset + len(payload)
        if offset == 0x454F46:
            raise PatchError("IPS record offset conflicts with EOF marker")
        checked.append((offset, payload))
    return checked


def encode_ips(records: list[tuple[int, bytes]]) -> bytes:
    """Encode sorted, non-overlapping IPS records without RLE records."""
    body = bytearray(b"PATCH")
    for offset, payload in validate_records(records):
        body += offset.to_bytes(3, "big")
        body += len(payload).to_bytes(2, "big")
        body += payload
    return bytes(body + b"EOF")


def apply_ips(base: bytes, patch: bytes) -> bytes:
    """Apply a non-RLE IPS patch, rejecting records outside the original base."""
    if not patch.startswith(b"PATCH"):
        raise PatchError("IPS patch is missing PATCH header")
    cursor = 5
    records = []
    while True:
        if cursor + 3 > len(patch):
            raise PatchError("IPS patch is truncated before EOF")
        if patch[cursor : cursor + 3] == b"EOF":
            if cursor + 3 != len(patch):
                raise PatchError("IPS patch has data after EOF")
            break
        offset = int.from_bytes(patch[cursor : cursor + 3], "big")
        cursor += 3
        if cursor + 2 > len(patch):
            raise PatchError("IPS record length is truncated")
        size = int.from_bytes(patch[cursor : cursor + 2], "big")
        cursor += 2
        if size == 0:
            raise PatchError("RLE IPS records are not supported")
        if cursor + size > len(patch):
            raise PatchError("IPS record payload is truncated")
        records.append((offset, patch[cursor : cursor + size]))
        cursor += size
    checked = validate_records(records)
    result = bytearray(base)
    for offset, payload in checked:
        if offset + len(payload) > len(base):
            raise PatchError("IPS record is outside the original file")
        result[offset : offset + len(payload)] = payload
    return bytes(result)


def _write_temp(target: Path, contents: bytes) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(contents)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


def _resolve_protected_input(path: Path, name: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise PatchError(f"could not resolve protected {name} input: {error}") from error
    if not resolved.is_file():
        raise PatchError(f"protected {name} input is not a regular file")
    return resolved


def _resolve_destination(path: Path, name: str) -> Path:
    try:
        resolved = path.resolve(strict=False)
    except OSError as error:
        raise PatchError(f"could not resolve {name} destination: {error}") from error
    if resolved.exists() and not resolved.is_file():
        raise PatchError(f"{name} destination is not a regular file")
    return resolved


def _paths_alias(first: Path, second: Path) -> bool:
    if first == second:
        return True
    try:
        return os.path.samefile(first, second)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise PatchError(f"could not compare protected paths: {error}") from error


def _preflight_protected_inputs(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    manifest_path = _resolve_protected_input(args.manifest, "manifest")
    code_path = _resolve_protected_input(args.code, "code")
    source_path = _resolve_protected_input(
        args.elf if args.elf is not None else args.assembly,
        "ELF" if args.elf is not None else "assembly",
    )
    return manifest_path, code_path, source_path


def _preflight_production_destinations(
    output_argument: Path,
    report_argument: Path,
    protected_inputs: tuple[Path, Path, Path],
) -> tuple[Path, Path]:
    output_path = _resolve_destination(output_argument, "IPS output")
    report_path = _resolve_destination(report_argument, "report")
    expected_output = PRODUCTION_ARTIFACT_ROOT / "code.ips"
    expected_report = PRODUCTION_ARTIFACT_ROOT / "build-report.json"
    if output_path != expected_output:
        raise PatchError(f"IPS output must resolve to approved artifact path: {expected_output}")
    if report_path != expected_report:
        raise PatchError(f"report must resolve to approved artifact path: {expected_report}")
    if _paths_alias(output_path, report_path):
        raise PatchError("IPS output and report destinations resolve to the same file")
    manifest_path, code_path, source_path = protected_inputs
    for destination_name, destination in (("IPS output", output_path), ("report", report_path)):
        for input_name, protected_input in (
            ("manifest", manifest_path),
            ("code", code_path),
            ("payload source", source_path),
        ):
            if _paths_alias(destination, protected_input):
                raise PatchError(f"{destination_name} destination aliases protected input: {input_name}")
    return output_path, report_path


def _backup_destination(target: Path) -> tuple[bool, Path | None]:
    if not target.exists():
        return False, None
    return True, _write_temp(target, target.read_bytes())


def _restore_destination(target: Path, existed: bool, backup: Path | None) -> None:
    if existed:
        if backup is None:
            raise PatchError("publication rollback backup is missing")
        os.replace(backup, target)
        return
    target.unlink(missing_ok=True)


def _publish_pair(output: Path, report: Path, patch: bytes, report_data: bytes) -> None:
    """Replace both outputs or restore their exact prior state after a failure."""
    temporary_output = temporary_report = backup_output = backup_report = None
    output_existed = report_existed = False
    publication_started = False
    recovery_paths: list[Path] = []
    try:
        temporary_output = _write_temp(output, patch)
        temporary_report = _write_temp(report, report_data)
        output_existed, backup_output = _backup_destination(output)
        report_existed, backup_report = _backup_destination(report)
        os.replace(temporary_output, output)
        temporary_output = None
        publication_started = True
        os.replace(temporary_report, report)
        temporary_report = None
    except OSError as error:
        if not publication_started:
            raise PatchError("could not preflight publication destinations") from error
        rollback_errors = []
        for target, existed, backup in (
            (output, output_existed, backup_output),
            (report, report_existed, backup_report),
        ):
            try:
                _restore_destination(target, existed, backup)
                if existed:
                    if target == output:
                        backup_output = None
                    else:
                        backup_report = None
            except (OSError, PatchError) as rollback_error:
                rollback_errors.append(rollback_error)
                if backup is not None and backup.exists():
                    recovery_paths.append(backup)
        if rollback_errors:
            paths = ", ".join(str(path) for path in recovery_paths)
            raise PatchError(
                f"publication failed and rollback could not restore prior outputs; "
                f"recovery paths preserved: {paths}"
            ) from error
        raise PatchError("publication failed; prior outputs were restored") from error
    finally:
        for temporary in (temporary_output, temporary_report, backup_output, backup_report):
            if temporary is not None:
                if temporary not in recovery_paths:
                    temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--code", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--elf", type=Path)
    source.add_argument("--assembly", type=Path)
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="must resolve to private/build/right-stick-yaw/code.ips",
    )
    parser.add_argument(
        "--report",
        required=True,
        type=Path,
        help="must resolve to private/build/right-stick-yaw/build-report.json",
    )
    args = parser.parse_args(argv)
    manifest_path, code_path, source_path = _preflight_protected_inputs(args)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PatchError(f"could not read manifest input: {error}") from error

    validate_production_manifest(manifest)
    output_path, report_path = _preflight_production_destinations(
        args.output, args.report, (manifest_path, code_path, source_path)
    )
    try:
        base = code_path.read_bytes()
    except OSError as error:
        raise PatchError(f"could not read builder input: {error}") from error
    validate_base(base, manifest)
    versions = None
    if args.assembly is not None:
        elf, versions = compile_payload(source_path, manifest)
    else:
        try:
            elf = source_path.read_bytes()
        except OSError as error:
            raise PatchError(f"could not read ELF input: {error}") from error
    patch, report_fields = build_artifacts(base, manifest, elf, versions)
    report = json.dumps(report_fields, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    with tempfile.TemporaryDirectory(prefix="mercenaries-ips-") as staging_directory:
        staging_path = Path(staging_directory)
        staged_output = staging_path / "patch.ips"
        staged_report = staging_path / "report.json"
        staged_output.write_bytes(patch)
        staged_report.write_bytes(report)
        _publish_pair(output_path, report_path, staged_output.read_bytes(), staged_report.read_bytes())
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PatchError as error:
        raise SystemExit(f"error: {error}")
