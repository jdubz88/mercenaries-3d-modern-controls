#!/usr/bin/env python3
"""Convert the built MODERN code.ips into a BPS patch for players (exefs/code.bps).

Why BPS: Rev 0 and Rev 1 of the game share title ID 0004000000035900, so an
IPS would silently patch the wrong revision. Azahar's BPS applier checks the
CRC32 of the source code first (core/file_sys/patch.cpp, "Unexpected source
hash" -> ErrorPatchesInvalidTitle), so a wrong revision is refused instead.

Azahar applies exefs/code.bps to the decompressed .code followed by zeroed .bss
pages, after zeroing the whole buffer; the patch therefore covers every byte of
the 0x7D6000-byte decompressed code (source size == target size) and the .bss
tail stays zero. Encoding uses only SourceRead and TargetRead actions and no
metadata (Azahar rejects metadata). If exefs/code.ips also exists, Azahar uses
the IPS instead (ncch_container.cpp patch order), so players must not keep both.

Input: the private decompressed Rev 1 code and the built IPS. The BPS contains
only our changed bytes plus copy instructions; no game code is included.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_menu_patch as menu
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
IPS = ROOT / 'private/build/menu-controls/code.ips'
OUTPUT = ROOT / 'private/build/menu-controls/code.bps'
MERGE_GAP = 1   # never merge: TargetRead carries only changed bytes, so the BPS holds no original game byte


def encode_number(value: int) -> bytes:
    """beat/BPS variable-length number (the inverse of Azahar's Stream::ReadNumber)."""
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value == 0:
            out.append(0x80 | low)
            return bytes(out)
        out.append(low)
        value -= 1


def changed_runs(source: bytes, target: bytes) -> list[tuple[int, int]]:
    runs, start = [], None
    for index, (a, b) in enumerate(zip(source, target)):
        if a != b and start is None:
            start = index
        elif a == b and start is not None:
            runs.append((start, index))
            start = None
    if start is not None:
        runs.append((start, len(target)))
    merged = []
    for run in runs:
        if merged and run[0] - merged[-1][1] < MERGE_GAP:
            merged[-1] = (merged[-1][0], run[1])
        else:
            merged.append(run)
    return merged


def encode_bps(source: bytes, target: bytes) -> bytes:
    if len(source) != len(target):
        raise core.PatchError('BPS source and target must be the same size for a code patch')
    out = bytearray(b'BPS1')
    out += encode_number(len(source)) + encode_number(len(target)) + encode_number(0)
    position = 0

    def action(mode: int, length: int) -> bytes:
        return encode_number(((length - 1) << 2) | mode)

    for start, end in changed_runs(source, target):
        if start > position:
            out += action(0, start - position)            # SourceRead: unchanged bytes
        out += action(1, end - start) + target[start:end]  # TargetRead: our bytes
        position = end
    if position < len(target):
        out += action(0, len(target) - position)
    out += struct.pack('<II', zlib.crc32(source), zlib.crc32(target))
    out += struct.pack('<I', zlib.crc32(bytes(out)))
    return bytes(out)


def apply_like_azahar(patch: bytes, buffer: bytes) -> bytes:
    """Independent BPS applier that mirrors Azahar's Bps::PatchApplier (for tests and the build check)."""
    def number(data, offset):
        value, shift = 0, 1
        while True:
            byte = data[offset]
            offset += 1
            value += (byte & 0x7F) * shift
            if byte & 0x80:
                return value, offset
            shift <<= 7
            value += shift

    if patch[:4] != b'BPS1':
        raise core.PatchError('invalid BPS magic')
    source_size, offset = number(patch, 4)
    target_size, offset = number(patch, offset)
    metadata_size, offset = number(patch, offset)
    if source_size > len(buffer) or target_size > len(buffer) or metadata_size != 0:
        raise core.PatchError('invalid BPS sizes')
    end = len(patch) - 12
    source_crc, target_crc = struct.unpack_from('<II', patch, end)
    if zlib.crc32(buffer[:source_size]) != source_crc:
        raise core.PatchError('unexpected source hash (wrong game revision)')
    source, target, write = bytes(buffer), bytearray(len(buffer)), 0
    while offset < end:
        data, offset = number(patch, offset)
        mode, length = data & 3, (data >> 2) + 1
        if mode == 0:
            target[write:write + length] = source[write:write + length]
        elif mode == 1:
            target[write:write + length] = patch[offset:offset + length]
            offset += length
        else:
            raise core.PatchError('unexpected BPS action')
        if write + length > len(target):
            raise core.PatchError('BPS action past the end')
        write += length
    if zlib.crc32(bytes(target[:target_size])) != target_crc:
        raise core.PatchError('unexpected target hash')
    return bytes(target)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--code', required=True, type=Path, help='private decompressed Rev 1 code.bin')
    args = parser.parse_args(argv)
    code = args.code.read_bytes()
    menu.validate_base(code, menu.APPROVED_MANIFEST)
    report = json.loads((IPS.parent / 'build-report.json').read_text())
    ips = IPS.read_bytes()
    if hashlib.sha256(ips).hexdigest() != report['ips_sha256']:
        raise core.PatchError('built IPS does not match its report')
    patched = core.apply_ips(code, ips)
    bps = encode_bps(code, patched)
    with_bss = code + bytes(0x10000)                  # Azahar appends zeroed .bss pages
    if apply_like_azahar(bps, with_bss) != patched + bytes(0x10000):
        raise core.PatchError('BPS does not reproduce the IPS result')
    OUTPUT.write_bytes(bps)
    result = {'bps': str(OUTPUT.relative_to(ROOT)), 'bytes': len(bps), 'sha256': hashlib.sha256(bps).hexdigest(),
              'from_ips_sha256': report['ips_sha256'], 'source_crc32': f'{zlib.crc32(code):08x}',
              'target_crc32': f'{zlib.crc32(patched):08x}'}
    (OUTPUT.parent / 'bps-report.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (core.PatchError, OSError, ValueError) as error:
        raise SystemExit(f'BPS build refused: {error}')
