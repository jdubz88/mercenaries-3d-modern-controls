#!/usr/bin/env python3
"""Build the reviewed modern layout on the exact stock USA Rev 1 executable."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_ROOT = ROOT / 'private/build/modern-controls'
# Canonical JSON identity for the ten original-signature-checked Type C edits.
APPROVED_SITES_SHA256 = '09f5f0b6e2f04a77ebc9e74c6135610666a636a7d204d0cfe28caefc531ae9f5'


def validate_production_sites(sites: list[dict]) -> None:
    canonical = json.dumps(sites, sort_keys=True, separators=(',', ':')).encode()
    if hashlib.sha256(canonical).hexdigest() != APPROVED_SITES_SHA256:
        raise core.PatchError('modern action sites are not the reviewed production inventory')


def function_symbols(elf: bytes) -> dict[str, int]:
    """Read linked global function symbols; callers validate cave membership."""
    if len(elf) < 52:
        raise core.PatchError('ELF section header is truncated')
    shoff = struct.unpack_from('<I', elf, 32)[0]
    shentsize, shnum = struct.unpack_from('<HH', elf, 46)
    if shentsize != 40 or not shnum:
        raise core.PatchError('ELF has no supported section table')
    table = core._slice(elf, shoff, shnum * 40, 'ELF section table')
    sections = [struct.unpack_from('<10I', table, index * 40) for index in range(shnum)]
    symbols = {}
    for section in sections:
        if section[1] != 2:  # SHT_SYMTAB
            continue
        if section[9] != 16 or section[5] % 16 or section[6] >= shnum:
            raise core.PatchError('ELF symbol table layout is invalid')
        strings_section = sections[section[6]]
        if strings_section[1] != 3:
            raise core.PatchError('ELF symbol string table is invalid')
        strings = core._slice(elf, strings_section[4], strings_section[5], 'ELF strings')
        entries = core._slice(elf, section[4], section[5], 'ELF symbols')
        for offset in range(0, len(entries), 16):
            name, value, _, info, _, index = struct.unpack_from('<IIIBBH', entries, offset)
            if not index or info & 15 != 2 or info >> 4 != 1:
                continue
            if index >= shnum:
                raise core.PatchError('ELF function has no normal defining section')
            defining = sections[index]
            if defining[1] != 1 or defining[2] & 6 != 6 or value % 4:
                raise core.PatchError('ELF function is not defined in executable allocated code')
            if not defining[3] <= value or value + 4 > defining[3] + defining[5]:
                raise core.PatchError('ELF function instruction is outside its defining section')
            end = strings.find(b'\0', name)
            if name >= len(strings) or end < name:
                raise core.PatchError('ELF symbol name is invalid')
            try:
                label = strings[name:end].decode('ascii')
            except UnicodeDecodeError as error:
                raise core.PatchError('ELF symbol is not ASCII') from error
            if label in symbols:
                raise core.PatchError('ELF function symbol is ambiguous')
            symbols[label] = value
    return symbols


def build_modern_artifacts(base, manifest, elf, sites, tool_versions=None):
    baseline, report = core.build_artifacts(base, manifest, elf, tool_versions)
    base_result = core.apply_ips(base, baseline)
    records = [(item['file_offset'], base_result[item['file_offset']:item['file_offset'] + item['size']])
               for item in report['records']]
    symbols = function_symbols(elf)
    cave_va = manifest['cave']['guest_va']
    payload_size = report['payload']['size']
    details = []
    if not isinstance(sites, list) or not sites:
        raise core.PatchError('modern sites must be a nonempty list')
    for site in sites:
        if not isinstance(site, dict):
            raise core.PatchError('modern site must be an object')
        offset = site.get('file_offset')
        original = core._hex_bytes(site.get('original_hex'), 'modern original instruction')
        if len(original) != 4 or not isinstance(offset, int) or offset % 4:
            raise core.PatchError('modern site must be one aligned ARM instruction')
        if core._slice(base, offset, 4, 'modern site') != original:
            raise core.PatchError('modern site signature mismatch')
        has_bytes = 'replacement_hex' in site
        has_branch = 'branch_symbol' in site
        if has_bytes == has_branch:
            raise core.PatchError('modern site needs exactly one replacement type')
        if has_bytes:
            replacement = core._hex_bytes(site['replacement_hex'], 'modern replacement')
            if len(replacement) != 4 or 'condition' in site or 'link' in site:
                raise core.PatchError('literal modern replacement must be one instruction')
        else:
            label = site['branch_symbol']
            if not isinstance(label, str) or not label:
                raise core.PatchError('modern branch symbol must be nonempty text')
            target = symbols.get(label)
            if target is None or target % 4 or not cave_va <= target <= cave_va + payload_size - 4:
                raise core.PatchError('modern branch symbol is missing or outside payload')
            condition = site.get('condition', 'al')
            if condition not in ('eq', 'al') or site.get('link', False) is not False:
                raise core.PatchError('unsupported modern branch condition or link')
            encoded = core.encode_arm_branch(manifest['text_base'] + offset, target)
            word = struct.unpack('<I', encoded)[0]
            if condition == 'eq':
                word &= 0x0FFFFFFF
            replacement = struct.pack('<I', word)
        records.append((offset, replacement))
        details.append({**site, 'installed_hex': replacement.hex()})
    records.sort(key=lambda record: record[0])
    patch = core.encode_ips(records)  # also rejects collisions with the original three records
    result = core.apply_ips(base, patch)
    digest = lambda value: hashlib.sha256(value).hexdigest()
    report.update({
        'layout': 'modern-xbox-type-c', 'action_sites': details,
        'record_count': len(records),
        'records': [{'file_offset': offset, 'size': len(value),
                     'original_sha256': digest(base[offset:offset + len(value)]),
                     'replacement_sha256': digest(value)} for offset, value in records],
        'ips_sha256': digest(patch), 'patched_code_sha256': digest(result),
    })
    return patch, report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--code', required=True, type=Path)
    args = parser.parse_args(argv)
    code = core._resolve_protected_input(args.code, 'original code')
    manifest_path = ROOT / 'patch/usa-rev1.json'
    source = ROOT / 'patch/modern_controls.S'
    sites_path = ROOT / 'patch/modern-sites.json'
    manifest = json.loads(manifest_path.read_text())
    sites = json.loads(sites_path.read_text())
    core.validate_production_manifest(manifest)
    validate_production_sites(sites)
    protected = [code, manifest_path, sites_path, source, ROOT / 'patch/right_stick_yaw.S']
    output, report_path = ARTIFACT_ROOT / 'code.ips', ARTIFACT_ROOT / 'build-report.json'
    for destination in (output, report_path):
        if destination.resolve() != destination or any(core._paths_alias(destination, item) for item in protected):
            raise core.PatchError('modern output redirects or aliases a protected input')
    base = code.read_bytes()
    core.validate_base(base, manifest)
    elf, versions = core.compile_payload(source, manifest)
    patch, report = build_modern_artifacts(base, manifest, elf, sites, versions)
    report['source_sha256'] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in protected[1:]}
    core._publish_pair(output, report_path, patch, (json.dumps(report, indent=2) + '\n').encode())
    print(json.dumps({'ips': str(output), 'sha256': report['ips_sha256'],
                      'payload_bytes': report['payload']['size'], 'records': report['record_count']}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (core.PatchError, OSError, ValueError) as error:
        raise SystemExit(f'Modern build refused: {error}')
