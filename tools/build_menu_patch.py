#!/usr/bin/env python3
"""Build a private, version-locked multi-region controls-menu IPS candidate."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_patch as core
from tools.build_modern_patch import function_symbols

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_ROOT = ROOT / 'private/build/menu-controls'


def _region(section, address, capacity, permissions, digest, protection=None):
    start = address - 0x100000 - (4 if protection else 0)
    result = {'section': section, 'guest_va': address, 'file_offset': address - 0x100000,
              'capacity': capacity, 'permissions': permissions,
              'guard': {'file_offset': start, 'size': capacity + (4 if protection else 0),
                        'sha256': digest}}
    if protection:
        result['protection'] = {'kind': protection[0], 'file_offset': start,
                                'original_hex': protection[1]}
    return result


# Exact Rev 1 RX/RO boundaries and whole-region hashes, audited against the
# pinned executable during development. This table is the only authority the
# production builder uses.
APPROVED_MANIFEST = {
    'title_id': '0004000000035900', 'code_size': 8216576,
    'code_sha256': '374f6878d5c032c9a40be8cd9d138aab4c47a5a70f5202c0e7afea8457fcea2b',
    'text_base': 0x100000, 'entry_va': 0x811CB4,
    'ranges': [
        _region('.text.main', 0x811CB4, 844, 'rx',
                'c38ddce4c7d430b93408979c091f901ac3e5cbb112fdef114e87b683b09ef8ff'),
        _region('.text.sled1', 0x251A00, 224, 'rx',
                '95d8f7e49befcef06b2ac60f82ef9463fcdbb2408475009cdbc325306aef9fa5',
                ('branch', '0000a0e1')),
        _region('.text.sled2', 0x2634F8, 180, 'rx',
                '7d52ede05fd753155600cffdc342d68037c8d9926c5f87766182f9ba46f095ed',
                ('branch', '0000a0e1')),
        _region('.text.sled3', 0x2FD5CC, 44, 'rx',
                '74f492878df8bd0eac48fd3b49e4c727c93511eefdcce84df875a43bf48e7a1e',
                ('return', '10402de9')),
        _region('.text.sled4', 0x472538, 48, 'rx',
                'aba2c599f733eb4d7ecb82abe0e117d493e0f96f94828cbe646dc3ba164a105f',
                ('branch', '0000a0e1')),
        _region('.text.sled5', 0x64EA2C, 24, 'rx',
                '089ea9fbf980e87bb4b8b873aff8431e88687a32d73f68f54fede12e6b92b523',
                ('branch', '0000a0e1')),
        _region('.text.sled6', 0x660694, 68, 'rx',
                '7eff942d1e2e0d732018cbab51959f098c63303491bb9101ea5d50b834f2eb09',
                ('branch', '00f020e3')),
        # Seven 3-NOP runs, each ending in a native `b`: MODERN one-/two-instruction
        # stubs moved here to free .text.main for modern_trigger_buttons. The first
        # NOP becomes a branch to the run's native `b`; nothing references the body.
        _region('.text.zlr1', 0x312344, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.text.zlr2', 0x332580, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.text.zlr3', 0x339D88, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.text.zlr4', 0x33E3BC, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.text.zlr5', 0x34F714, 12, 'rx',
                '82f7c0d67b5ee851fc95c4570b7ef5715d209751aa600c31b0a74ffc2d23951f',
                ('branch', '00f020e3')),
        _region('.text.zlr6', 0x34DE70, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.text.zlr7', 0x34F080, 8, 'rx',
                '5d010235fe408012f529aea77de67f7453a1f2b3b11f452f97422c93b83c9898',
                ('branch', '0000a0e1')),
        _region('.rodata.menu', 0x8A9C6C, 916, 'r',
                'fcefeed6eb97cee99cf0781cb3882d0cf2c2d1d82da1e7d0ea686ad2a28d6d7c'),
    ],
}
# Every native address the payload branches to, with the exact original
# instruction word expected there. Linker definitions must match this map, and
# each target's first word is checked against the pinned executable.
APPROVED_DEFINITIONS = {
    'resume_site': (0x004D43E4, 'edd40a07'),           # vldr s1,[r4,#28] after the analog hook
    'get_service_handle': (core.APPROVED_USA_REV1_MANIFEST['service_helper_va'], 'e59fc028'),
    'native_reload_result': (0x006F9C24, 'e3500000'),  # reload query's touch-result test
    'native_context_resume': (0x0049CC64, 'eb00db4f'), # resolver's stock type-getter BL
    'native_context_pop': (0x0049CC74, 'e8bd8070'),    # resolver's POP {r4-r6,pc}
    'native_config_write': (0x00498850, 'e92d41f0'),   # compact config serializer
    'native_config_read': (0x004983E0, 'e92d41f0'),    # compact config deserializer
    'native_label_set': (0x004D225C, 'e1a00001'),      # GUI message label setter
    'native_axis_normalize': (0x00329A98, 'ee001a10'), # remapper callee replaced by the ZL/ZR merge
}
# Canonical SHA-256 of the reviewed patch/menu-sites.json site list. Any site
# change needs a deliberate update here and in tests/test_menu_wiring.py.
APPROVED_SITES_SHA256 = 'e221dcc8058fbd41bec8013e9fe13476a0b4a4d71acf690024dd0d02448e0c6a'
CONDITIONS = {'eq': 0, 'ne': 1, 'cs': 2, 'hs': 2, 'cc': 3, 'lo': 3,
              'mi': 4, 'pl': 5, 'vs': 6, 'vc': 7, 'hi': 8, 'ls': 9,
              'ge': 10, 'lt': 11, 'gt': 12, 'le': 13, 'al': 14}


def validate_production_manifest(manifest):
    if manifest != APPROVED_MANIFEST:
        raise core.PatchError('manifest is not the approved multi-region USA Rev 1 layout')


def _integer(value, description, minimum=0, maximum=0xFFFFFFFF):
    if type(value) is not int or not minimum <= value <= maximum:
        raise core.PatchError(f'{description} is not a supported integer')
    return value


def validate_ranges(ranges):
    if not isinstance(ranges, list) or not ranges:
        raise core.PatchError('payload ranges must be a nonempty list')
    names, intervals, bases = set(), [], set()
    for region in ranges:
        if not isinstance(region, dict):
            raise core.PatchError('payload range must be an object')
        name = region.get('section')
        if not isinstance(name, str) or not re.fullmatch(r'\.(?:text|rodata)\.[a-z0-9_]+', name):
            raise core.PatchError('payload range section name is unsupported')
        if name in names:
            raise core.PatchError('payload range section name is duplicated')
        names.add(name)
        va = _integer(region.get('guest_va'), 'range guest address')
        offset = _integer(region.get('file_offset'), 'range file offset')
        capacity = _integer(region.get('capacity'), 'range capacity', 1, 65535)
        if va % 4 or offset % 4 or capacity % 4 or va + capacity > 0x100000000:
            raise core.PatchError('payload range is unaligned or overflows guest space')
        permission = region.get('permissions')
        if permission not in ('rx', 'r') or (name.startswith('.text.') != (permission == 'rx')):
            raise core.PatchError('payload range permissions disagree with its section')
        guard = region.get('guard')
        if not isinstance(guard, dict):
            raise core.PatchError('payload range needs a complete region guard')
        start = _integer(guard.get('file_offset'), 'region guard offset')
        size = _integer(guard.get('size'), 'region guard size', 1, 65539)
        if not isinstance(guard.get('sha256'), str) or not re.fullmatch('[0-9a-f]{64}', guard['sha256']):
            raise core.PatchError('region guard SHA-256 is invalid')
        protection = region.get('protection')
        if start != offset or size != capacity:
            if start != offset - 4 or size != capacity + 4 or not isinstance(protection, dict):
                raise core.PatchError('payload range requires first-word protection')
            if permission != 'rx' or protection.get('file_offset') != start:
                raise core.PatchError('payload first-word protection location is invalid')
            if protection.get('kind') not in ('branch', 'return'):
                raise core.PatchError('payload first-word protection kind is invalid')
            if len(core._hex_bytes(protection.get('original_hex'), 'protection signature')) != 4:
                raise core.PatchError('payload first-word protection must guard one instruction')
        elif protection is not None:
            raise core.PatchError('payload protection must precede the complete payload range')
        intervals.append((start, start + size))
        bases.add(va - offset)
    if len(bases) != 1:
        raise core.PatchError('payload ranges disagree about the code address mapping')
    for previous, current in zip(sorted(intervals), sorted(intervals)[1:]):
        if previous[1] > current[0]:
            raise core.PatchError('payload region guards overlap')


def validate_production_sites(sites):
    canonical = json.dumps(sites, sort_keys=True, separators=(',', ':')).encode()
    if hashlib.sha256(canonical).hexdigest() != APPROVED_SITES_SHA256:
        raise core.PatchError('menu sites differ from the reviewed production list')


def validate_definitions(base, definitions, text_base=0x100000):
    expected = {name: address for name, (address, _) in APPROVED_DEFINITIONS.items()}
    if definitions != expected:
        raise core.PatchError('linker definitions differ from the approved native targets')
    for name, (address, word) in APPROVED_DEFINITIONS.items():
        actual = core._slice(base, address - text_base, 4, 'native branch target')
        if actual != bytes.fromhex(word)[::-1]:
            raise core.PatchError(f'native branch target {name} does not match its instruction')


def validate_base(base, manifest):
    if not isinstance(manifest, dict) or len(base) != manifest.get('code_size'):
        raise core.PatchError('code size does not match menu manifest')
    if hashlib.sha256(base).hexdigest() != manifest.get('code_sha256'):
        raise core.PatchError('code SHA-256 does not match menu manifest')
    validate_ranges(manifest.get('ranges'))
    for region in manifest['ranges']:
        if region['guest_va'] - region['file_offset'] != manifest.get('text_base'):
            raise core.PatchError('range does not use the manifest address mapping')
        guard = region['guard']
        contents = core._slice(base, guard['file_offset'], guard['size'], 'region guard')
        if hashlib.sha256(contents).hexdigest() != guard['sha256']:
            raise core.PatchError('complete region guard SHA-256 does not match')
        if region.get('protection'):
            protection = region['protection']
            if contents[:4] != core._hex_bytes(protection['original_hex'], 'protection signature'):
                raise core.PatchError('payload first-word protection signature does not match')


def extract_fragments(elf, ranges, entry_va):
    validate_ranges(ranges)
    if len(elf) < 52:
        raise core.PatchError('ELF32 header is truncated')
    fields = struct.unpack_from('<16sHHIIIIIHHHHHH', elf)
    ident, kind, machine, version, entry, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, shstr = fields
    if ident[:7] != b'\x7fELF\x01\x01\x01' or kind != 2 or machine != 40 or version != 1:
        raise core.PatchError('payload is not an executable little-endian ARM ELF32')
    if entry != entry_va or entry % 4 or ehsize != 52 or phsize != 32 or shsize != 40:
        raise core.PatchError('ELF entry or table layout is invalid')
    if not phnum or not shnum or not 0 < shstr < shnum:
        raise core.PatchError('ELF section/program tables are missing')
    program_data = core._slice(elf, phoff, phnum * phsize, 'ELF program headers')
    section_data = core._slice(elf, shoff, shnum * shsize, 'ELF section headers')
    sections = [struct.unpack_from('<10I', section_data, index * 40) for index in range(shnum)]
    names_section = sections[shstr]
    if names_section[1] != 3:
        raise core.PatchError('ELF section name table is invalid')
    names = core._slice(elf, names_section[4], names_section[5], 'ELF section names')
    by_name = {region['section']: region for region in ranges}
    fragments = []
    seen = set()
    for section in sections:
        name_offset, section_type, flags, address, offset, size, _, _, alignment, _ = section
        if not flags & 2 or size == 0:
            continue
        end = names.find(b'\0', name_offset)
        if name_offset >= len(names) or end < name_offset:
            raise core.PatchError('ELF allocated section has an invalid name')
        try:
            name = names[name_offset:end].decode('ascii')
        except UnicodeDecodeError as error:
            raise core.PatchError('ELF allocated section name is not ASCII') from error
        region = by_name.get(name)
        if not region or name in seen or section_type != 1 or flags not in (2, 6):
            raise core.PatchError('ELF has an unsupported allocated section, BSS or writable data')
        expected = 6 if region['permissions'] == 'rx' else 2
        if flags != expected or address < region['guest_va'] or address + size > region['guest_va'] + region['capacity']:
            raise core.PatchError('ELF section escapes its permitted RX/RO range')
        if not alignment or alignment & (alignment - 1) or address % alignment:
            raise core.PatchError('ELF allocated section alignment is invalid')
        if flags == 6 and (address % 4 or size % 4):
            raise core.PatchError('ELF ARM section is not instruction aligned')
        data = core._slice(elf, offset, size, 'ELF allocated section')
        fragments.append({'section': name, 'guest_va': address, 'elf_offset': offset,
                          'file_offset': region['file_offset'] + address - region['guest_va'],
                          'data': data, 'permissions': region['permissions'], 'region': region})
        seen.add(name)
    if not any(item['permissions'] == 'rx' and item['guest_va'] <= entry < item['guest_va'] + len(item['data'])
               for item in fragments):
        raise core.PatchError('ELF entry does not point into an installed executable fragment')
    covered = {item['section']: 0 for item in fragments}
    for index in range(phnum):
        kind, offset, address, physical, size, memory, flags, alignment = struct.unpack_from(
            '<8I', program_data, index * 32)
        if kind != 1 or size == memory == 0:
            continue
        if size != memory or physical != address or flags not in (4, 5):
            raise core.PatchError('ELF PT_LOAD has unsupported permissions, BSS or physical mapping')
        core._slice(elf, offset, size, 'ELF PT_LOAD')
        if not alignment or alignment & (alignment - 1) or (address - offset) % alignment:
            raise core.PatchError('ELF PT_LOAD alignment is invalid')
        items = sorted((item for item in fragments if address <= item['guest_va']
                        and item['guest_va'] + len(item['data']) <= address + size),
                       key=lambda item: item['guest_va'])
        cursor = address
        for item in items:
            expected_flags = 5 if item['permissions'] == 'rx' else 4
            if (item['guest_va'] != cursor or item['elf_offset'] - offset != item['guest_va'] - address
                    or flags != expected_flags):
                raise core.PatchError('ELF PT_LOAD does not exactly cover approved fragment bytes')
            cursor += len(item['data'])
            covered[item['section']] += 1
        if cursor != address + size:
            raise core.PatchError('ELF PT_LOAD contains bytes outside approved fragments')
    if any(count != 1 for count in covered.values()):
        raise core.PatchError('ELF fragment lacks exactly one matching PT_LOAD')
    return fragments


def compile_payload(assembly, ranges, definitions):
    validate_ranges(ranges)
    if not isinstance(definitions, dict):
        raise core.PatchError('linker definitions must be an object')
    for name, value in definitions.items():
        if not isinstance(name, str) or not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', name):
            raise core.PatchError('linker definition name is invalid')
        _integer(value, 'linker definition value')
    main = next((region for region in ranges if region['section'] == '.text.main'), None)
    if main is None:
        raise core.PatchError('main executable range is missing')
    def run(command):
        try:
            return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as error:
            detail = error.stderr if isinstance(error, subprocess.CalledProcessError) else str(error)
            raise core.PatchError(f'payload tool failed ({command[0]}): {detail}') from error
    versions = {tool: run([tool, '--version']) for tool in ('clang', 'ld.lld')}
    headers, sections = [], []
    for index, region in enumerate(ranges):
        headers.append(f'p{index} PT_LOAD FLAGS({5 if region["permissions"] == "rx" else 4});')
        sections.append(f'{region["section"]} 0x{region["guest_va"]:X} : '
                        f'{{ *({region["section"]}) }} :p{index}')
    script = ('ENTRY(_start)\nPHDRS {\n' + '\n'.join(headers) + '\n}\nSECTIONS {\n' +
              '\n'.join(sections) + '\n/DISCARD/ : { *(.ARM.attributes) *(.comment) }\n}\n')
    with tempfile.TemporaryDirectory(prefix='mercenaries-menu-arm-') as directory:
        root = Path(directory)
        link = root / 'payload.ld'
        link.write_text(script)
        obj, elf = root / 'payload.o', root / 'payload.elf'
        run(['clang', '--target=armv6k-none-eabi', '-march=armv6k', '-marm', '-I', str(assembly.parent),
             '-c', str(assembly), '-o', str(obj)])
        run(['ld.lld', '-m', 'armelf', '-T', str(link),
             *[f'--defsym={name}=0x{value:X}' for name, value in definitions.items()],
             str(obj), '-o', str(elf)])
        result = elf.read_bytes()
    extract_fragments(result, ranges, main['guest_va'])
    return result, versions


def build_artifacts(base, manifest, elf, sites, tool_versions=None):
    validate_base(base, manifest)
    fragments = extract_fragments(elf, manifest['ranges'], manifest.get('entry_va'))
    symbols = function_symbols(elf)
    records, protections = [], []
    for item in fragments:
        region = item['region']
        records.append((item['file_offset'], item['data']))
        if region.get('protection'):
            protection = region['protection']
            offset = protection['file_offset']
            replacement = (core.encode_arm_branch(manifest['text_base'] + offset,
                           region['guest_va'] + region['capacity'])
                           if protection['kind'] == 'branch' else bytes.fromhex('1eff2fe1'))
            records.append((offset, replacement))
            protections.append({'section': region['section'], 'file_offset': offset,
                                'kind': protection['kind'], 'installed_hex': replacement.hex()})
    if not isinstance(sites, list) or not sites:
        raise core.PatchError('menu sites must be a nonempty list')
    details = []
    for site in sites:
        if not isinstance(site, dict):
            raise core.PatchError('menu site must be an object')
        offset = _integer(site.get('file_offset'), 'site file offset')
        original = core._hex_bytes(site.get('original_hex'), 'site original bytes')
        if not original or core._slice(base, offset, len(original), 'site signature') != original:
            raise core.PatchError('menu site signature mismatch')
        for region in manifest['ranges']:
            guard = region['guard']
            if offset < guard['file_offset'] + guard['size'] and guard['file_offset'] < offset + len(original):
                raise core.PatchError('menu site overlaps a reserved payload/protection region')
        literal, branch = 'replacement_hex' in site, 'branch_symbol' in site
        if literal == branch:
            raise core.PatchError('menu site needs exactly one literal or branch replacement')
        if literal:
            replacement = core._hex_bytes(site['replacement_hex'], 'site replacement bytes')
            if len(replacement) != len(original) or 'condition' in site or 'link' in site:
                raise core.PatchError('literal site width or branch-only fields are invalid')
        else:
            name = site['branch_symbol']
            if not isinstance(name, str) or not name:
                raise core.PatchError('menu branch symbol must be nonempty text')
            target = symbols.get(name)
            if (target is None or len(original) != 4 or offset % 4 or not any(
                    item['permissions'] == 'rx' and item['guest_va'] <= target
                    and target + 4 <= item['guest_va'] + len(item['data']) for item in fragments)):
                raise core.PatchError('menu branch target is missing or outside executable fragments')
            condition, link = site.get('condition', 'al'), site.get('link', False)
            if not isinstance(condition, str) or condition not in CONDITIONS or type(link) is not bool:
                raise core.PatchError('menu branch condition or link bit is invalid')
            instruction = core.encode_arm_branch(manifest['text_base'] + offset, target, link)
            word = (struct.unpack('<I', instruction)[0] & 0x0FFFFFFF) | (CONDITIONS[condition] << 28)
            replacement = struct.pack('<I', word)
        records.append((offset, replacement))
        details.append({**site, 'installed_hex': replacement.hex()})
    records.sort(key=lambda item: item[0])
    patch = core.encode_ips(records)
    patched = core.apply_ips(base, patch)
    digest = lambda data: hashlib.sha256(data).hexdigest()
    report = {'title_id': manifest.get('title_id'), 'input_sha256': digest(base),
              'ips_sha256': digest(patch), 'patched_code_sha256': digest(patched),
              'elf_sha256': digest(elf), 'tool_versions': tool_versions,
              'ranges': manifest['ranges'], 'protection_records': protections,
              'sites': details, 'record_count': len(records),
              'fragments': [{'section': item['section'], 'guest_va': item['guest_va'],
                             'file_offset': item['file_offset'], 'size': len(item['data']),
                             'sha256': digest(item['data'])} for item in fragments],
              'records': [{'file_offset': offset, 'size': len(data),
                           'original_sha256': digest(base[offset:offset + len(data)]),
                           'replacement_sha256': digest(data)} for offset, data in records],
              'installed': False}
    return patch, report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--code', required=True, type=Path)
    args = parser.parse_args(argv)
    source = ROOT / 'patch/menu_controls.S'
    sites_path = ROOT / 'patch/menu-sites.json'
    code = core._resolve_protected_input(args.code, 'original code')
    plan = json.loads(sites_path.read_text())
    if not isinstance(plan, dict) or set(plan) != {'sites', 'definitions'}:
        raise core.PatchError('menu plan must contain only sites and definitions')
    manifest = copy.deepcopy(APPROVED_MANIFEST)
    validate_production_manifest(manifest)
    base = code.read_bytes()
    validate_base(base, manifest)
    validate_definitions(base, plan['definitions'], manifest['text_base'])
    validate_production_sites(plan['sites'])
    sources = sorted((ROOT / 'patch').glob('*.S')) + [sites_path, Path(__file__).resolve()]
    protected = [code, *sources]
    output, report_path = ARTIFACT_ROOT / 'code.ips', ARTIFACT_ROOT / 'build-report.json'
    for destination in (output, report_path):
        if destination.resolve() != destination or any(core._paths_alias(destination, path) for path in protected):
            raise core.PatchError('menu output redirects or aliases a protected input')
    if core._paths_alias(output, report_path):
        raise core.PatchError('menu output files alias one another')
    elf, versions = compile_payload(source, manifest['ranges'], plan['definitions'])
    patch, report = build_artifacts(base, manifest, elf, plan['sites'], versions)
    report['definitions'] = plan['definitions']
    report['source_sha256'] = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                               for path in sources}
    core._publish_pair(output, report_path, patch, (json.dumps(report, indent=2) + '\n').encode())
    print(json.dumps({'candidate': str(output), 'sha256': report['ips_sha256'],
                      'fragments': report['fragments'], 'installed': False}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (core.PatchError, OSError, ValueError) as error:
        raise SystemExit(f'Menu patch build refused: {error}')
