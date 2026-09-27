"""Hermetic guards for a multi-region ARM menu patch, with no retail fixtures."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

from tests.toolchain import require_arm_toolchain
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]


class MenuBuilderTests(unittest.TestCase):
    def builder(self):
        path = ROOT / 'tools/build_menu_patch.py'
        self.assertTrue(path.exists(), 'guarded multi-region builder is missing')
        spec = importlib.util.spec_from_file_location('menu_builder', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def fixture(self, module, extra=''):
        require_arm_toolchain()
        base = bytearray(4096)
        nop = bytes.fromhex('0000a0e1')
        base[0x300:0x324] = nop * 9
        ranges = []
        for name, offset, capacity, permission, start in [
                ('main', 0x100, 32, 'rx', 0x100),
                ('sled1', 0x304, 32, 'rx', 0x300),
                ('menu', 0x700, 32, 'r', 0x700)]:
            region = {'section': ('.text.' if permission == 'rx' else '.rodata.') + name,
                      'guest_va': 0x100000 + offset, 'file_offset': offset,
                      'capacity': capacity, 'permissions': permission,
                      'guard': {'file_offset': start, 'size': offset + capacity - start,
                                'sha256': hashlib.sha256(base[start:offset + capacity]).hexdigest()}}
            if name == 'sled1':
                region['protection'] = {'kind': 'branch', 'file_offset': start,
                                        'original_hex': nop.hex()}
            ranges.append(region)
        manifest = {'code_size': len(base), 'code_sha256': hashlib.sha256(base).hexdigest(),
                    'text_base': 0x100000, 'entry_va': 0x100100, 'ranges': ranges}
        source = ('.syntax unified\n.arm\n.section .text.main,"ax",%progbits\n'
                  '.global _start\n.type _start,%function\n_start: bx lr\n'
                  '.section .text.sled1,"ax",%progbits\n'
                  '.global helper\n.type helper,%function\nhelper: mov r0,#1\nbx lr\n'
                  '.section .rodata.menu,"a",%progbits\n.word 0x12345678\n' + extra)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fixture.S'
            path.write_text(source)
            elf, versions = module.compile_payload(path, ranges, {})
        sites = [{'name': 'hook', 'file_offset': 0x40, 'original_hex': '00000000',
                  'branch_symbol': 'helper', 'condition': 'eq', 'link': True},
                 {'name': 'literal', 'file_offset': 0x50, 'original_hex': '0000',
                  'replacement_hex': '0102'}]
        return bytes(base), manifest, elf, sites, versions

    def test_multiple_rx_ro_fragments_and_protected_fallthrough(self):
        module = self.builder()
        base, manifest, elf, sites, versions = self.fixture(module)
        patch, report = module.build_artifacts(base, manifest, elf, sites, versions)
        result = core.apply_ips(base, patch)
        expected = struct.unpack('<I', core.encode_arm_branch(0x100040, 0x100304, True))[0]
        self.assertEqual(result[0x40:0x44], struct.pack('<I', expected & 0x0FFFFFFF))
        self.assertEqual(result[0x300:0x304], core.encode_arm_branch(0x100300, 0x100324))
        self.assertEqual(result[0x700:0x704], bytes.fromhex('78563412'))
        self.assertEqual(report['record_count'], 6)
        self.assertEqual(report['ips_sha256'], hashlib.sha256(patch).hexdigest())
        cursor = 0
        for record in report['records']:
            self.assertEqual(result[cursor:record['file_offset']], base[cursor:record['file_offset']])
            cursor = record['file_offset'] + record['size']
        self.assertEqual(result[cursor:], base[cursor:])
        self.assertEqual(module.build_artifacts(base, manifest, elf, sites, versions)[0], patch)

    def test_wrong_code_and_entire_region_guard_fail(self):
        module = self.builder()
        base, manifest, elf, sites, _ = self.fixture(module)
        changed = bytearray(base)
        changed[0x323] ^= 1  # an unused tail word is part of the complete sled guard
        with self.assertRaises(core.PatchError):
            module.build_artifacts(bytes(changed), manifest, elf, sites)
        manifest['code_sha256'] = hashlib.sha256(changed).hexdigest()
        with self.assertRaisesRegex(core.PatchError, 'region guard'):
            module.build_artifacts(bytes(changed), manifest, elf, sites)

    def test_rejects_site_signature_overlap_symbol_and_branch_errors(self):
        module = self.builder()
        base, manifest, elf, sites, _ = self.fixture(module)
        cases = [{'original_hex': '01000000'}, {'branch_symbol': 'missing'},
                 {'branch_symbol': []}, {'condition': 'invalid'}, {'link': 1},
                 {'file_offset': 0x101}, {'file_offset': 0x300, 'original_hex': '0000a0e1'},
                 {'file_offset': 0x320, 'original_hex': '0000a0e1'},
                 {'replacement_hex': '01000000'}]
        for edit in cases:
            candidate = copy.deepcopy(sites)
            candidate[0].update(edit)
            with self.subTest(edit=edit), self.assertRaises(core.PatchError):
                module.build_artifacts(base, manifest, elf, candidate)
        with self.assertRaises(core.PatchError):
            module.build_artifacts(base, manifest, elf, sites + [sites[1]])
        candidate = copy.deepcopy(sites)
        candidate[1]['replacement_hex'] = '010203'
        with self.assertRaises(core.PatchError):
            module.build_artifacts(base, manifest, elf, candidate)

    def test_rejects_range_escape_overlap_wrong_permissions_and_missing_protection(self):
        module = self.builder()
        base, manifest, elf, sites, _ = self.fixture(module)
        for edit in [{'capacity': 4}, {'guest_va': 0x100300}, {'permissions': 'r'},
                     {'protection': None}]:
            candidate = copy.deepcopy(manifest)
            candidate['ranges'][1].update(edit)
            with self.subTest(edit=edit), self.assertRaises(core.PatchError):
                module.build_artifacts(base, candidate, elf, sites)
        candidate = copy.deepcopy(manifest)
        candidate['ranges'].append(copy.deepcopy(candidate['ranges'][0]))
        with self.assertRaises(core.PatchError):
            module.build_artifacts(base, candidate, elf, sites)

    def test_rejects_writable_or_unmapped_alloc_sections_and_load_bss(self):
        module = self.builder()
        for extra in ['.section .data,"aw",%progbits\n.word 1\n',
                      '.section .text.unmapped,"ax",%progbits\nbx lr\n']:
            with self.subTest(extra=extra), self.assertRaises(core.PatchError):
                self.fixture(module, extra)
        base, manifest, elf, sites, _ = self.fixture(module)
        damaged = bytearray(elf)
        phoff = struct.unpack_from('<I', damaged, 28)[0]
        filesz = struct.unpack_from('<I', damaged, phoff + 16)[0]
        struct.pack_into('<I', damaged, phoff + 20, filesz + 4)
        with self.assertRaises(core.PatchError):
            module.build_artifacts(base, manifest, bytes(damaged), sites)

    def test_leaf_protection_keeps_original_entry_as_immediate_return(self):
        module = self.builder()
        base, manifest, elf, sites, _ = self.fixture(module)
        # Synthetic full-region identity still applies; production leaf fold is
        # independently constrained by the immutable approved manifest.
        manifest['ranges'][1]['protection']['kind'] = 'return'
        patch, _ = module.build_artifacts(base, manifest, elf, sites)
        self.assertEqual(core.apply_ips(base, patch)[0x300:0x304], bytes.fromhex('1eff2fe1'))

    def test_elf_relocation_permissions_and_uncovered_load_bytes_fail_closed(self):
        module = self.builder()
        base, manifest, elf, sites, _ = self.fixture(module)
        phoff, shoff = struct.unpack_from('<II', elf, 28)
        shnum, names_index = struct.unpack_from('<HH', elf, 48)
        names = struct.unpack_from('<10I', elf, shoff + names_index * 40)
        pool = elf[names[4]:names[4] + names[5]]
        selected = {}
        for index in range(shnum):
            offset = shoff + index * 40
            name_index = struct.unpack_from('<I', elf, offset)[0]
            name = pool[name_index:pool.find(b'\0', name_index)].decode()
            selected[name] = offset
        main = selected['.text.main']
        first_size = struct.unpack_from('<I', elf, phoff + 16)[0]
        cases = [[(24, 0x100104)],  # entry differs from required entry address
                 [(main + 12, 0x100120)],  # section escapes its approved range
                 [(main + 4, 8)],  # SHT_NOBITS cannot supply executable bytes
                 [(main + 16, len(elf))],  # section content is truncated
                 [(phoff + 24, 7)],  # executable/writable PT_LOAD
                 [(phoff + 16, first_size + 4), (phoff + 20, first_size + 4)],
                 [(selected['.rodata.menu'] + 8, 6)]]  # RO data cannot become executable
        for changes in cases:
            damaged = bytearray(elf)
            for offset, value in changes:
                struct.pack_into('<I', damaged, offset, value)
            with self.subTest(changes=changes), self.assertRaises(core.PatchError):
                module.build_artifacts(base, manifest, bytes(damaged), sites)

    def test_production_manifest_rejects_any_range_identity_change(self):
        module = self.builder()
        manifest = copy.deepcopy(module.APPROVED_MANIFEST)
        module.validate_production_manifest(manifest)
        manifest['ranges'][1]['capacity'] += 4
        with self.assertRaises(core.PatchError):
            module.validate_production_manifest(manifest)


if __name__ == '__main__':
    unittest.main()
