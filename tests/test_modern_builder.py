"""Modern build checks use synthetic inputs, never copyrighted game fixtures."""
import copy
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

from tests.toolchain import require_arm_toolchain
from tools import build_patch

ROOT = Path(__file__).resolve().parents[1]


class ModernBuilderTests(unittest.TestCase):
    def builder(self):
        path = ROOT / 'tools/build_modern_patch.py'
        self.assertTrue(path.exists(), 'guarded modern builder is missing')
        spec = importlib.util.spec_from_file_location('modern_builder', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def fixture(self):
        require_arm_toolchain()
        manifest = copy.deepcopy(build_patch.APPROVED_USA_REV1_MANIFEST)
        base = bytearray(manifest['code_size'])
        for name in ('hook', 'bss_end'):
            guard = manifest[name]
            base[guard['file_offset']:guard['file_offset'] + 4] = bytes.fromhex(guard['original_hex'])
        base[0x1000:0x1004] = bytes.fromhex('020010e3')
        base[0x2000:0x2004] = bytes.fromhex('8c2091e5')
        manifest['code_sha256'] = hashlib.sha256(base).hexdigest()
        manifest['cave']['sha256'] = hashlib.sha256(bytes(844)).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'fixture.S'
            source.write_text('.syntax unified\n.arm\n.section .text,"ax",%progbits\n'
                              '.global _start\n.type _start,%function\n_start: bx lr\n'
                              '.global modern_action\n.type modern_action,%function\n'
                              'modern_action: mov r0,#0\nbx lr\n')
            elf, versions = build_patch.compile_payload(source, manifest)
        sites = [
            {'name': 'action', 'file_offset': 0x1000, 'original_hex': '020010e3',
             'branch_symbol': 'modern_action', 'condition': 'eq'},
            {'name': 'suppress_direction', 'file_offset': 0x2000,
             'original_hex': '8c2091e5', 'replacement_hex': '0020a0e3'},
        ]
        return bytes(base), manifest, elf, sites, versions

    def test_combines_guarded_records_and_resolves_conditional_function_branch(self):
        module = self.builder()
        base, manifest, elf, sites, versions = self.fixture()
        patch, report = module.build_modern_artifacts(base, manifest, elf, sites, versions)
        result = build_patch.apply_ips(base, patch)
        expected = build_patch.encode_arm_branch(0x101000, 0x811CB8)
        expected = struct.pack('<I', struct.unpack('<I', expected)[0] & 0x0FFFFFFF)
        self.assertEqual(result[0x1000:0x1004], expected)
        self.assertEqual(result[0x2000:0x2004], bytes.fromhex('0020a0e3'))
        self.assertEqual(report['record_count'], 5)
        self.assertEqual(report['patched_code_sha256'], hashlib.sha256(result).hexdigest())
        self.assertEqual(report['ips_sha256'], hashlib.sha256(patch).hexdigest())
        self.assertEqual(module.build_modern_artifacts(base, manifest, elf, sites, versions)[0], patch)
        records = report['records']
        cursor = 0
        for record in records:
            offset, size = record['file_offset'], record['size']
            self.assertEqual(result[cursor:offset], base[cursor:offset])
            cursor = offset + size
        self.assertEqual(result[cursor:], base[cursor:])

    def test_rejects_bad_site_signatures_symbols_conditions_and_overlaps(self):
        module = self.builder()
        base, manifest, elf, sites, versions = self.fixture()
        bad_cases = [
            {'original_hex': '00000000'},
            {'branch_symbol': 'unknown_function'},
            {'branch_symbol': []},
            {'branch_symbol': {}},
            {'condition': 'bogus'},
            {'file_offset': manifest['hook']['file_offset'], 'original_hex': manifest['hook']['original_hex']},
            {'replacement_hex': '00000000'},  # must not specify both encoding types
        ]
        for changes in bad_cases:
            modified = copy.deepcopy(sites)
            modified[0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(build_patch.PatchError):
                module.build_modern_artifacts(base, manifest, elf, modified, versions)
        modified = copy.deepcopy(sites)
        modified[1]['replacement_hex'] = '0000000000000000'
        with self.assertRaises(build_patch.PatchError):
            module.build_modern_artifacts(base, manifest, elf, modified, versions)

    def test_only_the_reviewed_site_document_is_accepted_for_production(self):
        module = self.builder()
        sites_path = ROOT / 'patch/modern-sites.json'
        self.assertTrue(sites_path.exists(), 'reviewed action sites are missing')
        sites = json.loads(sites_path.read_text())
        module.validate_production_sites(sites)
        changed = copy.deepcopy(sites)
        changed[0]['file_offset'] += 4
        with self.assertRaises(build_patch.PatchError):
            module.validate_production_sites(changed)

    def test_branch_function_must_be_defined_inside_an_executable_section(self):
        module = self.builder()
        base, manifest, elf, sites, versions = self.fixture()
        shoff = struct.unpack_from('<I', elf, 32)[0]
        stride, count = struct.unpack_from('<HH', elf, 46)
        sections = [struct.unpack_from('<10I', elf, shoff + i * stride) for i in range(count)]
        for table in sections:
            if table[1] != 2:
                continue
            strings_section = sections[table[6]]
            strings = elf[strings_section[4]:strings_section[4] + strings_section[5]]
            for offset in range(table[4], table[4] + table[5], 16):
                name = struct.unpack_from('<I', elf, offset)[0]
                if strings[name:strings.find(b'\0', name)] == b'modern_action':
                    entry = offset
                    string_index = table[6]
                    break
        for index in (0xFFF1, 0xFFFE, string_index):
            corrupted = bytearray(elf)
            struct.pack_into('<H', corrupted, entry + 14, index)
            with self.subTest(index=index), self.assertRaises(build_patch.PatchError):
                module.build_modern_artifacts(base, manifest, bytes(corrupted), sites, versions)
        corrupted = bytearray(elf)
        defining_index = struct.unpack_from('<H', elf, entry + 14)[0]
        struct.pack_into('<I', corrupted, shoff + defining_index * stride + 20, 5)
        with self.assertRaises(build_patch.PatchError):
            module.build_modern_artifacts(base, manifest, bytes(corrupted), sites, versions)


if __name__ == '__main__':
    unittest.main()
