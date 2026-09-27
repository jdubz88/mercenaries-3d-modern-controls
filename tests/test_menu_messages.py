"""Stock GMD editing checks use a synthetic fixture; real inputs remain private."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def fixture():
    labels = b'first\0last\0'
    messages = b'Keep this\0Second message\0Caf\xc3\xa9\0'
    # Disk pointer words are intentionally unrelated to file offsets. The guest
    # loader rebuilds them; an editor must retain them, not "repair" them.
    entries = struct.pack('<4I', 0, 0x12345678, 2, 0x87654321)
    header = struct.pack('<8I', 0x444D47, 0x10101, 1, 2, 3,
                         len(labels), len(messages), 4)
    return header + b'TEST\0' + entries + labels + messages


class MenuMessagesTests(unittest.TestCase):
    def builder(self):
        path = ROOT / 'tools/build_menu_messages.py'
        self.assertTrue(path.exists(), 'guarded stock GMD editor is missing')
        spec = importlib.util.spec_from_file_location('menu_messages', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_round_trip_preserves_every_byte_and_original_utf8(self):
        module = self.builder()
        data = fixture()
        parsed = module.parse_gmd(data)
        self.assertEqual(parsed['messages'], [b'Keep this', b'Second message', b'Caf\xc3\xa9'])
        self.assertEqual(parsed['labels'], [(0, 'first'), (2, 'last')])
        rewritten, report = module.rewrite_messages(data, {}, {})
        self.assertEqual(rewritten, data)
        self.assertEqual(report['changed_ids'], [])
        self.assertEqual(report['appended_ids'], {})

    def test_length_changes_preserve_indices_prefix_and_untouched_messages(self):
        module = self.builder()
        data = fixture()
        out, report = module.rewrite_messages(
            data, {1: 'A longer replacement'}, {'sensitivity': '100%', 'label': 'LEFT STICK'})
        parsed = module.parse_gmd(out)
        self.assertEqual(parsed['messages'],
                         [b'Keep this', b'A longer replacement', b'Caf\xc3\xa9', b'100%', b'LEFT STICK'])
        self.assertEqual(parsed['labels'], module.parse_gmd(data)['labels'])
        self.assertEqual(report['changed_ids'], [1])
        self.assertEqual(report['appended_ids'], {'sensitivity': 3, 'label': 4})
        for index in range(parsed['text_offset']):
            if not (16 <= index < 20 or 24 <= index < 28):
                self.assertEqual(out[index], data[index])
        self.assertEqual(struct.unpack_from('<I', out, 16)[0], 5)
        self.assertEqual(struct.unpack_from('<I', out, 24)[0], len(out) - parsed['text_offset'])
        self.assertEqual(module.rewrite_messages(data, {1: 'A longer replacement'},
                                               {'sensitivity': '100%', 'label': 'LEFT STICK'})[0], out)

    def test_refuses_truncation_extra_data_bad_counts_labels_and_encoding(self):
        module = self.builder()
        data = fixture()
        damaged = [data[:10], data[:-1], data + b'\0']
        for offset, value in [(0, 0), (4, 0), (12, 3), (16, 2), (20, 0),
                              (24, 0xFFFFFFFF), (28, 0xFFFFFFFF), (37, 3), (45, 0)]:
            bad = bytearray(data)
            struct.pack_into('<I', bad, offset, value)
            damaged.append(bytes(bad))
        bad = bytearray(data)
        bad[36] = 1  # missing file-name terminator
        damaged.append(bytes(bad))
        bad = data.replace(b'Keep this', b'Keep thi\xff')
        damaged.append(bad)
        for index, bad in enumerate(damaged):
            with self.subTest(case=index), self.assertRaises(module.MessageError):
                module.parse_gmd(bad)

    def test_refuses_ambiguous_indices_and_unsafe_new_text(self):
        module = self.builder()
        invalid = [({True: 'x'}, {}), ({-1: 'x'}, {}), ({3: 'x'}, {}),
                   ({'1': 'x'}, {}), ({1: b'x'}, {}), ({1: 'a\0b'}, {}),
                   ({1: '\n'}, {}), ({1: '<ICON BAD>'}, {}), ({1: '\u2603'}, {}),
                   ({1: 'a' * 513}, {}), ({}, {'bad key': 'x'}), ({}, {1: 'x'}),
                   ([], {}), ({}, []), ({}, {'ok': None})]
        for changes, appended in invalid:
            with self.subTest(changes=changes, appended=appended), self.assertRaises(module.MessageError):
                module.rewrite_messages(fixture(), changes, appended)

    def test_production_refuses_other_gmd_and_edits_outside_modern_choice(self):
        module = self.builder()
        with self.assertRaisesRegex(module.MessageError, 'original stock English'):
            module.build_stock_messages(fixture())
        with self.assertRaises(module.MessageError):
            module.validate_edits({877: 'MODERN'}, {})
        with self.assertRaises(module.MessageError):
            module.validate_edits({910: 'MODERN'}, {})  # both choice and description are required

    def test_production_text_fits_the_widest_stock_help_line(self):
        module = self.builder()
        module.validate_edits(module.DEFAULT_REPLACEMENTS, module.DEFAULT_APPENDED)
        with self.assertRaisesRegex(module.MessageError, 'wider'):
            module.validate_edits({910: 'MODERN', 911: 'x' * 39}, {})
        with self.assertRaisesRegex(module.MessageError, 'wider'):
            module.validate_edits(module.DEFAULT_REPLACEMENTS, {'long': 'y' * 39})

    def test_json_edits_reject_duplicate_keys_and_unknown_fields(self):
        module = self.builder()
        valid = {'replacements': {'910': 'MODERN', '911': 'Modern controls.'},
                 'append': {'left': 'LEFT STICK'}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'edits.json'
            path.write_text(json.dumps(valid))
            self.assertEqual(module.read_edits(path),
                             ({910: 'MODERN', 911: 'Modern controls.'}, {'left': 'LEFT STICK'}))
            for text in ['{"replacements":{},"replacements":{},"append":{}}',
                         json.dumps({**valid, 'extra': True}),
                         json.dumps({**valid, 'replacements': {'0910': 'MODERN', '911': 'Help'}})]:
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(module.MessageError):
                    module.read_edits(path)

    def test_output_checks_refuse_symlink_and_hardlink_aliases(self):
        module = self.builder()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / 'source.gmd'
            source.write_bytes(fixture())
            candidate = root / 'output.gmd'
            module.validate_destinations([candidate], [source])
            candidate.symlink_to(source)
            with self.assertRaises(module.MessageError):
                module.validate_destinations([candidate], [source])
            candidate.unlink()
            candidate.hardlink_to(source)
            with self.assertRaises(module.MessageError):
                module.validate_destinations([candidate], [source])
            self.assertEqual(source.read_bytes(), fixture())

    def test_private_original_integration_keeps_all_nonmodern_text(self):
        module = self.builder()
        original = ROOT / 'private/romfs/msg_merce/MER_MSG_eng.gmd'
        if not original.is_file():
            self.skipTest('private original GMD is not available')
        data = original.read_bytes()
        out, report = module.build_stock_messages(data)
        before, after = module.parse_gmd(data), module.parse_gmd(out)
        self.assertEqual(len(before['messages']), 1376)
        self.assertEqual(len(before['labels']), 1366)
        self.assertEqual(after['messages'][910], b'MODERN')
        self.assertEqual(after['messages'][877], b'TYPE C')
        for index, text in enumerate(before['messages']):
            if index not in (910, 911):
                self.assertEqual(after['messages'][index], text)
        self.assertEqual(before['labels'], after['labels'])
        self.assertEqual(report['appended_ids'], module.default_message_ids())
        self.assertEqual(report['appended_ids']['left_stick_label'], 861 + 516)
        self.assertEqual(report['appended_ids']['left_stick_help'], 879 + 500)
        for key, index in report['appended_ids'].items():
            self.assertEqual(after['messages'][index], module.DEFAULT_APPENDED[key].encode())
        self.assertEqual(report['original_sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(original.read_bytes(), data)


if __name__ == '__main__':
    unittest.main()
