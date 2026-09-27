"""BPS packaging of the MODERN code patch (exefs/code.bps for players).

The applier here is an independent implementation of the BPS format that
mirrors the behavior of Azahar's Bps::PatchApplier
(src/core/file_sys/patch.cpp): zero the whole buffer, check the
source CRC32 first (wrong revision -> refused), run SourceRead/TargetRead
actions, then check the target CRC32. Real-file tests skip without the private
decompressed Rev 1 code.
"""
from pathlib import Path
import json
import random
import struct
import unittest
import zlib

from tools import build_bps as bps
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]


class NumberTests(unittest.TestCase):
    def test_numbers_round_trip_through_the_azahar_reader(self):
        def read(data):
            value, shift = 0, 1
            for byte in data:
                value += (byte & 0x7F) * shift
                if byte & 0x80:
                    return value
                shift <<= 7
                value += shift
        for value in [0, 1, 127, 128, 129, 16383, 16384, 16511, 16512, 0x7D6000, 2 ** 32 - 1] + \
                     [random.Random(seed).randrange(2 ** 32) for seed in range(200)]:
            self.assertEqual(read(bps.encode_number(value)), value)


class SyntheticTests(unittest.TestCase):
    def setUp(self):
        rng = random.Random(7)
        self.source = bytes(rng.randrange(256) for _ in range(4096))
        target = bytearray(self.source)
        for start, length in ((0, 3), (100, 1), (104, 2), (2000, 40), (4090, 6)):
            for i in range(start, start + length):
                target[i] ^= 0x5A
        self.target = bytes(target)

    def test_round_trip_with_a_zeroed_tail(self):
        patch = bps.encode_bps(self.source, self.target)
        self.assertEqual(bps.apply_like_azahar(patch, self.source + bytes(512)), self.target + bytes(512))

    def test_wrong_source_is_refused(self):
        patch = bps.encode_bps(self.source, self.target)
        wrong = bytearray(self.source)
        wrong[1234] ^= 1
        with self.assertRaisesRegex(core.PatchError, 'source hash'):
            bps.apply_like_azahar(patch, bytes(wrong))

    def test_structure(self):
        patch = bps.encode_bps(self.source, self.target)
        self.assertEqual(patch[:4], b'BPS1')
        self.assertEqual(struct.unpack_from('<I', patch, len(patch) - 4)[0], zlib.crc32(patch[:-4]))
        self.assertEqual(struct.unpack_from('<II', patch, len(patch) - 12),
                         (zlib.crc32(self.source), zlib.crc32(self.target)))
        corrupt = bytearray(patch)
        corrupt[-13] ^= 0xFF               # last command byte
        with self.assertRaises(core.PatchError):
            bps.apply_like_azahar(bytes(corrupt), self.source)


class RealBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = ROOT / 'private/usa-rev1/code.bin'
        if not (code.is_file() and bps.OUTPUT.is_file()):
            raise unittest.SkipTest('private code or built BPS is not available')
        cls.code = code.read_bytes()
        cls.patch = bps.OUTPUT.read_bytes()
        cls.ips = bps.IPS.read_bytes()

    def test_bps_equals_the_ips_result_on_code_plus_bss(self):
        expected = core.apply_ips(self.code, self.ips)
        self.assertEqual(bps.apply_like_azahar(self.patch, self.code + bytes(0x60000)), expected + bytes(0x60000))
        report = json.loads((bps.OUTPUT.parent / 'bps-report.json').read_text())
        self.assertEqual(report['sha256'], __import__('hashlib').sha256(self.patch).hexdigest())

    def test_wrong_revision_is_refused(self):
        wrong = bytearray(self.code)
        wrong[0x1000] ^= 0xFF
        with self.assertRaisesRegex(core.PatchError, 'source hash'):
            bps.apply_like_azahar(self.patch, bytes(wrong))

    def test_patch_carries_only_our_bytes(self):
        # TargetRead payload is at most the IPS payload plus the merged gaps: no bulk game code.
        self.assertLess(len(self.patch), 3 * len(self.ips))
        expected = core.apply_ips(self.code, self.ips)
        changed = sum(a != b for a, b in zip(self.code, expected))
        self.assertLess(len(self.patch), changed + 64 * 110)

    def test_target_bytes_never_repeat_the_original(self):
        # Every TargetRead byte differs from the source byte it replaces, so the
        # BPS carries no original game byte, only our changes and copy commands.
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
        offset = 4
        for _ in range(3):
            _, offset = number(self.patch, offset)
        end, write = len(self.patch) - 12, 0
        while offset < end:
            data, offset = number(self.patch, offset)
            mode, length = data & 3, (data >> 2) + 1
            if mode == 1:
                chunk = self.patch[offset:offset + length]
                offset += length
                self.assertTrue(all(a != b for a, b in zip(chunk, self.code[write:write + length])),
                                f'original bytes inside TargetRead at 0x{write:X}')
            write += length


if __name__ == '__main__':
    unittest.main()
