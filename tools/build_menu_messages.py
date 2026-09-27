#!/usr/bin/env python3
"""Build private menu messages from the exact original USA Rev 1 English GMD.

This creates a candidate only. It never installs files into an emulator profile.
The stock GMD loader at 0x1CFEB8 rebuilds label/text pointers by walking NUL
strings, so labels and all untouched messages can remain byte-for-byte intact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_patch as core

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_ROOT = ROOT / 'private/build/menu-messages'
ORIGINAL_SHA256 = 'ae9bf317be2bb2c8135e2b13d8a6805fc26dd751120e6a6e0f06fe52471f77fa'
MAX_BYTES = 16 * 1024 * 1024
MAX_STRINGS = 65536
DEFAULT_REPLACEMENTS = {
    910: 'MODERN',
    911: 'A action, B turn, Y reload, X heal.',  # 3DS/Thor names (Auto Map is positional)
}
# Stock help/description lines are at most 38 characters; new lines stay within
# that measured width. Appended IDs are assigned in this order from 1376. The
# order is part of the assembly contract: labels are native 861/862 + 516 and
# help is native 879/880 + 500, both single ARM immediates. Tests cross-check
# every ID the assembly and detail-table sites use against this map.
DEFAULT_APPENDED = {
    'sensitivity_100': '100%',
    'left_stick_label': 'LEFT STICK',
    'right_stick_label': 'RIGHT STICK',
    'left_stick_help': 'Set how far to push before running.',
    'right_stick_help': 'Adjust look and aim speed.',
    'sensitivity_60': '60%',
    'sensitivity_80': '80%',
    'sensitivity_120': '120%',
    'sensitivity_140': '140%',
    'sensitivity_50': '50%',
    'sensitivity_75': '75%',
    'sensitivity_150': '150%',
    'detail_look_label': 'Look',
    'detail_look_input': 'Right Stick',
    'detail_fire_input': 'ZL + ZR',
    'detail_reload_input': 'Y Button',
    'detail_move_aim_input': 'ZL + Left Stick',
    # Staff roll (after the Director card; patch/staff_roll_tail.S emits
    # these IDs in order). Key order is the ID contract: 1393, 1394.
    'staff_roll_header': 'Modern Controls Mod',
    'staff_roll_name': 'Joshua Westad',
}
MAX_NEW_LINE = 38
STOCK_MESSAGE_COUNT = 1376


def default_message_ids() -> dict:
    """IDs the stock-based production build assigns to DEFAULT_APPENDED."""
    return {key: STOCK_MESSAGE_COUNT + index for index, key in enumerate(DEFAULT_APPENDED)}


class MessageError(ValueError):
    """Input or proposed output does not satisfy the supported GMD contract."""


def _strings(pool: bytes, count: int, description: str) -> list[bytes]:
    if not pool.endswith(b'\0') or pool.count(b'\0') != count:
        raise MessageError(f'{description} count or terminator is invalid')
    result = pool[:-1].split(b'\0')
    try:
        for item in result:
            item.decode('utf-8')
    except UnicodeDecodeError as error:
        raise MessageError(f'{description} is not valid UTF-8') from error
    return result


def parse_gmd(data: bytes) -> dict:
    """Read the bounded target format without normalizing any original bytes."""
    if not isinstance(data, bytes) or not 32 <= len(data) <= MAX_BYTES:
        raise MessageError('GMD size is unsupported or truncated')
    magic, version, language, labels, messages, label_size, text_size, name_size = \
        struct.unpack_from('<8I', data)
    if magic != 0x444D47 or version != 0x10101 or language != 1:
        raise MessageError('GMD magic, version or English language is unsupported')
    if not 1 <= labels <= messages <= MAX_STRINGS or not 1 <= name_size <= 255:
        raise MessageError('GMD counts or name length are unsupported')
    table_start = 32 + name_size + 1
    labels_start = table_start + labels * 8
    text_start = labels_start + label_size
    if text_start + text_size != len(data) or labels_start > text_start or table_start > len(data):
        raise MessageError('GMD section sizes do not account for the exact file')
    if data[32 + name_size] != 0 or b'\0' in data[32:32 + name_size]:
        raise MessageError('GMD file name terminator is invalid')
    try:
        data[32:32 + name_size].decode('ascii')
    except UnicodeDecodeError as error:
        raise MessageError('GMD file name is not ASCII') from error
    label_names = _strings(data[labels_start:text_start], labels, 'GMD label pool')
    texts = _strings(data[text_start:], messages, 'GMD text pool')
    indices = [struct.unpack_from('<I', data, table_start + index * 8)[0]
               for index in range(labels)]
    if any(index >= messages for index in indices) or len(set(indices)) != labels:
        raise MessageError('GMD label indices are invalid or duplicated')
    if any(not name for name in label_names) or len(set(label_names)) != labels:
        raise MessageError('GMD label names are empty or duplicated')
    return {'text_offset': text_start, 'messages': texts,
            'labels': list(zip(indices, (name.decode('utf-8') for name in label_names)))}


def _new_text(value: str) -> bytes:
    # New labels/help deliberately use the proven stock ASCII glyphs. Reject
    # markup, embedded terminators and controls rather than changing parsing.
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        raise MessageError('new text must contain 1 to 512 printable ASCII characters')
    if any(not 32 <= ord(character) <= 126 or character in '<>' for character in value):
        raise MessageError('new text contains unsupported glyphs, markup or controls')
    return value.encode('ascii')


def rewrite_messages(data: bytes, replacements: dict, appended: dict) -> tuple[bytes, dict]:
    """Pure rewrite operation; production identity checks are separate below."""
    parsed = parse_gmd(data)
    if not isinstance(replacements, dict) or not isinstance(appended, dict):
        raise MessageError('replacement and append maps must be objects')
    messages = parsed['messages'].copy()
    changed = []
    for index, text in replacements.items():
        if type(index) is not int or not 0 <= index < len(messages):
            raise MessageError('replacement ID is not an existing integer message index')
        encoded = _new_text(text)
        if messages[index] != encoded:
            changed.append(index)
        messages[index] = encoded
    appended_ids = {}
    for key, text in appended.items():
        if not isinstance(key, str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,63}', key):
            raise MessageError('appended message key must be a unique lowercase identifier')
        appended_ids[key] = len(messages)
        messages.append(_new_text(text))
    if len(messages) > MAX_STRINGS:
        raise MessageError('appended message count exceeds supported limit')
    pool = b'\0'.join(messages) + b'\0'
    prefix = bytearray(data[:parsed['text_offset']])
    struct.pack_into('<I', prefix, 16, len(messages))
    struct.pack_into('<I', prefix, 24, len(pool))
    output = bytes(prefix) + pool
    parse_gmd(output)
    return output, {
        'original_sha256': hashlib.sha256(data).hexdigest(),
        'candidate_sha256': hashlib.sha256(output).hexdigest(),
        'original_message_count': len(parsed['messages']),
        'candidate_message_count': len(messages), 'changed_ids': sorted(changed),
        'appended_ids': appended_ids, 'replacement_text': replacements,
        'appended_text': appended, 'candidate_bytes': len(output),
        'installed': False,
    }


def validate_edits(replacements: dict, appended: dict) -> None:
    if not isinstance(replacements, dict) or set(replacements) != {910, 911}:
        raise MessageError('production edits must replace only Type D label 910 and help 911')
    if replacements[910] != 'MODERN':
        raise MessageError('the reviewed fourth control label must be MODERN')
    if not isinstance(appended, dict):
        raise MessageError('appended messages must be an object')
    for text in [*replacements.values(), *appended.values()]:
        if not isinstance(text, str) or len(text) > MAX_NEW_LINE:
            raise MessageError('new menu text is wider than the longest stock help line')


def build_stock_messages(data: bytes, replacements=None, appended=None) -> tuple[bytes, dict]:
    if hashlib.sha256(data).hexdigest() != ORIGINAL_SHA256:
        raise MessageError('input is not the verified original stock English USA Rev 1 GMD')
    replacements = DEFAULT_REPLACEMENTS if replacements is None else replacements
    appended = DEFAULT_APPENDED if appended is None else appended
    validate_edits(replacements, appended)
    return rewrite_messages(data, replacements, appended)


def read_edits(path: Path) -> tuple[dict, dict]:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise MessageError('edit JSON contains a duplicate key')
            result[key] = value
        return result
    edits = json.loads(path.read_text(), object_pairs_hook=unique_object)
    if not isinstance(edits, dict) or set(edits) != {'replacements', 'append'}:
        raise MessageError('edit JSON must contain only replacements and append')
    replacements = edits['replacements']
    if not isinstance(replacements, dict) or any(key not in ('910', '911') for key in replacements):
        raise MessageError('edit JSON has an unsupported replacement ID')
    replacements = {int(key): value for key, value in replacements.items()}
    validate_edits(replacements, edits['append'])
    return replacements, edits['append']


def validate_destinations(destinations: list[Path], protected: list[Path]) -> None:
    for destination in destinations:
        if destination.resolve() != destination or any(core._paths_alias(destination, path)
                                                      for path in protected):
            raise MessageError('candidate output redirects or aliases a protected input')
    for index, destination in enumerate(destinations):
        if any(core._paths_alias(destination, other) for other in destinations[index + 1:]):
            raise MessageError('candidate output files alias one another')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gmd', required=True, type=Path, help='verified original English GMD')
    parser.add_argument('--edits', type=Path, help='optional controlled edits JSON')
    args = parser.parse_args(argv)
    source = core._resolve_protected_input(args.gmd, 'original English GMD')
    if source.stat().st_size > MAX_BYTES:
        raise MessageError('GMD input is too large')
    protected = [source, Path(__file__).resolve()]
    replacements, appended = DEFAULT_REPLACEMENTS, DEFAULT_APPENDED
    if args.edits is not None:
        edits = core._resolve_protected_input(args.edits, 'message edits')
        replacements, appended = read_edits(edits)
        protected.append(edits)
    output = ARTIFACT_ROOT / 'MER_MSG_eng.gmd'
    report_path = ARTIFACT_ROOT / 'build-report.json'
    validate_destinations([output, report_path], protected)
    candidate, report = build_stock_messages(source.read_bytes(), replacements, appended)
    report['builder_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    core._publish_pair(output, report_path, candidate, (json.dumps(report, indent=2) + '\n').encode())
    print(json.dumps({'candidate': str(output), 'sha256': report['candidate_sha256'],
                      'appended_ids': report['appended_ids'], 'installed': False}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (MessageError, core.PatchError, OSError, ValueError) as error:
        raise SystemExit(f'Menu message build refused: {error}')
