#!/usr/bin/env python3
"""Package the controls-only drop-in: exefs/code.bps plus the install guide.

The zip's root holds `exefs/` directly, so players paste it into the folder
Azahar's "Mods Location" / "Open Mods Folder" opens. It contains only our own
bytes (the BPS) and text; no game file. Output goes to the git-ignored
private/build/release/ folder.
"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import build_bps as bps

ROOT = Path(__file__).resolve().parents[1]
VERSION = '0.9.0-test'
OUTPUT = ROOT / f'private/build/release/MODERN-Controls-{VERSION}.zip'
FIXED_TIME = (2026, 9, 26, 0, 0, 0)   # reproducible zip


def main() -> int:
    report = json.loads((bps.OUTPUT.parent / 'bps-report.json').read_text())
    patch = bps.OUTPUT.read_bytes()
    if hashlib.sha256(patch).hexdigest() != report['sha256']:
        raise SystemExit('built BPS does not match its report; run tools/build_bps.py')
    guide = (ROOT / 'docs/INSTALL.md').read_bytes()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUTPUT, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in (('exefs/code.bps', patch), ('INSTALL.md', guide)):
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    with zipfile.ZipFile(OUTPUT) as archive:
        names = sorted(archive.namelist())
        if names != ['INSTALL.md', 'exefs/code.bps'] or archive.read('exefs/code.bps') != patch:
            raise SystemExit('release zip does not read back')
    result = {'zip': str(OUTPUT.relative_to(ROOT)), 'version': VERSION, 'bytes': OUTPUT.stat().st_size,
              'sha256': hashlib.sha256(OUTPUT.read_bytes()).hexdigest(), 'members': names,
              'bps_sha256': report['sha256'], 'from_ips_sha256': report['from_ips_sha256']}
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
