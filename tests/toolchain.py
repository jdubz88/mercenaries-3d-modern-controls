"""Skip helpers for tests that need the ARM toolchain.

The payload tests assemble and link patch/*.S with LLVM clang (ARM target)
and ld.lld, and a few disassembly checks also use llvm-objdump. Without them
a fresh clone skips those tests instead of erroring. Set
MERCS_REQUIRE_TOOLCHAIN=1 (for example in CI) to turn a missing or broken
toolchain into a failure instead of a skip.
"""
from __future__ import annotations

import functools
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

_PROBE = '.syntax unified\n.arm\n.text\n.global _start\n_start:\n    bx lr\n'


@functools.lru_cache(maxsize=None)
def arm_toolchain_problem() -> str | None:
    """Return why clang/ld.lld cannot build an ARM payload here, or None."""
    for tool in ('clang', 'ld.lld'):
        if shutil.which(tool) is None:
            return f'{tool} is not on PATH (install LLVM clang and ld.lld)'
    with tempfile.TemporaryDirectory(prefix='mercenaries-probe-') as directory:
        root = Path(directory)
        source, obj, elf = root / 'probe.S', root / 'probe.o', root / 'probe.elf'
        source.write_text(_PROBE)
        for command in (['clang', '--target=armv6k-none-eabi', '-march=armv6k', '-marm',
                         '-c', str(source), '-o', str(obj)],
                        ['ld.lld', '-m', 'armelf', '--entry=_start', str(obj), '-o', str(elf)]):
            try:
                subprocess.run(command, check=True, capture_output=True, timeout=120)
            except (OSError, subprocess.SubprocessError) as error:
                return f'{command[0]} cannot build an ARM payload: {error}'
    return None


def require_arm_toolchain() -> None:
    """Skip the calling test or class when clang/ld.lld cannot build ARM code."""
    problem = arm_toolchain_problem()
    if problem is None:
        return
    if os.environ.get('MERCS_REQUIRE_TOOLCHAIN'):
        raise AssertionError(problem)
    raise unittest.SkipTest(problem)


def find_llvm_objdump() -> str | None:
    """llvm-objdump from PATH, or from Xcode's toolchain via xcrun on macOS."""
    found = shutil.which('llvm-objdump')
    if found or shutil.which('xcrun') is None:
        return found
    try:
        found = subprocess.run(['xcrun', '--find', 'llvm-objdump'], check=True,
                               capture_output=True, text=True, timeout=120).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return found or None
