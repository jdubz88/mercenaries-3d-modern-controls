"""Reference request substitution; no model of native gains or gameplay consumers."""

import struct

SCALE = 210


def choose_rotation_x(stock: int, cstick_x: int, ready: bool, inverted: bool) -> int:
    if not ready or cstick_x == 0 or not -156 <= cstick_x <= 156:
        return stock
    value = cstick_x * SCALE
    return -value if inverted else value


def choose_controls(
    stock: tuple[float, float, float, float],
    cstick_x: int,
    cstick_y: int,
    ready: bool,
    inversion: int = 0,
    type_c: bool = True,
) -> tuple[float, float, float, float]:
    """Return rotation X/Y, aim X/Y; ready means provider/sample available, not ADS.

    Float results model the native s16 value and IEEE754 float32 round-to-nearest
    conversion/multiplication. Distinct stock fields survive per-axis fallback.
    """
    if not type_c or not ready:
        return stock
    fields = list(stock)
    normalization = struct.unpack("<f", struct.pack("<I", 0x38000100))[0]
    for axis, sample, bit in ((0, cstick_x, 2), (1, cstick_y, 1)):
        if sample == 0 or not -156 <= sample <= 156:
            continue
        signed = choose_rotation_x(0, sample, True, bool(inversion & bit))
        converted = struct.unpack("<f", struct.pack("<f", signed))[0]
        value = struct.unpack("<f", struct.pack("<f", converted * normalization))[0]
        fields[axis] = fields[axis + 2] = value
    return tuple(fields)
