#!/usr/bin/env python3
"""MT Framework Mobile (3DS) .tex decoder/encoder for Resident Evil: The Mercenaries 3D.

Part of MODERN Controls by SteelTigerZero. Operates only on files extracted
from your own game copy; never distribute outputs that contain Capcom pixels.

Header (16 bytes, little-endian, version 0xA4), verified against all 1348 .tex
files in the Rev 1 RomFS:
  0x00  char[4] "TEX\\0"
  0x04  u32 w1: bits 0-11  version (0xA4)
                bits 12-23 unknown per-texture field (0, 2, 4, 9, 0x30, 0x40,
                           0x80, 0xB0 seen; preserved verbatim on encode)
                bits 24-31 type: 0x20 = 2D, 0x60 = cube map (6 faces)
  0x08  u32 w2: bits 0-5   mip count
                bits 6-18  width
                bits 19-31 height
  0x0C  u32 w3: bits 0-7   face count (1, or 6 for cube maps)
                bits 8-15  PICA-style format code (table FORMATS below)
                bits 16-31 unknown (always 1 observed)
  0x10  pixel data: for each face, mip 0..n-1 back to back, no offset table.
        Cube maps carry 108 trailing bytes (27 floats, presumably SH coefs).

Pixels use the 3DS GPU layout: 8x8 tiles in raster order, Morton (Z) order
inside each tile, first stored row = top of the image (MT pre-flips, so unlike
raw PICA data no vertical flip is needed). ETC1 / ETC1A4
use 4x4 blocks, four per 8x8 tile in Z order, each block a little-endian u64.
"""
from __future__ import annotations

import struct
import sys
from dataclasses import dataclass

import numpy as np
from PIL import Image

MAGIC = b"TEX\0"
HEADER_SIZE = 16

# code: (name, bits per pixel). Codes marked "size+visual" were checked by
# file size and visual decode; see notes in the report for which are verified.
FORMATS = {
    0x01: ("RGBA4", 16),
    0x02: ("RGBA5551", 16),
    0x03: ("RGBA8", 32),
    0x04: ("RGB565", 16),
    0x07: ("LA8", 16),
    0x0A: ("HILO8", 16),
    0x0B: ("ETC1", 4),
    0x0C: ("ETC1A4", 8),
    0x0E: ("A4", 4),
    0x10: ("LA4", 8),
    0x11: ("RGB8", 24),
}
FORMAT_CODES = {v[0]: k for k, v in FORMATS.items()}


@dataclass
class TexHeader:
    w1: int
    w2: int
    w3: int

    @classmethod
    def parse(cls, data: bytes) -> "TexHeader":
        if data[:4] != MAGIC:
            raise ValueError("not a TEX file")
        w1, w2, w3 = struct.unpack_from("<III", data, 4)
        h = cls(w1, w2, w3)
        if h.version != 0xA4:
            raise ValueError(f"unsupported TEX version {h.version:#x}")
        return h

    def pack(self) -> bytes:
        return MAGIC + struct.pack("<III", self.w1, self.w2, self.w3)

    version = property(lambda s: s.w1 & 0xFFF)
    unknown1 = property(lambda s: (s.w1 >> 12) & 0xFFF)
    tex_type = property(lambda s: (s.w1 >> 24) & 0xFF)
    mips = property(lambda s: s.w2 & 0x3F)
    width = property(lambda s: (s.w2 >> 6) & 0x1FFF)
    height = property(lambda s: (s.w2 >> 19) & 0x1FFF)
    faces = property(lambda s: s.w3 & 0xFF)
    fmt = property(lambda s: (s.w3 >> 8) & 0xFF)
    unknown3 = property(lambda s: s.w3 >> 16)

    @property
    def fmt_name(self) -> str:
        return FORMATS.get(self.fmt, (f"UNKNOWN_{self.fmt:#x}", 0))[0]

    def level_sizes(self):
        bpp = FORMATS[self.fmt][1]
        out = []
        for m in range(self.mips):
            w, h = max(self.width >> m, 8), max(self.height >> m, 8)
            out.append((w, h, w * h * bpp // 8))
        return out

    def describe(self) -> str:
        return (f"TEX v{self.version:#x} type={self.tex_type:#x} {self.width}x{self.height} "
                f"fmt={self.fmt:#x}({self.fmt_name}) mips={self.mips} faces={self.faces} "
                f"unk1={self.unknown1:#x} unk3={self.unknown3:#x}")


# ---------------------------------------------------------------- tiling
# Generic 3DS GPU textures are stored bottom-up, but MT Framework's converter
# pre-flips: decoding without a flip gives upright images (verified visually on
# the title logo, the CAPCOM logo and the boot screens). Keep False.
FLIP_V = False

def _morton_table() -> np.ndarray:
    """idx[i] = (x, y) inside an 8x8 tile for the i-th stored pixel."""
    t = np.zeros((64, 2), dtype=np.int32)
    for i in range(64):
        x = (i & 1) | ((i >> 1) & 2) | ((i >> 2) & 4)
        y = ((i >> 1) & 1) | ((i >> 2) & 2) | ((i >> 3) & 4)
        t[i] = (x, y)
    return t


_MORTON = _morton_table()


def _linear_index(w: int, h: int) -> np.ndarray:
    """For each stored pixel i, the flat index y*w+x in the (bottom-up) image."""
    tiles_x = w // 8
    n = w * h
    i = np.arange(n)
    tile = i // 64
    within = i % 64
    tx = (tile % tiles_x) * 8 + _MORTON[within, 0]
    ty = (tile // tiles_x) * 8 + _MORTON[within, 1]
    return ty * w + tx


def untile(pixels: np.ndarray, w: int, h: int, flip: bool = FLIP_V) -> np.ndarray:
    """pixels: (w*h, C) in stored order -> (h, w, C) top-down image."""
    out = np.empty_like(pixels)
    out[_linear_index(w, h)] = pixels
    out = out.reshape(h, w, -1)
    return out[::-1] if flip else out


def tile(img: np.ndarray, flip: bool = FLIP_V) -> np.ndarray:
    """(h, w, C) top-down image -> (w*h, C) stored order."""
    h, w = img.shape[:2]
    flat = np.ascontiguousarray(img[::-1] if flip else img).reshape(h * w, -1)
    return flat[_linear_index(w, h)]


# ---------------------------------------------------------------- pixel codecs
def _expand(v, bits):
    """Bit-replicate a 4/5/6-bit channel to 8 bits (PICA behaviour)."""
    v = v.astype(np.uint32)
    return ((v << (8 - bits)) | (v >> (2 * bits - 8))).astype(np.uint8)


def _decode_pixels(fmt: str, raw: bytes, n: int) -> np.ndarray:
    b = np.frombuffer(raw, dtype=np.uint8)
    if fmt == "RGBA8":
        p = b[: n * 4].reshape(n, 4)
        return p[:, ::-1].copy()                      # stored A,B,G,R
    if fmt == "RGB8":
        p = b[: n * 3].reshape(n, 3)[:, ::-1]         # stored B,G,R
        return np.concatenate([p, np.full((n, 1), 255, np.uint8)], 1)
    if fmt in ("RGB565", "RGBA5551", "RGBA4", "LA8", "HILO8"):
        v = np.frombuffer(raw[: n * 2], dtype="<u2").astype(np.uint32)
        if fmt == "RGB565":
            r, g, bb, a = _expand(v >> 11, 5), _expand((v >> 5) & 63, 6), _expand(v & 31, 5), np.full(n, 255, np.uint8)
        elif fmt == "RGBA5551":
            r, g, bb, a = _expand(v >> 11, 5), _expand((v >> 6) & 31, 5), _expand((v >> 1) & 31, 5), ((v & 1) * 255).astype(np.uint8)
        elif fmt == "RGBA4":
            r, g, bb, a = [_expand((v >> s) & 15, 4) for s in (12, 8, 4, 0)]
        elif fmt == "LA8":
            l = (v >> 8).astype(np.uint8); r = g = bb = l; a = (v & 255).astype(np.uint8)
        else:  # HILO8: R = high byte, G = low byte
            r, g, bb, a = (v >> 8).astype(np.uint8), (v & 255).astype(np.uint8), np.zeros(n, np.uint8), np.full(n, 255, np.uint8)
        return np.stack([r, g, bb, a], 1)
    if fmt == "LA4":
        v = b[:n]
        l, a = _expand(v >> 4, 4), _expand(v & 15, 4)
        return np.stack([l, l, l, a], 1)
    if fmt == "A4":
        v = b[: n // 2]
        nib = np.stack([v & 15, v >> 4], 1).reshape(-1)  # low nibble first
        a = _expand(nib, 4)
        return np.stack([np.full(n, 255, np.uint8)] * 3 + [a], 1)
    raise NotImplementedError(fmt)


def _encode_pixels(fmt: str, p: np.ndarray) -> bytes:
    p = p.astype(np.uint32)
    r, g, b, a = p[:, 0], p[:, 1], p[:, 2], p[:, 3]
    if fmt == "RGBA8":
        return p[:, ::-1].astype(np.uint8).tobytes()
    if fmt == "RGB8":
        return p[:, 2::-1].astype(np.uint8).tobytes()
    if fmt == "RGB565":
        v = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
    elif fmt == "RGBA5551":
        v = ((r >> 3) << 11) | ((g >> 3) << 6) | ((b >> 3) << 1) | (a >> 7)
    elif fmt == "RGBA4":
        v = ((r >> 4) << 12) | ((g >> 4) << 8) | ((b >> 4) << 4) | (a >> 4)
    elif fmt == "LA8":
        v = (r << 8) | a
    elif fmt == "HILO8":
        v = (r << 8) | g
    elif fmt == "LA4":
        return (((r >> 4) << 4) | (a >> 4)).astype(np.uint8).tobytes()
    elif fmt == "A4":
        nib = (a >> 4).reshape(-1, 2)
        return (nib[:, 0] | (nib[:, 1] << 4)).astype(np.uint8).tobytes()
    else:
        raise NotImplementedError(f"encode {fmt} (ETC1/ETC1A4 encode not implemented)")
    return v.astype("<u2").tobytes()


# ---------------------------------------------------------------- ETC1
_ETC_MOD = np.array([[2, 8], [5, 17], [9, 29], [13, 42], [18, 60], [24, 80], [33, 106], [47, 183]], np.int32)


def _etc1_blocks(words: np.ndarray) -> np.ndarray:
    """words: (N,) uint64 -> (N, 4, 4, 3) RGB, [block, y, x, c]."""
    w = words.astype(np.uint64)
    hi = (w >> np.uint64(32)).astype(np.int64)
    lo = (w & np.uint64(0xFFFFFFFF)).astype(np.int64)
    flip = (hi & 1).astype(bool)
    diff = ((hi >> 1) & 1).astype(bool)
    cw2 = (hi >> 2) & 7
    cw1 = (hi >> 5) & 7

    def c4(s):
        v = (hi >> s) & 15
        return v * 17

    def c5(s, ds):
        base = (hi >> s) & 31
        d = (hi >> ds) & 7
        d = np.where(d >= 4, d - 8, d)
        b2 = (base + d) & 31
        return (base << 3) | (base >> 2), (b2 << 3) | (b2 >> 2)

    r1d, r2d = c5(27, 24)
    g1d, g2d = c5(19, 16)
    b1d, b2d = c5(11, 8)
    base1 = np.stack([np.where(diff, r1d, c4(28)), np.where(diff, g1d, c4(20)), np.where(diff, b1d, c4(12))], 1)
    base2 = np.stack([np.where(diff, r2d, c4(24)), np.where(diff, g2d, c4(16)), np.where(diff, b2d, c4(8))], 1)

    out = np.zeros((len(w), 4, 4, 3), np.int64)
    for x in range(4):
        for y in range(4):
            i = x * 4 + y
            lsb = (lo >> i) & 1
            msb = (lo >> (16 + i)) & 1
            sub2 = np.where(flip, y >= 2, x >= 2)
            cw = np.where(sub2, cw2, cw1)
            mod = _ETC_MOD[cw, lsb]
            mod = np.where(msb == 1, -mod, mod)
            base = np.where(sub2[:, None], base2, base1)
            out[:, y, x] = np.clip(base + mod[:, None], 0, 255)
    return out.astype(np.uint8)


def _decode_etc(raw: bytes, w: int, h: int, alpha: bool) -> np.ndarray:
    nblocks = (w // 4) * (h // 4)
    step = 16 if alpha else 8
    arr = np.frombuffer(raw[: nblocks * step], dtype="<u8").reshape(nblocks, step // 8)
    rgb = _etc1_blocks(arr[:, -1])
    if alpha:
        av = arr[:, 0]
        a = np.zeros((nblocks, 4, 4), np.uint8)
        for x in range(4):
            for y in range(4):
                nib = ((av >> np.uint64(4 * (x * 4 + y))) & np.uint64(15)).astype(np.uint8)
                a[:, y, x] = nib * 17
    else:
        a = np.full((nblocks, 4, 4), 255, np.uint8)
    blocks = np.concatenate([rgb, a[..., None]], -1)
    img = np.zeros((h, w, 4), np.uint8)
    tiles_x = w // 8
    for bi in range(nblocks):
        t, sub = divmod(bi, 4)
        bx = (t % tiles_x) * 8 + (sub & 1) * 4
        by = (t // tiles_x) * 8 + (sub >> 1) * 4
        img[by:by + 4, bx:bx + 4] = blocks[bi]
    return img[::-1] if FLIP_V else img


# ---------------------------------------------------------------- public API
def decode_level(fmt: str, raw: bytes, w: int, h: int) -> np.ndarray:
    """Return (h, w, 4) RGBA uint8, top-down."""
    if fmt in ("ETC1", "ETC1A4"):
        return _decode_etc(raw, w, h, fmt == "ETC1A4")
    return untile(_decode_pixels(fmt, raw, w * h), w, h)


def encode_level(fmt: str, img: np.ndarray) -> bytes:
    """img: (h, w, 4) RGBA uint8 top-down -> stored bytes."""
    if img.shape[2] == 3:
        img = np.concatenate([img, np.full(img.shape[:2] + (1,), 255, np.uint8)], 2)
    return _encode_pixels(fmt, tile(img))


def read_tex(data: bytes, face: int = 0, mip: int = 0):
    hdr = TexHeader.parse(data)
    sizes = hdr.level_sizes()
    face_size = sum(s[2] for s in sizes)
    off = HEADER_SIZE + face * face_size + sum(s[2] for s in sizes[:mip])
    w, h, n = sizes[mip]
    return hdr, decode_level(hdr.fmt_name, data[off:off + n], w, h)


def write_tex(template: bytes, img: Image.Image | np.ndarray, fmt: str | None = None) -> bytes:
    """Encode a 2D single-face image using template's header (size must match).

    Mip levels are regenerated with a box filter. Any bytes after the level
    data in the template (e.g. cube-map extras) are kept. fmt may override the
    template's format; the header format field is then updated.
    """
    hdr = TexHeader.parse(template)
    if hdr.faces != 1:
        raise NotImplementedError("cube maps")
    if fmt is not None:
        hdr = TexHeader(hdr.w1, hdr.w2, (hdr.w3 & ~0xFF00) | (FORMAT_CODES[fmt] << 8))
    name = hdr.fmt_name
    if isinstance(img, np.ndarray):
        img = Image.fromarray(img)
    img = img.convert("RGBA")
    if img.size != (hdr.width, hdr.height):
        raise ValueError(f"image {img.size} != texture {hdr.width}x{hdr.height}")
    old = TexHeader.parse(template)
    old_len = HEADER_SIZE + sum(s[2] for s in old.level_sizes()) * old.faces
    out = bytearray(hdr.pack())
    for m, (w, h, n) in enumerate(hdr.level_sizes()):
        lvl = img if m == 0 else img.resize((w, h), Image.BOX)
        enc = encode_level(name, np.asarray(lvl))
        assert len(enc) == n
        out += enc
    out += template[old_len:]
    return bytes(out)


def main(argv):
    if len(argv) >= 2 and argv[0] == "info":
        for p in argv[1:]:
            print(p, TexHeader.parse(open(p, "rb").read(16)).describe())
    elif len(argv) == 3 and argv[0] == "decode":
        hdr, img = read_tex(open(argv[1], "rb").read())
        Image.fromarray(img).save(argv[2])
        print(hdr.describe(), "->", argv[2])
    elif len(argv) in (4, 5) and argv[0] == "encode":
        data = write_tex(open(argv[1], "rb").read(), Image.open(argv[2]), argv[4] if len(argv) == 5 else None)
        open(argv[3], "wb").write(data)
        print("wrote", argv[3], len(data), "bytes")
    else:
        print("usage: tex_tool.py info F.tex... | decode F.tex OUT.png | encode TEMPLATE.tex IN.png OUT.tex [FMT]")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
