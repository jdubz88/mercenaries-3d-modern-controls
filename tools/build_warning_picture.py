#!/usr/bin/env python3
"""Replace the Health and Safety warning's top screen with a picture.

The warning scene (id_merce/20_title/warning.sdl + warning.gui) shows the
"take a break" text over a black quad on the top screen, and has an image
plane filter that stretches id_merce\\test\\tex\\Black_NOMIP_BM over a view.
Runtime tests (2026-09-26) showed that nothing in that scene reaches the
bottom screen, while the top screen is displayed. This tool therefore:

  1. writes the picture over Black_NOMIP_BM.tex (512x256 RGB8, the same header
     as the stock boot screens), laid out so the GPU's stretch to 400x240
     shows it at its true aspect ratio (a 5:3 picture fills the screen);
  2. warning.sdl: moves the image plane from view 4 (bottom) to views 0-3
     (mDrawView 16 -> 15, the value the scene's own text uses);
  3. warning.gui: hides the top black quad (Visible byte 0x696 -> 0) and moves
     the warning text down to the bottom of the top screen (message instance
     PosY float at 0x728, 0.0 -> 90.0; Layout stays centre/centre, so the
     two lines end about 10 px above the screen edge).

The text itself cannot be hidden from warning.gui: the SDL's uGUISubtitles
unit forces the message instance visible (runtime result 2026-09-26, code
0x2172f4), but it never writes the instance position.

All edits are same-size changes to existing files, each checked against the
stock bytes first. Removing the three override files restores the stock
warning exactly. Black_NOMIP_BM is otherwise used only by unreachable test
scenes; the engine's own black texture is game\\system\\Black_NOMIP_BM.

Inputs are the stock warning.sdl and warning.gui from your own game copy and
the picture, by default the mod's boot picture, assets/boot-picture.png. The
edited scene files are built locally, like the MODERN menu text, so no game
file is distributed. Pass --picture to use a different image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tex_tool  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PICTURE = ROOT / 'assets/boot-picture.png'
TEX_ROMFS = 'id_merce/test/tex/Black_NOMIP_BM.tex'
SDL_ROMFS = 'id_merce/20_title/warning.sdl'
GUI_ROMFS = 'id_merce/20_title/warning.gui'
SDL_SHA256 = '94a310101fcde276b32b35acfbba8ec9e87ffc67c66792929db8c304598cd2be'
GUI_SHA256 = '9753ba8b08ee54601f9253860c538830249bb1f3caad264ec6cf2735ea5d28c4'
SDL_DRAW_VIEW = 0x690                   # u32 mDrawView of the ImagePlaneFilter
VIEW_BOTTOM, VIEW_TOP = 16, 15          # view 4 mask -> views 0-3 mask
GUI_HIDE = {0x696: 'top black quad Visible'}
TEXT_POS_Y = 0x728                      # f32 PosY of the message instance (INST#0, id 2)
TEXT_DROP = 90.0                        # px down from the stock centred position
SCREEN = (400, 240)                     # 3DS top screen
TEXTURE = (512, 256)                    # stretched by the GPU onto SCREEN
EDGE = 4                                # texels kept black at each side (no wrap bleed)


def _check(data: bytes, digest: str, name: str, check_source: bool) -> None:
    if check_source and hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f'{name} is not the USA Rev 1 original; refusing to patch')


def patch_sdl(sdl: bytes, check_source: bool = True) -> bytes:
    _check(sdl, SDL_SHA256, SDL_ROMFS, check_source)
    if struct.unpack_from('<I', sdl, SDL_DRAW_VIEW)[0] != VIEW_BOTTOM:
        raise SystemExit('warning.sdl does not hold the expected image-plane view')
    out = bytearray(sdl)
    struct.pack_into('<I', out, SDL_DRAW_VIEW, VIEW_TOP)
    return bytes(out)


def patch_gui(gui: bytes, check_source: bool = True) -> bytes:
    _check(gui, GUI_SHA256, GUI_ROMFS, check_source)
    out = bytearray(gui)
    for offset, name in GUI_HIDE.items():
        if out[offset] != 1:
            raise SystemExit(f'warning.gui {name} is not the expected stock value')
        out[offset] = 0
    if struct.unpack_from('<f', out, TEXT_POS_Y)[0] != 0.0:
        raise SystemExit('warning.gui text position is not the expected stock value')
    struct.pack_into('<f', out, TEXT_POS_Y, TEXT_DROP)
    return bytes(out)


def layout(picture: Image.Image, screen=SCREEN) -> Image.Image:
    """512x256 texture that shows the picture undistorted (letterboxed if needed) on screen."""
    sx, sy = TEXTURE[0] / screen[0], TEXTURE[1] / screen[1]
    aspect = picture.width / picture.height
    screen_width = min(screen[0], screen[1] * aspect)
    width = round(screen_width * sx) - 2 * EDGE                  # texels, after the edge margin
    height = min(TEXTURE[1], round(width / sx / aspect * sy))    # same on-screen aspect
    canvas = Image.new('RGB', TEXTURE, (0, 0, 0))
    resized = picture.convert('RGB').resize((width, height), Image.Resampling.LANCZOS)
    canvas.paste(resized, ((TEXTURE[0] - width) // 2, (TEXTURE[1] - height) // 2))
    return canvas


def encode(texture: Image.Image) -> bytes:
    header = b'TEX\0' + struct.pack('<III', 0x20 << 24 | 0xA4, 1 | TEXTURE[0] << 6 | TEXTURE[1] << 19,
                                     1 | tex_tool.FORMAT_CODES['RGB8'] << 8 | 1 << 16)
    return tex_tool.write_tex(header + bytes(TEXTURE[0] * TEXTURE[1] * 3), texture)


def screen_preview(texture: Image.Image) -> Image.Image:
    return texture.resize(SCREEN, Image.Resampling.BILINEAR)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('romfs', type=Path, help='output romfs/ folder (LayeredFS layout)')
    parser.add_argument('--picture', type=Path, default=DEFAULT_PICTURE,
                        help='picture to show (default: the mod\'s boot picture; 5:3 fills the top screen)')
    parser.add_argument('--sdl', type=Path, required=True, help=f'stock {SDL_ROMFS} from your own game copy')
    parser.add_argument('--gui', type=Path, required=True, help=f'stock {GUI_ROMFS} from your own game copy')
    parser.add_argument('--preview', type=Path, help='optional 400x240 PNG preview')
    args = parser.parse_args(argv)
    texture = layout(Image.open(args.picture))
    files = [(TEX_ROMFS, encode(texture)), (SDL_ROMFS, patch_sdl(args.sdl.read_bytes())),
             (GUI_ROMFS, patch_gui(args.gui.read_bytes()))]
    outputs = {}
    for relative, blob in files:
        target = args.romfs / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        outputs[relative] = {'bytes': len(blob), 'sha256': hashlib.sha256(blob).hexdigest()}
    if args.preview:
        screen_preview(texture).save(args.preview)
    print(json.dumps({'screen': 'top', 'picture_sha256': hashlib.sha256(args.picture.read_bytes()).hexdigest(),
                      'outputs': outputs}, indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
