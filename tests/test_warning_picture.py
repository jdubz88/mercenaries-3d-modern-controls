"""Health and Safety warning picture: scene edits and texture layout checks.

Synthetic inputs only; the real-file tests skip unless warning.sdl and
warning.gui from your own game copy are in private/romfs/id_merce/20_title/.
"""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

try:
    import numpy as np
    from PIL import Image
except ImportError as error:  # pip install -r requirements.txt
    raise unittest.SkipTest(f'numpy and Pillow are needed for the boot-picture tests: {error}')

from tools import build_warning_picture as tool
from tools import tex_tool

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_SDL = ROOT / 'private/romfs/id_merce/20_title/warning.sdl'
PRIVATE_GUI = ROOT / 'private/romfs/id_merce/20_title/warning.gui'


def synthetic_sdl() -> bytes:
    data = bytearray(2320)
    struct.pack_into('<I', data, tool.SDL_DRAW_VIEW, tool.VIEW_BOTTOM)
    return bytes(data)


def synthetic_gui() -> bytes:
    data = bytearray(b'\x01' * 2448)
    struct.pack_into('<f', data, tool.TEXT_POS_Y, 0.0)
    return bytes(data)


def changed(a: bytes, b: bytes) -> list:
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def on_screen_box(texture: Image.Image, screen):
    pixels = np.asarray(texture)
    rows = np.nonzero(pixels.max(axis=(1, 2)) > 8)[0]
    cols = np.nonzero(pixels.max(axis=(0, 2)) > 8)[0]
    sx, sy = tool.TEXTURE[0] / screen[0], tool.TEXTURE[1] / screen[1]
    return (cols[-1] - cols[0] + 1) / sx, (rows[-1] - rows[0] + 1) / sy, rows, cols


class SceneEditTests(unittest.TestCase):
    def test_sdl_moves_only_the_image_plane_view(self):
        source = synthetic_sdl()
        patched = tool.patch_sdl(source, check_source=False)
        self.assertEqual(len(patched), len(source))
        self.assertTrue(set(changed(source, patched)) <= set(range(tool.SDL_DRAW_VIEW, tool.SDL_DRAW_VIEW + 4)))
        self.assertEqual(struct.unpack_from('<I', patched, tool.SDL_DRAW_VIEW)[0], tool.VIEW_TOP)

    def test_gui_hides_the_top_quad_and_moves_the_text_down(self):
        source = synthetic_gui()
        patched = tool.patch_gui(source, check_source=False)
        self.assertEqual(changed(source, patched), [0x696, tool.TEXT_POS_Y + 2, tool.TEXT_POS_Y + 3])
        self.assertEqual(struct.unpack_from('<f', patched, tool.TEXT_POS_Y)[0], 90.0)
        self.assertEqual(patched[0x69A], 1)  # bottom black quad stays stock
        self.assertEqual(patched[0x6A5], 1)  # text Visible stays stock (the SDL overrides it anyway)

    def test_refuses_unexpected_input(self):
        wrong = bytearray(synthetic_sdl())
        struct.pack_into('<I', wrong, tool.SDL_DRAW_VIEW, 15)
        with self.assertRaises(SystemExit):
            tool.patch_sdl(bytes(wrong), check_source=False)
        wrong_gui = bytearray(synthetic_gui())
        wrong_gui[0x696] = 0
        with self.assertRaises(SystemExit):
            tool.patch_gui(bytes(wrong_gui), check_source=False)
        moved = bytearray(synthetic_gui())
        struct.pack_into('<f', moved, tool.TEXT_POS_Y, 12.0)
        with self.assertRaises(SystemExit):
            tool.patch_gui(bytes(moved), check_source=False)
        with self.assertRaises(SystemExit):
            tool.patch_sdl(synthetic_sdl())   # not the USA Rev 1 original
        with self.assertRaises(SystemExit):
            tool.patch_gui(synthetic_gui())

    def test_real_scene_files(self):
        if not (PRIVATE_SDL.is_file() and PRIVATE_GUI.is_file()):
            self.skipTest('warning.sdl/.gui from your own game copy are not in private/romfs/')
        sdl, gui = PRIVATE_SDL.read_bytes(), PRIVATE_GUI.read_bytes()
        self.assertEqual(changed(sdl, tool.patch_sdl(sdl)), [tool.SDL_DRAW_VIEW])  # 16 -> 15 is one byte
        patched = tool.patch_gui(gui)
        self.assertEqual(changed(gui, patched), [0x696, 0x72A, 0x72B])  # 0.0 -> 90.0 = 00 00 b4 42
        self.assertEqual(patched[0x728:0x72C].hex(), '0000b442')


class LayoutTests(unittest.TestCase):
    def check(self, size, screen, fills):
        texture = tool.layout(Image.new('RGB', size, (200, 180, 90)), screen)
        self.assertEqual(texture.size, tool.TEXTURE)
        width, height, rows, cols = on_screen_box(texture, screen)
        self.assertAlmostEqual(width / height, size[0] / size[1], delta=0.02 * size[0] / size[1])
        if fills == 'width':
            self.assertGreater(width, screen[0] - 12)
        else:
            self.assertGreater(height, screen[1] - 8)
        pixels = np.asarray(texture)
        self.assertEqual(int(pixels[: rows[0]].max(initial=0)), 0)
        self.assertEqual(int(pixels[rows[-1] + 1:].max(initial=0)), 0)

    def test_five_three_picture_fills_the_top_screen(self):
        self.check((1619, 971), tool.SCREEN, 'width')

    def test_four_three_picture_is_pillarboxed_on_top(self):
        self.check((640, 480), tool.SCREEN, 'height')

    def test_bottom_screen_layout_still_available(self):
        self.check((1619, 971), (320, 240), 'width')

    def test_rgb8_texture_round_trip(self):
        texture = tool.layout(Image.new('RGB', (1619, 971), (10, 120, 60)))
        data = tool.encode(texture)
        header, pixels = tex_tool.read_tex(data)
        self.assertEqual((header.fmt_name, header.width, header.height, header.mips, len(data)),
                         ('RGB8', 512, 256, 1, 393232))
        self.assertTrue(np.array_equal(pixels[..., :3], np.asarray(texture)))


class CommandLineTests(unittest.TestCase):
    def test_default_picture_is_the_mods_boot_picture(self):
        picture = tool.DEFAULT_PICTURE
        self.assertEqual(picture.relative_to(ROOT).as_posix(), 'assets/boot-picture.png')
        self.assertTrue(picture.is_file())
        image = Image.open(picture)
        self.assertEqual(image.size, (1619, 971))  # 5:3, fills the top screen
        self.assertEqual({key for key in image.info if key not in ('dpi',)}, set())  # no metadata chunks
        width, height, _, _ = on_screen_box(tool.layout(image), tool.SCREEN)
        self.assertGreater(width, tool.SCREEN[0] - 12)

    def test_writes_the_three_overrides(self):
        if not (PRIVATE_SDL.is_file() and PRIVATE_GUI.is_file()):
            self.skipTest('warning.sdl/.gui from your own game copy are not in private/romfs/')
        with tempfile.TemporaryDirectory() as directory:
            picture = Path(directory) / 'p.png'
            Image.new('RGB', (1619, 971), (30, 90, 40)).save(picture)
            out = Path(directory) / 'romfs'
            tool.main([str(out), '--picture', str(picture), '--sdl', str(PRIVATE_SDL), '--gui', str(PRIVATE_GUI)])
            files = sorted(str(p.relative_to(out)) for p in out.rglob('*') if p.is_file())
            self.assertEqual(files, sorted([tool.TEX_ROMFS, tool.SDL_ROMFS, tool.GUI_ROMFS]))


if __name__ == '__main__':
    unittest.main()
