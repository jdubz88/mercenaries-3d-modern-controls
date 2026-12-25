# MODERN Controls for *Resident Evil: The Mercenaries 3D*

by SteelTigerZero

MODERN adds a fourth control type, **MODERN**, to the game's own control settings, next to the stock Types A, B and C. It gives the Nintendo 3DS game dual-stick controls in the [Azahar](https://azahar-emu.org/) emulator: the left stick moves, the right stick looks and aims, and the triggers (or the bumpers) aim and fire. It is a patch for the **USA version, Rev 1** of the game, and it is meant for handhelds with two sticks, such as the AYN Thor. The mod contains no game files; you need your own copy of the game.

> **Test build.** MODERN has been tested by its creator in Azahar on the AYN Thor (Android) and on an Intel Mac with an Xbox controller. Back up your save before you install it.

- **I want to play:** see [Download](#download), then [docs/INSTALL.md](docs/INSTALL.md).
- **I am an AI agent, or I want my AI agent to set this up:** use [AGENTS.md](AGENTS.md).

Also by SteelTigerZero: [Modern Controls for *Metroid Prime Hunters*](https://github.com/jdubz88/metroid-prime-hunters-modern-controls) (Nintendo DS).

## Download

1. Download `MODERN-Controls-<version>.zip` from this repository's [Releases](../../releases) page. It contains `exefs/code.bps` and `INSTALL.md`.
2. Follow [docs/INSTALL.md](docs/INSTALL.md). In short:
   - Copy the `exefs` folder into the game's mods folder in Azahar (`load/mods/0004000000035900/`).
   - Run Azahar's controller **Auto Map** once, and press the **right** face button when it asks.
   - Start the game. MODERN is selected automatically.

The download changes the controls only. It does not replace the game's menu text, so some text looks wrong: MODERN is listed as **TYPE D** with the game's original help line, its extra settings rows and Details column show leftover text from the previous control type, and in the ending staff roll an earlier line repeats where the mod's credit would be. The settings still work. (This is what reading the game's code predicts; it has not been checked in game yet.) The proper menu text, the boot picture and the staff-roll credit can be built from your own game files with the Python tools (see [Build from source](#build-from-source)).

## Controls

Buttons are named by position, the way a 3DS or the AYN Thor lays them out. This is how they land after Azahar's Auto Map.

| Your controller | 3DS input | MODERN action |
|---|---|---|
| Left stick | Circle Pad | Move |
| Right stick | C-Stick | Look; aim while aiming |
| Left trigger or left bumper | ZL or L | Aim |
| Right trigger or right bumper | ZR or R | Fire (while aiming) |
| Right face button | A | Interact / melee |
| Bottom face button | B | Quick-turn |
| Left face button | Y | Reload |
| Top face button | X | Heal |
| D-pad up / down | D-pad up / down | Previous / next weapon (while aiming with a scope: zoom) |
| D-pad left | D-pad left | Taunt emote (on release) |
| D-pad right | D-pad right | "Come On" emote (on release) |

- **Triggers and bumpers do the same thing.** Auto Map puts the triggers on the 3DS ZL/ZR buttons and the bumpers on L/R. The stock game ignores ZL/ZR, so in MODERN the patch treats ZL as L and ZR as R.
- **On an Xbox controller** after Auto Map: B interacts, A quick-turns, X reloads and Y heals.
- **Settings** (OPTIONS → CONTROL SETTINGS, with MODERN selected):
  - **RIGHT STICK** sets look and aim speed, from 60% to 140%.
  - **LEFT STICK** sets how far you push the stick before walking becomes running: 50%, 75%, 100% or 150%. Higher values start running sooner.
- **Save:** the patch makes MODERN the default. The first time an existing save loads, its control settings switch to MODERN. Stock Types A, B and C play as before, and you can switch back to them in the menu.

## Known issues

- **Test build.** Menu fit, save persistence across restarts and every action still need wider play-testing. It was played with the full menu text installed: as an IPS file on the Mac, and with the release's BPS file on the AYN Thor.
- **Controls-only download:** the menu text looks wrong, as described under [Download](#download).
- **Crash with some game copies.** Some copies of the game have a damaged Majini animation file. With such a copy, Azahar can stop (an *Unreachable code* / unknown GPU address error; the game reads address `0x980436B0`) when an affected Majini enemy dodges. The cause is in the game data, not in this mod. See [docs/INSTALL.md](docs/INSTALL.md#known-issues).
- **USA Rev 1 only** (title ID `0004000000035900`). Other versions and regions are not supported.
- **English only.** The optional menu text is built for the English message file, and testing used the English system language.
- **Wesker:** D-pad right is also his dash. If the dash is refused, or you hold D-pad right through a dash, releasing it can also play the "Come On" emote.
- **Tutorials** show Type C button hints while MODERN is selected.
- **Uninstalling:** in the unmodified game, a save last used with MODERN shows the hidden Type D. Switch to Type A, B or C and save before you uninstall (see [docs/INSTALL.md](docs/INSTALL.md#uninstall)).
- **Co-op and local multiplayer** are untested.
- **Windows, Linux and Android devices other than the AYN Thor** are untested so far.
- **Real 3DS hardware** is not supported.

## Build from source

You only need this to check the release, change the mod, or build the optional menu text and boot picture.

### Requirements

- **Python 3.10** or newer.
- **LLVM `clang` with the ARM target, and `ld.lld`**, both on your `PATH`.
  - macOS: Apple's `clang` works; get `ld.lld` from Homebrew (`brew install lld`).
  - Debian/Ubuntu: `sudo apt install clang lld`.
  - Windows: the official LLVM installer includes both.
  - The published build used Apple clang 17 and LLD 22 on macOS. The tools have not been run on Windows or Linux yet, and whether other compiler versions produce identical bytes has not been checked.
- **`llvm-objdump`**, only for one of the older tests.
- **Pillow and NumPy**, only for the boot picture and its tests: `python3 -m pip install -r requirements.txt`.
- **The decompressed executable of your own USA Rev 1 copy.** Dump your own copy of the game with your own 3DS, then use a standard 3DS extraction tool (for example ctrtool or 3dstool) to extract the ExeFS and decompress its `.code` section. The result must be exactly 8,216,576 bytes with SHA-256 `374f6878d5c032c9a40be8cd9d138aab4c47a5a70f5202c0e7afea8457fcea2b`. The tools check this and refuse any other file. This project provides no game files and does not say where to get them.

Put your file at `private/usa-rev1/code.bin`. The `private/` folder is ignored by Git, and the tests look for the file there. The build tools write everything to `private/build/`.

### Build the controls patch and the download

```sh
python3 tools/build_menu_patch.py --code private/usa-rev1/code.bin   # private/build/menu-controls/code.ips
python3 tools/build_bps.py --code private/usa-rev1/code.bin          # private/build/menu-controls/code.bps
python3 tools/build_release.py                                        # private/build/release/MODERN-Controls-<version>.zip
```

- `build_menu_patch.py` assembles `patch/menu_controls.S`, links it into unused space in the game's executable, and writes an IPS patch and a build report. It checks every hook site against its original instruction word before patching.
- `build_bps.py` turns the IPS into the BPS that players install. A BPS carries a checksum of the original executable, so Azahar refuses to apply it to the wrong revision.
- `build_release.py` packages `exefs/code.bps` with `docs/INSTALL.md`, with fixed timestamps.
- For release 0.9.0-test, the IPS SHA-256 is `ac027a4268a2fdcefa1425eebb637e4a590854f589005420bda9d0c16238b20e`, and the BPS SHA-256 is `a0ba3ca719802e736e725b887aa1225bb086e0800d68e26a2e94ab983bcf1c23`.

### Optional: menu text and boot picture

These need three files from the RomFS of your own copy. They must be unmodified: the tools check each file against its stock hash. In desktop Azahar, right-click the game in the game list and choose **Dump RomFS**. (Azahar for Android has no RomFS dump.)

- `msg_merce/MER_MSG_eng.gmd`
- `id_merce/20_title/warning.sdl`
- `id_merce/20_title/warning.gui`

```sh
python3 tools/build_menu_messages.py --gmd <your RomFS>/msg_merce/MER_MSG_eng.gmd
python3 tools/build_warning_picture.py private/build/romfs \
    --sdl <your RomFS>/id_merce/20_title/warning.sdl \
    --gui <your RomFS>/id_merce/20_title/warning.gui
```

- `build_menu_messages.py` writes `private/build/menu-messages/MER_MSG_eng.gmd`. It renames Type D to MODERN, sets its help line, and adds the LEFT STICK and RIGHT STICK rows, the Details column and the two staff-roll lines. Every other message stays as it was.
- `build_warning_picture.py` writes three files under `private/build/romfs/`. They show the mod's boot picture (`assets/boot-picture.png`) in place of the Health and Safety text on the top screen, and move the warning text to the bottom of that screen.

Put everything into the game's mods folder like this. The message file goes into `romfs/msg_merce/`; the three picture files keep their paths from `private/build/romfs/`.

```
load/mods/0004000000035900/
├── exefs/code.bps
└── romfs/
    ├── msg_merce/MER_MSG_eng.gmd
    └── id_merce/
        ├── 20_title/warning.sdl
        ├── 20_title/warning.gui
        └── test/tex/Black_NOMIP_BM.tex
```

The built RomFS files contain Capcom data from your copy of the game. Keep them for your own use and do not share them.

### Tests

```sh
python3 -m unittest discover -s tests -t .
```

- The tests run the patched code in a small ARM model and compare it with the original.
- Tests that need your own game files skip when those files are missing. They look for `private/usa-rev1/code.bin`, for the built patches in `private/build/menu-controls/`, and for the three RomFS files under `private/romfs/` with their game paths (`private/romfs/msg_merce/MER_MSG_eng.gmd`, `private/romfs/id_merce/20_title/warning.sdl` and `warning.gui`).
- Tests that assemble the patch skip when `clang` or `ld.lld` is missing. Set `MERCS_REQUIRE_TOOLCHAIN=1` to make that a failure (for example in CI).
- The trigger test samples every seventh case by default. Set `MERCS_FULL_TRIGGER_MATRIX=1` to run all 54,936.
- The tests are static checks. They are not a substitute for playing.

## How it works

The patch keeps the game's own control code in charge. MODERN is stored in a spare byte of each player's control settings, and the game itself treats it as Type C. Small hooks change only what MODERN needs:

- they read the right stick through the 3DS C-stick service and feed it into the game's own look and aim requests;
- they remap the face buttons and the D-pad, and treat ZL/ZR as L/R;
- they add the menu rows and the save handling.

All new code lives in unused space in the executable. See [docs/DESIGN.md](docs/DESIGN.md) for details.

## Repository layout

- `patch/`: the patch source and hook-site lists.
  - `menu_controls.S` (with `menu_state.S`, `movement_response.S` and `staff_roll_tail.S`) and `menu-sites.json`: the MODERN patch.
  - `right_stick_yaw.S`, `modern_controls.S`, `modern-sites.json` and `usa-rev1.json`: the earlier Type C experiments that MODERN grew from. The shared builder code and some tests still use them.
- `tools/`: the build tools described above, plus the shared IPS builder (`build_patch.py`), the texture tool (`tex_tool.py`) and helpers.
- `tests/`: automated checks.
- `assets/boot-picture.png`: the mod's boot picture (see [License](#license)).
- `docs/`: the install guide and the design notes.

## Credits

See [CREDITS.md](CREDITS.md).

## License

The code, tools and documentation are under the [MIT License](LICENSE). The boot picture, `assets/boot-picture.png`, is **not** MIT-licensed: all rights are reserved, and it may be redistributed only unmodified, as part of this mod. See [LICENSE](LICENSE) for the exact terms.

*Resident Evil* and *The Mercenaries 3D* are trademarks of Capcom. This is an unofficial fan modification, not affiliated with or endorsed by Capcom, Nintendo or the Azahar project. Use it only with a copy of the game you own.
