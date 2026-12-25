# Instructions for AI agents

Read this if you are an AI agent installing, checking or changing this mod for a user. People should read [README.md](README.md) and [docs/INSTALL.md](docs/INSTALL.md).

## Facts

| Item | Value |
|---|---|
| What it is | A BPS code patch that adds a dual-stick control type, MODERN, to the game's own control settings |
| Game | Resident Evil: The Mercenaries 3D, Nintendo 3DS, **USA, Rev 1** |
| Title ID | `0004000000035900` |
| Emulator | Azahar (tested on the AYN Thor with Android, and in 2126.1.1 on macOS) |
| Status | Test build 0.9.0. Tested by its creator on the AYN Thor and on a Mac. Untested on Windows, Linux and other Android devices: tell the user if theirs is one of these. |
| Release zip | `MODERN-Controls-0.9.0-test.zip`, SHA-256 `aa4150592e5cbc5e4110372995953b49d903d2295b7a72cf595dcb06baf274ab` |
| Patch inside | `exefs/code.bps`, SHA-256 `a0ba3ca719802e736e725b887aa1225bb086e0800d68e26a2e94ab983bcf1c23` |

## Rules

1. **Never add, download or link game files.** The user supplies the game. Files built from the RomFS contain Capcom data: never publish them.
2. **Back up the save before you install.** The first start switches the save's control type to MODERN.
3. Do not try to make the patch fit another revision or region. Azahar refuses it on purpose.
4. Do not claim it works on a device that is listed as untested. Report what you saw.

## Install

1. Download the zip from [Releases](../../releases) and check its SHA-256.
2. Copy its `exefs` folder to `<Azahar user folder>/load/mods/0004000000035900/`, so that `exefs/code.bps` exists there.
3. Delete an older `exefs/code.ips` in that folder. Azahar would use it instead of the BPS file.
4. The user presses one button for Azahar's **Auto Map** (the right face button). Without Auto Map, bind:

   ```yaml
   A: right face button
   B: bottom face button
   X: top face button
   Y: left face button
   L: left bumper
   R: right bumper
   ZL: left trigger
   ZR: right trigger
   circle_pad: left stick
   c_stick: right stick
   ```

## Check that it works

1. The game starts. *Error applying patches* means a different version of the game.
2. OPTIONS > CONTROL SETTINGS lists a fourth type. With the plain download it is called **TYPE D** and some of its text is wrong. That is expected.
3. In a mission the right stick looks around, the left trigger aims and the right trigger fires.

## Uninstall

Choose Type A, B or C in the game and save **first**, then delete `exefs/code.bps`.

## Build

The commands, requirements and tests are in [README.md, Build from source](README.md#build-from-source); how the patch works is in [docs/DESIGN.md](docs/DESIGN.md). Quick check without game files (tests that need them are skipped):

```sh
python3 -m unittest discover -s tests -t .
```
