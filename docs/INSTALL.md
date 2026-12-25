# Installing MODERN Controls

MODERN adds dual-stick controls to *Resident Evil: The Mercenaries 3D* in the Azahar emulator: move with the left stick, look and aim with the right stick, aim and fire with the triggers.

This is a **test build**. Back up your save first.

## What you need

- **Azahar**, a current version, on Windows, macOS, Linux or Android (for example the AYN Thor).
- **Your own copy of the game: USA version, Rev 1.** No other version works. If you have a different one, Azahar refuses to start the game with an *Error applying patches* message, normally saying the patch *is designed for a different application*. Your game files are never changed.
- **The mod download**, which contains an `exefs` folder with one file, `code.bps`.

## Install (once)

1. **Open the game's mods folder in Azahar.**
   - **Windows / macOS / Linux:** right-click the game in Azahar's game list, then **Open → Mods Location**.
   - **Android / AYN Thor:** long-press the game, tap the folder icon next to **Play**, then **Open Mods Folder**. If no folder opens, use a file manager: go to the folder you chose for Azahar, then `load/mods/0004000000035900/`. Create any missing folders.
2. **Copy the `exefs` folder from the download into that folder**, so you end up with `…/load/mods/0004000000035900/exefs/code.bps`.
   - If an older `exefs/code.ips` is already there, delete it. Azahar uses an IPS file in preference to a BPS file.
3. **Set up your controller once** with Azahar's Auto Map.
   - **Windows / Linux:** Emulation → Configure… → Controls (Input tab). **macOS:** Azahar → Preferences… (⌘,), which some systems call Settings…, → Controls (Input tab).
     1. Click **Auto Map**. A box says *After pressing OK, press the A (right) button on your gamepad*.
     2. Click **OK** on that box. Then, within 5 seconds, press the **right** face button on your controller: B on Xbox, Circle on PlayStation, A on Nintendo-style pads.
     3. Click **OK** on the Configure window. If you close the window any other way, the mapping is thrown away.
   - **Android / AYN Thor:** Options → Settings → Gamepad → **Auto-Map Controller**, then press the **right** face button (the one the picture highlights).
     - **If the triggers do nothing** (any Android controller): the bumpers do the same job. Or, in Settings → Gamepad, tap **ZL** and pull the left trigger, then tap **ZR** and pull the right trigger. On the AYN Thor you can instead set its trigger mode to one that sends button presses.
     - **If the right stick does nothing:** bind **C-Stick** by hand the same way.
     - **Hide the on-screen controls:** during the game, press Back to open the menu, then go to **Overlay Options** and turn off **Show Controller Overlay**.
4. **Start the game.** MODERN is selected automatically. Your save's control setting switches to MODERN the first time it loads.

## Controls (MODERN)

Buttons are named by position, the way a 3DS or the AYN Thor lays them out.

| Button | Action |
|---|---|
| Left stick | Move |
| Right stick | Look; aim while aiming |
| Left trigger or left bumper | Aim |
| Right trigger or right bumper | Fire (while aiming) |
| Right face button (3DS A) | Interact / melee |
| Bottom face button (3DS B) | Quick-turn |
| Left face button (3DS Y) | Reload |
| Top face button (3DS X) | Heal |
| D-pad up / down | Previous / next weapon |
| D-pad left / right | Emotes |

On an Xbox pad after Auto Map: B interacts, A quick-turns, X reloads, Y heals.

**If your controller isn't recognised by Auto Map**, bind these by hand in Azahar (desktop: Configure → Controls, Input tab; Android: Settings → Gamepad):

| 3DS button | Your controller |
|---|---|
| A / B / X / Y | Right / bottom / top / left face button |
| L / R | Left / right bumper |
| ZL / ZR | Left / right trigger |
| Circle Pad | Left stick |
| C-Stick | Right stick |

## Menu text

This download changes the controls only; the game's own menu text is not replaced. The controls work the same, but some text is expected to look wrong (this comes from reading the game's code and has not been checked in game yet):
- In OPTIONS → CONTROL SETTINGS, MODERN is the fourth control type, shown as **TYPE D** with the game's original help line. Its extra settings rows (stick sensitivity) and its Details column show leftover text from the previous control type instead of their own labels. The settings still work.
- In the ending staff roll, where the mod's credit line would be, an earlier credit line from the game repeats.

A future version will fix the text for everyone.

## Uninstall

1. In the game, go to OPTIONS → CONTROL SETTINGS → CONTROL TYPES, choose TYPE A, B or C, and save.
2. Quit, then delete `exefs/code.bps` from the mods folder.

Doing step 1 first means your save works normally in the unmodified game.

## Known issues

- **Crash with some game copies:** some copies of the game have a damaged Majini animation file. With such a copy, Azahar can stop (an *Unreachable code* / unknown GPU address error) when an affected Majini enemy dodges. The cause is in the game data, not in this mod. A clean dump of your own cartridge should avoid it.
- **Language:** tested only with the English system language.
- **Multiplayer:** co-op and local multiplayer are untested.
- **Real 3DS hardware:** not supported.
- **Tested on:** this patch in Azahar on the AYN Thor (Android), and the same code as an IPS file on macOS (Azahar 2126.1.1), both with the full menu text installed. The controls-only download without the menu text, Windows, Linux and other Android devices are untested so far.

## License

MODERN Controls by SteelTigerZero. The patch is released under the MIT License; the source code and the full license text are in the project's GitHub repository.
