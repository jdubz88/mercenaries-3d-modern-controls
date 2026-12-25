# How MODERN works

These notes are for modders and reviewers. They describe what the patch changes and how the build tools protect against mistakes. For installing and playing, see [INSTALL.md](INSTALL.md) and the [README](../README.md).

Addresses are guest virtual addresses in the decompressed USA Rev 1 executable. File offset = address − `0x100000`. Statements about what the code does come from static analysis of that executable and from the automated tests. Play-testing results are listed separately, at the end.

## Contents

- [Target and safety checks](#target-and-safety-checks)
- [Where the new code lives](#where-the-new-code-lives)
- [How MODERN is stored](#how-modern-is-stored)
- [Right stick: look and aim](#right-stick-look-and-aim)
- [Left stick: run threshold](#left-stick-run-threshold)
- [Face buttons](#face-buttons)
- [D-pad: weapons and emotes](#d-pad-weapons-and-emotes)
- [Triggers: ZL/ZR act as L/R](#triggers-zlzr-act-as-lr)
- [Controls menu](#controls-menu)
- [Save data](#save-data)
- [Menu text and staff roll](#menu-text-and-staff-roll)
- [Boot picture](#boot-picture)
- [Build pipeline](#build-pipeline)
- [Verification](#verification)
- [Open issues](#open-issues)

## Target and safety checks

- **Game:** *Resident Evil: The Mercenaries 3D*, title ID `0004000000035900`, USA version, Rev 1. Rev 0 has the same title ID but a different executable.
- **Executable:** the decompressed ExeFS `.code`, 8,216,576 bytes, SHA-256 `374f6878d5c032c9a40be8cd9d138aab4c47a5a70f5202c0e7afea8457fcea2b`.
- **What the builder checks** (`tools/build_menu_patch.py`) before it writes anything:
  - The whole executable matches that hash.
  - Every region it writes new code into matches a pinned SHA-256 of the original bytes.
  - Every hook site still holds its original instruction word.
  - Every native function the new code branches to still starts with its expected instruction word.
  - The hook-site list, `patch/menu-sites.json` (82 sites), matches a pinned hash, so a site can't change by accident.
- **What players get:** a BPS patch (`exefs/code.bps`). A BPS file records a CRC32 of the executable it expects. Azahar checks this before applying the patch, so it refuses a Rev 0 or otherwise different executable instead of patching it (from reading Azahar's source; not yet observed in a test). An IPS file has no such check, which is why the release uses BPS. Azahar uses `exefs/code.ips` in preference to `exefs/code.bps` when both exist.
- **What the patch contains:** only the bytes the mod changes, plus copy instructions for the rest of the executable. Every byte the BPS carries differs from the original at that position (`tests/test_bps.py` checks this), so it contains no game code. No game files are distributed.
- **Guard words in this repository:** `patch/menu-sites.json` stores the original 4-byte instruction word at each hook site, so the builder can refuse a mismatched executable. At the staff-roll tail these guards are adjacent, and together with the unchanged words that `patch/staff_roll_tail.S` re-emits they cover one 84-byte instruction sequence (`0x4BF398`–`0x4BF3EB`). No longer run of original code is in the repository.

## Where the new code lives

A code patch can't grow the executable, so the patch reuses space that the game never runs:

| Region | Address | Size | What it is |
|---|---|---|---|
| `.text.main` | `0x811CB4` | 844 bytes | Padding at the end of the code segment. Full. |
| `.text.sled1`–`sled6` | six addresses | 24–224 bytes each | Unused runs inside existing code: five runs of no-op padding and the body of one small stub function. The first instruction becomes a branch over the new code (for the stub, a return), so the original flow is unchanged. |
| `.text.zlr1`–`zlr7` | seven addresses | 8–12 bytes each | Short no-op runs, used for one- and two-instruction stubs in the same way. |
| `.rodata.menu` | `0x8A9C6C` | 916 bytes | Padding at the end of the read-only data segment, used for the menu tables. |
| Mod state | `0x92DA00` | 64 bytes | Unused space at the end of the game's zero-initialized memory. The patch extends the game's start-up clearing to cover it. |

## How MODERN is stored

- Each player slot has a control-settings object (at manager `+0x140` + slot × `0x78`). Byte `+5` is the control type the game uses: 0, 1 or 2 for Types A, B and C.
- MODERN stores the menu choice in byte `+7`, which the game leaves unused as padding: 0–2 for A–C and **3 for MODERN**. When MODERN is chosen, byte `+5` is set to 2, so all of the game's own code runs its Type C path. Types A, B and C are unaffected.
- Every MODERN behavior first checks `+7 == 3`. This includes the right-stick hook, the face-button changes, the action queries, the contextual-action resolver, the D-pad actions and the trigger alias.
- The game has a hidden, unused Type D branch in its action queries. The patch makes those queries read `+7` instead of `+5`, so value 3 reaches the former Type D branch, which now leads to MODERN's own logic. For values 0–2 the queries behave exactly as before.

## Right stick: look and aim

- **Hook:** one branch in Type C's analog request function, at `0x4D43E0`. At that point the game has already computed its look and aim requests from the buttons, and is about to apply aim speed and its speed ramp.
- **Input:** the patch opens the 3DS C-stick service (`ir:rst`) itself, once. If that fails, it stays off and does not retry every frame; the game then behaves as if the stick were centered. Each frame, it reads both C-stick axes from the same entry of the service's shared-memory ring.
- **Service access:** Azahar does not enforce per-title service access lists (from reading its source), so the patched game can open this service in the emulator. Whether a real console would allow it has not been checked, which is one reason real 3DS hardware is unsupported.
- **Conversion:** each nonzero axis within the valid range (±156) is scaled by 210 and converted with the game's own normalizing factor (about 1/32767). A centered or out-of-range axis leaves that axis at zero.
- **Look and aim:** the result is written into the game's own request fields:
  - aim (`+0x18`/`+0x1C`), which the game's native aiming code then scales by the selected speed;
  - look (`+0x10`/`+0x14`), which the patch scales by the same speed itself.

  Each speed is applied exactly once. MODERN never inverts look.
- **Nothing else is bypassed:** the patch does not write the camera angle, the aim vector or any projectile. The game's own aim-speed ramp, limits and state checks still apply.
- **Register safety:** the hook saves and restores every general register, the flags, the floating-point status register and the floating-point registers it uses. It then replays the one instruction it displaced.

## Left stick: run threshold

- The game switches from walking to running when the stick value passes 0.9, at about 91% of stick travel (the check is at `0x6F94C4`). Walking speed doesn't change with how far you push, so a sensitivity setting can only move where running starts.
- The LEFT STICK setting reshapes the stick value with `g·v / (1 + (g − 1)·|v|)`. This keeps zero, the direction and full tilt unchanged. With g = 0.5, 0.75, 1.0 or 1.5, running starts at about 95%, 93%, 91% or 87% of travel.
- The curve is applied to the stick value the game rebuilds from raw input each frame, so it never compounds.

## Face buttons

- **Face buttons stop turning the camera.** In stock Type C, A/B/X/Y turn the camera. In MODERN, the four loads that feed those buttons into the look and aim requests read zero instead, so the right stick is the only look input.
- **Actions**, each added on the game's existing action query:

  | 3DS button | Action | How |
  |---|---|---|
  | A | Interact / melee | Pressed or held A counts as the R action, but only while L (aim) is not held. So A never fires. |
  | B | Quick-turn | Added to the quick-turn query. |
  | Y | Reload | Added to the reload query. A touch-screen reload request still takes priority. |
  | X | Heal | Added to the heal query. This goes through the game's own item and state checks. It does not simulate a touch. |

- **Contextual actions:** the game's contextual-action resolver (`0x49CC10`, hooked at `0x49CC60`) returns A in MODERN, where Type C returns R. For gameplay input it is blocked while L is held; the on-screen prompts always show A.
- Every query keeps its original checks. For other control types, the added branches are not taken and nothing changes.

## D-pad: weapons and emotes

- **Down / up: next / previous weapon.** This reuses the weapon-cycle queries that Types A and B already use. The game's own rules still apply: which weapons are allowed, skipping empty slots and the "can't switch" sound.
- **Scope zoom still works.** While L (aim) is held, the weapon actions stand down, so D-pad up/down zoom a scope as in stock Type C.
- **Left: Taunt.** Pressing left arms the game's own taunt, and releasing it performs the taunt. This is the same two-step sequence stock Type C uses on D-pad down.
- **Right: "Come On", on release.** Pressing right is left alone, because it is Wesker's native dash.
- **Removed in MODERN:** the D-down chords (Go / Yes / Wait), the D-up quick-turn and D-left reload shortcuts, and D-down as a modifier for face or contextual actions.

## Triggers: ZL/ZR act as L/R

- **Why it's needed:** Azahar's Auto Map puts the triggers on the 3DS ZL/ZR buttons and the bumpers on L/R. The game ignores ZL/ZR.
- **What the patch adds:** one branch in the game's button remapper (at `0x473EC0`, in the function at `0x473DEC`). It runs only when:
  - player slot 0 has MODERN selected, and
  - the C-stick service is running.

  It then adds the service's ZL and ZR bits to the game's button mask as L and R.
- **Effect:** this happens before the game works out pressed, held and released buttons. So a trigger and its bumper behave exactly the same, in menus and in play, and holding both then releasing one doesn't produce an extra press or release.
- **Delay after boot:** the alias needs the C-stick service, which the patch opens shortly after boot (about 13 seconds in one logged session). Until then the triggers do nothing, while the bumpers work from the start.

## Controls menu

- **The fourth entry** in the control-type row is MODERN.
- **One row is shared:** in Types A–C it is invert Y; in MODERN it is the LEFT STICK run threshold (50/75/100/150%).
- **RIGHT STICK** reuses the aim-speed row and the game's five-step speed table (0.6–1.4, shown as 60–140%).
- **Switching keeps settings:** when you switch to or from MODERN, the patch swaps the shared row's value with a copy kept in unused padding of the menu's settings. So switching from Type C with invert Y to MODERN and on to Type A keeps invert Y. Switching MODERN at 150% to Type A and back keeps 150%. Only the current type's value is saved, so the parked value lasts only for that menu visit.
- **DEFAULT** in the options menu resets to MODERN.

## Save data

- **Format:** the game's 12-byte control-settings record is unchanged. A three-byte marker, `'M','C',1`, is kept in unused padding of the save object (`+0x20E1`–`+0x20E3`).
- **Migration:** a save without the marker has only its control settings switched to MODERN defaults the first time it loads. Marked saves have their values range-checked.
- **Defaults:** new saves, the options DEFAULT reset and the input initializer all default to MODERN.
- **Limitation:** an unpatched game reads a MODERN save as the hidden Type D, and reads the LEFT STICK value as invert Y. Before uninstalling, switch to Type A, B or C and save.

## Menu text and staff roll

Both are optional. They are built by `tools/build_menu_messages.py` from the player's own English message file (`msg_merce/MER_MSG_eng.gmd`).

- **Edits to the message file:**
  - It replaces two stock messages: 910 becomes `MODERN`, and 911 the help line.
  - It appends 19 new messages from ID 1376: the stick rows and their values, the Details column entries, and the two staff-roll lines.
  - Every other message is left byte-for-byte as it was.
  - New lines are at most 38 characters, the width of the widest stock help line.
  - The order of the appended messages is part of the patch: some ID offsets are encoded as single ARM immediates. The tests cross-check every ID.
- **Without the text file** (the controls-only download), the new IDs do not exist in the stock message file. The game's message lookup (`0x6BEC3C`) checks each ID against the loaded count and returns its fallback entry instead, which is a null pointer in the static image. The expected result:
  - MODERN is listed under the stock Type D name and help line;
  - the new rows and the Details column keep the text they last showed, from the previous control type;
  - in the staff roll, an earlier line repeats where the credit would be.

  This comes from reading the code. It has not been checked in game, and a review of whether every text path handles the null pointer safely is still open.
- **Staff roll:** the credits scene builds its roll from a script of message IDs and layout codes. `patch/staff_roll_tail.S` replaces the last 21 words of that script builder, from the Director's name entry on. The replacement adds a header and a name line after the Director's card, then emits the stock CAPCOM logo and ending. Everything before that point is untouched. The replacement words are listed in `patch/menu-sites.json`, and a test assembles the `.S` file and compares the two.

## Boot picture

`tools/build_warning_picture.py` changes the Health and Safety warning scene (`id_merce/20_title/`):

- It writes the mod's picture into the scene's full-screen texture (`id_merce/test/tex/Black_NOMIP_BM.tex`, 512×256 RGB8). The picture is laid out so that the game's stretch to 400×240 shows it at the right aspect ratio.
- It moves that image layer from the bottom screen to the top screen (`warning.sdl`).
- It hides the black box behind the warning text and moves the text to the bottom of the top screen (`warning.gui`).

All edits keep each file the same size and are checked against the stock bytes first. Deleting the three files restores the stock warning. `tools/tex_tool.py` is the texture encoder and decoder it uses.

## Build pipeline

1. **Patch:** `tools/build_menu_patch.py --code <code.bin>`
   - Checks the executable and pinned regions (see [Target and safety checks](#target-and-safety-checks)).
   - Assembles `patch/menu_controls.S` for ARMv6K with `clang`, and links each section into its region with `ld.lld`.
   - Writes the IPS patch and a build report (region use, per-record hashes and tool versions) to `private/build/menu-controls/`.
2. **BPS:** `tools/build_bps.py --code <code.bin>`
   - Applies the IPS in memory and encodes the result as a BPS covering the whole executable.
   - Before writing, it applies the BPS the way Azahar does and checks that the output is identical to the IPS result.
3. **Release:** `tools/build_release.py` zips `exefs/code.bps` and `docs/INSTALL.md` with fixed timestamps, so the same inputs give the same zip with the same Python and zlib (another zlib build may compress differently; the BPS inside is unaffected).

Two builds from the same inputs have produced byte-identical patches. Output with other clang and LLD versions than the ones recorded in the build report has not been compared.

## Verification

**Static (automated tests, `python3 -m unittest discover -s tests -t .`):**

- **Hook wiring:** `tests/test_menu_wiring.py` decodes every hook from the real patched executable against an independent table of branch targets, conditions and literal words. It also checks that no other byte changed.
- **Behavior:** the tests execute the linked patch code, and the game's own query and remapper functions from the real patched image, in a small ARM model (`tests/arm_model.py`). They cover:
  - the analog hook: both axes, gains, invalid samples, service failure and register preservation;
  - the left-stick curve;
  - all 14 D-pad and action queries, for every held/pressed/released combination in the grid;
  - the ZL/ZR remapper, against the original remapper with L/R pressed. The full trigger matrix has 54,936 cases (`MERCS_FULL_TRIGGER_MATRIX=1`); the default run samples every seventh case.
- **Types A, B and C:** these match the original executable in the tested cases.
- **Mutation checks:** deliberate mutations of the patch are caught by the suite.
- **Local files:** tests that need the private executable or game files skip when those files are missing.

**Play-testing (the creator, Azahar 2126.1.1 on an Intel Mac with an Xbox controller):**

- The right-stick look and aim, first built as a Type C experiment, was reported to work very well. MODERN reads the stick with the same service code.
- MODERN itself has been played over several sessions. After the ZL/ZR alias was added, the creator reported that the triggers and bumpers act the same, and then that the remaining trigger checks all seemed to work (menus and missions, overlapping presses, the menu text fitting, and Type C ignoring the alias). That was an overall report, not a record of each check.
- The staff-roll credit layout and the boot picture were seen in game.
- On the AYN Thor (Azahar for Android), with the release's BPS file and the full menu text installed, the creator reports it as tested.
- These are overall reports, not a complete test of every action, weapon, transition or menu case.

**Not yet checked:**

- Detailed shot alignment and pitch limits.
- Save persistence across restarts.
- The controls-only (stock text) menu.
- Pause, reconnect and cutscene handoffs.
- Performance.
- Windows, Linux, Android devices other than the AYN Thor, co-op and real 3DS hardware.

## Open issues

- **Controls-only menu text:** see [Menu text and staff roll](#menu-text-and-staff-roll). Whether every text path handles the null pointer safely is an open question before any release.
- **Crash with some game copies:** some copies of the game contain a damaged Majini evade-animation file. A corrupted bounds value in it makes the game read address `0x980436B0`, which Azahar routes to its GPU register reader, and the emulator stops. The faulting instruction and its call chain are in the game's own code, and no patched byte is involved (from static analysis). See [INSTALL.md](INSTALL.md#known-issues).
- **Wesker:** when his dash is refused, or D-pad right is held through a dash, the release still triggers "Come On". A fix needs a character check, and there is no free code space for it yet.
- **Tutorials:** tutorial hints under MODERN still show Type C buttons.
- **Stale stick input:** if the C-stick service stops after a nonzero sample, the patch cannot tell that the sample is old, because it has only the timestamps to go on.
