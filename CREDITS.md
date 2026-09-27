# Credits

## MODERN Controls for *Resident Evil: The Mercenaries 3D*

**Created by Joshua Westad.** Published as SteelTigerZero.

MODERN is a fourth control type in the game's own control settings, beside the stock Types A, B and C. It brings dual-stick play to *Resident Evil: The Mercenaries 3D* (Nintendo 3DS, USA version, Rev 1) in the Azahar emulator. It is meant for handhelds with two sticks, such as the AYN Thor, but it has not been tested on the Thor or on Android yet. So far it has been played only in Azahar 2126.1.1 on a Mac. It is a test build: see the [README](README.md) for the controls and the known issues.

The ending staff roll credits the mod right after the Director's card: **Modern Controls Mod**, **Joshua Westad**. These two lines come from the optional menu text, which you build from your own game files; the controls-only download does not include them. The rest of the roll is unchanged.

## Who did what

| Contributor | Role |
|---|---|
| **Joshua Westad** | Creator. Concept, control design and approval, direction and all in-game testing. |
| **OpenAI Codex** (AI coding assistant) | Wrote the right-stick look and aim patch that MODERN grew from, the guarded IPS builder, and the first, unfinished draft of the MODERN menu option. |
| **Anthropic Claude** (AI coding assistant, Claude Code) | Completed the MODERN menu option, including a fix for a crash-level defect in the draft: the menu rows and text, save support, the D-pad weapon and emote actions and the ZL/ZR trigger alias. Also wrote the staff-roll credit, the boot-picture tool, the BPS and release packaging, the ARM-model tests and the code reviews, and investigated the rare emulator crash. |

All AI-written code was written under Joshua Westad's direction. Joshua approved the design and did all of the in-game testing. The automated tests check the code statically; they are not play-testing.

## Acknowledgements

No code from the projects below is included in MODERN. They were studied for technique, or used as reference.

- **Emulator:** the [Azahar](https://github.com/azahar-emu/azahar) project. Its source was read to learn how it loads code patches (IPS and BPS), how it maps controllers (Auto Map) and how it provides the C-stick to games.
- **Control mods for other games**, studied for how they add analog camera and aim input:
  - The *Ocarina of Time 3D* free-camera projects: [OoT3D_Standalone_Free_Cam](https://github.com/Roberto-Nessy/OoT3D_Standalone_Free_Cam) (Roberto-Nessy), [OoT3D_Standalone_Free_Cam_CPP](https://github.com/tristangnl/OoT3D_Standalone_Free_Cam_CPP) (tristangnl) and [Ocarina Reframed](https://github.com/OTPR26/OOT3DHud) (OTPR26).
  - [Red Viper](https://github.com/skyfloogle/red-viper) (skyfloogle), for its Circle Pad Pro input code.
  - [PrimeHack](https://github.com/shiiion/dolphin) (shiiion) and [RE4_tweaks](https://github.com/nipkownix/re4_tweaks) (nipkownix).
  - Shocoman's [Analog Controls for NDS Games on 3DS](https://github.com/shocoman/Analog-Controls-for-NDS-Games-on-3DS), and mstan's [MetroidPrimeHuntersRecomp](https://github.com/mstan/MetroidPrimeHuntersRecomp) and [ndsrecomp](https://github.com/mstan/ndsrecomp).
- **Other 3DS projects consulted:** [rehid](https://github.com/hax0kartik/rehid) (hax0kartik), a 3DS input remapper, and [TriAevum](https://github.com/coccofresco/TriAevum) (coccofresco), an *Ocarina of Time 3D* recompilation project.
- **This game's community:**
  - Felicia Koevoets' [Mercenaries 3D HD Project](https://residentevilmodding.boards.net/thread/20599/resident-evil-mercenaries-3d-project), an HD asset pack for this game. Its public release notes were read during research. It is a separate, optional project: MODERN neither includes nor requires it, and the two have not been validated together.
  - The Resident Evil modding community at [residentevilmodding.boards.net](https://residentevilmodding.boards.net/).
  - Lukas Cone's [MT Framework tools](https://lukascone.wordpress.com/2017/06/18/mt-framework-tools/), for background on the game's file formats.
  - The [Pretendo Network server for this game](https://github.com/PretendoNetwork/resident-evil-the-mercenaries-3d), for background on its online features.
- **Formats and references:**
  - The BPS patch format, designed by Near (byuu).
  - Capcom's English [instruction manual](https://static.capcom.com/manuals/retm/RETM_3DS_DMNL_EN.pdf) for the game.
  - Berserker's [control guide on GameFAQs](https://gamefaqs.gamespot.com/3ds/609524-resident-evil-the-mercenaries-3d/faqs/62693), for the stock Type C controls.

## Disclaimer

*Resident Evil* and *The Mercenaries 3D* are trademarks of Capcom. This is an unofficial fan modification, not affiliated with or endorsed by Capcom, Nintendo or the Azahar project. No game files are included. Use it only with a copy of the game you own.

## License

The code, tools and documentation are under the MIT License. The boot picture, `assets/boot-picture.png`, is not: all rights are reserved, and it may be redistributed only unmodified, as part of this mod. See [LICENSE](LICENSE).
