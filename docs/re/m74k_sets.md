# M74K audit of DK1, DK2, misfire and canister purge sets

English · [Русский](m74k_sets.ru.md)

Audit date 2026-10-21. Images `I428RF09` and `I429RF02`, Ghidra 12.1.4, `C166:LE:16:default`, base 0. See `data/re/m74k_sets/` for hashes, machine bytes and listings. Every saved instruction matched the image bytes. Addresses were checked for continuity within each region. The original definitions in `data/source/` remained unchanged. There were no ECU tests.

## Set status

| Set | Edits per image | Result |
|---|---:|---|
| DK2 (downstream oxygen sensor) | 13 | All stock bytes matched. Four monitor masks, the RPM window and enable branches were confirmed. The combined effect of all fields remains unresolved |
| DK1 (upstream oxygen sensor) | 60 | All stock bytes matched, but the set breaks interpolation axis order. Application is **blocked** on both versions |
| Misfire | 9 | Both window bounds and five monitor masks were confirmed. The proposed edits make entry impossible. The full effect on actuator functions remains untested |
| Canister purge | 61 | An 8×8 map, enable branch and two monitor masks were confirmed. Additional conditions remain unproven as a way to disable purge |

These findings cover individual mechanisms. Confidence in each complete set remains unchanged. Matching the original bytes does not validate the replacements.

## DK1 damages an interpolation axis

The descriptor is at `0x3FFB8` in I428RF09 and `0x3FF64` in I429RF02.

```text
08 00 | 6F 19 1C 00 | 78 19 1C 00
N=8     axis 0x7196F  values 0x71978
```

At `0x444E0` both versions pass this descriptor address to the interpolator at `0x4B2BE` / `0x4B26A`. It loads pointers from +2/+4 and +6/+8, reads the axis with `movb` and reads values as words. It traverses the axis one byte at a time with an ascending comparison. The code establishes a u8 axis and u16 values independently of table appearance.

The factory axis is `9, 25, 41, 60, 81, 100, 125, 140`. DK1 includes `0x71971: 41 → 0`, producing `9, 25, 0, 60, 81, 100, 125, 140`. This byte belongs to the axis. The order violation is confirmed. The precise engine effect has not been measured.

Running the interpolator for all 256 inputs showed that restoring only the axis leaves output unchanged relative to the original set. A peak of 2560 remains because byte `0x71985` stays unchanged. See `m74k_dk1_followup.md` for the BMOV model check and results.

`tools/build_db.py` uses the existing `error` field to block application. `Firmware.plan('dk1')` refuses, the GUI offers no Apply button and CLI `--force` cannot override the block or correct the set. The original 60 edits remain available for research. There is no basis for removing one byte and accepting the other 59 automatically.

## Diagnostic mask effects

`opencalib.dtc.find_layout` derives the layout from each image. Both versions have mask `0x754EF`, 62 monitors and four code tables.

| Set | Indices | Codes |
|---|---|---|
| DK2 | 15, 16, 19, 31 | P0141, P0036/37/38, P0422, P0136/37/38/40 |
| DK1 | 12, 17, 18, 27, 32, 46 | P0171/72, P0135, P0030/31/32, P0133, P0130/31/32/34, P2187/88 |
| Misfire | 35–39 | P0300/P0363, P0301/P1301, P0303/P1303, P0304/P1304, P0302/P1302 |
| Canister purge | 55, 56 | P0441, P0444/P0445 |

All these bytes change from 3 to 0. Avoid copying M74 labels across families. The same index can map to different codes. Here the misfire set affects P0363 and the purge valve maps to P0444/P0445.

## DK2 control code

- Code at `0x494B2` / `0x4945E` copies bit 0 of `0x77310` into `FD22.15`. Zero skips to `0x499B8` or the equivalent target in the second version. The skipped section has only been partially analyzed.
- At `0x49FF0` / `0x49F9C`, the code compares RAM `F4062` against the bounds `0x77238` and `0x7723E`. It accepts `LOW <= X <= HIGH`. The stock window is 1790…3750 raw units. The edit yields an empty 65535…0 window. Two curves impose further restrictions downstream.
- `0x77236` is the threshold for another input in a preceding condition. A threshold of 65535 alone cannot establish an unconditional block. The field width allows equality at 65535.
- Zero at `0x772B9` skips a conditional branch and clears `FD9C.10`. The final effect remains unknown.
- Several routines read individual bits of `0x7722C`. The two sets have different targets (DK1 → 0, DK2 → 2). The complete meaning of the M74K bits remains unconfirmed.

## Misfire window and related codes

At `0x2C660` in I428RF09 and `0x2C61C` in I429RF02, RAM `F4062` is compared first with `0x771E6` (X < HIGH), then `0x771E4` (X > LOW). Both results, r8.14 and r8.15, feed later conditions. Stock bounds are 600 and 5500 raw units. With LOW=65535 and HIGH=0, both comparisons fail for every u16. This closes the window. Other paths for misfire processing and cylinder shutdown may still exist.

## Canister purge map, enable and additional conditions

Descriptor `0x4BE68` / `0x4BE04` goes to routine `0x31216` / `0x31184`. Both dimensions are 8. The axes are `0x71F94` and `0x71F82`, with data at `0x71FA4`. The 56 proposed changes at `0x71FAC–0x71FE3` cover rows 1…7. Row zero already contains zeros and stays untouched. This pass did not independently establish the physical meanings of the axis and output.

At `0x4C03E` / `0x4BFDA`, a zero byte at `0x774B7` leads to clearing `FD5E.8` and `A422/A424`. Another routine uses `FD5E.8` to choose between interpolating the map and substituting zero. The flag's link to map calculation is confirmed. The final actuator path remains incomplete.

The comparison of RAM byte `F403B` with `0x770EB` requires X > threshold. At 255 this always fails and selects **another enable source**, `FD06.15`. An unconditional disable cannot be inferred. `0x7759B=0` skips `0x3D28A–0x3D33B` (shifted on the second version). Its ultimate role remains unknown.

## Reproduction and tool limits

```sh
python3 -I tools/audit_st10_sets.py images/stock_public_c166/I428RF09.bin
python3 -I tools/audit_st10_sets.py images/stock_public_c166/I429RF02.bin
```

The tool writes no firmware. It checks stock values, lists monitor codes and possible direct reads under EXTP, and identifies changes to axes whose formats match the analyzed interpolator signature. An absent signature cannot rule out a map. A candidate byte pattern alone cannot establish purpose. Archived JSON retains only tables overlapping edits. The full tool output includes the other descriptors found.

See `ghidra_runs.json` for `ListAt.java` arguments. The existing I428RF09 project decoded 140 of 180 requested instructions starting at `0x4BE78`. Decoding stopped at `0x4BFFE`. This gap cannot establish absence of code. All other sections returned the requested counts, giving 476 and 516 checked instructions in total. Fresh imports of both images yielded all 209 instructions in that procedure and revealed an alternate output write branch. See `m74k_dk1_followup.md` for listings and findings. `ListAt.java` now prints STOP when it cannot continue, without jumping over a gap to a later defined instruction.

## Classification of the 797+ group

The historical `797+` label cannot establish ME17.9.7/TriCore. The [M7.9.7 production software catalog](https://almisoft.ru/romecuvaz_bosch.htm) lists B103ER12, B174DT07 and B120ER17 separately from ME17.9.7. It identifies B120ER17 as a Niva version. This rules out the assumptions that no Niva is represented and that all 46 entries share one platform. Each ID still needs checking against a binary. The database retains the original keys and group label. The refusal reason no longer names an unverified architecture. At the time of this audit, checksums for this group were unsupported.

The proposed next M74K steps were to reconstruct a justified DK1 set, trace remaining DK2 bits and the purge output, then transfer the methods to I303/I327.

## Checking existing sets through the editor

`tools/verify_existing_sets.py` uses the current `Firmware` implementation on eight available stock M73/M74K images without storing edited images in the project. See `data/re/existing_sets/audit.json`.

All four sets are checked on each image. The 30 available sets pass original-byte checks, application, saving with mandatory checksum recalculation and reopening. The existing block rejects both M74K DK1 sets. The test then deliberately changes the last expected byte of each available set. The entire operation must fail without changing any byte or log entry.

Each saved file is compared byte for byte against the original with only the target bytes and recalculated checksum applied. Checks cover unchanged size, software identity, original file and absence of edits outside the set and checksum field. Edited images exist only in a temporary directory and are removed afterwards. The editor's own checksum module supplies the expected value, so this verifies the integrity of the save path without independently proving the arithmetic.

`byte_pipeline_passed` means only that this path passed. The report explicitly states `ecu_functional_effect_verified: false`. M73 DK1 remains available with open questions. A point of 2560 remains after the edits, and an adjacent curve changes from 1200 to 176 at just one point. Deciding whether these values are wrong or sufficient to disable the function requires analysis of their consumers. M74K DK1 stays blocked.

To reproduce the check, run the following command.

```sh
.venv/bin/python tools/verify_existing_sets.py images/stock_public_c166 \
  --out data/re/existing_sets/audit.json
```

A missing image among the eight stops the audit. A partial run cannot pass. This audit does not test a physical ECU or engine behavior.
