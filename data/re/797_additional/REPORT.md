# Measured coverage of five additional 797 versions

English · [Русский](REPORT.ru.md)

Five new local images correspond to versions listed in the DB. Each BIN passed size and SHA-256 checks. Its CRC32 and size match the original RAR entry. All expected stock bytes matched. Four images matched all 48 entries in the main checksum table. B126ES01 matched 44 of 48. The results retain this discrepancy and the stock file remains unchanged.

| Version | Stock bytes DB | Main table | Native helper vs model | Status |
|---|---:|---:|---:|---|
| B120ER16 | 154/154 | 48/48 | 100/100 | Strict profile included in the editor |
| B120ER19 | 154/154 | 48/48 | 100/100 | Strict profile included in the editor |
| B122HR01 | 154/154 | 48/48 | 100/100 | Strict profile included in the editor |
| B126ER02 | 132/132 | 48/48 | 100/100 | Strict profile included in the editor |
| B126ES01 | 132/132 | 44/48 | 100/100 | Discrepancy under investigation, no automatic repair |

The first three DB entries include `dk2=22`, `dk1=117`, `misfire=13` and `adsorber=2`. B126ER02/ES01 have the last three sets only. Matching stock bytes cannot confirm the physical effects of edits. The editor adds the four consistent profiles with separate anchors. Official verification results were merged only for those profiles. Sets are `checked`, scalars remain unverified in raw code units and overall status is `partial`. All available sets passed apply/save/reopen checks with checksum recalculation. The research runner leaves the DB unchanged.

## Reproduction

```sh
.venv/bin/python tools/audit_797_additional.py
```

This **offline audit** never downloads, extracts or writes images. It requires local BIN files and corresponding RAR archives in the ignored directory `images/stock_public_797/`. It uses `7zz l -slt` only for BIN entry metadata and never reads or extracts EEPROM. Image preparation used `unar` with an explicit BIN entry. Always check the archive CRC. For B120ER19 the installed bsdtar produced output that failed the BIN entry CRC. Extraction with `unar` yielded the matching BIN. The incorrect output was discarded.

BIN, RAR and local `_additional/inventory.json` are ignored by git. The origin and conditions of the source are kept privately. URL, EEPROM, VIN and image content are not included in the report. The source files are unchanged.

### Artifacts

- `<SW>.json` contains a stock-byte audit, 48 sums, native results and a byte-verified listing of the main helper, selector and caller.
- `profile_guards.json` covers only the four consistent profiles with exact addresses, SHA anchors and 48 BOUNDS.
- `predicate.json` contains 20 separate native cases for the entry predicate.
- `summary.json` summarizes the five files.
- `Probe797Additional.java` and `Gate797Additional.java` contain the probe source.

## Main checksum and anchors

Each image's selector sets page `2D` and offset `3800`, selecting the table at `B7800`. It contains 48 records of the form `u32 start, end-inclusive, sum, ~sum`. All 48 complements are intact in each image. Each length is a multiple of four and each read stays within a 16-KB page. The descriptors independently confirm that all five tables share B120EQ16's BOUNDS.

The main helper temporarily changes DPP0 to compute an unsigned u32 sum of LE16 words. Native execution uses each revision's **own** RAM operand addresses.

| Version | Helper | Accumulator low | Pointer low | Group count |
|---|---:|---:|---:|---:|
| B120ER16 | 958F0 | 87BC | 87C2 | 87CA |
| B120ER19 | 957B0 | 87C8 | 87CE | 87D6 |
| B122HR01 | 957B0 | 87C8 | 87CE | 87D6 |
| B126ER02 | 95684 | 879C | 87A2 | 87AA |
| B126ES01 | 95684 | 8798 | 879E | 87A6 |

B120ER16 matches B120EQ16 byte for byte at all four original anchor addresses. The other three consistent profiles differ in code or addresses, ruling out a B120-only fingerprint. Each has four SHA-256 anchors covering the helper, selector and two caller segments. JSON contains full ranges and digests.

After normalizing only RAM operand relocations, all five 90-byte helpers match the original B120 helper. The native probe runs each file's unchanged instructions without substituting B120 code or B120 RAM addresses.

Each file also contains a separate EXTP word-sum helper. Its fallback has the same constants `3800/2D`. The full calling context of this second helper was never executed here. Its presence does not establish full hardware verification.

## Native evidence and guards

**500/500 main native cases passed**, 100 per profile. Each file ran all 48 stock blocks with initial DPP0 values `0` and `3FF` for 96 cases. Another four cases tested a zero counter with low16=0, carry from initial sum `FFFFFFF0`, the last word pair of a page and a full 16-KB block. Their initial DPP0 values were `2E/3D/3FF/0` respectively.

DPP1=`2F`, DPP2=`3C` and DPP3=`3`. All four SFRs must be preserved. Checks cover all RAM at `F0000..F7FFF`, the sum, returned pointer, GPRs `r0/r6/r7/r8/r9/r13/r14/r15` and ROM outside `FE00..FFFF`. This excluded CPU/SFR window lies outside the table's checksum ranges. Initial DPP and RAM values are injected. The runtime context remains unknown. The final RETS, caller stack and hardware stack are outside the test.

For B126ES01 the native helper matched the independent model in all 100 cases. Only 88 of 96 stock runs matched stored fields because each of the four mismatching blocks ran at two DPP0 values. Passing native checks confirms the arithmetic only.

Checks against the underlying bytes covered 316 helper/selector/caller listing lines per file, 1580 in total. No vehicle or bench tests were performed.

## Four exact B126ES01 discrepancies

| Index | File range | Stored u32 | Calculated u32 | Delta mod 2^32 |
|---:|---|---:|---:|---:|
| 40 | B0000..B3FFF | 064BD285 | 065692EC | 000AC067 |
| 41 | B4000..B7F03 | 171F49D6 | 1720D315 | 0001893F |
| 42 | B8000..BBFFF | 09A1BFD2 | 09664A17 | FFC48A45 |
| 43 | BC000..BFFFF | 1C22020D | 1C2403AC | 0002019F |

The table lies inside block 41. All sum/~sum pairs are canonical, so their constant contribution cannot explain these discrepancies. Archive integrity checks ruled out an extraction result with a mismatching RAR CRC. This does not establish how the changes arose, whether the ECU must verify these blocks or whether a hardware fault exists.

### Static analysis of B126ES01

- `951EA–951F2` reads **logical address** `0341`, compares the byte with `55` and jumps to `95430` on equality, skipping the main calculation.
- Selector `956DE` takes the main address via `957BA–957CA` for index >=2 or `FF12.10=0`. The alternative table at `1E0` requires the first u32 to be zero. Its value in this file is `01E000FA`, so reading the original lower flash also selects the main table. Runtime mapping remains unproven.
- In scan mode `952E8–952FA`, `FF12.10` selects the initial index. A set bit selects 0 and a cleared bit selects hex `30`. At `9535A` the code compares the index with `30`. Index 48 skips the main loop.
- If execution reaches the block, `95362` calls the actual helper at `95684` and `95380–95388` compares the u32 result with the field at `+8/+10`. On mismatch `9538A` calls `95484`. This handling path and its subsequent hardware effects were not executed.

**It is not claimed that stock should be rejected.** Entry conditions, DPP0 and flags determine whether this check is carried out at all.

## Conditional evidence for the entry predicate

Three instructions, MOVB/CMPB/JMPA, ran separately after the prologue in four cases per image across all five images. DPP0=`2E/3D` and source=`0/55`. The branch skips the calculation for `55` and falls through for 0. RAM and DPP guards passed. This probe excludes the prologue, stack window and full caller.

Startup DPP bytes match B120EQ16 with DPP0=`2E`, DPP1=`2F`, DPP2=`3C` and DPP3=`3`. **If** the caller enters with this DPP0 and reads the indicated flash, logical `0341` maps to file offset `B8341`. It holds `55` in B120EQ16 and all five new images. Actual runtime DPP0 and caller reachability remain unknown. This conditional mapping cannot show that hardware checksum verification is disabled.

## Coverage decision

At the time of this audit, four consistent profiles were ready for separate production review. Their IDs, sizes, individual code anchors, fixed BOUNDS and native arithmetic were confirmed. This does not authorize unknown IDs or the entire `797+` family. B126ES01 remained outside the guard list with an explicit 44/48 result. No stock files were recalculated or overwritten. This branch did not integrate the profiles or enable saving. Collection of additional images awaits a separate decision.
