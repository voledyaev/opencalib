# 797 coverage of 42 canonical profiles regardless of factory table consistency

English · [Русский](REPORT_all.ru.md)

`guardmanifest_all.json` lists **42 canonical primary IDs** with measured arithmetic, full code bindings and fixed BOUNDS. Stored tables match calculations in 34 cases and differ in eight. **A stored mismatch alone cannot refute the algorithm executed from each image's own code.** It remains a separate input status while the known checksum procedure is still recognized.

This host-side arithmetic verification supports separate policy review. It establishes neither firmware damage nor mandatory ECU rejection nor hardware correctness after repair. The production registry, DB, trust and original BIN files were unchanged. SHA checks before and after confirmed byte-for-byte preservation of the previous 34-ID `guardmanifest.json`, its reference JSON files and `REPORT.md`.

## Reproduction

```sh
.venv/bin/python tools/verify_797_groups.py --all-canonical
```

This mode writes only new `<SW>_all_reference.json` files and `guardmanifest_all.json`. Normalization and repair operate in a Python bytearray and emulator memory. **No BIN files are written.** Ghidra imports are read-only. The runner rechecks source program bytes against the original after native repair verification. No new archives or external data are needed. This flag skips the default 34-profile manifest mode.

## New native cases and complete boundaries

| Native source | Original helper vs independent model | Original table comparison in 96 stock cases | Selector | Native after RAM repair |
|---|---:|---:|---:|---:|
| B174DR03 | 100/100 | 94 match, 2 mismatch (47/48 ×2 DPP0) | 16/16 | 48/48 |
| B126ES01 | 100/100 | 88 match, 8 mismatch (44/48 ×2 DPP0) | 16/16 | 48/48 |

B174DR03 matches the full B174DT07 helper/selector/caller byte for byte but has distinct data and one stored mismatch. B126ES01 forms an eighth DPP0 code group. Its complete CFG boundaries, selector and native checks after repair complete coverage of all groups.

Each new source has a caller of `2A0` bytes/218 instructions, helper `5A`/31 and selector `EE`/85, totaling 334 instructions. CFGs cover every byte and match the original image. The selector has three terminal RETS instructions, the caller and helper one each. CALLS to the local helper and selector are recorded without including callee bodies in the caller CFG.

- B174DR03: caller `95310..955B0`, helper `957B0..9580A`, selector `9580A..958F8`.
- B126ES01: caller `951E4..95484`, helper `95684..956DE`, selector `956DE..957CC`.

The 100-case matrix retains 48 stock blocks × DPP0 `0/3FF` and four zero/count/carry/page-end controls. Guards cover DPP1=`2F`, DPP2=`3C`, DPP3=`3`, all RAM `F0000..F7FFF`, preserved GPRs and ROM outside SFR window `FE00..FFFF`. Selector checks cover index `0/1/2/47` × FF12.10 `0/1` × DPP0 `0/3FF`. All 48 blocks ran after repair at DPP0 `3FF`.

This stage totals **200 original helper + 32 selector + 96 repaired-block native cases**. Native execution excludes final RETS, hardware stack and the full caller. Flash and SFR reads use an isolated model. ECU bench behavior remains untested.

## RAM-only normalization and independent verification

For each of 42 source files the runner performs four independent steps on a separate copy.

1. Normalize all 48 sum/complement pairs to `0/FFFFFFFF`.
2. Calculate the u32 sum of LE16 words over each fixed range.
3. Write consistent sum/~sum pairs and recheck all 48 records.
4. Verify that changes are confined to descriptor bytes `+8..+15`.

Block 41 contains the table itself. Each canonical pair contributes a constant `1FFFE` to the LE16 sum, so damaged complements must be removed before calculation.

On B174DR03 and B126ES01 **each of the 48 sums** agreed across independent Python host calculations, the Java host model and native helper execution on the repaired emulator memory copy. `REPAIR_VALUE` records original stored and native/independently repaired values in the reference JSON.

The 34 matching files retained their exact bytes and SHA after in-memory repair. In the eight mismatching files changes were confined to `stock_mismatch_indices`. All original SHAs were verified. No BIN output was created. The experiment makes no claim of recovering damaged firmware.

## Separate guards and input status

Each of the 42 profiles records these fields.

- Canonical primary ID at `B8337` and size `D0000`
- Four local anchors and SHAs for the **complete** caller/helper/selector, byte-identical to the measured group reference
- Startup DPP anchor and nonzero LE u32 guard at `1E0` excluding the alternate table
- Table `B7800` with exactly the same 48 BOUNDS
- `algorithm_native_verified=true` separate from `stock_checksum_status`
- Actual stored and calculated values and indices for every stock table mismatch
- RAM repair result and reference to native arithmetic evidence
- Unchanged purpose/DB trust and no production enablement

Whole-image SHAs identify studied stock inputs. Future registry checks on edited images use the listed code/ID/format/BOUNDS guards to allow ordinary calibration edits.

## Eight factory-table mismatch inputs

| Canonical ID | Stored matches | Exact indices | RAM repair changed records |
|---|---:|---|---|
| B174DR03 | 47/48 | 42 | 42 |
| B173CR03 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B114ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B126ES01 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B103CU03 | 47/48 | 42 | 42 |
| B120ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B133ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |
| B121ER17 | 44/48 | 40, 41, 42, 43 | 40, 41, 42, 43 |

The table lists actual values without inferring hardware state. Two representatives underwent native checks of every repaired field. Other entries rely on independent host calculations and byte-for-byte code equivalence.

| ID | Index | Range | Actual stored | Independent host computed |
|---|---:|---|---:|---:|
| B174DR03 | 42 | 0xb8000..0xbbfff | 0xa163933 | 0xa166a8d |
| B173CR03 | 40 | 0xb0000..0xb3fff | 0x70f5a26 | 0x6f649e8 |
| B173CR03 | 41 | 0xb4000..0xb7f03 | 0x12312566 | 0x12259c60 |
| B173CR03 | 42 | 0xb8000..0xbbfff | 0x9fb2fa1 | 0xa3336dd |
| B173CR03 | 43 | 0xbc000..0xbffff | 0x1b155534 | 0x1b107900 |
| B114ER17 | 40 | 0xb0000..0xb3fff | 0x70f652a | 0x70cb085 |
| B114ER17 | 41 | 0xb4000..0xb7f03 | 0x121bcd74 | 0x121b5841 |
| B114ER17 | 42 | 0xb8000..0xbbfff | 0x9ff37f8 | 0x9ff24cd |
| B114ER17 | 43 | 0xbc000..0xbffff | 0x1b04b131 | 0x1b04ba43 |
| B126ES01 | 40 | 0xb0000..0xb3fff | 0x64bd285 | 0x65692ec |
| B126ES01 | 41 | 0xb4000..0xb7f03 | 0x171f49d6 | 0x1720d315 |
| B126ES01 | 42 | 0xb8000..0xbbfff | 0x9a1bfd2 | 0x9664a17 |
| B126ES01 | 43 | 0xbc000..0xbffff | 0x1c22020d | 0x1c2403ac |
| B103CU03 | 42 | 0xb8000..0xbbfff | 0x9e3108b | 0x9e3279d |
| B120ER17 | 40 | 0xb0000..0xb3fff | 0x75e35f4 | 0x70fc839 |
| B120ER17 | 41 | 0xb4000..0xb7f03 | 0x1228465c | 0x121bcd74 |
| B120ER17 | 42 | 0xb8000..0xbbfff | 0x9d294d4 | 0xa01b8d2 |
| B120ER17 | 43 | 0xbc000..0xbffff | 0x1b06e8d0 | 0x1b068370 |
| B133ER17 | 40 | 0xb0000..0xb3fff | 0x75e35f4 | 0x70fc839 |
| B133ER17 | 41 | 0xb4000..0xb7f03 | 0x1228465c | 0x121bcd74 |
| B133ER17 | 42 | 0xb8000..0xbbfff | 0x9d294d4 | 0xa01a4d5 |
| B133ER17 | 43 | 0xbc000..0xbffff | 0x1b06e8d0 | 0x1b068370 |
| B121ER17 | 40 | 0xb0000..0xb3fff | 0x70f652a | 0x7111cc4 |
| B121ER17 | 41 | 0xb4000..0xb7f03 | 0x121bcd74 | 0x1220f305 |
| B121ER17 | 42 | 0xb8000..0xbbfff | 0x9ff37f8 | 0x9f7e19f |
| B121ER17 | 43 | 0xbc000..0xbffff | 0x1b04b131 | 0x1b04ba43 |

`stock_checksum_status=stored_table_mismatch` describes original input. It implies neither UnknownECU, faulty hardware, guaranteed P0601 nor mandatory checking of these fields on a vehicle. A policy allowing host repair must keep this status visible.

## Gate 55 and approval limits

In the measured caller, logical byte `0341==55` skips the check. With initial DPP0 equal to startup value `2E` the byte maps to file offset `B8341`, which holds `55` in all 42 stock inputs. Actual runtime DPP0, entry flags and caller scheduling remain unknown. Each profile records `runtime_context_verified=false` and `hardware_check_enforcement_verified=false`. This establishes neither mandatory ECU checks of four mismatching blocks nor disabled hardware checksum verification.

## Full canonical list on eight measured code groups

| Native representative | Canonical ID |
|---|---|
| B120EQ16 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B120ER16 |
| B174DR03 | B174DT07, B174DT06, B174DT05, B174DR03, B173CR03, B174CT04, B174CR03, B173DR01, B105DR10, B109DR02 |
| B120ER19 | B114ER17, B119DR02, B119DQ01, B120ER19, B122HR01, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B103CU03, B120ER17, B133ER17, B121ER17, B11KSS01, B13KSS02 |
| B126ES01 | B126ES01 |
| B105DQ09 | B105DQ09, B105DR09, B108DQ09, B108DR09 |
| B122HR91 | B122HR91 |
| 22YC041S | 22YC041S, 22YB072S |
| B126ER02 | B126ER02 |

## Unchanged ratings and exclusions

B119DR02/B119DQ01/B109DR02 retain an adsorber mismatch at `B9A31`, with DB stock 0 and input 3. These unchanged fields remain in `unresolved_markup_fields`. Checksum arithmetic cannot authorize recipes that fail expected-byte checks. `checked` and purpose trust remain unchanged.

Four DB rows remain outside the canonical DPP0 profile list.

- 22XC052S duplicates the BIN with primary ID B122HR01. A secondary token is present without establishing a separate version.
- 33XCO305 is an unconfirmed primary ID duplicating B120ER17. The canonical B120ER17 entry in the full manifest retains its mismatch status.
- B174DR04 is a vendor container with unknown decoded address map and primary ID slot.
- B1C02Q05 has a different external EXTP layout and missing physical internal ROM. It lacks the complete DPP0/48-record format.

The coordinator decides whether to allow production host repair with an explicit stock table warning. This artifact distinguishes native arithmetic and guards, input consistency and hardware behavior. Registry and DB remained unchanged.
