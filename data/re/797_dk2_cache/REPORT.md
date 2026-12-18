# DK2 class caching, retention and reporting on B120EQ16 and B122HR91

English · [Русский](REPORT.ru.md)

## Findings

The **two stock reference images** completed **17376 native scenarios**. The main controlled-input matrix covered 14496 cases (7248 on B120EQ16 and 7248 on extended B122HR91). Separate capacity/update tests with factory source selector 1 covered another 2880 (1440 per image). DK2 variants were stock, four class 3→0 changes only and the complete existing 22-byte recipe. In the main matrix the source selector was 0 for capacity/update and 0/1 for hold. ClassZero retained the original 1 because class 0 skips the selector. These tests do not reproduce full factory runtime. Each image ran its own activation, capacity, update, hold, report selection and serialization procedures. Original BIN files and shared product/source/docs remained unchanged.

**Class 0 at the tested activation entry does not clear old RAM records.** With current ROM class 0 and prior cached class 3/status bits, a record can still be selected and serialized. This establishes neither hardware DK2 deactivation nor complete DTC transport. EEPROM and persistent fault memory remain untested.

New events and existing records behave differently.

- Class 0 activation returns r4=1 and updates the recent-index byte. In the tested N=0/1/19 cases it skips the target cache and per-index creation/update work seen with stock class 3. Return value 1 confirms neither record clearing nor physical deactivation.
- Under controlled source, gate and capacity conditions stock class 3 creates a record, takes a snapshot and performs removal and compaction when an eligible victim exists. Classes-only and full variants skip this target creation/update work with the same inputs.
- Selection and serialization after actual class 0 activation still have access to old records with cached class 0 or 3 and cached status/history. Writing ROM class 0 alone leaves them in place.
- The complete hold parent can later clear 38-byte records **based on their cached class, state, counters and selected sources**. Hold results matched across all three variants for identical RAM/inputs. Scheduling and input origins are unknown, so no clearing interval can be guaranteed.

## Native serialization examples

All examples use current ROM class 0 (classes-only and full tested separately), cached class 3, N=1, state mask 0 and input gate 1. After activation and report selection cacheCount remains 1. The table shows **six actual memory bytes after native serialization**. Neither a transport frame nor an external diagnostic reading was captured.

| DK2 index | Cached status bits | Mode argument | Selected | Actual serialized buffer |
|---:|---|---:|---:|---|
|15|Report/status bits 1+2|3|1|`01 41 00 00 00 00`|
|16|Report/status bits 1+2|3|1|`11 41 00 00 00 00`|
|19|Report/status bits 1+2|3|1|`04 22 00 00 00 00`|
|31|Report/status bits 1+2|3|1|`01 36 00 00 00 00`|
|15|Bit 2 set, bit 1 clear|7|1|`01 41 00 00 00 00`|
|19|Bit 2 set, bit 1 clear|7|0|`00 00 00 00 00 00`|

Both images confirmed these results. EXAMPLE lines are in `*_native.json`. **The exclusion table** excludes index 19 from mode 7 independently of class 0. The record stays cached. EQ16 uses `[0,19,55,62]` and HR uses `[0,19,56,63]`. Each run uses its own addresses and tables.

Selection requires cached status bit 2. Mode 3 also requires bit 1. Mode 7 requires bit 1 clear and the index absent from the exclusion table. State bits 8/9/10 select a code word in priority order from the image's 8-byte per-index table, defaulting to the fourth word. The serializer writes each of three words high byte first and maps FFFF to 00/00. No new physical DTC or OBD service meaning is assigned. The data does **not** establish transmission of a response.

## Image-specific code and data

For each stock image, analysis covered every direct call reachable from four roots.

| Role | B120EQ16 | B122HR91 |
|---|---|---|
|activation|448AA..44D34|46906..46D90|
|reply selection|463D0..46562|4842C..485BE|
|serializer|4658C..4660E|485E8..4866A|
|hold parent|A9B18..AA418|A9646..A9F46|
|class table base|B99FE|B99D9|
|14-byte class descriptors|B55D4|B56B6|
|report-word table|BC2FC|BC4D6|
|exclusion table|BC78A|BC970|
|reply list RAM|F1284|F12B2|
|copied record RAM|F12B0|F12DE|
|last serialized word RAM|F12D6|F1304|
|cache base/stride|F2D0C/38|F2D0C/38|
|cache count|F2923|F2923|
|incoming/service gate bit|FD64.10|FD64.11|

End addresses are exclusive. Each closure contains **21 complete procedures and 2115 CFG instructions**. Reachable CFG instructions cover every byte of each function span and match the corresponding BIN. Gaps and data are excluded. Paired functions match in size and instruction structure. CALLS and their offsets within each caller identify callees, avoiding ambiguous prefix matches among identical tiny stubs.

`proof_manifest.json` records source SHAs, complete function boundaries and SHAs and ROM guard 0..B0000. `relocation_manifest.json` contains paired relocation and data evidence. `*_cfg.json` contains listings and call graphs. The Ghidra native run also checks each entire factory image SHA. These research guards leave product runtime policy unchanged. The remaining 40 canonical profiles were outside this experiment.

Address operands and the FD64 service bit (10→11) differ across images. Other opcode prefixes were checked and every instruction pair had matching relative offsets. Each CFG supplied its own direct branch and call targets, data pointers and RAM aliases. Each run read local class descriptors, snapshot, report and exclusion tables. The adapter substitutes neither firmware code nor helper outputs.

Local pointer descriptors identify the IRAM snapshot aliases. EQ16 F8A0/F85C/F85D correspond to HR F80E/F7CA/F7CB. The manifest records descriptor addresses. The physical purpose of these inputs remains unknown.

Serialization receives a separate injected destination buffer at EQ16 F1301 or HR F132F. The HR buffer follows the relocated report block without overlapping the copied record or last word. These test addresses do not establish the ECU transport buffer.

## Native scenario matrix

Each image ran this main controlled-input matrix.

| Module | Stock | Classes-only | Full 22 | Total |
|---|---:|---:|---:|---:|
|Capacity/create/evict|96|96|96|288|
|Existing-record update→selection→serialize|384|384|384|1152|
|Full hold parent→selection→serialize|1248|1248|1248|3744|
|Class 0 activation→selection→serialize + report leaf|—|1032|1032|2064|
|Scenarios|1728|2760|2760|**7248**|

Only indices 15/16/19/31 were targeted, matching the four DK2 class addresses in each image. Edits overlay 4 class bytes or all 22 recipe bytes in EmulatorHelper memory only. No original firmware files are written. A separate calibration, the source selector B9AFA (EQ16)/B9AD9 (HR), is unaffected by the recipe. Main tests set it to 0 for capacity/update and 0/1 for hold. ClassZero keeps the factory 1 because activation skips this read. Stock refers to stock DK2 bytes with identical synthetic inputs and controls. Both images have factory selector 1. A separate capacity/update test with this value passed.

**Capacity** starts with N=19, target absent, victim absent or in slot 0/9/18, argument profiles 0/703 and RAM patterns 0/FF/`73*j+19`. Actual victim selection, snapshot, notification, removal, compaction and activation return execute. With an eligible victim stock class 3 creates the target and removes the victim. Class 0 skips creation. This module stops at activation return, separately from the reporting runs below.

**Update** starts with one matching record, active bit 0=0/1, counter 0/1/2/255, source 0/1, argument 0/703 and three RAM patterns. Stock class 3 runs its update and snapshot paths. Class 0 retains cache and state except the recent-index byte. Mode 3/7 selection and serialization use the resulting RAM without replacing cached outputs.

**ClassZero** covers N=0/1, cached class 0/3, all 4 combinations of report/status bits 1/2, all 8 state masks and input gate 0/1. Class 0 activation runs up to the final RETS, followed by mode 1/3/7 selection and two serializer runs. Another 8 cases per variant check the class 0/3 descriptor report-bit leaf with four prior flag words. Cached class 0 is synthetic. Whether stock activation naturally creates such records remains unknown.

**Hold** covers cached class 0/3, source 0/1/2, first pass 0/1, status bit 8=0/1, one record or N=20 with holes and a retained target in slot 0, two selector profiles and the main gate enabled/disabled. Three live states combine inactivity with per-index bit 1 clear, activity with bit 1 set and inactivity with bit 1 set. Counter profiles are 0/1/2/255. Record byte 1 is below, at or above its threshold. Both gate settings run the complete parent and its closure followed by actual selection and serialization.

The hold matrix starts with report flags 1/2 set, so mode 7 selected no records. **Mode 7 exists in firmware.** The separate ClassZero matrix covers older records with bit 1 clear and confirms mode 7 selection for index 15 and exclusion for 19.

For each image and ROM variant the validated hold model counted 1416 in-place record clears and 8568 selected mode 3 words. These totals span multi-record scenarios and do not count distinct faults or vehicles. N stays unchanged. The paths clear 38-byte slots and state bits 0/12 without compaction. Native RAM results match under current ROM classes 3 and 0 because the branch follows the cached class.

Per image, the main matrix ran selection 15936 times and serialization 13888 times. The factory stage adds 2304 runs of each. Serialization covers only the first three prepared words, leaving the full multi-record transport payload unverified.

## Separate factory source selector 1 control

Both images store **1** at B9AFA (EQ16)/B9AD9 (HR). Earlier full-cache/update tests supplied 0. Matching Program/file SHAs before and after cannot establish unchanged factory runtime with this emulator overlay. A separate 1440 scenarios per image cover 96 capacity and 384 update cases for each of three DK2 variants. **2880/2880 passed**. Hold already covers both selector values 0/1 and was not repeated.

The same complete routines execute with factory selector 1 and controlled source, gate and cache inputs. During creation at source 0, positive class 3 cases obtain counter+6=**3** from descriptor+3. Control selector 0 chooses descriptor+2=**2**. Both 14-byte class 3 descriptors equal `0102020302030103280328281e00`. The 2/3 difference concerns the cache record counter only. The DK2 application counter threshold in the earlier report is separate. Class 0 in classes-only/full still skips creation and update. The update chain verifies old matching records and their selection and serialization. Actual source states and caller scheduling remain unknown.

`*_factory_native.json` and `factory_source_manifest.json` contain the results. Both stages total 8688 scenarios per image, 17376 across two images, with 18240 selections and 16192 serializer calls per image.

## Guard scope and the boundaries of evidence

- Capacity/update/hold compare all 32 KB of XRAM at F0000..F7FFF against an independent host model. ClassZero compares the 16 KB at F0000..F3FFF containing cache, state and report buffers. Its other 16 KB are outside this guard.
- Checks cover caller r0, preserved registers and the image's service gate word. Hold also checks DPP0 restoration. Startup code sets DPP0..3=2E/2F/3C/3 and the runner verifies these values. Memory callbacks read actual DPP SFRs, including temporary DPP0=3D during hold.
- Checked PC transfers connect CALLS/RETS to their encoded targets. The model omits hardware call stack, interrupts, actual scheduler and transport peripherals. The final top-level RETS is skipped.
- The source Program and files remain unchanged. Emulator memory includes DK2 recipe bytes, source selector and IRAM/XRAM/stack input overlays. Emulator ROM is mutable.
- All source, input and history states are synthetic. Earlier DK2 application work established separate window, counter and FD52 effects. This experiment **does not establish a continuous path from the 18 application bytes through every actual caller to cache/report**. Cache and hold inputs are deliberately identical across variants.
- No hardware EEPROM clearing, actual diagnostic device DTC or physical DK2 deactivation is established. Source and state origins, caller runtime DPP and actual hold frequency remain unknown.
- Results apply only to the two stock source SHAs and their measured addresses and conditions. Names or partially matching helpers cannot extend these findings to other profiles.

## Reproduction and prototype failure analysis

```sh
uv run python tools/verify_797_dk2_cache.py --measure --native
```

`--measure` performs isolated read-only Ghidra imports and builds CFGs for the two closures. `--native` runs the main and separate factory selector 1 matrices. `--factory-only` repeats the factory stage alone. Without flags the runner rechecks code bytes, addresses and successful native run summaries. The ignored factory BIN files and existing corrected local C166 Ghidra installation are required. The installation remained unchanged. Disk SHAs after the experiment matched the inputs.

The first HR ClassZero expected-model adapter retained bare offset 1285 for the low report byte after relocating the high byte 1284→12B2. This caused an expected RAM mismatch in pending mode 7. The native selection predicate remained unchanged. The fix uses R(1285)→12B3 and statically rejects unclassified absolute RAM array indices. `B122HR91_prototype_failure.json` records this model adapter error. No firmware or hardware anomaly was established. Both images passed the repeated main matrix. The factory extension also corrected a final input invariant that still expected source selector 0 instead of the selected 1. The native RAM/selection model remained unchanged. This prototype failure was saved separately and all 2880 new factory cases passed after correction.

Mathematical checksum profiles, reference status, product trust and DB recipes remain unchanged. The probe skips checksum recalculation for the memory-only recipe overlay and leaves ECU checksum/runtime acceptance untested. Both reference inputs match all 48 stock sums. Other profiles with checksum mismatches were excluded.
