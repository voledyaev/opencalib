# 797 native scalar consumers in 42 canonical word profiles

English · [Русский](REPORT.ru.md)

## Results and UI recommendations

Each of 42 canonical D0000 word profiles has its definition slots matched to complete local consumer slices. Thirteen groups passed **6268 native emulation cases**. The results cover raw code behavior only. Physical RPM, temperature, fan purpose and cutoff effects remain unknown. Integration after native review covered only tools/build_db.py, two generated DB copies and profile regressions. Source DB/core/params/maps/shared docs and images were unchanged in this branch.

Apply these recommendations only at the profile-specific addresses with code guards from `scalar_manifest.json`. Neither a generic 797 label nor a short prefix match suffices. Keep `checked` unchanged.

- `Ind_FuelOff` has two raw u16 LE slots labeled “mode 0” and “mode 1”. Do not impose `slot1 < slot0`. The code chooses alternative setpoints. An activation/return pair is unproven. Technical range is 0..65535 and the physical scale remains unknown.
- `Ind_Vent` has four raw u8 slots **in their original order**. They clear flag 1, set flag 1, clear flag 2 and set flag 2 respectively. The ordinary editor should use pairs `[[0,1],[2,3]]` with `OFF<=ON`, including equality. The technical range is 0..255. A minus 40 offset, °C and the specific physical actuator remain unconfirmed.
- All 42/42 stock images in this snapshot satisfy `OFF1<=ON1` and `OFF2<=ON2`. These observed byte values do not establish a physically safe range.
- In all 42 profiles the first original `Ind_FuelOff` byte pair encodes LE mode 0 and the second LE mode 1. Addresses and original byte order are explicit. `Ind_Vent` retains its original order without sorting. Each index is matched to its own ON/OFF read independently of EQ16.

`raw_u16le` and `raw_u8` describe formats here without renaming production API formulas. Applying the old raw u16 formula to four u8 addresses would be incorrect. Retain atomic application, expected-byte checks and mandatory checksum recalculation in the existing engine.

## What is measured

The slot inventory uses current `markup.get(sw)["params"]` without modifying the source DB. Each image was checked against its canonical factory source SHA from `guardmanifest_all.json`, definition addresses, values and exact bindings to typed reads. No unknown address was inferred from differences between image bases.

Complete EQ16 slices provided templates to locate local segments. All invariant opcode and branch bytes were checked and all variable addresses and bits decoded.

| Section EQ16 | Size | CFG instructions | Proven raw function |
|---|---:|---:|---|
| 3C884..3C8B2 |46|13|u8 hysteresis, channel flag 1, bit 7|
| 3C9D0..3C9FC |44|13|u8 hysteresis, channel flag 2, bit 0|
| 9D282..9D2B2 |48|15|Mode 1 threshold, counter and flags.bit2|
| 9D2F2..9D32C, external exit 9D464 |58|18|Mode selection, saturating sum, request bits|
| Helper 20FDC..20FEA |14|6, two RETS|Saturating unsigned u16 addition|

End addresses are exclusive. Each of 13 representatives has a complete helper CFG and complete bounded slice CFGs. Reachable instructions cover every byte and match local BIN files, totaling **845 byte-checked instructions** (65×13). All direct exits must match declared targets exactly. Indirect flow is prohibited. Complete CFGs for enclosing functions remain outside scope.

Each of 42 manifest rows records entry/end/SHA per slice, decoded operands, full 14-byte helper SHA and conservative ROM guard `[0,B0000)`. Within each group all four complete consumer slices and invocation operands match the representative byte for byte and numerically. Stock calibration differences remain visible without normalizing images.

## Behavior and context limits

Both u8 hysteresis paths implement `input>ON => set; else input<OFF => clear; else preserve`. Two channels in a profile share one source and write distinct logical bytes. Explicit EXTP 2C binds threshold reads to local B1xxx addresses independently of DPP0. I/O depends on DPP2. Values 3C/3D select different actual RAM aliases. With OFF>ON the first set branch takes priority, breaking ordinary ordered hysteresis. The standard UI should reject this inversion.

Bit 0 of the local mode RAM word selects between two u16 values. The mode 0/1 selection is written to the local selected RAM word. The full helper saturates the sum of the selected setpoint and an additional calibration. An IRAM input strictly above the sum sets two SFR bits and clears a RAM word. Otherwise the request bit is cleared. Equality does not exceed the threshold.

A separate counter slice uses the **mode 1** threshold. At input>threshold the counter increments while below its limit, retaining the previous bit 2 during increments. Once at the limit, flags.bit2 is set. At input<=threshold the counter and bit 2 clear. The call period and counter units remain unknown.

Reading these u16 calibrations requires **DPP0=2E** because the code uses ordinary logical offsets without explicit EXTP. Four native alias controls per group set DPP0=2C/2F and place distinct words at the alternative physical addresses. Execution reads those words. Selecting a physical BAXXX calibration cannot independently establish the caller's runtime DPP.

## Group differences

| Representative | Profiles | u16 source | Request / additional SFR bits set | Hysteresis input |
|---|---:|---|---|---|
|B120EQ16|6|F8A2|FD14.11 / FD14.10|831D|
|B174DT07|4|F810|FD14.11 / FD14.10|831C|
|B174DR03|6|F810|FD14.11 / FD14.10|831C|
|B114ER17|8|F810|FD14.11 / FD14.10|831D|
|B126ES01|1|F80E|FD16.5 / FD16.4|82ED|
|B119DQ01|6|F810|FD14.11 / FD14.10|831D|
|B105DQ09|4|F8A2|FD14.11 / FD14.10|831C|
|B122HR91|1|F810|FD16.5 / FD16.4|8340|
|22YC041S|1|F810|FD16.6 / FD16.5|8343|
|B126ER02|1|F80E|FD16.6 / FD16.5|82F2|
|B103CU03|1|F810|FD14.11 / FD14.10|831D|
|22YB072S|1|F810|FD16.5 / FD16.4|8342|
|B11KSS01|2|F810|FD14.11 / FD14.10|831C|

B126ES01/B122HR91/22YB072S use FD16.5 and FD16.4. The pair for 22YC041S/B126ER02 is FD16.6 and FD16.5. Applying EQ16 labels FD14.11/FD14.10 to any of these five profiles would be incorrect. Neutral mode and channel labels describe code roles without implying identical devices or output bits.

### Canonical profiles, slots and values

| Profile | Fuel mode 0/mode 1 LE addresses | Fuel raw | Vent OFF1/ON1/OFF2/ON2 addresses | Vent raw | Native |
|---|---|---|---|---|---|
|B120EQ16|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B120EQ16|
|B103ER12|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B120EQ16|
|B103EQ12|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B120EQ16|
|B104DQ17|BAD86/BAD88|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B120EQ16|
|B104DR17|BAD86/BAD88|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B120EQ16|
|B120ER16|BAD86/BAD88|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B120EQ16|
|B174DT07|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DT06|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DT05|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174CT04|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DT07|
|B174DR03|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B173CR03|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DR03|
|B174CR03|BAD8C/BAD8E|24800/24800|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B174DR03|
|B173DR01|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B105DR10|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B109DR02|BAD8C/BAD8E|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B174DR03|
|B114ER17|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B119DR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B114ER17|
|B120ER19|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B114ER18|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B101CR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B114ER17|
|B104CR01|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B114ER17|
|B104CR02|BAD8C/BAD8E|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B114ER17|
|B121ER17|BAD8C/BAD8E|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B114ER17|
|B126ES01|BAC38/BAC3A|24960/24960|B1878/B1876/B1879/B1877|188/194/224/224|B126ES01|
|B119DQ01|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/224/224|B119DQ01|
|B122HR01|BAD88/BAD8A|26160/24960|B1D3B/B1D39/B1D3C/B1D3A|195/200/189/195|B119DQ01|
|B102CR06|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B119DQ01|
|B101CR01|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/195/200|B119DQ01|
|B120ER17|BAD88/BAD8A|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B119DQ01|
|B133ER17|BAD88/BAD8A|24960/24960|B1D3B/B1D39/B1D3C/B1D3A|189/195/223/224|B119DQ01|
|B105DQ09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B105DR09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B108DQ09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B108DR09|BAD86/BAD88|24800/24000|B1D3B/B1D39/B1D3C/B1D3A|195/200/223/224|B105DQ09|
|B122HR91|BAD82/BAD84|24400/24960|B1DC4/B1DC2/B1DC5/B1DC3|189/195/191/198|B122HR91|
|22YC041S|BACF2/BACF4|24400/24400|B1DC5/B1DC3/B1DC6/B1DC4|189/195/191/198|22YC041S|
|B126ER02|BAC44/BAC46|24960/24960|B1878/B1876/B1879/B1877|188/194/224/224|B126ER02|
|B103CU03|BAD88/BAD8A|24720/24000|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B103CU03|
|22YB072S|BACC6/BACC8|24400/24400|B1DC4/B1DC2/B1DC5/B1DC3|189/195/191/198|22YB072S|
|B11KSS01|BAD88/BAD8A|25000/24200|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B11KSS01|
|B13KSS02|BAD88/BAD8A|25000/24200|B1D3B/B1D39/B1D3C/B1D3A|195/197/195/202|B11KSS01|

## Native checks

All **4752 hysteresis + 624 counter + 840 selected-output + 52 DPP0 alias = 6268** cases passed. Group counts differ because stock threshold and addend boundaries vary and duplicate boundary inputs are removed.

- Hysteresis checks use stock pairs and control 100/90, inputs 0/255 and values adjacent or equal to thresholds, both previous states, DPP0=0/2E/3FF and DPP2=3C/3D.
- Counter checks cover stock threshold/limit and control 1000/2, threshold−1/threshold/threshold+1, counter limit−1/limit, both prior bit 2 values and DPP2=3C/3D.
- Selected-output checks use stock pairs and distinct 1000/2000 and 65500/65535 controls, both modes, saturating addition with the local addend, values adjacent or equal to the sum, both prior request states and DPP2=3C/3D.
- Alias controls use DPP0=2C/2F, both modes and distinguishable values at alternative ROM addresses.

Every probe compares all 32 KB of XRAM F0000..F7FFF against an independent host RAM model. DPP0..3 and the local IRAM input word must be preserved. Selected-output tests cover the entire SFR flag word. Other SFR/GPR preservation is unverified. Each group ends by comparing the complete Ghidra program against original bytes. Calibration controls modify only EmulatorHelper memory. No BIN or image is written to disk. Explicit PC transfers handle CALLS/RETS for the saturating helper. The hardware return stack remains unverified.

## Reproduction and machine contract

```sh
uv run python tools/verify_797_scalar_groups.py --native
```

Without `--native` the runner repeats the 42-profile byte/operand inventory and rebuilds the manifest using matching native reports for all 13 representatives. Ignored stock BIN files and the existing local C166 Ghidra installation are required. The installation stayed unchanged.

`scalar_manifest.json` records per-profile source SHA, original byte/slot order, slot index→role, logical input addresses, RAM/SFR outputs, threshold/limit/addend pointers, native group, complete slice/helper evidence and a conservative code guard. After review the builder applied this contract to 42 canonical profiles with raw labels, profile-specific `ordered_pairs` and experimental trust. No physical units or checked/verified ratings were added. The Param runtime guard was implemented separately. The builder supplies a ROM 0..B0000 SHA for each measured parameter.

## Limits of the evidence

There were no hardware or bench runs. The full enclosing caller, scheduler, interrupts, each caller's runtime DPP, input sources and scales before logical IRAM/XRAM reads, physical temperature/frequency/RPM, peripheral pins and engine effects remain unverified. The logical inputs and outputs are established. Physical labels require separate evidence for source writers and the hardware chain beyond a familiar DB field name.

Eight original stock checksum mismatches retain separate reference status. They remain unchanged and do not affect structural equivalence within groups. Native scalar execution cannot establish hardware suitability. No checksum-normalized images were used. Aliases 22XC052S/33XCO305 and other formats B1C02Q05/B174DR04 remain outside the 42 canonical profiles.

## Integration verification

Before labeling, `tools/build_db.py` checks the exact 42-profile scope, source SHA and reference checksum status, unique membership across 13 groups, the 6268 native case total and each group's RESULT, complete 14-byte arithmetic helper, all four full consumer slices, decoded and invocation operands, slot indices, roles, addresses and original byte order. Missing evidence or a mismatch raises an explicit ValueError `797 scalar proof` and prevents silent publication of a measured label. Both generated DBs reproduce from the unchanged source DB.

Each measured scalar receives a `code_guards` SHA for `[0,B0000)`. Calibration slots are checked above this boundary. Runtime `Param.read` verifies the guard before exposing roles or values. `core.set_param` calls read and rejects stale code before changing bytes or logs. The conservative guard covers the entire code region.

```sh
uv run pytest tests/test_797_scalar_labels.py tests/test_params.py tests/test_markup_coverage.py -q -rs
```

**291 passed, 0 skipped, 1.32 s**. Coverage includes 42 role/format/context contracts, 42 atomic OFF>ON rejections preserving bytes and logs while allowing equality, independent mode values, 126 changes to hysteresis/counter/helper-tail code with read and set rejected before mutation, five SFR output mappings, 42 per-profile builder reproductions, 11 rejections of missing or mixed evidence and clean-build byte equality for both generated DBs. Source bytes stayed unchanged. The coordinator runs the full suite and build separately.
