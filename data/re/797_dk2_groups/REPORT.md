# Existing 797 DK2 recipes and native groups

English · [Русский](REPORT.ru.md)

## Results

**40 existing 22-byte DK2 recipes across 42 canonical word profiles** matched their factory references byte for byte. All 18 application bytes were traced to their local consumers and the four class bytes to indexed class loads. **17 native representatives passed 13308 cases**. These results confirm raw changes on the studied paths at the specified inputs and DPP settings. Physical DK2 or catalyst deactivation on a vehicle remains unverified.

The DB has no DK2 recipe for B126ES01 or B126ER02. None was created or transferred by analogy. A standard 198-byte selector covers 37 recipes. Three use an extended 218-byte selector, **B122HR91, 22YC041S and 22YB072S**.

Shared source/build_db/core/catalogues/docs/trust and original BIN files stayed unchanged. Only separate research tools and artifacts were produced.

## User interpretation

The following findings apply to the tested code in all 40 profiles.

- The four diagnostic class bytes read as 3 on stock and 0 with classes-only/full. This verifies class reads only. The complete DTC/cache/transport pipeline and physical sensor deactivation remain untested.
- The two u8[8] arrays become lower 0 and upper 255. With a valid Q8 coordinate from the local writer, `lower<=sample<=upper` yields RAM bit 5=1. Its physical role and connection to selector input bit 5 remain unknown.
- The counter threshold changes 3→2. With active=1 and the first flag initially 0, that flag changes on call three instead of four. When active=0 both counter and flag reset. An already set sticky flag remains set while active. The change affects conditional transition timing without forcing zero.
- An additional threshold changes 48→56 or 60→56. Its effect depends on the factory selector and overrides shown below. Physical units and the call period remain unknown.
- With identical injected inputs, classes-only matches stock on tested application RAM/SFR outputs. This does not establish identical diagnostic behavior.

**No profile has confirmed physical DK2 deactivation.** The caller's runtime DPP, source of input flags and downstream hardware effects remain unknown. Keep existing trust ratings.

The effect column covers the additional strict comparison `input<threshold`. The selected branch applies it only with its gate enabled and no override. The bypass branch skips the byte read in the measured factory path. Other consumers may exist.

| Profile | Factory selector (raw) | Threshold | Conditional effect of full set | Variant |
|---|---:|---|---|---|
|B120EQ16|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B103EQ12|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B104DQ17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B174DT07|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B174DT06|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B174DT05|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B174CT04|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B103ER12|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B104DR17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B120ER16|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B174DR03|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B173DR01|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B105DR10|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B109DR02|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B173CR03|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B174CR03|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B114ER17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B119DR02|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B120ER19|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B114ER18|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B121ER17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B119DQ01|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B122HR01|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B105DQ09|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B108DQ09|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B105DR09|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B108DR09|0|B1D40: 60→56|Factory path skips this threshold, so 60→56 has no effect|ordinary 198|
|B122HR91|3|B1DC9: 48→56|Selected branch now includes raw 48..55|extended 218|
|22YC041S|3|B1DCA: 48→56|Selected branch now includes raw 48..55|extended 218|
|B102CR06|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B101CR01|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B101CR02|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B104CR01|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B104CR02|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B103CU03|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|22YB072S|3|B1DC9: 48→56|Selected branch now includes raw 48..55|extended 218|
|B120ER17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B133ER17|0|B1D40: 48→56|Factory path skips this threshold, so 48→56 has no effect|ordinary 198|
|B11KSS01|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|
|B13KSS02|1|B1D40: 60→56|Selected branch now excludes raw 56..59|ordinary 198|

A total of 23 profiles skip this threshold with factory selector bit 0=0. Another 17 take the threshold branch with bit 0=1. Of these, 14 narrow the range with 60→56 and three extended variants widen it with 48→56. All 40 matched all 22 original byte edits. No exact address overlaps with other recipes were found. Shared RAM inputs or controller interactions remain possible. Three known ADS mismatches are unrelated and were left unchanged.

## Profile anchors and grouping

`inventory.json` and `recipe_manifest.json` record source SHA, original reference checksum status, all 22 addresses and stock/off values, class table base, indices 15/16/19/31, axis and its bytes, writer/window/selector/history/class-load entries, full helper boundaries and SHA, decoded operands and ROM guard 0..B0000. Grouping includes factory selector and stock threshold to prevent applying EQ16 bypass behavior to profiles with different selectors.

Checks cover fixed opcode and branch bytes in typed slices, variable operands and opcode matches at every word extraction. Counter and threshold slots and lower/upper arrays match local DB edits. Input/output RAM and CALL targets are checked separately. Each of the 40 images contains exactly one full 56-byte axis helper and one 38-byte u8 lookup helper, both byte-identical to the measured EQ16 bodies.

Group members share complete consumer slices and helpers, exact invocation parameters, factory selector value and original additional threshold. Stock window arrays can differ. Their 22 stock-byte records and source SHAs remain separate. Only representatives ran natively. Matching code and operands limit what can be inferred for the other profiles.

| Native representative | Members | Cases | Profiles |
|---|---:|---:|---|
|B120EQ16|3|732|B120EQ16, B103EQ12, B104DQ17|
|B174DT07|4|732|B174DT07, B174DT06, B174DT05, B174CT04|
|B103ER12|3|732|B103ER12, B104DR17, B120ER16|
|B174DR03|4|732|B174DR03, B173DR01, B105DR10, B109DR02|
|B173CR03|2|732|B173CR03, B174CR03|
|B114ER17|5|732|B114ER17, B119DR02, B120ER19, B114ER18, B121ER17|
|B119DQ01|2|732|B119DQ01, B122HR01|
|B105DQ09|2|732|B105DQ09, B108DQ09|
|B105DR09|2|732|B105DR09, B108DR09|
|B122HR91|1|1020|B122HR91|
|22YC041S|1|1020|22YC041S|
|B102CR06|2|732|B102CR06, B101CR01|
|B101CR02|3|732|B101CR02, B104CR01, B104CR02|
|B103CU03|1|732|B103CU03|
|22YB072S|1|1020|22YB072S|
|B120ER17|2|732|B120ER17, B133ER17|
|B11KSS01|2|732|B11KSS01, B13KSS02|


The 37 ordinary profiles have 14 native representatives. Three others cover the three extended profiles individually. The study covers only the 40 existing recipes. Two profiles without recipes are listed separately.

## CFG and byte evidence boundaries

Complete helper CFGs cover EQ16 axis 21E06..21E3E (56 bytes, 25 instructions, one RETS) and lookup 2291A..22940 (38 bytes, 18 instructions, one RETS). Each representative's CFG was exported at local addresses and checked instruction by instruction against its BIN.

Bounded CFGs cover the writer (16 bytes/4 instructions), window (62 bytes/17 instructions), history (26 bytes/8 instructions), class load (10 bytes/3 instructions) and selector (198 bytes/60 instructions or 218 bytes/66 instructions). All outgoing edges must match explicit boundaries. Indirect flows are rejected. The **2313 byte-checked CFG instructions** are statically reachable. Individual native variants need not traverse every alternative branch. Stock cases retain the factory selector.

Each selector span has **eight bytes unreachable from this entry**, EQ16 3C92C..3C933 or HR 3E68A..3E691. These bytes count toward length and full SHA only. They may be reachable from other enclosing function entries. The full enclosing caller remains unexamined.

## Two separate compositions and state history

The first path runs from raw IRAM input → writer/full axis helper → Q8 RAM coordinate → two lookup CALLS for lower/upper bounds → inclusive window RAM bit 5. The monotonic axis has count 8 and index range 0..7. The final point has fraction 0. All 18 application bytes link to this path or the selector/counter below.

The second path runs from factory selector → active state bit 3 → u8 counter → two SFR flags → OR history via EXTP 3D. Ordinary variants use the following expression.

```text
active = state.bit7 || gate_word.bit0
         || (state.bit5 && ((factory_selector & 1)==0 || thermal < threshold))
```

Extended variants use this expression.

```text
active = extra_state.bit3 || state.bit7 || gate_word.bit0
         || (extra_state.bit5 && ((factory_selector & 1)==0 || thermal < threshold))
```

A separate 52-byte region before the extended selector includes another hysteresis test. It falls outside continuous native execution. Inputs extra_state.bit3/.5 are supplied explicitly. Their origins and the reachability of combinations remain unverified.

Inactivity clears both the counter and first flag. While active with `counter<threshold`, the counter increments and the first flag retains its state. Otherwise the active path sets that flag. The second flag equals `active&&!first`. History ORs in bit 0 when the first flag is 1 and bit 1 when it is 0, retaining prior bits. The 12 sequential steps per group carry forward the previous native counter, flag and history and execute the actual history slice without substituting a synthetic downstream flag.

Ordinary profiles use SFR outputs FD52.0/FD52.1. B122HR91 and 22YB072S use **FD52.1/FD52.2** and 22YC041S uses **FD52.4/FD52.5**. Logical state and history addresses are profile-specific. See the decoded manifest for exact fields. Window bit 5 and selector input bit 5 occupy different cells. No connection is injected or assumed.

## Native matrix

| Verification | Cases |
|---|---:|
| Four indexed class loads × stock/classes-only/full |204|
| Writer + two interpolations + inclusive RAM bit, three ROM variants |6630|
| Factory selector + counter + flags + history |5760|
| Direct thermal branch, local stock/off thresholds, boundary values, neighbors and overrides |510|
| Four consecutive steps × three variants × 17 |204|
| Total |**13308**|

Each group tests eight nodes, three intermediate coordinates, two clamp inputs, values 0/255 and samples below/inside/above the stock window with both previous bit values. An independent host model verifies Q8 normalization, signed-difference interpolation with floor rounding and the inclusive predicate. The factory matrix covers all 8 combinations of three ordinary gates and 16 combinations of four extended gates, counter 0/2/3, both prior first flags, history 0/3 and all three ROM variants. Direct controls add stock/off thresholds and ±1, 0/255 and two override paths.

Every native case compares all 32 KB of XRAM F0000..F7FFF with an independent model. Window tests require preservation of SFR FD00..FDFF. Counter/history checks cover the full flag word and adjacent history guard byte. Each fresh emulator executes and verifies startup DPP0..3=2E/2F/3C/3. The callback reads DPP SFRs during addressing and tracks EXTP expiry by instruction. The source program remains unchanged after every group. Only EmulatorHelper memory receives calibration and recipe overlays without checksum recalculation. Explicit PC transfers handle CALLS/RETS. The hardware return stack is omitted.

## Initial extended probe mismatch

`B122HR91_failure.json` records a prototype harness failure. The harness supplied thermal address F4020 while the 218-byte CFG reads F402B. Extracting the thermal word using 198-byte reference offsets misread AND immediate 0x20 as an address. The callback correctly read 0 from F402B because the prototype wrote 255 elsewhere. Native active was 1 while the host predicted false.

The fix extracts the thermal operand from the local 218-byte CFG and checks the opcode on each extraction. The host predicate remained unchanged. Three corrected extended representatives passed 1020 cases each, followed by a full run of all 17 representatives. The failure file is marked `prototype_harness_operand_extraction_bug` and establishes neither a hardware anomaly nor different firmware arithmetic.

## Reference integrity, limitations and reproduction

All eight canonical factory checksum mismatches retain exact statuses and differences. Seven have a DK2 recipe under study. B126ES01 has none. Stock bytes and checksum tables on disk were unchanged. Matching raw consumer functions cannot improve reference integrity or establish hardware suitability.

[Separate cache/hold/report verification](../797_dk2_cache/REPORT.md) covers 17376 scenarios on B120EQ16 and B122HR91, including source selector=1. Class 0 leaves old RAM records intact. Subsequent selection and serialization depend on cached class/status. These findings do not extend to the remaining 38 recipes.

Untested areas include hardware, bench runs, full caller/controller, scheduling, interrupts, complete diagnostics/cache/transport, physical inputs and downstream hardware effects. States and startup DPP are specified synthetically. Actual caller runtime DPP remains unknown. Class 0, a wide window and an earlier counter flag establish neither physical DK2 deactivation nor a recipe defect. Their ultimate role remains unknown.

```sh
uv run python tools/verify_797_dk2_groups.py --native
```

Without `--native` the runner repeats the source-byte/operand inventory for 42 profiles and rebuilds the manifest using matching native files for all 17 groups. It requires ignored stock BIN files and the existing corrected local C166 Ghidra installation, which stays unchanged. Artifacts omit sources, URLs, EEPROM and VIN.
