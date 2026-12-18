# ST10 and Bosch 797 experiment log

English · [Русский](EXPERIMENTS.ru.md) · [Reproduction guide](REVERSE.md)

These notes record the evidence available at each stage of the investigation. A limit on writing, a missing checksum profile or an open question applies to the experiment described. For current editor support see the [user guide](GUIDE.md) and [current profile groups](../data/re/797_groups/REPORT.md). All addresses below are hexadecimal unless a section specifies otherwise.

## Initial survey of 797 definitions and images

The database contained 46 versions labelled `797+`. The label alone cannot identify an architecture or exact ECU family. `tools/audit_797_inventory.py` checks set structure and searches local BIN/HEX files for identifiers. A match supplies a candidate for investigation. The report excludes identity record contents and private file paths.

Two local production binaries formed the initial sample.

| Software | Bytes | Findings |
|---|---:|---|
| B120EQ16 | 851968 | All 154 stock bytes across four sets matched. Initial instructions decoded. |
| B103EQ09 | 524288 | No definition in the database. One region decoded under a tentative address mapping. |

`images/stock_public_797/SHA256SUMS` and `inventory.csv` record hashes and sizes. Images and archives stay outside Git. Each extracted BIN matched the FILE_CRC of its RAR entry by CRC32. This verifies extraction integrity only. The ECU checks its own checksum. Failure to unpack a subsequent EEPROM member of a solid archive says nothing conclusive about the BIN. Check the BIN size and CRC directly. This study did not use EEPROM.

`tools/verify_797_initial.py` reproduces the initial Ghidra listings and checks each instruction against the image. With B120EQ16 at base 0, the jump at 0 leads to 200 and a sequence of initialization instructions. The test verified 24 instructions. The four sets accounted for 22 DK2 bytes, 117 DK1 bytes, 13 misfire bytes and 2 canister purge bytes. This step left replacement values and functional effects unverified.

B103EQ09 starts with 32 bytes of FF. Assuming base 800000, the table at file offset 20000 decodes into JMPS instructions targeting segment 82. One leads to a coherent instruction sequence at 82E4B6. The 19 verified instructions support this local mapping hypothesis. The full boot memory map remains outside this test.

Both regions decode with `C166:LE:16:default`, supporting instruction-set compatibility without identifying the MCU. The 797 label gives no basis for calling these TriCore images. At this stage the full path, hardware and checksum algorithm remained untested. Checksum detection still returned `UnsupportedECU` and writing remained disabled. Later sections describe isolated B120EQ16 tests.

```sh
.venv/bin/python tools/verify_797_initial.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

## Partial ST10 catalogues

`tools/build_st10_maps.py` builds catalogues for eight I428/I429 and I303/A303 images from descriptors found by `audit_st10_sets.tables`. It accepts four known interpolator signatures and argument loads that preserve r12/r13 until CALLS. Another 24 sites taking input from the stack or a register provide stock-only 1D views. [Factory curve tests](../data/re/st10_factory_curves/REPORT.md) verified the loads and interpolators in all eight images.

One 8×8 table per image was available for editing, `65FA4` on M73 and `71FA4` on M74K. The builder requires the image SHA-256 to match the native interpolation evidence for every node and interior point in `data/re/st10_aux_sets/`. Stock files supply another 222 read-only tables. Tests at all 238 sites covered pointer and input loading and the actual interpolator at every node, representable out-of-bounds values and nine interior points. When several descriptors reference an array, checks cover every descriptor's bytes and every call site, including a second interpolator where present. The full SHA selects the stock catalogue. The editor compares the open bytes with catalogue entries. A single changed byte removes the extra tables from that image's catalogue. See the [model and commands](../data/re/st10_factory_maps/REPORT.md).

A `st10_far_1d` descriptor starts with a u16 point count followed by u16 offset/page pairs for the axis and data. Offset must be below 4000h. The physical address is `page*4000h+offset` without subtracting C00000h. `Map.problems` rereads both complete pairs and checks dimensions and axis/data bounds. A changed page blocks editing. Unsupported formats also block editing without falling back to the M74 layout. The 16-byte `st10_far_2d` descriptor holds u16 nX, far X axis, u16 nY, far Y axis and far data. Checks cover all three pairs and both dimensions.

The base catalogues contain 154 curves per M74K, 165 for I/A303 CD04/CE05 and 126 for CF06. The exact stock SHA adds 5, 3 and 1 respectively. The eight base catalogues contain 1220 checked definitions, including 120 s8, 614 u8 and 486 u16. [Type checks](../data/re/st10_curve_types/REPORT.md) cover both sides of the midpoint and test the axis type independently of the cell type.

Structural `checked` status covers the descriptor and known consumer bytes. Purpose and runtime reachability remain unverified. All purposes were `unknown`, requiring explicit permission in the CLI or GUI to edit an unknown map. Stock axis 712CEh of map 71310h on both M74K images fails strict monotonicity. Those maps remain locked. Determining whether the whole map is invalid requires examining the interpolator separately.

`tests/test_st10_maps.py` checks every map in the eight original images, rejects a changed page or invalid offset and runs a temporary apply/save/reopen cycle with checksum recalculation per image. This verifies editor behavior and structure only.

At this stage the next steps for 797 were to extend the startup call graph, identify the memory map and processor variant, locate the checksum routine and trace consumers of known fields. A previous unsuccessful analysis did not establish that disassembly was impossible.

## B120EQ16 diagnostic state and response handling

### Direct threshold consumers

`tools/verify_797_consumers.py` and `Probe797Consumers.java` execute four stock code fragments with original and target field values. See `data/re/797_consumers/B120EQ16.json`. Addresses are file offsets, values are decimal and bits follow C166 notation.

| Field | Change | Range | Verified local behavior |
|---|---|---|---|
| B1D46, canister purge | 144 → 255 | 3CF14–3CF4A | FD52.8 requires `u8 input > threshold` and the other enable conditions |
| B1D3D, DK2 | 3 → 2 | 3C942–3C95C | Below threshold increment the counter byte, otherwise set FD52.0 |
| B2126, misfire | 12 → 255 | 495E0–495F0 | FD6C.1 receives `u8 input < threshold` |
| B2127, misfire | 115 → 0 | 498E2–498F2 | FD6C.2 receives `u8 input > threshold` |

The purge probe covered all 256 inputs at each threshold with initial FD52.8=0/1, plus all 32 combinations of five other conditions at three inputs, two thresholds and two initial flags. Across 1408 cases the strict comparison and byte width explain why 255 prevents setting FD52.8. Its connection to the valve output remained unknown.

For DK2, all 256 inputs, thresholds 3/2 and initial flags 0/1 gave 1024 cases. Reaching the threshold retains the counter and sets the flag. Incrementing leaves any set flag intact. The 3 → 2 edit lowers the threshold. The flag can still be set. The units, counter frequency and final effect of FD52.0 remained unknown.

Both misfire thresholds were tested with all 256 inputs, stock and target values and initial flags 0/1, giving 2048 cases. Other word bits stayed unchanged. The two inputs might represent different physical signals. Establish their sources before treating the two thresholds as an impossible window by analogy with M74K.

The probe ran 4480 consumer cases and 42 MOV/PSW checks, totaling 4522. Unexpected CALLS, pages or accesses abort execution. Flash uses actual EXTP page 2C. Operands 9054, B074, B00A and 9043 use isolated logical cells with unverified physical DPP mapping. This excludes real signal sources, callers, complete sets and the hardware stack. The C166 bit-memory mapping lacks bench confirmation.

The saved startup listing covers 250–332 including calls 528/5AA/5D4. Their roles and any checksum involvement remained unknown. The experiment left checksum handling and write permissions unchanged.

```sh
.venv/bin/python tools/verify_797_consumers.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Consumers of FD52.0 and FD52.8

`tools/verify_797_flags.py` and `Probe797Flags.java` execute code fragments with explicit flags and operands. Results are in `data/re/797_flags/B120EQ16.json`. At 3CFA8–3CFD6 the tests established two dependencies.

```text
FD52.9 = FD52.8 && FD4A.7 && !(F40C9 & 1)
FD52.7 = (logical_byte_82F1 > 0 && !FD54.2) || FD52.9
```

All 16 combinations of four Boolean inputs, logical byte values 0/1/255 and four prior FD52.7/.9 combinations gave 192 cases. The entire FD52 word matched expectations, preserving unrelated bits. FD52.7 can therefore be set even with FD52.8=0. Whether purge actually continues depends on the still unknown link between FD52.7 and valve output.

Entering at exactly 3D00A and running through RETS yields `FD52.10 = FD52.8 && !FD38.3 && !FD48.15`. Eight input combinations and two prior output values gave 16 cases. The probe excluded earlier branches and alternate mid-function entries. At 3DC6A–3DC72 FD52.15 copies FD52.8 across all four input and previous output pairs. These bit dependencies leave the role of the full FD52 word open.

At 4148C–414A2 the FD52.0 consumer uses EXTP page 3D and byte offset EB (F40EB in the model). It ORs in bit 0 when FD52.0=1 and bit 1 otherwise, preserving all other bits. For all 256 starting bytes and both flag values the probe ran a first pass and a second pass with the opposite flag, giving 512 cases. Both low bits were then set and the adjacent byte unchanged. Downstream uses and reset sites were still unknown. A disable operation or direct actuator command cannot be inferred from this store.

The 724 fragment cases and 42 MOV/PSW checks totaled 766. The executed EXTP supplies page 3D. Physical DPP mapping of logical operand 82F1 remains unverified. Explicit inputs exclude the hardware stack, sensors, full set and ECU. The separate [B120EQ16 checksum report](../data/re/797_checksum_native/REPORT.md) covered the only supported 797 profile at this stage.

```sh
.venv/bin/python tools/verify_797_flags.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

The next targets were consumers of FD52.7/.10/.15, F40EB reads and resets, real input sources and the checksum routine.

### Accumulated state counter, reset and limit

`tools/verify_797_state.py` and `Probe797State.java` check three fragments. Results are in `data/re/797_state/B120EQ16.json`.

At 414A6 a missing low bit in F40EB clears F40EC. With both bits set, values below 5 increment by 1. At 5 or above the code retains the counter and prepares a call to 4559C with r12=21 (hex) and logical word B046 combined with 6002 (hex) on the stack. Execution stops before CALLS. Five accumulated bytes, five counter values (0/4/5/6/255), three B046 words and two initial stack fills gave 150 passing cases. Checks covered the counter, unchanged F40EB and neighboring bytes, r0/r12 and prepared stack words. A count of 5 cannot be converted to seconds without the call frequency.

The 4559C listing indexes logical words at `B004 + 2×index`. Index 21 (hex) selects B046. At this stage the body had yet to run and neither the record meaning nor DTC mapping was known.

At A78CE, bit 7 of logical B046 clears bits 0/1 of F40EB and zeros F40EC. Independently, bit 7 of logical B048 clears bits 2/3 of F40EB and zeros F40ED. All 256 starting bytes, four condition combinations and three counter fills gave 3072 cases. Unaffected bits and control bytes remained intact. The external conditions for invoking this reset were still unknown.

At 3D184–3D196 the code applies a local limit.

```text
if FD52.10: r9 = min_unsigned(r9, logical_byte_90AA << 8)
else:       retain r9
```

Eight r9 values, five byte values and two flag states gave 80 passing cases, also preserving FD52 and the input operand. Values 7FFF/8000/FEFF/FFFF distinguish unsigned from signed comparison. Clearing the flag removes this limit and preserves r9. Its origin, units and eventual actuator output remained unknown. The probe excluded subsequent limiters.

There were 3302 cases and 42 MOV/PSW checks, totaling 3344. Physical DPP mapping of B046/B048/90AA and the real stack remain unverified. The probe supplies isolated cells and initial r0, then executes the actual stack setup without CALLS/RETS. Out-of-scope cells or pages abort the run. F40EB/EC/ED use executed EXTP 3D. The full function, hardware ECU, call frequency and checksum algorithm fall outside this experiment.

```sh
.venv/bin/python tools/verify_797_state.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

The next questions concerned the B004 array, the source of the limited value, later consumers of FD52.7/.15 and the checksum routine.

### B004 record update dispatcher

`tools/verify_797_record.py` and `Probe797Record.java` run 4559C up to its first helper CALLS or final RETS. Results are in `data/re/797_record/B120EQ16.json`. The low index byte selects the old word at `B004 + 2*(index & FF)`. The dispatcher compares the old word with the supplied new word in this order.

1. If new bit 0=1 and either old bit 0=0 or new bit 12=0, prepare a call to 448AA.
2. Otherwise, new bit 0=0 and old bit 0=1 select 44D34.
3. Otherwise, new bit 1=1 and old bit 1=0 select 44F30.
4. Otherwise, a change to bits 8…11 with new bit 0=1 selects 4509C.
5. Otherwise, write the new word into the selected record and restore r6/r0. Stop before RETS.

This determines the first call only. The four helpers and continuation after return were outside the probe. The array remained intact before the first call. A direct store changed only the selected word. Checks covered all 512 bytes of the isolated array, arguments, stack setup and index. The test array size does not determine the ECU record count.

Indices 0,21,22,FF,121 (hex), all eight combinations of bits 0/1/12 in each word and four pairs of values for bits 8…11 (0/0, 0/1, F/0, F/F) gave 1280 cases. Index 121 demonstrates the low-byte selection without establishing that real callers use it. The paths split into 480 for 448AA, 320 for 44D34, 120 for 44F30, 60 for 4509C and 300 direct writes.

The same 1280 cases ran again with DPP translation of record pointers. Four actual MOV instructions at 258–264 set DPP0=2E, DPP1=2F, DPP2=3C and DPP3=3. The probe reads SFR cells FE00…FE06 because the C166 module's named DPP registers do not automatically mirror those writes. B004 then maps to F3004 and helper address 19FE to B99FE, consistent with the defined mask bytes. Record roles and DTC mapping were still unknown. The real path from startup through possible DPP changes to the dispatcher remained unexecuted.

The C166 module accesses r0 stack operands directly, bypassing custom DPP translation. The isolated stack model cannot establish a physical ECU stack map. The two modes produced identical branches and writes for the specified pages. The 2560 procedure cases and 42 MOV/PSW checks totaled 2602 without hardware testing.

The adjacent r9 listing includes calls 21436/21252 and two more upper-limit comparisons before the tested FD52.10 fragment. As these had yet to run together, the r9 source and final output remained open. Checksum handling and write permissions stayed unchanged.

```sh
.venv/bin/python tools/verify_797_record.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Zero mask and two state-processing paths

`tools/verify_797_mask.py` and `Probe797Mask.java` run the opening fragments of 448AA and 44F30 after executing startup DPP setup. With FD64.10=1 both clear the bit and read `B99FE + (index & FF)`.

- At 448AA, values 0 and 40…255 bypass the main processing. Values 1…39 reach the next fragment.
- At 44F30 the value selects a record on page 2D at `15D4 + 14*value`. Zero selects B55D4 and execution continues.

With initial FD64.10=0 both skip the table read. Each fragment covered all 256 values, six indices (0, 15, 33, 63, 255 and 0x121) and both input flags for 3072 cases. Explicit inputs do not establish real caller ranges.

JSON preserves the first four records at B55D4. Record 0 contains nonzero fields whose full meaning remained unclear. Zero cannot be treated as a universal inhibit for both paths.

At 44F6C–44F96 the code examines a record at logical `AD0C + 38*slot` (base F2D0C with startup DPP). A first byte matching the index sets bit 1 of word +2 before class rules are read. A mismatch advances the scan. The probe checked 20 slots, match/mismatch, four initial words and classes 0/3, giving 320 cases with every byte of the 20×38 array compared. This bounds the fragment without establishing the active record count. Class 0 permits that store on a match. Further class processing, the complete loop and the final effect were outside the test.

#### BFLDL model correction

The original SLEIGH model extracted the low byte with mask FF00, losing bits that BFLDL should preserve. `tools/ghidra/c166-bfldl.patch` replaces it with 00FF. Semantics and flags were checked against the Infineon C166 [Instruction Set Manual](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf), BFLDL, page 53. `ProbeBitFieldLow.java` tested every low byte with two high bytes when setting bit 1, boundary words, independent masks and data, register and RAM operands and two initial PSW values. The 1168 cases checked the entire word and flags, including preservation of other PSW bits. Synthetic instructions use data8, mask8 byte order. Protected SFR behavior and hardware errata remain outside the probe.

Without the patch, input 0001 gave 0002 instead of 0003. This model defect invalidates earlier conclusions about the affected store. After the fix, six M73 consumer runs of 7210 cases each and two M74K runs of 1048 each passed. Those controls cover specific fragments only.

The new run had 6144 entry cases, 320 writes, 1168 BFLDL and 42 MOV/PSW checks, totaling 7674. See `data/re/797_mask/B120EQ16.json`. Table and record pages come from the four startup MOV instructions. The actual startup path to the helpers remains unverified. The module still uses an isolated, directly mapped r0 stack. The probe excludes physical ECU and checksum testing. See the [separate B120EQ16 profile](../data/re/797_checksum_native/REPORT.md).

Reproduction requires all four C166 patches.

```sh
.venv/bin/python tools/verify_797_mask.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Class 0 and 3 rules and leaf routine 4441C

`tools/verify_797_rules.py` and `Probe797Rules.java` run 44F30 through the matching-record path and stop before its final RETS. The call at 45074 targets 4441C, exactly `MOV r4,#1; RETS` (bytes `E014 DB00`). The probe runs MOV and links permitted CALLS/RETS with an explicit return address. Other nested calls abort the run. See `data/re/797_rules/B120EQ16.json`.

The experiment isolates the actual DK2 edit at B9A0D, class 3 → 0 for index 15. No other edits apply. Code reads the stock 14-byte class records at B55D4 and stock pointer table at BC600. Under startup DPP the first three pointers select logical sources A91D, 8323 and 8334. The probe supplies 0/1/2 explicitly. Their physical origin and reachability remain unknown.

A matching record receives bit 1 in word +2. Its bit 0 then selects a branch.

- With bit 0=1, counter +6 uses A91D for class 0 or 8334 for class 3. If the source equals exactly 1 and the counter is positive, decrement it. A transition from 1 → 0 sets bits 0/1 of word +4. Class 3 also sets bit 3. Class 0 preserves its previous value.
- With bit 0=0, counter +7 uses 8323 for class 0 or 8334 for class 3. The same decrement condition applies. A transition from 1 → 0 clears bits 0/3/4 in word +4 for both classes.

Zero never decrements or triggers the transition by itself. Sources 2 and 0 both fail the equality check against 1. Checks covered the entire 20×38 array, unchanged inputs, FD64.10, prepared arguments, restoration of r0/r6/r7/r8/r9 and result 1 before RETS. On a match the code passes the same logical record address in r12 and r13. Leaf 4441C only sets r4 and the MOV flags without dereferencing either pointer. The routine restores the enable flag with or without a match. An initially clear flag skips processing and stays clear. Every case returned r4=1, so that value alone cannot establish a record update.

The 6912 cases varied match location (none, slot 0 or 19), active count 0/1/20/21, class 0/3, state bit 0=0/1, counters 0/1/2/255, eight binary combinations of three sources plus all sources at 2, word +4 set to 0/FFFF and input flag 0/1. Even count 21 scanned only 20 slots. This limit applies to the observed loop alone.

A further 32 leaf tests used four RAM page fills, four old r4 values and two PSW states. Before RETS, r4=1 and other general registers and page F0000…F3FFF stayed intact. MOV flags follow the current model. These two instructions perform no data save, copy or pointer access. Their system role remained unknown.

Including the 32 leaf tests, 1168 BFLDL and 42 MOV/PSW checks gave 8154 cases. Only a decoded NOP acts as a no-op, and it counts toward EXTP length. Pages use actual EXTP and executed startup DPP setup. The r0 stack remains isolated. A software return address links the nested call without modelling the hardware CALLS/RETS stack. Actual call-time pages and the startup path remain unverified.

Class 0 has a local effect. Internal bookkeeping can continue when diagnostics are suppressed, so this does not establish a DK2 set defect. The leaf adds no persistence. Effects on DTCs and actuators required tracing subsequent consumers. The experiment established no general 797 checksum and expanded no save permissions.

Reproduction requires four C166 patches.

```sh
.venv/bin/python tools/verify_797_rules.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Reconciling bit 12 and clearing the state array

`tools/verify_797_reconcile.py` and `Probe797Reconcile.java` run A958E–A966C with supplied state words, classes and array entries. A zero at B99FE+index clears bit 12 of the state word at B004+2×index and preserves the other bits. A nonzero value triggers a search for the same index in the records.

- With previous bit 12 clear, the scan covers slots `< N`.
- With previous bit 12 set, it covers slots `<= N`. A miss clears the bit and a match preserves it.

Byte A923 supplies N. This branch lacks the 20-slot cap seen in 44F30. At N=20 the extra check reads the first byte at B004, immediately after 20 records of 38 bytes from AD0C. This is also the start of the state array. The probe supplies that byte explicitly. Whether this measured read boundary is erroneous depends on the meaning of N and invariants for state word zero.

The probe covered all indices edited by the four existing sets plus boundaries 1/61, giving 18 indices. Each used no match or slot 0/1/18/19/20, N=0/1/19/20, classes 0/2/3/255, both old bit 12 states and three patterns for the other bits. Class 255 serves only as a nonzero branch control. All 10368 cases compared the complete F0000…F3FFF page and checked preservation of the input class and r0.

| B120EQ16 set | Changed table indices |
|---|---|
| DK2 | 15, 16, 19, 31 |
| DK1 | 11, 12, 17, 18, 27, 32, 46 |
| Misfire | 35, 36, 37, 38, 39 |
| Canister purge | 46 |

Misfire fields originally contain 2 and the other listed fields 3. All targets are 0. DK1 and purge apply the same change at index 46. This overlap alone cannot establish a definition error. Index purpose and DTC mapping still require verification. The experiment establishes the local effect of zero on bit 12 only, leaving whole-set correctness and diagnostic behavior open.

A separate run of A9A3C–A9A56 cleared words 1…61, preserving word zero and the rest of the page. Three fills (00/FF/pattern) matched byte for byte. The conditions invoking this branch remained unknown. Bytes `F299 0A00` at BA59A could reference the enclosing routine A99F2. Without tracing use of the pointer table, neither an actual call nor a diagnostic command can be inferred.

The 10371 fragment cases plus 1168 BFLDL and 42 MOV/PSW checks totaled 11581. Startup MOV instructions set DPP. The model isolates r0 and local cells. It excludes CALLS/RETS, the full diagnostic handler, interface response, error codes, physical ECU, checksum and saving.

```sh
.venv/bin/python tools/verify_797_reconcile.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Packing three words into the response buffer

`tools/verify_797_serialize.py` checks two code fragments. See `data/re/797_serialize/B120EQ16.json`. The source words had yet to be linked to specific DTCs.

At 4658C–4660A the code reads three consecutive 16-bit words from r12 and writes them high byte first to bytes 1…6 of buffer r13. FFFF becomes two zeros. All other words, including zero, pass unchanged. Byte 0 and neighboring bytes remain intact. On exit r12 and return value r4 equal the original pointer plus 6. Register r13 stays unchanged. Temporary cell 92D6 holds the last word other than FFFF or retains its original value if all three were FFFF.

The 1545 cases covered each of the three positions with every low byte, every high byte paired with low byte 5A, and FFFF/FFFE/FF00. Other words were FFFF or 1234. Checks compared the complete isolated logical RAM page 8000…BFFF including source, buffer and temporary cell. The caller's DPP context remained unverified. Execution stopped before the final RETS.

Static checks at 46148 and 462A2 show source 9284 and calls to 4658C. Later calls 46190/462EA use the saved pointer at 9280. The next experiment traces AD0C records to buffer 9284. The link to state array B004 and possible suppression by target class 0 remained incomplete. The packer itself never checks record class.

At 46562–46588 a separate test confirmed that RL4 receives the population count of the low byte of r12 while r6/r7/r0 are preserved. All 256 low bytes and four high bytes gave 1024 cases. Caller AB59E then tests for a result of 1. This local single-bit test leaves the protocol meaning open.

All 2569 fragment cases and 42 MOV/PSW checks passed, totaling 2611. SHA256/CRC verify the image and the listing bytes match it. The run excluded CALLS, hardware call stack, transport, physical ECU, checksum verification and saving.

```sh
.venv/bin/python tools/verify_797_serialize.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Selecting records for the response buffer

`tools/verify_797_reply.py` executes 463D0–4655E together with 45EDC (record retrieval), D18 (actual copy of 19 words) and ABC0C (exclusion check). Address-checked PC transitions link CALLS and nested RETS without emulating the hardware call stack. The probe stops before the final RETS. Startup MOV instructions supply DPP, whose actual call-time values remain unknown.

Byte A923 supplies N. The code scans N records of 38 bytes from logical AD0C and copies each complete record into temporary buffer 92B0. The low byte of r12 and record word +4 determine selection.

| Argument | Condition | Action |
|---|---|---|
| 1 | Bits 2 and 1 both set | Increment the return count only. Preserve 9284. |
| 3 | Bits 2 and 1 both set | Append the selected word to 9284 |
| 7 | Bit 2 set, bit 1 clear, index allowed | Append the selected word to 9284 |
| 0, tested control | Select nothing | Return 0 |

For arguments other than 1 the code initially fills 22 words from 9284 with FFFF. Selected words follow record order. RL4 returns the count and r0/r6/r7/r8 are restored. The experiment leaves the corresponding protocol commands unidentified.

The first record byte indexes a four-word table at logical 42FC+8×index (BC2FC+8×index with startup DPP). Record word +2 determines selection in priority order. Bit 8 selects word 0, otherwise bit 9 selects word 1, otherwise bit 10 selects word 2, otherwise use word 3. For argument 7, ABC0C excludes indices 0/19/55/62 from the four-byte table at BC78A.

| Index | Observed words 0 / 1 / 2 / 3 in hex |
|---|---|
| 15 | 0141 / 0141 / 0141 / 0141 |
| 19 | 0422 / 0422 / 0422 / 0422 |
| 31 | 0138 / 0137 / 0140 / 0136 |
| 32 | 0132 / 0131 / 0134 / 0130 |
| 35 | 0300 / 0300 / 0300 / 0300 |
| 46 | 0171 / 0172 / 0171 / 0171 |

This traces response words to records. Linking each record to a physical fault still requires independent evidence. The shared DK1 and purge edit at index 46 needs examination in light of these words.

The matrix included indices 1…61, arguments 0/1/3/7, four combinations of bits 1/2 in word +4, eight combinations of bits 8/9/10 in word +2 and classes 0/3. Across 15616 cases, changing class while holding the record fixed left selection unchanged. Earlier changes to the record could still affect the response. This probe did not run the entire lifecycle.

Another 48 cases covered N=0/1/19/20, arguments 1/3/7 and four status distributions. In 32 cases the probe then entered 4658C explicitly and ran to its RETS, converting the first three words into response bytes including FFFF→0000. The outer caller did not run. Checks covered the full F0000…F3FFF page, including cache, temporary record, response list, packing buffer and adjacent bytes.

`data/re/797_reply/B120EQ16.json` records 15664 chain cases and 42 MOV/PSW checks. All 15706 passed. Transport, the complete handler, real fault creation/removal and the full disable set remained untested. At this stage 797 saving remained unavailable.

```sh
.venv/bin/python tools/verify_797_reply.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Class 0 and existing records

`tools/verify_797_classzero.py` links activation handler 448AA to selector 463D0 and packer 4658C. See `data/re/797_classzero/B120EQ16.json`. The probe supplies transitions between these three routines without running the outer scheduler or hardware call stack.

At class 0, 448AA skips the main branch but still calls 44894 on exit to write the low index byte to A922. Cache AD0C, count A923 and state array B004 stay intact. FD64.10 returns to its initial state, r0/r6/r7/r8/r9 are restored and r4=1. Starting with FD64.10 clear also updates A922 while preserving those data. Execution stops before the final RETS at 44D32.

Without changing the records, the probe runs selection for arguments 1/3/7 and packs the first three words for 3/7. It covers 18 indices (all edited classes plus 1/61), four bit 1/2 combinations at +4, eight bit 8/9/10 combinations at +2, both initial FD64.10 states and N=0/1. The 2304 composite cases include 6912 selections and 4608 packing runs. With an empty list, this path creates no record and FFFF yields zero byte pairs. At N=1 the existing record survives and selection follows the same rules as without activation. Checks compare the entire F0000…F3FFF page including A922, count, states, cache and both response buffers.

**Class 0 alone does not clear accumulated records on this path.** Full initialization, other handlers and actual ECU restart could change their behavior. The observation neither establishes a defect in the set nor supports promising that old faults will disappear with a class change.

A separate run of 44AE8–44B0C on the creation path sets bit 2 of record word +4 exactly when byte +6 of the class descriptor equals 1. All other bits are preserved. Forty classes and four initial words gave 160 cases with full RAM comparison. Stock classes 2/3 have byte +6 equal to 1. Class 0 has 0. The probe injects class 0 only as an isolated control because normal entry via 448AA skips this fragment. The full creation path for nonzero classes remained untested.

All 2464 fragment cases, 1168 BFLDL and 42 MOV/PSW checks passed, totaling 3674. Startup instructions supply DPP without confirming caller context. The run leaves images and definitions unchanged. Checksum recalculation is a separate investigation.

```sh
.venv/bin/python tools/verify_797_classzero.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Creating the first record and preparing a response

`tools/verify_797_create.py` runs 448AA with an empty list (A923=0) up to RETS at 44D32, followed by selection at 463D0 for arguments 3/7 and packing of the first three words at 4658C. See `data/re/797_create/B120EQ16.json`. The probe connects the top-level routines, excluding dispatcher 4559C and the scheduler. All reached inner routines execute, with checked PC transitions for CALLS and nested RETS. The hardware call stack and final returns remain outside the model.

Classes 2/3 create a record in slot AD0C, increase A923 from 0 to 1 and set bit 12 at B004+2×index. The high byte of word +4 receives the class. Class descriptors and counters determine the low byte while preserving some old bits, so tests use zero, FF and patterned memory. Class 0 preserves A923 and the original slot without creating a record. Every path stores the index in A922, restores FD64.10 and r0/r6/r7/r8/r9 and returns r4=1.

The following preparation routines ran directly.

- DF4 converts a logical pointer using the actual DPP writes.
- AAF0E fills record bytes 9…19 from stock pointers.
- 444E8 calls AA418 to store B084 high byte first at +20/+21. Its physical meaning remains open.
- 44420 selects two additional snapshot bytes using B9A3D+2×index and stock pointer tables. Bytes +24…+35 receive FF.
- 44418 executes `MOV r4,1; RETS` without a data write.
- 44894 writes the index to A922.

Each class descriptor independently selects its enable source through BC600. The probe varies that source and B9AFA independently over 0/1. B9AFA selects descriptor byte +2 or +3 for initial counter +6. With source 1 and argument bit 1 set, a positive counter decrements once. The stock class 2/3 cases yielded 1…3. Since none reached zero, the code cleared bits 0/1/3/4/5 of word +4. Descriptor byte +6 supplied bit 2 (1 for both classes), and +13 supplied bit 6 (0 for both). This creation matrix leaves the zero-counter case untested.

The new records therefore failed selection 3 and passed selection 7 except for excluded indices, here 19. The selected BC2FC word appeared in the packed bytes. Class 0 with an empty list yielded zero pairs for FFFF. These controlled inputs establish neither a physical fault nor a protocol command.

The matrix covered 18 indices (all edited classes plus controls 1/61), classes 0/2/3, eight arguments 0000/0001/0002/0003/0100/0201/0703/0FFF, source 0/1, B9AFA 0/1 and memory 00/FF/pattern. The 5184 composite cases included 10368 selections and as many packing runs. Arguments enter 448AA directly, with reachability from the dispatcher unverified. Classes 2/3 are controls. Their use does not imply that both are stock values for every index.

An independent model checked all bytes of F0000…F7FFF, including states, cache, inputs, snapshot and response buffers. The probe supplied F85C/F85D/F8A0 separately and verified preservation. Startup MOV instructions supplied DPP. Actual call-time DPP remains unknown. Images and definitions stayed unchanged.

The 5184 cases plus 1168 BFLDL and 42 MOV/PSW checks totaled 6394. Eviction, existing-record updates, subsequent counter changes, transport and physical ECU behavior remained outside this test. At that point 797 writing remained unsupported.

```sh
.venv/bin/python tools/verify_797_create.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Updating an existing record before the response

`tools/verify_797_update.py` runs 448AA to its final RETS with one existing record in the first slot. Selection at 463D0 with arguments 3/7 and packing at 4658C follow. See `data/re/797_update/B120EQ16.json`. The probe supplies top-level transitions and checks internal CALLS/RETS through PC transitions. Reached functions execute directly. The hardware call stack, final returns, outer dispatcher and scheduler are excluded.

Classes 2/3 first set bit 12 of state word B004+2×index. If bit 0 of record word +2 is already set, the remaining update is skipped and the entire cache stays intact. Otherwise the code applies the following rules.

- Descriptor byte +6 supplies bit 2 of word +4. Both classes supply 1, which response selection checks later.
- Routine 4452E writes a four-byte snapshot at `+20+4×min(old byte +36, 3)`, comprising B084 high byte first and two selector-derived values. Other snapshots retain their contents. Only creation fills the tail with FF.
- Counter +6 decreases by 1 only with source 1, argument bit 1 set and a positive counter. Zero never wraps. Byte +7 receives descriptor byte +5.
- Word +2 takes the low 12 argument bits and retains its previous high four bits.
- If counter +6 ends at 0, bits 0/1 in word +4 become set. A nonzero descriptor byte +0 also sets bit 3, and value 2 sets bit 4. The rule preserves other old bits. A nonzero counter preserves previous bits 0/1 as well, unlike the creation path.
- Bit 0 of word +4 selects descriptor byte +11 or +8 for byte +8. Byte +36 increments with saturation at 255 and bit 5 in word +4 becomes set.

Leaf 4441C sets r4=1 and 44894 stores the index in A922. The count stays 1. FD64.10 and r0/r6/r7/r8/r9 are restored. Class 0 updates A922 alone, leaving the cache and state word intact. An existing record therefore remains eligible according to its old bits.

A 1→0 counter transition sets a previously clear bit 1, so the updated record passes selection 3 and ceases to pass selection 7 if previously eligible. Tests traced the selected word through the packed bytes. With bit 1 already set, a positive counter alone need not remove a record from selection 3. Protocol command meanings and physical counter units remain unknown.

The matrix covered 18 indices, classes 0/2/3, previous state bit 0=0/1, counters 0/1/2/255, source 0/1, arguments 0000/0703 and three RAM fills with initial byte +36 equal to 0/3/255. Its 5184 composite cases included 10368 selections and 10368 packing runs. ROM selector B9AFA stayed 0. The source values 0/1 vary independently. The [DK2 cache study](../data/re/797_dk2_cache/REPORT.md) tests stock selector=1 for four DK2 indices.

Byte comparisons covered F0000…F7FFF including untouched snapshots, source, states and response buffers. F85C/F85D/F8A0 were supplied separately and checked for preservation. Arguments enter 448AA directly. Dispatcher reachability and actual call-time DPP remain unverified. Startup MOV instructions set the model pages. Only slot zero and N=1 were tested. Later-slot searches, eviction and call frequency were outside scope. Counter values alone cannot establish seconds or trip counts.

All 5184 cases plus 1168 BFLDL and 42 MOV/PSW checks passed, totaling 6394. The probe leaves images and definitions unchanged and excludes saving.

```sh
.venv/bin/python tools/verify_797_update.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Later slots, slot selection and eviction

Three reproducible tests extend the chain to the list boundaries. `tools/verify_797_lateslot.py`, `tools/verify_797_capacity.py` and `tools/verify_797_fullcache.py` write results to `data/re/797_lateslot`, `797_capacity` and `797_fullcache` respectively.

**Search and update.** The later-slot probe repeats update 448AA, selection 3/7 and response packing with matches in slots 0/9/19 at N=1/10/20. Earlier slots contain different control indices and have bit 2 of word +4 clear. The matrix covers 18 indices, classes 0/2/3, previous state bit 0=0/1, counter 0/1, source 0/1, argument 0000/0703, memory 00/FF and three positions. Snapshot counter byte +36 starts at 0/3. The 5184 cases include 10368 selections and as many packing runs. Byte comparisons across F0000…F7FFF verify preservation of untouched slots, states and sources. Including 1168 BFLDL and 42 MOV/PSW checks gives 6394.

**Candidate selection.** At N=19 the probe runs 4565E to RETS at 45718. If incoming class descriptor byte +6 is 0, the routine returns 0 without changing the candidate byte. Otherwise it scans backward to the first slot with bit 2 of word +4 clear, writes that slot through the output pointer and returns r4=1 to enable the next path. Multiple eligible slots therefore yield the highest index.

Without a candidate the output byte first receives 20. Permission then requires a nonzero descriptor byte +0 and a value of at most 1 in byte +2 or +3 as selected by B9AFA. Success returns 1 with output byte FF. Failure returns 0 with output byte 20. Stock classes 2/3 have +2/+3 values of 2/3, so this path blocks insertion when all records have bit 2 set.

The 3200 cases varied all 40 descriptors, no candidate or any of 19 slots, B9AFA 0/1 and a single candidate or an additional one at slot 0. These classes serve as research inputs only.

**Deletion and compaction.** Routine 4571A runs with 447F8 and the full 4456E. A direct slot number clears bit 12 of the removed index's state word, deletes the record, shifts complete following records one slot toward the start, decrements N and zeros all 38 bytes of the vacated last slot. Other state words and relative order stay intact. Argument 20 changes nothing.

Argument FF selects a separate mode. With nonzero N the reverse search uses bit 3 of word +4 instead of bit 2. If every scanned record has bit 3 set, the fallback selects slot 19. Tests used this fallback only at N=20 where the slot belongs to the list. No inference applies to smaller lists with broken invariants. At N=0 argument FF leaves memory unchanged.

The 147 cases cover all valid direct positions at N=1/19/20 with three RAM fills, argument 20 at N=0/1/19/20 and FF with an empty list, candidates 0/9/18 or all bits 3 set at N=20. Checks cover full RAM, presence bit clearing, record order and r0/r6/r7/r8/r9 restoration. Together with candidate selection the count is 3347 + 1168 + 42 = 4557.

**Creation at N=19.** The complete 448AA path runs to its final RETS including candidate selection, preparation, deletion and compaction. The incoming index differs from all 19 existing ones. With classes 2/3 and candidate 0/9/18 the code temporarily creates a record in slot 19 and increases N to 20. Deleting the selected record restores N to 19, moves the new record to slot 18 and clears all of slot 19. The removed index loses its presence bit and the new one gains it. Other records retain their data and order.

When every old record has bit 2 set, stock classes 2/3 cannot insert a record. The cache, N and state array remain intact, scratch byte 9255 receives 20 and A922 receives the new index. Class 0 skips selection and insertion, changing only A922. Outer routine 448AA returns r4=1 in every case, so 1 alone cannot establish insertion.

The matrix uses 18 indices, classes 0/2/3, no candidate or slot 0/9/18, argument 0000/0703 and RAM 00/FF/pattern for 1296 cases. The class source and B9AFA are 0. The model compares F0000…F7FFF and separate inputs F85C/F85D/F8A0. This test stops at final memory after creation with eviction, before selection or packing. Total 1296 + 1168 + 42 = 2506.

All three runs passed. Startup MOV instructions supply DPP and actual caller context remains unknown. Callees execute with explicit PC links for CALLS/RETS. The hardware call stack, final returns, dispatcher, scheduler, transport and physical ECU are outside scope. Probe names imply no physical flag meanings. The N=19 path alone cannot establish universal capacity or a boundary error without other invariants. Images and definitions remain unchanged.

All three scripts use the same `--headless` option.

```sh
.venv/bin/python tools/verify_797_fullcache.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Deactivation, retention and deletion

`tools/verify_797_deactivate.py` executes 44D34 to RETS at 44F2E, then selector 463D0 with arguments 3/7 and packer 4658C. See `data/re/797_deactivate/B120EQ16.json`. Inner leaves 4441C/4489C, deletion 447F8 and record transfer 4456E run directly. Checked PC transitions connect CALLS and nested RETS. The probe supplies top-level transitions and excludes the hardware call stack, final returns, outer dispatcher and scheduler.

A clear FD64.10 bypasses main processing. Otherwise the routine searches at most N records and at most 20 slots. It processes a match only when bit 0 of word +2 is set. Other cases preserve the cache. Class 0 has its own stock descriptor and can enter the same path as a nonzero class.

For a processed record the following rules apply.

- With bit 1 of word +4 set, byte +8 receives descriptor byte +11 and bit 2 stays unchanged. With bit 1 clear, byte +8 receives descriptor byte +10 and bit 2 clears. Deactivation can therefore retain a confirmed record's response eligibility or clear it for an unconfirmed state.
- If descriptor byte +1 equals 1, counter +6 immediately receives descriptor byte +2 or +3 according to B9AFA. Otherwise it increments by 1 only if the source selected by descriptor +1 through BC600 equals exactly 1, argument bit 1 is set and the counter is below the selected threshold.
- Counter +7 decrements only when positive, with the source selected by descriptor +4 equal to exactly 1 and argument bit 1 set. The two rules use their own source selectors, with values 0/1 in the main matrix.
- Word +2 takes the low argument byte and retains its high byte. Bit 4 of word +4 clears. If +7 ends at 0, bits 0/3 also clear. The rule preserves old bit 1.
- Deletion requires both +7=0 and +8=0. It clears bit 12 of the index state word, removes the record, compacts the list and decrements N. Otherwise the record stays. Physical counter units and retention time remain unknown.

Descriptor fields +10/+11 for stock classes 0/2/3 are respectively 2/2, 40/40 and 40/40. The tested path thus retains the record even when +7 reaches 0. Stock class 9 has zeros in +10/+11. This deletion control exercised removal at zero +7, including the 1→0 transition. It supplies no basis for substituting class 9 in user settings.

On exit 4489C clears A922 only if it matches the input index, even on the bypass path. FD64.10 and r0/r6/r7/r8/r9 return to their initial states. All outcomes return r4=1, including retention, deletion and skipped processing.

The main matrix covers 18 indices, classes 0/2/3, old state bit 0=0/1, four combinations of bits 1/2 in +4, initial +7=0/1, source 0/1, argument 0000/0702 and B9AFA 0/1, giving 6912 cases. Initial +6 equals 0 with bit 1 clear and 255 otherwise. Pattern A519 supplies other bits of +4. Another 864 class 9 cases use +7=0/1/2. A further 432 cases exercise slot 19 at N=20 with FD64.10=0/1 and sources 0/1/2 for classes 0/2/3/9. Source 2 tests exact equality with 1.

The 8208 composite cases include 16416 selections and as many packing runs. The probe observed 378 deletions, 2268 records selected by argument 3 and 816 by argument 7. These are synthetic counts with no implication for actual ECU event rates. Comparisons covered F0000…F7FFF including input bytes, cache, states and response buffers. With 1168 BFLDL and 42 MOV/PSW checks all 9418 passed.

**Empty list and boundaries.** `tools/verify_797_deactivate_bounds.py` checks misses for 18 indices, classes 0/2/3/9, N=0/1/20/21, FD64.10=0/1 and A922=index/FF. See `data/re/797_deactivate_bounds/B120EQ16.json`. In 1152 cases the main cache and states were unchanged. A matching A922 cleared and a different value remained intact.

N=21 serves only as a boundary control. The synthetic slot 20 index byte, overlapping state word 0 at B004, explicitly matches the target. The routine never reaches it and preserves the byte. This confirms the 20-slot bound for 44D34 only. A958E uses a different bound. The boundary probe excludes the response phase. With CPU checks all 1152 + 1168 + 42 = 2362 passed.

Both probes use startup MOV instructions for DPP. Actual DPP context and dispatcher reachability remain unknown. The composite deletion probe covers a single record or the final slot. The capacity probe separately covers middle compaction. Restart clearing, transport, complete recipe effects and physical ECU behavior remain unverified. Images and source definitions stay unchanged. Checksums and saving are tested separately.

```sh
.venv/bin/python tools/verify_797_deactivate.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
.venv/bin/python tools/verify_797_deactivate_bounds.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Counter +8 and in-place clearing

`tools/verify_797_hold.py` runs two fragments inside A9B18, A9E2A–A9FCE and AA20C–AA3B0. See `data/re/797_hold/B120EQ16.json`. Each starts with the slot number in RL7 and stops before loop continuation. This leaves the rest of the parent routine and its frequency outside scope.

Both fragments apply the same local rule.

- The high byte of word +4 supplies the stored class independently of index table B99FE.
- Bit 0 of +4 inhibits decrement of counter +8. Otherwise bit 0 of word +2 selects a field in the stored class descriptor, +7 when set and +9 when clear. BC600 supplies a byte pointer. Only an exact source value of 1 decrements a positive counter by 1. Zero never wraps.
- A resulting zero clears the entire 38-byte record and bits 0/12 of B004+2×index. Other state bits stay intact. The test for zero also runs on the bypass path. An initial zero therefore clears the record even with bit 0 of +4 set.
- A nonzero result preserves the record apart from any decrement. Leaf 4441C executes MOV r4,1 before returning to the fragment.

For stored classes 0/2 the +7/+9 sources are logical 8334/8324. For class 3 both lead to 8324. The physical meaning and counter units remain unknown.

This clearing leaves N unchanged and shifts no records, creating a hole within the previous range. The difference from 447F8 alone cannot establish an error without knowing the parent's list density requirements and external invariants. Subsequent selection at 463D0 for arguments 3/7 and packing at 4658C confirmed that the cleared slot contributed no response word. Other slots remained intact.

The first-slot matrix covered 18 indices, stored classes 0/2/3, bit 0 of +2 and bit 0 of +4 independently set to 0/1, +8=0/1/2/255, source 0/1/2 and both fragments for 5184 cases. The response enable bit was set. Bit 1 of +4 equalled bit 0 of +2, covering both response paths without exhausting all statuses. Another 648 cases covered slot 19 at N=20 with +8=1 and bit 0 of +4 clear. The independent index class 0 or 3 remained unchanged during execution.

The 5832 composite cases included 11664 selections and as many packing runs. The matrix yielded 1728 clears, 2052 selections on path 3 and 1938 on path 7. These counts describe the test inputs only. Comparisons covered F0000…F7FFF including sources, N, neighboring records, state words and response buffers. With 1168 BFLDL and 42 MOV/PSW checks all 7042 passed. Checked PC transitions link CALLS and nested RETS, excluding the hardware call stack and final returns. The probe supplies transitions to selection and packing.

### Entry to the parent clearing routine

`tools/verify_797_hold_entry.py` runs A9B18 separately up to the selected boundary before the loop body. See `data/re/797_hold_entry/B120EQ16.json`.

| Condition | Boundary reached |
|---|---|
| Logical AD06 bit 4 clear | AA40A before the epilogue |
| Bit 4 set, 9258.0 set | A9FD2, first loop bound check. Clears 9258.0. |
| Bit 4 set, 9258.0 clear | AA3B4, second loop bound check |

On enabled entry the code updates F434A/F434C/F434E with masks from BC5F0 shifted by 8, setting bit 1 of each word according to AD06 bit 8. Other bits remain unchanged. Temporary writes set DPP0=3D for these accesses and restore DPP0=2E afterward. Translation reads current SFR values DPP0…3 because a fixed startup map would be wrong here. The Ghidra module does not automatically mirror these SFR writes into its named DPP registers.

Four combinations of AD06 bits 4/8, three fills for remaining bits, 9258=0/1/254/255 and RAM 00/FF/pattern gave 144 cases. The probe checked F0000…F7FFF, restored DPP0 and the expected r0 local frame boundary. All 1354 cases including CPU controls passed. Record processing and response generation did not run. Additional code separates these entry points from the previously tested fragments.

At BA062 the bytes `189B 0A00` could point to A9B18. Later tests check conditional reads with an explicit cursor. How the system selects this position remains unresolved. A search for direct CALLS/CALLA encodings found no target here, leaving indirect calls possible. Frequency, triggering events, physical meanings of AD06/9258 and any relationship to time or trips remain unknown. Initial DPP values do not establish external ECU context. The probes leave images and definitions unchanged.

```sh
.venv/bin/python tools/verify_797_hold.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
.venv/bin/python tools/verify_797_hold_entry.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Full A9B18 pass with three record states and empty slots

`tools/verify_797_hold_parent.py` connects entry, filtering, decrement of +8 and exit. See `data/re/797_hold_parent/B120EQ16.json`. Execution runs from A9B18 to RETS at AA416 without skipping intervening paths. Nested functions 45102/4441C run with checked PC links for CALLS and nested RETS. The probe excludes the final RETS and hardware call stack.

Three input states bound the result. Record word +2 has bit 0 set and the index state is BEEF, or bit 0 is clear and the state is BEED or BEEF. Empty slots are all zero and index 0 has state word 0. These include the extra path for an inactive record with state bit 1 set. Other combinations remain untested even though execution reaches the end of the routine.

After the AD06.4 gate the routine adds values from BC5F0 to the high bytes of F434A/F434C/F434E. All three source words equal 5 in this image. AD06.8 supplies bit 1. The resulting high bytes are later compared to record indices. Their external sources must be traced before classifying the words as masks or record pointers alone.

If 9258.0 was set, the routine clears it and runs the first pass.

- Every slot calls 45102. Its two-byte MOV r4,1 and subsequent RETS neither inspect the record nor filter empty slots.
- A match between the record index and any of the three high bytes skips the rest of that slot's processing, regardless of the low flags in these words.
- Other nonempty records in the tested states reach the +8 decrement rule. An empty slot can also reach another clear without changing N.

With 9258.0 initially clear, the second pass runs.

- Skip slots with zero index immediately.
- For a nonzero index, find the first matching high byte among the three words. Preserve the record if none matches.
- If bits 0/1 of the first match are both clear, set bit 0 and continue to +8 processing for the tested nonempty record. Either bit already set skips the record.
- Finally, clear AD06.4 if all three words have bit 1 clear. This matrix sets those bits identically from AD06.8, so AD06.8=1 preserves AD06.4.

An inactive nonempty record with state bit 1 set also exercises counter +6. The routine compares byte +1 with the stock threshold at B9ABB+index. Above threshold, an exact 1 from descriptor source +1 decrements a positive +6 by 1. At or below threshold, an exact 1 from source +4 loads +6 from descriptor +2 or +3 according to B9AFA. Processing of +8 follows. Byte +1 takes 0, the threshold, min(threshold+1,255) or 255. Counter +6 takes 0/1/2/255. B9AFA takes 0/1 according to the control-word profile. These tests span the full call and response without assigning physical meanings to the threshold or counters.

Both loops stop at N or 20 slots, whichever comes first. On these paths clearing zeros the record in place and clears bits 0/12 of its index state. The routine neither recomputes N nor shifts remaining records. A dense list can develop holes and existing empty slots stay empty. This pass alone cannot establish a violation of system-wide invariants.

The enabled matrix covers four control indices 15/19/35/61, stored classes 0/2/3, sources 0/1/2, both values of 9258.0 and AD06.8, four layouts (N=0, N=1, dense N=20, N=20 with every third slot empty), three control-word profiles and three record states for 5184 cases. Profiles use zero high bytes, index-dependent high bytes or the latter with low bit 0 set. Tests include equal high bytes across several control words. All nonempty records within a layout have distinct indices.

Counter +8 varies over 0/1/2/255. Every third nonempty slot has bit 0 of +4 set and others have it clear. Bits 1/2 of +4 start set. The first six BC600 inputs share one value, leaving their physical meanings and independent combinations open. Another 144 cases exercise the AD06.4=0 bypass.

All 5328 cases compare F0000…F7FFF against the expected model. At AA416 the probe checks restored r0/r6/r7/r8/r9 and DPP0=2E. Translation uses current DPP SFR values including temporary DPP0=3D. The probe then explicitly redirects the PC to selection 3/7 and packing, independently of the outer handler. There were 10656 selections and as many packing runs with full RAM checks.

The matrix yielded 6660 nonempty record clears, 39276 selections on path 3 and 0 on path 7. The last count follows from the initial setting of bit 1 in +4. Path 7 may still be reachable in firmware. These synthetic counts give no ECU event rates. All 5328 + 1168 BFLDL + 42 MOV/PSW = 6538 checks passed.

External call frequency, other record states, compaction by other routines and hardware behavior remain unverified. The probe changes no image or definition and adds no 797 save support.

```sh
.venv/bin/python tools/verify_797_hold_parent.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Independent counter sources in a complete pass

`tools/verify_797_hold_sources.py` repeats A9B18 to RETS at AA416 with six independently specified byte inputs. Actual selection 3/7 and packing run after each call. See `data/re/797_hold_sources/B120EQ16.json`.

Stock descriptors for stored classes select these logical addresses through BC600.

| Stored class | +6, byte +1 above threshold | +6, byte +1 at or below threshold | +8, active record | +8, inactive record |
|---|---|---|---|---|
| 0 | A91D | 8323 | 8334 | 8324 |
| 2 | 8359 | 835A | 8334 | 8324 |
| 3 | 8334 | 8334 | 8324 | 8324 |

“Active” denotes only bit 0 of record word +2 and implies no physical state. Translation uses the actual DPP SFR values in the probe. Independent byte writes supply the inputs, including adjacent 8323/8324 and 8359/835A. Full RAM comparisons cover them all.

The matrix includes all 64 binary combinations of A91D/8323/8334/8324/8359/835A. Another 12 profiles set exactly one source to 2 and the others uniformly to 0 or 1. A final profile sets all six to 2. This gives 77 profiles out of the 3⁶ possible ternary combinations.

Class 3 cases include 8334 enabling a +6 change with 8324 inhibiting the +8 decrement, and the reverse. Classes 0/2 vary the +6 decrement and descriptor reload inputs independently of +8 sources. A source must equal exactly 1. Control value 2 grants no permission. The checks covered the complete call and final memory for each rule.

The 77 profiles, stored classes 0/2/3, three previous record states, both passes selected by 9258.0, dense lists with N=1/20 and two control-word profiles gave 5544 composite cases. AD06.4 was set and AD06.8 clear. The first index was 15. Remaining indices were distinct and within the stock range. Control words had zero or index-dependent high bytes with low bit 0 initially clear. The previous run covered holes, AD06.4=0 and other selection profiles separately. Their full cross-product with the independent sources remains untested.

Checks covered F0000…F7FFF, restored r0/r6/r7/r8/r9 and DPP0=2E. The expected model uses each descriptor field independently for the two counters. There were 11088 selections and as many packing runs. Initial bits 1/2 of +4 again started set, so path 7 remains possible outside this matrix.

All 5544 cases plus 1168 BFLDL and 42 MOV/PSW checks passed, totaling 6754. Checked PC transitions link CALLS and nested RETS. The hardware call stack and final returns do not run. The probe connects selection and packing. Trigger, frequency, independent combinations of other state fields and physical ECU behavior remain unknown. Changing the index class alone cannot be assumed to clear stored records. The experiment makes no claim about the complete user set and leaves images and definitions unchanged.

```sh
.venv/bin/python tools/verify_797_hold_sources.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Conditional indirect transfer to the clearing routine

`tools/verify_797_callback.py` checks loading a handler pointer from the stock table and entering trampoline 18C76. See `data/re/797_callback/B120EQ16.json`. This verifies a path for a supplied cursor. Actual scheduler invocation remains unverified.

At 18094–180A2 the code reads the current logical pointer from E172, advances E172 by 4 and loads two words through the old pointer into r4/r5. The equivalent fragment at 18808–18816 uses E176. In both cases the next CALLS targets 18C76, which executes the following instructions.

```text
PUSH r5
PUSH r4
RETS
```

The segment and address enter the pair consumed by RETS in reverse order. With startup DPP, logical cursor 204E maps to BA04E. Tests covered ten consecutive four-byte entries through BA072. Zero-based entry 5 at logical cursor 2062 contains 0A9B18. Both fragments loaded r4=9B18 and r5=000A, advanced the cursor by 4 and reached A9B18 via the trampoline. The target body did not run.

**Model boundary.** The producer's CALLS does not run. The probe explicitly places its expected return frame on a separate LIFO model and redirects the PC to 18C76. The trampoline's PUSH/PUSH/RETS execute through p-code with Ghidra push/pop user operations served by that model. Checks cover exactly two PUSH and two POP operations, final PC/CSP and preservation of the original return frame with an extra control word. This excludes hardware SP, physical stack addresses, interrupts and context switching.

The first part covers 80 cases from two loading sites, ten entries and four register/RAM fills. Only the selected cursor changes in E100…E1FF. Registers r4/r5 and r10 match expectations, other GPRs stay intact and the table remains unchanged. Startup MOV instructions set DPP and translation reads SFR values. These fragments use no BFLDL, so its separate tests do not enter the count.

A second experiment traces the E172 assignment. Stock code at 1C590–1C594 sets r12=0400 and r13=0007 before CALLS 18034. This page 7 pointer designates file offset 1C400, whose first word is 1CB6. At 18118–18124 the routine reads the supplied pointer from the local frame, executes EXTP and saves that first word in E172. Then 18094 loads the first address at cursor 1CB6 and advances to 1CBA. The trampoline reaches 19950. This startup sequence begins at a different address from clearing routine A9B18.

Four parameter fills, four RAM fills and three isolated r0 frame locations (9FE0/A000/A020) give 48 cases. Original MOV instructions supply the parameters. The probe moves them explicitly to the later frame, skipping the code between CALLS at 1C598 and fragment 18118, including verification and registration functions. The model therefore links the constants, cursor load and first indirect transfer without validating startup or the skipped functions. The local frame, original LIFO return frame and E100…E1FF window stay intact apart from the expected E172 advance.

All 80 + 48 + 42 MOV/PSW = 170 checks passed. Actual working descriptor registration, selection of E172/E176 and conditions reaching the A9B18 entry remain unresolved. The table, shared adjacent pointers and short numeric fields cannot establish timing or the trigger event. Decoding nearby data alone cannot establish executable procedure boundaries.

The experiment links stored address A9B18 to two actual indirect transfers under explicit inputs. It leaves cleaning frequency, counter units, scheduler and hardware behavior unknown and changes no images or definitions.

```sh
.venv/bin/python tools/verify_797_callback.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

### Stock descriptor and initial handler selection

`tools/verify_797_config.py` runs procedure 18378 on stock block 1DB70, copy routine 18C92 and initialization 18192. See `data/re/797_config/B120EQ16.json`. Code at 180E8–180FA takes root pointer 0400/7 from a supplied local frame and reads pointer 1B70/7 from the stock root block. The probe supplies that frame without running the complete ECU startup.

| File address | Type | Payload bytes | Verified action |
|---|---|---|---|
| 1DB70 | 1 | 14 | E158/E15A receive payload pointer 1B74/7 |
| 1DB82 | 2 | 54 | Copy 27 words from 1DB86 to E122…E157 |
| 1DBBC | 8 | 4 | Set DPP0=2E and DPP2=3C and save the same values in E15C/E15E |
| 1DBC4 | 0 | — | End traversal |

The full 18378 traversal runs to RET at 18510. Checked PC transitions connect 183DC→18C92 and the return from the copy routine. The actual copy code temporarily sets DPP0=7 for the source and restores previous DPP0/DPP2 after the transfer. The later type 8 record explicitly sets stock values 2E/3C. Translation reads current DPP SFR values at both stages. The stock block leaves other descriptor types and recursive paths untested.

The copied values include E14C=E1B8 and E124=11. Code at 18192–1821C zeros 11 elements of 8 bytes at E1B8…E20F and writes E162 to field +4 of the first element. E162/E164 receive words 868A/0001 and E166/E168 receive zeros. The code clears E178/E17A/E17C/E17E and sets E174 to E162. This establishes the control array layout only. The physical task count and period remain unknown.

A separate run of 1870E–18724 reads E174, advances it to E166, saves the old pointer in E176 and loads r4=868A/r5=0001 from E162. The next CALLS targets the previously tested trampoline 18C76. Execution stops before CALLS at 18726. The conditions leading to 1870E and the body of 1868A remain untested. This establishes which address loads after initialization without establishing its role or full invocation.

The 64 cases vary DPP0=0/2E/3D/3FF, DPP2=0/3C/3D/3FF and four RAM fills. DPP1=2F and DPP3=3 come from startup MOV instructions and remain fixed. The probe checks E100…E2FF including adjacent bytes and the original local frame after descriptor handling, initialization and address loading. After the descriptor it checks restored r0/r7/r8/r9 and all four DPP values. The probe links stages explicitly, excluding final top-level RET instructions and the hardware call stack.

At 18192 the code also clears bit 7 of FF6A. The probe models FF6A as memory only. Hardware register behavior, interrupts and scheduling remain outside scope.

All 64 composite cases and 42 MOV/PSW checks passed, totaling 106. Execution confirms the copy of stock parameters and initial setup. Later list registration, selection of the A9B18 entry, the clearing trigger and full ECU startup remain unverified. The probe changes no images or definitions.

```sh
.venv/bin/python tools/verify_797_config.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```
