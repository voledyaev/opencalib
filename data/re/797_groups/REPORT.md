# 797 native groups and strict manifest of canonical profiles

English · [Русский](REPORT.ru.md)

Representatives **B174DT07, B105DQ09, 22YC041S and B122HR91** covered four missing DPP0 groups. All **400/400 primary cases** and **64/64 selector cases** passed. Three earlier references also received full CFG boundary measurements and passed another **48/48 selector cases**.

`guardmanifest.json` lists **34 canonical checksum profiles**, including five originals and **29 additional candidates** for a separate production review. This audit did not register them in the editor. Source, DB, production registry, earlier reports and images remained unchanged.

## Reproduction

```sh
.venv/bin/python tools/verify_797_groups.py
```

The runner requires verified local BIN files from the previous coverage audit and an installed Ghidra. It creates temporary read-only projects and copies only `Probe797Groups.java` to a separate scriptPath to isolate compilation from unrelated scripts. No BIN files are written and no network access is used.

`--baseline-only` repeats measurement and selector checks for the three earlier references. A full run is needed for the four new representatives.

### Artifacts

- Four `<SW>.json` files contain native primary and selector results and complete CFG listings.
- Three `<SW>_reference.json` files cover earlier references, full boundaries and selector results.
- `guardmanifest.json` lists 34 guarded canonical profiles and 12 exclusions.
- `tools/ghidra/Probe797Groups.java` runs the native probe.
- `tools/verify_797_groups.py` checks bytes, equivalence and the manifest.

## Native execution

Each new representative runs its unchanged helper instructions with its actual RAM operands.

| Representative | Helper | Accumulator low | Pointer low | Group count |
|---|---:|---:|---:|---:|
| B174DT07 | 957B0 | 87C6 | 87CC | 87D4 |
| B105DQ09 | 958F0 | 87BA | 87C0 | 87C8 |
| 22YC041S | 957E6 | 87EE | 87F4 | 87FC |
| B122HR91 | 957E6 | 87EA | 87F0 | 87F8 |

Each representative ran 100 primary cases.

- 48 stock blocks with initial DPP0 `0` and `3FF` for 96 cases
- A zero counter with low address word 0000
- Carry from accumulator `FFFFFFF0` over four bytes
- The final four bytes of a page
- A full 16-KB block with carry

Additional controls start with DPP0 `2E/3D/3FF/0`. DPP1=`2F`, DPP2=`3C` and DPP3=`3`. Guards check all four DPP registers, all RAM `F0000..F7FFF`, the sum and returned pointer, GPRs `r0/r6/r7/r8/r9/r13/r14/r15` and ROM outside CPU/SFR window `FE00..FFFF`. An independent Java model sums original LE16 words modulo `2^32`. All 96 stock results per representative matched both model and stored checksums.

Seven references ran 16 selector cases each, covering index `0/1/2/47` × `FF12.10=0/1` × DPP0 `0/3FF`. Checks include local input index and output pointer operands, full RAM, DPP0..3, preservation of injected FF12 and result `3800/2D`. Original bytes rule out the low alternate table. The selector has **three RETS instructions**. Its boundary extends beyond the first linear return. The native run stops at the actual reject-alternative/default exit before RETS. The hardware stack is omitted.

This stage totals **400 primary + 112 selector executions**. Main helpers for B120EQ16/B120ER19/B126ER02 were not rerun. Reference JSON files retain the earlier native evidence.

## Complete function boundaries

CFG traversal starts at each actual caller, helper or selector entry. A unique prologue and entry condition identify the caller. Traversal follows direct branches and fallthroughs, recording CALLS targets without including callee bodies in the caller CFG. Calls to the helper and selector are checked separately. Indirect jumps or exits beyond the bounded range stop measurement.

Decoded CFG instructions cover the entire contiguous span of each routine.

| Routine | Bytes (hex) | Instructions | Terminal RETS |
|---|---:|---:|---:|
| Caller | 2A0 | 218 | 1 |
| Helper | 5A | 31 | 1 |
| Selector | EE | 85 | 3 |

The audit measured **21 complete routines across seven files** and checked **2338 instructions** against original bytes. The full caller **was not executed**. CFG and SHA checks leave runtime error handling, OS routines and ECU conditions unverified.

| Reference | Caller [start,end) | Helper [start,end) | Selector [start,end) |
|---|---|---|---|
| 22YC041S | 0x95346..0x955e6 | 0x957e6..0x95840 | 0x95840..0x9592e |
| B105DQ09 | 0x95450..0x956f0 | 0x958f0..0x9594a | 0x9594a..0x95a38 |
| B120EQ16 | 0x95450..0x956f0 | 0x958f0..0x9594a | 0x9594a..0x95a38 |
| B120ER19 | 0x95310..0x955b0 | 0x957b0..0x9580a | 0x9580a..0x958f8 |
| B122HR91 | 0x95346..0x955e6 | 0x957e6..0x95840 | 0x95840..0x9592e |
| B126ER02 | 0x951e4..0x95484 | 0x95684..0x956de | 0x956de..0x957cc |
| B174DT07 | 0x95310..0x955b0 | 0x957b0..0x9580a | 0x9580a..0x958f8 |

## Conditions for inclusion in guardmanifest

Each canonical profile requires size `D0000`, matching primary ID at `B8337`, all 48 stored sums matching, no missing ranges, the four earlier anchors and **complete byte equality of all three measured function spans** with one native reference. This includes the selector and entire caller.

The manifest includes four original anchors, three full-function SHA anchors, a startup DPP anchor at `258..268`, 48 fixed BOUNDS and their digests. A nonzero LE u32 at `1E0` excludes selection of the low alternate table, an unexamined separate format. All canonical files contain `01E000FA` there.

Original stock SHAs identify the studied inputs. Editable profiles use format/code/bounds guards so calibration edits can change the whole BIN digest. Arithmetic and repair follow the verified B120 approach. Normalize all 48 sum/complement pairs in a copy, calculate sums, write consistent pairs and verify all records. The runner leaves stock files unchanged.

Eligibility applies to checksums only. It cannot establish trust in recipes, identification data, maps or physical ECU behavior. The `checked` status and save behavior remain unchanged. Hardware, runtime DPP and complete path reachability remain outside this evidence.

## Exact list of canonical profiles

| Native reference | Canonical ID with 48/48 and full code match |
|---|---|
| B120EQ16 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B120ER16 |
| B174DT07 | B174DT07, B174DT06, B174DT05, B174CT04, B174CR03, B173DR01, B105DR10, B109DR02 |
| B120ER19 | B119DR02, B119DQ01, B120ER19, B122HR01, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B11KSS01, B13KSS02 |
| B105DQ09 | B105DQ09, B105DR09, B108DQ09, B108DR09 |
| B122HR91 | B122HR91 |
| 22YC041S | 22YC041S, 22YB072S |
| B126ER02 | B126ER02 |

The 34 IDs include B120EQ16/B120ER16/B120ER19/B122HR01/B126ER02. The other 29 are candidates for separate review. Even identical code requires an explicit profile entry for each ID.

## Three outstanding recipe fields

| ID | Function | Address | DB stock | In the file |
|---|---|---:|---:|---:|
| B119DR02 | adsorber | B9A31 | 0 | 3 |
| B119DQ01 | adsorber | B9A31 | 0 | 3 |
| B109DR02 | adsorber | B9A31 | 0 | 3 |

These profiles meet the checksum requirements. Their adsorber recipes remain subject to the mismatch. Each profile records the unchanged fields in `unresolved_markup_fields`. Expected-byte checks and atomic rejection on mismatch remain mandatory.

## Exceptions and ambiguities

| ID | Measured blocker |
|---|---|
| B174DR04 | Vendor container with unknown decoded payload map and primary ID slot |
| B174DR03 | 47/48, stored fields differ from calculated sums |
| B173CR03 | 44/48, stored fields differ from calculated sums |
| B114ER17 | 44/48, stored fields differ from calculated sums |
| B126ES01 | 44/48, stored fields differ from calculated sums |
| 22XC052S | Same BIN as B122HR01 with primary ID B122HR01, no separate canonical version |
| B1C02Q05 | Different EXTP layout, 28/32 available sums, physical range 0..7FFF missing |
| B103CU03 | 47/48, stored fields differ from calculated sums |
| B120ER17 | 44/48, stored fields differ from calculated sums |
| 33XCO305 | Unverified alias of B120ER17, declared ID absent, 44/48 |
| B133ER17 | 44/48, stored fields differ from calculated sums |
| B121ER17 | 44/48, stored fields differ from calculated sums |

Stored checksum mismatches establish neither hardware faults nor certain ECU rejection. Entry conditions may limit execution of these checks. Unknown formats are left unclassified.

The next step is separate coordinator review and integration of this specific manifest. Generic `797+`, aliases, vendor containers and incomplete legacy layouts remain excluded from automatic enablement.
