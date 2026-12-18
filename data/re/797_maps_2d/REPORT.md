# 797 separate-u8 12×16 layout in 42 canonical profiles

English · [Русский](REPORT.ru.md)

## Results

Each of 42 canonical D0000 word profiles has one confirmed layout with two u8 axes, a 12×16 u8 matrix, stride 16, complete axis/lookup helpers and argument-preserving axis writer and consumer segments. This stage added 41 maps and retained the original B120EQ16 entry. Other 2D structures were outside this study. Catalogs remain incomplete, purpose and physical units unknown. `purpose_trust=unknown` and user confirmation remain in effect.

The 42 word catalogs offer 2745 one-dimensional maps, 42 editable two-dimensional maps and another 42 view-only two-dimensional maps requiring a complete stock SHA-256 match. Each image's second matrix shares the writer but uses separate data. See the [shared axes report](SHARED_AXES.md).

## Measurement and transfer

The starting point in `data/re/b120_dk1_effect/layouts.json` is B120EQ16 with values at B1BFE, row count B00C8 and column count B0090. CFG traversal from helper entries gives the following boundaries.

- Axis 221F6..22278 (end exclusive), 130 bytes, 59 instructions, four RETS
- Lookup 2351C..23590, 116 bytes, 51 instructions, one RETS

Reachable CFG instructions cover every byte in these ranges. Each full sequence occurs exactly once before B0000 in each of 42 images. A second CFG measurement across 10 representatives checked 1100 exported instructions against their image bytes.

Independent searches found exactly one 64-byte writer slice (two CALLS to the axis helper) and one 54-byte consumer slice (CALLS to the lookup helper) per image. Checks included every template byte and decoded immediate/page, input addresses, two Q8 RAM cells, data and count/stride pointers, CALL targets and RAM output. Both writer outputs match consumer inputs. The column descriptor matches the pointer from which lookup reads the stride. Each image supplies its own parameters independently of EQ16. B126ER02 uses data B173B and column count B0089.

`inventory.json` and `layout_manifest.json` store addresses and SHA-256 digests for the writer, consumer, both full helpers, both axes, 192-byte matrix, ROM 0..B0000 and original stock image. Checks require strictly increasing axes, counts 12/16, EXTP offsets <4000, pages 2C..2F, no page crossings and calibration data within B0000..B77FF. All 42 passed without skips.

Extending native results within a group requires exact matches for complete helpers and typed slices/operands. Groups use helper addresses, both input addresses, two Q8 RAM outputs and the final RAM output. Axis and data addresses can vary within a group and are checked using local decoded operands, bounds and SHA. Reference JSON records actual native invocation parameters.

| Native representative | Profiles in group |
|---|---|
| B120EQ16 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B105DQ09, B105DR09, B108DQ09, B108DR09, B120ER16 |
| B174DT07 | B174DT07, B174DT06, B174DT05, B174CT04 |
| B174DR03 | B174DR03, B173CR03, B114ER17, B174CR03, B173DR01, B119DR02, B119DQ01, B105DR10, B109DR02, B120ER19, B122HR01, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B120ER17, B133ER17, B121ER17 |
| B126ES01 | B126ES01 |
| B122HR91 | B122HR91 |
| 22YC041S | 22YC041S |
| B126ER02 | B126ER02 |
| B103CU03 | B103CU03 |
| 22YB072S | 22YB072S |
| B11KSS01 | B11KSS01, B13KSS02 |

## Native verification

Each of 10 representatives ran 256 axis writer cases with row input 0..255 and column input 255..0 covering every u8 value of each input. Both native outputs were compared with a separate host Q8 model. RAM F0000..F7FFF was checked for unexpected changes.

Each representative also ran 410 combined cases from 205 coordinate pairs × two tables. Pairs cover all 192 nodes of the 12×16 grid, nine intermediate pairs and four 0/255 corners. Tables use either stock data or a synthetic `(i*73+(i//16)*31+19) mod256` pattern applied only in emulator memory. The pattern exercises positive and negative slopes and rounding.

Execution runs both axis CALLS, complete helpers and consumer through the RAM store. Checks compare the independent host bilinear model, Q8 RAM indices and `u8 lookup*32` result. They cover RAM, user stack/r0 restoration, DPP0..3 and ROM after the in-memory overlay. Only stack area 9FC0..A03F and SFR FE00..FFFF are excluded. Startup DPP instructions 258..268 run in every case. The original Ghidra program remains byte-identical.

All **2560 axis writer + 4100 combined = 6660 native cases** passed. Ten `*_native.json` files contain native results and CFGs.

## Product binding and regression

`tools/build_797_maps.py` requires a canonical production checksum profile, factory SHA, measured reference checksum status, complete helper SHAs and boundaries, writer/consumer SHAs and operands, axis/data SHAs, native group membership and parameters, and full ROM guard SHA `[0,B0000)`. Checks require the exact 42 profiles. Unknown IDs and aliases cannot inherit a catalog by family name. The full ROM guard for each 2D map protects both index outputs and stride/data bindings. Calibration axes and values lie above this boundary.

All eight original stock checksum mismatches retain `reference_checksum_matches=False` and recorded differences. Structural map trust cannot raise reference integrity. Saving uses existing host checksum repair. A normalized image cannot establish native stock behavior.

### Verification command

```sh
uv run pytest tests/test_797_maps_2d.py tests/test_all_word_profile_maps.py tests/test_additional_797_maps.py tests/test_b120_maps.py -q -rs
```

**412 passed, 0 skipped, 13.78 s**. The new regressions reject 168 mutations to writer/consumer immediates and helper tails before image or log changes. In 42 cases, edits to both axes and values save and reopen with a valid profile checksum. The builder rejects 9 mismatches in evidence SHA, addresses or group membership. Stock BIN files stayed unchanged. Existing 1D regressions were retained and composition checks updated for one 2D map.

## Boundaries of proof

Offline native emulation establishes byte-level structure. Explicit PC transfers bridge CALLS/RETS. CPU return stack semantics, the full caller, runtime reachability, physical meaning, units, engine effects and mandatory firmware checksum enforcement remain unverified. The 64/54-byte regions are direct argument-preserving slices. Only the two helpers have complete CFGs. No hardware or bench tests were run.

The finding covers one matrix structure per profile. Other 2D maps remain outside this scope. No range above B0000 or entire array is declared safe for arbitrary engine tuning. The conservative guard blocks the map if code below B0000 changes.

## Reproduction

```sh
uv run python tools/verify_797_maps_2d.py --native
uv run python tools/build_797_maps.py
```

Without `--native` the first script repeats 42 offline byte/operand audits and creates a manifest only with parameter-matched native reports for all ten groups. Ignored stock BIN files and the existing corrected local C166 Ghidra installation are required. The installation, shared core/maps/source and source images were unchanged by this study.
