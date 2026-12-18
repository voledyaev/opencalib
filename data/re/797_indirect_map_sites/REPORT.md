# 797 operand passing in 326 two-dimensional lookup calls

English · [Русский](REPORT.ru.md)

In 42 D0000-sized stock images the audit checked all 326 sites lacking a pair of direct data and stride pointers before a direct call to the measured 116-byte lookup. At 200 sites a byte selector chooses the data address and a constant supplies the stride pointer. The remaining 126 sites pass computed operands from three wrappers per image. The audit added no map definitions. See [sites and factory SHA-256 digests](sites.json).

| Sites | Images | Result |
|---|---:|---|
| 200 indexed | 40 | Five per image. 80 with stride 12, 40 with stride 6 and 80 with stride 7 |
| 126 inside wrappers | 42 | Three per image. Two 58-byte forms and one 64-byte form per image |
| 1416 with direct pointers | 42 | Outside this sample. See [initial count of 1742 sites](../797_maps_2d/SHARED_AXES.md) |

**Indexed form.** Six instructions before CALLS zero-extend the selector byte into r2, shift it by two bits and read two ROM words into r12 and r13. Direct offset/page values for stride go into r14 and r15. Each image's startup sets DPP0 and DPP1 to 2E and 2F. Both halves of the pointer record are addressed separately using DPP. Lookup reads the stride byte from `[r14]` via EXTP r15. The cell address uses r12/r13 data and integer parts of the Q8 row and Q8 column with the stride. See [stock interpolation and coordinate analysis](../797_maps_2d/REPORT.md).

In B120EQ16 (SHA-256 `ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`), call `38530` uses selector `F86D`. At 0 the word pair at `BBFB6` points to `B1213`. At 1 the next pair points to `B12A3`. Both use stride address `B84B9` holding 12. At the same inputs call `391BA` selects `B19BE` or `B19FD` and reads stride 7 from `B0070`. Addresses are hexadecimal. B126ES01 and B126ER02 lack this six-instruction form.

Selector inputs 0 and 1 yield distinct stock pointers at all 200 sites. The direct writer produces 0 or 1, verified in a [separate test across all source bytes](../797_grid_selector/REPORT.md). The possible range under arbitrary RAM history remains unknown. Both Q8 producers independently establish dimensions for 400 arrays. See [geometry and execution at every stock node](../797_grid_selector/GRIDS.md).

**Wrappers.** Six instructions before lookup push coordinates from r4 and r10, add prior r14 to r12 (value offset) and set the stride pointer to r14 = r1 + 1, r15 = r13. Lookup receives Q8 coordinates at r0 and r0 + 2. B120EQ16 sites are `231E8`, `23262` and `2329C` with wrapper entries `231B6`, `2322A` and `2326A`. The full short form preserves every operand across two internal calls. The long form adds six bytes for conditional alignment before the second internal call. Searching all 126 wrapper entries for aligned direct calls yielded 213 matches. Of these wrappers, 42 have no match, 39 have two and 45 have three. This excludes indirect calls. A [later analysis of 213 external calls](../797_wrapper_axes/REPORT.md) linked them to 333 arrays. The 42 remaining wrappers still lack identified direct callers.

**Native controls.** Ghidra 12.1.4 with C166 v1.2.0 and four project patches uses the original ROM for each SHA. Each indexed site runs startup DPP setup and six instructions for two selector inputs. At CALLS the probe checks four registers, the scaled selector and stock stride byte. Each wrapper runs the last six instructions before CALLS with two register input sets. Checks cover both pointers, stack address and both coordinates on the stack. Only argument passing at the call boundary is tested. Internal wrapper calls and lookup itself are excluded. Totals are 400 indexed and 252 wrapper tail checks plus 42 move/PSW cases per image. Tests use emulator memory. See [checked addresses and decoder/probe SHA-256 digests](operands.json).

**Reproduction** requires the local corpus and [prepared Ghidra](../st10_factory_maps/REPORT.md). Run from the opencalib root.

```sh
uv run python tools/audit_797_indirect_map_sites.py
uv run python tools/verify_797_indirect_sites.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3 --out /tmp/797-operands.json
cmp /tmp/797-operands.json data/re/797_indirect_map_sites/operands.json
```

The first script reconstructs classifications from ROM, compares SHA-256 against two registries and checks image ID, full lookup body and saved report. The native script separately checks imported image SHA and all positive execution markers. To test one profile, add its ID, e.g. `B120EQ16`, and use a separate `--out` path.
