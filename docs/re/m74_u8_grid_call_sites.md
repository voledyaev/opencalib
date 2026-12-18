# M74 · Direct calls to two-dimensional interpolator C1642C

English · [Русский](m74_u8_grid_call_sites.ru.md)

Across 119 stock files with the known M74 layout, the search found 3692 direct calls to an interpolator whose entire body matches range `0x1642C…0x16551` in I444GI04 byte for byte. Its 294 bytes have SHA-256 `1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0`. All 120 full stock SHA digests are checked against the inventory. Counts exclude preproduction I414DA01.

| Bytes from R12 load to CALLS | Sites | Intervening instructions |
|---:|---:|---|
| 14 | 238 | R13 receives R8 and R14 is loaded under EXTP |
| 20 | 3335 | R13 and R14 are loaded under two EXTP instructions |
| 24 | 119 | An additional read into R6 or R7 follows the R13 and R14 loads |
| **Total** | **3692** | All preserve R12 from assignment to call |

**Second copies of the function.** The exact 294-byte sequence occurs once in 90 images and twice in 29. In each of the latter 29 files the second copy has one direct call, a separate 8×8 descriptor and its own cell array address. In I474DD05, for example, the second copy is at file address `0x1DF80` and call site `0x1E3E4` passes descriptor `0x82FBA`. Stopping at the first match would miss all 29 tables.

**Descriptors and cells.** Counting distinct addresses separately for each SHA yields 3691 descriptor addresses and 3057 cell array addresses. In I464SN02_NFR sites `0x1D502` and `0x1D54E` share descriptor `0x81FC6`. Whenever different descriptors point to the same cells, dimensions and pointers to both axes agree. The byte arrays fit within the image. Both axes increase strictly when their nodes are read as unsigned 16-bit words. Retain every call site for traceability.

## Verification

```sh
python3 tools/audit_m74_u8_grid_calls.py --headless /path/to/ghidra/support/analyzeHeadless
```

Use `--images` to specify another image directory. Ghidra must have the `C166:LE:16:default` language installed. The test used Ghidra 12.1.4. The script independently finds all exact copies of the body and searches aligned bytes for every direct far call to the actual CPU address of each copy. Each site has exactly one matching start among the three distances checked. The near address from the first `MOV` is resolved through that file's DPP table.

A temporary project receives 1770 byte-distinct sequences from `MOV R12,#imm16` through `CALLS` inclusive, each in its own 32-byte slot. Ghidra independently decodes instructions by length to the end of the used part of each slot. It verifies the actual operand load, permitted intervening writes, absence of intervening branches and exact `CALLS` target. Four control copies were rejected after changing the initial load register, overwriting R12 before the call, inserting a branch or changing the call target. Source images are read-only. The temporary binary and project are deleted after verification.

**Scope.** The tests confirm local pointer propagation during sequential execution from the identified load. They leave reachability of all sites from reset, actual use of each branch on a vehicle, the physical purpose of the tables and axis units unresolved. The search covers direct calls to exact copies of this body. Other interpolators, indirect calls and alternative entry points after the pointer load are outside its scope.

## Viewer index

`uv run python tools/build_m74_grids.py` checks the inventory, full SHA-256 of each image, DPP layout, every copy of the interpolator and roles inferred from consumer code. Verified roles include [multiplier and addend](m74_threshold_terms.md), [multiplier selection](m74_factor_selection.md), [threshold for four comparisons](m74_four_comparisons.md), and [event weight and derived value](m74_grid_roles.md). For the seventh map, checks cover the adjacent detector speed window and the write of RL4 to RAM. Subsequent use remains unknown. See [search limits for I444GI04](i444gi04_cylinder_weights.md). For I444GI04 the addresses, dimensions, cells, calls and descriptor copies of 25 grids are checked against the main catalog. This file is excluded from the second index.

For the other 118 stock images `src/opencalib/data/m74_grids.json` stores verification data and addresses without the tables themselves. For each fingerprint the editor locates direct calls again and verifies descriptors, increasing axes and field boundaries. The 3661 calls correspond to 3032 arrays. For 2678 grids every call loads R14 from the same engine speed variable used for threshold comparison in the governor. Only those Y axes are labeled in rpm. The physical unit of X remains unknown.

Full SHA-256 identifies each of two distinct images sharing a primary ID. The 118 images have 116 primary IDs. Viewing grids does not grant permission to write them. Any change to the file bytes removes the image from this index, even after recalculating its checksum.
