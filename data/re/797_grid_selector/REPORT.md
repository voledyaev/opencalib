# 797 table selector source

English · [Русский](REPORT.ru.md)

A selector writer was found for all 200 indexed calls in 40 stock images. It reads a RAM byte and writes 0 for zero input or 1 for any of the other 255 values. Five consumers per image use the resulting byte to index four-byte pointer records. Both branches ran on the original code for each SHA-256. See [addresses, counts and fingerprints](controls.json).

| Corpus | Finding |
|---|---|
| 10 images | Address of selector F86D |
| 30 images | Address of selector F7DB |
| All 40 images | Logical source address A9F4 with DPP2 = 3C maps to physical F29F4 |
| 37, 2 and 1 image respectively | Intermediate bit FD3A.4, FD3A.13 or FD3C.0 |
| 5 calls per image | Four lookup entry registers match the stock array and stride pointers for the resulting index |

Addresses are hexadecimal and bit positions decimal. These images belong to the [original call audit](../797_indirect_map_sites/REPORT.md). B126ES01 and B126ER02 lack this indexed form.

## From byte to table address

In B120EQ16 (SHA-256 `ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`), the routine begins at A317C. A318A reads the source byte into RL5. A zero test selects 0 or 1 for RL4. A comparison, transfer of the inverted Z flag and a bit move store the result in FD3A.4. After RL4 is explicitly cleared, one instruction transfers this bit to the low bit of r4. A31A6 stores RL4 at F86D. RETS at A31AA ends the segment. Three short adapters at A31AC, A31B2 and A31B8 call A317C and return. A direct CALLS at 92858 targets the third adapter. All 40 images share this direct call topology. Scheduler order remains untested.

Call 38530 selects B1213 for source byte 0 or B12A3 for values 1 to 255. Both read stride 12 from B84B9. Call 391BA selects B19BE or B19FD with stride 7 from B0070. Independent RAM links identify rows and both axes, verified by [lookup execution on 400 stock arrays](GRIDS.md).

In each image, scanning aligned code in `[0,B0000)` for literal F86D/F7DB found one direct byte store and 25 zero-extending loads. Five loads belong to the tested tables. No direct MOV storing a word at the adjacent even address overlapped the selector byte. Literal A9F4 yielded one confirmed source load. Four byte matches belong to indexed load code and another four in six images to unconditional jump addresses. This literal search found no direct source write. At startup one of two range-clearing branches includes F29F4. See [initialization, RAM retention and copying](INITIALIZATION.md).

## Emulation

Before each run the probe checks file and imported Program SHAs, the entire lookup body and original bindings at all five sites. It executes four stock DPP writes. For each of 256 input bytes it sets emulator memory, the opposite intermediate bit and control values in the register and destination byte. It then runs the full writer to RETS and checks source, result, intermediate bit and adjacent high byte. All five consumers execute argument preparation in turn with the resulting selector unchanged. Checks at each call boundary cover r2, r12–r15 and the actual stride byte. This sequence excludes lookup execution itself and ECU scheduling.

Tests covered 10 240 selector stores, 51 200 pointer transfers and 1680 move/PSW controls in Ghidra 12.1.4 with corrected C166 v1.2.0. JSON records fingerprints of the probe, decoder and inherited model. The 0–1 range holds for this writer and a consumer reading its result. After clearing, F29F4 stays 0 until a subsequent write. The previous value in retention mode and actual ECU mode selection remain unknown.

Run from the opencalib root.

```sh
uv run python tools/verify_797_grid_selector.py
uv run python tools/verify_797_grid_selector.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3 --out /tmp/797-selector.json
cmp /tmp/797-selector.json data/re/797_grid_selector/controls.json
```

The first command recalculates static bindings on the local corpus. The second repeats native checks. To test a single image, add its ID and a separate output path.
