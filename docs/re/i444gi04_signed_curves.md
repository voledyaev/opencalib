# I444GI04 · Four curves on two signed 16-bit axes

English · [Русский](i444gi04_signed_curves.ru.md)

The two interpolators, their stock call sites and the contents of the stock image establish four independent data arrays. Values and nodes below are in raw units. This evidence leaves the physical quantities and map purposes unknown.

| Data | Stock values | X axis | Interpolator | Call / descriptor in file |
|---|---|---|---|---|
| `0x86742` u8[6] | 4, 2, 0, 0, 2, 4 | `0x86736` s16[6] | `0xC1F9F4` | `0xC20A02 / 0x82106`, `0xC40BB8 / 0x8295C` |
| `0x86748` u8[6] | 62, 62, 62, 62, 62, 62 | `0x86736` s16[6] | `0xC1F9F4` | `0xC20A10 / 0x82100`, `0xC40BC8 / 0x82956` |
| `0x88D74` s16[6] | 328, 0, 0, 0, 0, −328 | `0x88D68` s16[6] | `0xC1F98C` | `0xC20EEA / 0x8210C`, `0xC41308 / 0x82962` |
| `0x88D80` s16[6] | 0, 0, 0, 0, 0, 0 | `0x88D68` s16[6] | `0xC1F98C` | `0xC20ED8 / 0x82112`, `0xC412FA / 0x82968` |

The first axis has nodes −1536, −384, −103, 103, 384, 1536 and the second −2048, −256, −39, 39, 256, 2048. Each descriptor contains a node count byte and points to one of these axes and its own array. Each of the four arrays has two calls with their own immediate R12 arguments. The stock format uses the image's runtime DPP values. Boundary checks identified only two instances of complete axes being shared. No overlaps were found among the four cell arrays, their descriptors and fields of the other cataloged maps. For catalog generation `signed_curves(rom)` returns `0x86748` and `0x88D74`, while `signed_curve_axis_owners(rom)` returns `0x86742` and `0x88D80`. Together they give four view-only entries keyed by the full stock SHA-256. The axis is stored as `dtype=u16, signed=True` and the JSON already contains signed samples.

## Distinguishing the types

Both interpolators compare the input word with nodes using signed SGT/SLT conditions and advance the axis pointer by two. `0xC1F9F4` reads adjacent data bytes, compares them as unsigned values and zero-extends them. `0xC1F98C` reads two data words and chooses interpolation direction with signed SGE. This distinction matters even for cells of the same size. Both routines return the nearest endpoint outside the axis range.

## Why `0x86222` is absent

At `0xC20238` and `0xC4024E` R12 receives `0x8D27` and `0xC1FB90` directly indexes a byte array through that pointer. Subsequent array bytes do not define near descriptor fields. R12 has already been overwritten by the time of the call at `0xC40260`. Descriptor `0x82820` points to data `0x86645`. The first byte of the array gives 34 and bytes `22 22` yield address `0x86222`, but neither is established as a curve length or address. This finding concerns the specific proposed reference.

The full image contains 17 direct calls to byte interpolator `0xC1FA64` with verified R12 setup, covering nine distinct arrays. Its axis is s8 and its data are u8. The call at `0xC20274` uses `0x8663F` and `0xC201F4` uses `0x88D4C`. Taking all earlier nearby pointers would incorrectly associate those calls with `0x86645` and `0x88D52` as well.

## Reproduction

```sh
python3 tools/audit_i444gi04_signed_curves.py
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" signed -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444SignedCurves.java -deleteProject
```

Python checks SHA-256, scans every direct CALLS machine encoding for the three helpers (4, 10 and 17 calls), requires a continuous recognized R12 setup sequence and checks for overlaps. Five negative controls modify the second data pointer, node count, argument load and comparison conditions of the two interpolators in memory.

Ghidra 12.1.4 with the C166 module returns `I444_SIGNED_CURVES_OK 208`. At each of eight sites the probe checks six nodes, five interior points and both saturation limits (−32768 and 32767) on stock and control cells. The u8 controls cross 127/128 and the s16 controls cross zero in both directions. For `MOV R15,[R15]` at `0xC1F9CE`, the emulator explicitly permits a single word load only from the cell range under test. The source image on disk is opened read-only.
