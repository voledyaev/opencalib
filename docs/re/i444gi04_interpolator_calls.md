# I444GI04 · Passing R12 to six interpolators

English · [Русский](i444gi04_interpolator_calls.ru.md)

Ghidra decodes 282 aligned direct calls to the six targets in `INTERP` on the stock image. At 280 sites the last `MOV R12,#imm16` (opcode `E6 FC`) occurs within 24 bytes before `CALLS`. The source of R12 can also be recovered at the other two sites.

| `CALLS` target | Sites | R12 loaded within 24 bytes | Unique PCs in original `callsites.csv` |
|---|---:|---:|---:|
| C16142 | 70 | 70 | 70 |
| C16552 | 69 | 68 | 68 |
| C35794 | 62 | 61 | 60 |
| C165C4 | 33 | 33 | 33 |
| C1FA64 | 17 | 17 | 17 |
| C1642C | 31 | 31 | 31 |
| Total | 282 | 280 | 279 |

All 592 intervening instructions on the short paths execute sequentially from load to call and preserve R12. Distances in bytes from the start of the load to the start of the call were 4 (6 cases), 6 (21), 10 (10), 12 (210), 14 (2), 16 (1), 20 (28) and 24 (2). Scanning aligned direct jumps and calls in the first 512 KiB found no valid target inside these paths after the load. Five raw matches (C1D290, C1D48A, C1D5F4, C35574, C40402) were the second words of four-byte instructions. This check does not enumerate indirect jumps or hardware entry points.

The CSV contains 308 rows for these six targets. At 29 sites it lists two different pointers. In all 29 cases the nearest actual R12 operand matches the last CSV entry. For 28 earlier candidates another call runs before the correct pointer is loaded. At C3BC56 the earlier candidate 0x5000 lies on a branch that unconditionally jumps over the call under review. A single call list entry is therefore insufficient evidence for a map reference.

## Four sites requiring separate interpretation

| Call | Established source and limits |
|---|---|
| C34248 → C16552 | C3423C loads 0x64DC. The original CSV contains this entry. Descriptor 0x824DC specifies 4 points, but with runtime DPP3=3 both pointers (0xC010 and 0xC01C) resolve outside the ROM calibration region. The file gives no basis for presenting their bytes as a stock map. |
| C43B18 → C35794 | C43B0C loads 0x69F4, then R13 receives byte E0252E. Descriptor 0x829F4 points to 5 nodes at 0x8A6F5 and data at 0x8A6FA. The original CSV omits this PC. |
| C16B04 → C16552 | C16ADE loads 0x5DF8 38 bytes before the call. The branch at C16AEE changes R6. Both paths converge at C16AFC and preserve R12. Descriptor 0x81DF8 specifies 70 u16 nodes at 0x8994E and 70 u16 values at 0x899DA. The original CSV omits this PC. |
| C15526 → C35794 | The caller passes R12 into wrapper C1551C. Its direct calls at C1550A and C1574C are preceded by `MOV R12,#0x5D66` and `MOV R12,#0x5D9C` respectively. The prologue saves R6, loads R13 from E02114 and calls the interpolator with the original R12. Two distinct descriptors 0x81D66 and 0x81D9C point to the same 16-byte axis 0x851E7 and data 0x851F7. The original CSV omits this PC. |

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module. The verified full stock SHA-256 is `166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b`.

```sh
project_dir=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project_dir" calls -import images/I444GI04_stock.bin -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra -postScript AuditI444InterpolatorCalls.java "$PWD/data/re/I444GI04/callsites.csv"
```

The probe searches the entire BIN for `CALLS` independently of the CSV, decodes operands and then checks addresses against the CSV. It prints all 280 short-path references on `INTERP` lines. The success summary contains `INTERP_OK calls=282 short=280 CSV=279 other=2 intermediate=592`. Counts apply only to the specified direct targets. They do not measure the number of unique calibration tables.
