# M74 · Base map for misfire threshold multiplier selection

English · [Русский](m74_factor_selection.ru.md)

In 119 stock images the second of seven 16×16 maps sharing a pair of axes contributes to selecting the detector threshold multiplier. The proposed label is **“Base value for misfire threshold multiplier selection”**. In I444GI04 cells start at `0x870D6`. A cell supplies an input to a multistage calculation. The final threshold and choice of branch also depend on other working values.

## Two instruction sequences

| Files | Distance between calls to the base and multiplier maps | Initial value |
|---:|---:|---|
| 22 | 196 bytes | The first addition takes the unsigned interpolation byte directly |
| 97 | 212 bytes | `min(255, floor(T × K / 128))`, where T is the interpolation byte. Two bit tests select 128 or a calibration byte for K |

In stock files using the second sequence, the calibration value of K is 128 in 73 files and 141 in 24. Both choices equal 128 on I444GI04. The first sequence omits this multiplier.

Two unsigned additions follow the base calculation, each saturating at 255. The first branch supplies zero or the result of an engine speed curve. The second curve receives another working input byte. A left shift by eight then converts the byte to a 16-bit target. If the target strictly exceeds the previous word, the code writes the target. For a lower or equal target it subtracts a step from the previous word and clamps at zero. The stock step is 126.

One branch compares the high byte of the updated word with that of a second working word. A strictly lower value selects a multiplier from the first shared-axis map (`0x86FD6` in I444GI04). Otherwise the local byte receives 255. A separate branch substitutes a calibration byte, 230 in all 119 stock files. Mask composition, RAM addresses and actual vehicle states vary or remain unknown. The label applies to the branch that uses the base map.

## Verification points

- In I414DB02 the base map call is at CPU address `C21CF8`. At `C21D80` the code updates state `E01CAA`. The other high byte comes from `E01700`. The strict unsigned comparison branch is at `C21D9E` and the direct multiplier map call at `C21DBC`.
- In I444GI04 calls are at `C23D76` and `C23E4A`. The stored word is `E01E40` and the comparison uses `E017E0`. The [reference image report](i444gi04_detector_coefficients.md) traces the next multiplication stage and its link to the detector decision.
- For each sequence the checks cover selection, addition, saturation and shift instructions between the two maps. Conditional branches lead to the corresponding assignments. Both intervening calls are checked against their actual targets. The curve routines preserve the accumulator registers. For the u16-axis curve only the division call target address is normalized. At this call R11 is zero, `PRIOR R2,R11` sets Z and the active division branch is checked through the first `RETS`. Checks at entry and exit of selection cover the shared interpolator, both maps' coordinates, the store to `[R0]` and its read before multiplication. A previously established recognizer verifies the connection between the threshold word write and its use in the detector. Verification of the calculation paths of the first map itself remains separate.
- Both sequences establish results conditional on execution of the corresponding branch. Cell address order alone cannot establish a map's role. The algorithm leaves physical units, mode flag meanings and hardware behavior specific to I444GI04 unassigned across the family.

## Reproduction

`python3 tools/audit_m74_factor_selection.py` checks the full SHA, shared axes and call sites of each of 120 images. Exactly one `selection` role was found in each of 119 images and none in I414DA01. Copies of early I414DB02 and late I444GI04 undergo 27 negative controls without checking the entire modified copy's SHA. Changes target intermediate arithmetic, curve operands, curve routine bodies, the state word, comparison direction, stack store and multiplier read.

The early variant was independently disassembled in Ghidra 12.1.4 with C166 at base `0xC00000` using `ListAt.java 0xc21cf8 77` for I414DB02. For the late variant use `AuditI444DetectorGridPaths.java`. Inspect the nested routine via `ListAt.java 0xc5ea16 13` in I444GI04. The exported `roles(rom, shared)` function takes seven previously verified pairs of cell address and direct call site.
