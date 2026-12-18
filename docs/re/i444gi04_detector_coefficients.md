# I444GI04 · Three grids in the misfire detector threshold calculation

English · [Русский](i444gi04_detector_coefficients.ru.md)

| Cells | Role in code | Stock values | Use |
|---|---|---:|---|
| 0x86FD6 | Misfire detector threshold multiplier | 51 in all 256 cells | Factor divided by 256 before the common division by two and write to threshold E01898 |
| 0x870D6 | Base value for threshold multiplier selection | 34…254 | Contributes to switching threshold E01E40, which selects the first grid or a constant multiplier |
| 0x87326 | Addend in the threshold for four detector comparisons | 22…97 | Contributes to a separate threshold E02018 |

Each map has one direct call to the stock unsigned interpolator C1642C at C23E4A, C23D76 and C23AB2 respectively. R13 receives working word E01D68 and R14 receives engine speed E01C34. Descriptors 0x82230, 0x8224C and 0x82214 share the same axes, with X rows at 0x84752 (180…2700) and Y columns at 0x84730 (600…7500 rpm). Axes are u16 and cells are u8. X is a calculated input whose physical unit remains unknown. [Source of the working input](i444gi04_four_grids.md#map-selection).

## Multiplier 0x86FD6

The branch at C23E1C…C23E4E compares the high bytes of two words. If the high byte of the updated E01E40 is less than that of E017E0, local byte `[R0]` receives the map result. Otherwise this branch supplies 255. A separate path at C23E16 substitutes calibration byte 0x805CE (230 stock). The selected value is also copied to E016FA.

Tracing the stack reveals the main use. C241DC retrieves the same local byte just before releasing the six-byte frame. C241E0…C24200 computes the unsigned product of the previously calculated E01D96 word and selected byte M. It writes `floor(E01D96 × M / 256)` to E01EB0 and half that result rounded down to E01898. On the map branch M = 51 gives a dimensionless factor of 51/256 before the common one-bit shift. Threshold E01898 is compared directly with rotational irregularity. [Comparison inside the detector](i444gi04_misfire_grids.md#how-map-0x87546-contributes-to-the-decision-threshold).

## Multiplier selection value 0x870D6

C23D76…C23D94 multiplies result T by byte K, clamps the intermediate value and shifts right by 7 to produce `min(255, floor(T × K / 128))`. K is either 128 or calibration byte 0x81264, also 128 stock. Two saturating additions follow on this branch. The first adds a mode-selected engine speed curve or zero, the second a curve indexed by coolant temperature E02114. A left shift by 8 converts the combined u8 to a word. Another mode can derive the initial value from two curves in place of this map.

The update to E01E40 at C23DE0…C23E0E is asymmetric. A target above the previous word is written immediately. Otherwise the code subtracts the stock step of 126 from the previous word, clamps at zero and writes that value. Even equality takes the second branch. At C23E2A…C23E4E the high byte of the result contributes to selecting multiplier 0x86FD6. C293D8 separately compares the full E017E0 and E01E40 words. The eight-bit shift establishes the scale of the internal comparison. The physical unit of a cell remains unknown.

## Addend 0x87326

C23AB2…C23AD0 stores `min(255, floor(T × K / 128))` in local byte +1. Stock choices for K are 128 and byte 0x81266, also 128. Another branch fills the same byte from a different curve. On the C24022…C2403A path, the sum including this byte saturates at 255 and is written to E01D98. Some modes choose a different source and skip this addition.

The code then adds local byte +3 with saturation and shifts the result left by 8 to form word E01BAA. Working word E021CA tracks that target, with a limited step on decreases. Half the updated word is added to another calculated term. After a sign check the code writes the result to E02018 (C240A4…C240C2).

Four separate fragments compare an extended signed working result against unsigned E02018 using a greater-than-or-equal condition (C27E80, C27F4C, C2800A, C280BC). Their flags go to bits 13, 14, 15 and 12 of R12 respectively. This identifies the computational role of the threshold. The correspondence to specific cylinders, physical unit and final diagnostic decision based on this word alone remain unknown.

## Reproduction

Run from the project root.

```sh
python3 tools/audit_i444gi04_detector_coefficients.py
project_dir=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project_dir" three -import images/I444GI04_stock.bin -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra -postScript AuditI444DetectorGridPaths.java
```

The checks require SHA-256 `166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b`. Python verifies descriptors, axes, addresses, stock calibration bytes and fingerprints of 11 instruction ranges. Ten negative controls modify addresses, operands, branch selection or a calibration byte in memory and run the same structural check without the initial SHA check. The Ghidra 12.1.4 probe with the C166 module independently decodes key writes and consumers. Both tests operate offline on the stock image.
