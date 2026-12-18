# I444GI04 · Two maps in misfire detector calculations

English · [Русский](i444gi04_misfire_grids.ru.md)

On the stock I444GI04 image, two of seven 16×16 tables with common axes have distinct verified roles. The proposed labels reflect the path from cell to consumer.

| Cells | Label | Evidence |
|---|---|---|
| `0x87546` | Addend in the misfire detector threshold calculation | On one branch the result contributes to the working threshold against which the detector compares rotational irregularity |
| `0x87226` | Scale factor for a value derived from the misfire threshold | Scales the previously calculated threshold. The result updates a separate state word `E01B20` |
| `0x87446` | Physical purpose unknown | Interpolation inside the detector writes one result byte to `E01797`. This alone provides too little evidence for a functional label |

For all three maps, calls to `C1642C` pass word `E01D68` in R13 and engine speed `E01C34` in R14. Descriptors `0x821F8`, `0x822B6` and `0x822A0` respectively point to X axis `0x84752`, Y axis `0x84730` and their own byte cells. The operating meaning and units of X remain unknown.

## How map 0x87546 contributes to the decision threshold

On reaching the call at `C24116` the code selects multiplier `K`, either constant 128 or the byte at file address `0x81265` (also 128 in this reference image). The interpolator returns byte `T` in RL4. Checking the body at `C1642C…C16550` confirmed that the interpolator preserves R9. Temporary use of R6 also preserves its input value.

1. At `C2411A…C24134` the code forms unsigned product `T × K`, checks against `0x7F80` and shifts right by 7. The addend is `min(255, floor(T × K / 128))`, equal to `T` in this stock file. Map nodes range from 24…76.
2. At `C24136…C24148` it adds the term to the previous RL6 byte with saturation at 255 and writes the resulting byte to RAM `E0148A`.
3. With `FD3C.13 = 0` the code at `C2418A…C241A6` adds another curve result to the byte with saturation. Its function `C35794…C35804` preserves RL6. With the flag set another branch replaces RL6 with an independently calculated result. An earlier branch can also skip the map call entirely.
4. At `C241A8…C241D8` a shift by 8 converts the byte to a word. If the target is below the previous `E01D96`, the code subtracts a calibration step from the previous value and clamps at zero. If the target is greater or equal, it uses the target itself. At `C241DC…C24200` the code multiplies the result by a separate stack byte, extracts product bits 8…23, stores them in `E01EB0`, shifts one more bit and writes to `E01898`.
5. When the decision is enabled, `C27C9A…C27CB0` compares the signed working result against unsigned threshold `E01898` after extension. Reaching the threshold produces one. The [detector analysis](misfire_params.md) verifies the roles of the detector, suspension flag and per-cylinder result.

The threshold depends on other inputs, current state and selected branch. A cell value cannot be interpreted as the final threshold, misfire probability or cylinder number.

## What map 0x87226 computes

At `C2915E…C29182` the code selects factor `M`. With `FD10.11 = 0` it uses the interpolated map value (128…255 at stock nodes). With the bit set it uses constant 255. At `C29186…C2919A` unsigned multiplication gives `S = floor(E01898 × M / 256)`. Even the constant 255 is divided by 256.

At `C291A0…C291CC` word `E01B20` receives `S` if `S` is greater than or equal to its previous value. Otherwise the code writes `max(0, previous − step)`. Stock step word `0x80682` is 26. The decrease can undershoot the new target for one call. This path leaves `E01898` unchanged. Any actuator or diagnostic role of `E01B20` beyond this update remains unknown.

## Reproduction

Run `python3 tools/audit_i444gi04_misfire_grids.py` from the project root, optionally supplying the stock file path. The check resolves references using the image's DPP values and verifies both inputs at each call, cell addresses, coefficient and step. Each of eight verified code ranges has its own SHA-256. In-memory copies are modified separately at the cell pointer, axis, shift instructions, branch selection, multiplication, threshold and output byte addresses, multiplier and step. All 11 negative controls pass independently of the whole-file SHA check.

Instructions were checked in Ghidra 12.1.4 with the C166 module at base `0xC00000`. For listings via `tools/ghidra/ListAt.java` use ranges `0xc240ee 95`, `0xc27c8e 27`, `0xc29154 40` and `0xc26ce0 8`. Results cover static paths on one image. Engine operation and transfer of the map to related versions were not tested.
