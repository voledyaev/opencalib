# I444GI04 · Temperature curve 0x898CA

English · [Русский](i444gi04_warm_curve.ru.md)

The editor can label the X axis as coolant temperature in °C and display the values as raw unsigned 16-bit numbers. The code confirms selection flag `FD6E.0` and the arithmetic of three consumers. The physical unit and a proposed role in warm-up enrichment remain unverified.

| Call | Descriptor | How the consumer uses result V |
|---|---|---|
| `0xC1407A` | `0x81D96` | Writes `min(65535, 2 × V)` to RAM `0x2220` under EXTP `0x380`. |
| `0xC1768E` | `0x81E74` | Computes `floor(V × A / 256)`, where A is the output of another u8 map. Further multiplications include an engine speed correction. After addition of signed words and further processing the result goes to RAM `0x1E74`. |
| `0xC3D324` | `0x827B6` | Uses the same first product, a second byte coefficient and a seven-bit shift with saturation, two signed corrections and further processing. Writes to the same RAM location `0x1E74`. |

All three descriptors specify the same axis `0x8529C` and data. With `FD6E.0` set, each call loads the coolant temperature byte from `0x2114`. The bit's role on a vehicle remains unknown. Interpolator `0xC165C4` loads adjacent cell words and uses unsigned multiplication and division. Stock values at −35 and −25 °C are 37530 and 36045. Both produce 65535 at the first consumer. The value is 2816 at 85…105 °C and 3456 at 115 °C. The 1/256 factor applies to a product involving a **second operand**. The shift alone cannot justify converting map values to percentages, milliseconds or a mixture coefficient.

**Link to fuel calculation.** The third call lies in `FUN_c3d220`. In the stock file byte `0x80416` is zero, so the calculated word in R9 is also saved in `[R0]` at `0xC3D478`. The code adds this local value to signed word `0x173A`, clamps the result to the u16 range and writes it to `0x213E`. At the end of the routine it writes the original local word to `0x15D0`. The same routine produces cycle command `0x195A` and duration `0x1334` used by the output pulse handler. This links the map to the fuel calculation routine. The curve's physical unit and the change in pulse duration per map unit remain unmeasured. [Pulse handler analysis](misfire_params.md#code).

## Reproduction

Run from the opencalib root with the stock file, Ghidra 12.1.4 and the C166 module.

```sh
python3 tools/audit_i444gi04_coolant_axes.py
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" warm -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444WarmCurve.java -deleteProject
```

The first command checks map references and stock nodes. The second checks the full SHA-256 and consumer instructions, then executes isolated fragments in the Ghidra emulator. Tests cover the 32767/32768 boundary, stock values on both sides and individual coefficients 0, 1, 128 and 255. Look for `I444_WARM_CURVE_OK` with 63 numerical tests.
