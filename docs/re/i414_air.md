# I414DA01 · E00C20 components, BE40 limit and five blend weights

English · [Русский](i414_air.ru.md)

In stock I414DA01, three tables are included in the calculation of the E00C20 byte. Six more in this procedure set the BE40 limit and mixing weight. The call sites confirm the coordinate sources. The physical purpose of the final words and the E00C20 byte remains open. [Previously tested main matrix 0x86C04](i414_singles.md)

| Cell data | Descriptor | Call/interpolator | Axes → cells | Action |
|---|---|---|---|---|
| 0x87EFA | 0x83084 | C1880C / C4FBE8 | 3, u8 → u8 | Subtracted correction based on processed intake air temperature |
| 0x86F48 | 0x82AEE | C18876 / C46F4E | 6×6, u8 × u16 → u8 | Addition to E00C20. X – ratio of BC90 and E00C34, Y – BC36 |
| 0x86F6C | 0x82AF8 | C1889C / C46F4E | 6×6, u8 × u16 → u8 | Subtracted correction to E00C20. X — E00BEB, Y — BC36 |
| 0x8B6E2 | 0x8308A | C189AA / C4EF68 | 5, u8 → u16 | Upper limit BE40 based on coolant temperature |
| 0x87DDB | 0x83090 | C189C6 / C4F3B6 | 7, u16 → u8 | Weight for blending two words as a function of BC36, divisor 256 |
| 0x87AEA | 0x83096 | C189DA / C4F93E | 7, u16 → u16 | The weight of the new value relative to the previous C2DA by BC36, the divisor 65536 |
| 0x87B22 | 0x8309C | C189EC / C4F93E | 7, u16 → u16 | Shared blend weight with previous values of C2D6, C2D4 and C2D8 |
| 0x87ACE | 0x830A2 | C18A00 / C4F93E | 7, u16 → u16 | Weight for smoothing the positive difference from the previous C2D2 |
| 0x87AF8 | 0x830A8 | C18A14 / C4F93E | 7, u16 → u16 | Weight for blending RL6×256 with previous C2DC |

The distances from the call to the beginning of MOV R2 in the order of rows are 6, 16, 20, 16, 12, 12, 12, 12 and 12 bytes. Each matrix addresses its cells as `6 × index_X + index_Y`.

## Sources of axes

- On the 0x87EFA axis, codes 0, 30 and 60 correspond to −40, −10 and +20 °C. C186DC and C1870A load a byte from E00C1C. C1870E…C1871E allows conditional substitution. On the branches from C186FE, clearing FD86.12 caps the code at the previous E00E06. Setting it retains the current value. C18722 saves the selected byte in E00E06 and C1880A passes the same RL0 to the curve. The three stock values are 4, 2 and 0. [E00C1C and intake temperature](i414_air_temperature.md)
- For 0x86F48, C18726…C1876A computes `min(255, BC90 div E00C34)`. When the divisor is zero, we get 255. A copy from [R15+4] is passed to RL3. The same value is written in E00C1F. 0x86F6C has a different byte input, E00BEB. For these two axes, no physical units have been established.
- The 0x8B6E2 axis gets E00C1B. The five coordinates correspond to −10, +20, +30, +50 and +90 °C. All factory values are equal to 43520 (0xAA00). [Testing coolant temperature by PID 05](i414_air_temperature.md)
- PID 10 links word BC36 to mass air flow. The diagnostic calculation truncates the product to its low word. All five weight curves use nodes 80, 200, 400, 800, 1500, 2400 and 3600. At 3600 the intermediate 16-bit product in PID 10 overflows, so this conversion cannot supply a linear scale across the entire axis. [Exact PID 10 formula](i414_air_temperature.md)

## Consumers and restrictions

C1882C subtracts the 0x87EFA result from the byte of the main matrix 0x86C04. Negative differences are clamped to zero. After other additive terms, C1887C adds the result of 0x86F48 and clamps the sum to 255. C188A0…C188AC subtracts 0x86F6C with the lower boundary 0. After adding another signed term and clamping the result, C188D4 stores it in E00C20. With FDFE.4 set, the shown call group is bypassed by a separate branch.

For 0x8B6E2, the call at C189AA returns a word in R2, which the code copies to R8. C18B2C…C18B30 selects the smaller of candidate R4 and limit R8. C18B48 stores the result in BE40.

For 0x87DDB the code stores byte W at [R15+6]. With FD5A.7 set, C18D18…C18D60 sums two terms rounded down independently, `(R10 × ((−W) mod 256)) div 256` and `([R15+0x10] × W) div 256`. The sum saturates at 65535. Stock W values range from 90…218.

For 0x87AEA, the word W is placed in R10. With FDA2.14 set and FD74.10 reset, the C18A26…C18A78 portion mixes the current value of RL6×256 and the word C2DA in the proportion of W to 65536−W. For stock W=172…1092, `(RL6 × 256 × W + C2DA × (65536−W) + 32767) div 65536` is obtained. When this block is bypassed, the previous C2DA is selected. All five weight curves have a common axis X at 0x87B30 and separate arrays of cells.

## Three neighboring word weights

All three calls load X directly from BC36. Each weight W is an unsigned word. For the positive stock weights the blend uses 16 fractional bits.

```text
F(S, X, W) = (S × (65536 − W) + X × W + 32767) div 65536
```

- **0x87B22**, stock range 312…5461. C189F0 stores W at [R15+0x0C]. With R0.0 set, C18EC2 applies F to C2D6 and current R8, C18F26 to C2D4 and selected R9, and C190DC to C2D8 and selected R6. With the bit clear each operation returns the previous word. Flags may substitute inputs between operations. The probe checked all three operations and bypass paths separately and with results passed along the chain.
- **0x87ACE**, 52…468. C18A04 stores W at [R15+0x12]. With R0.0 set, the adjacent curve is called by C18F7E, then the program calculates X = max(0, R8 − returned word). C18F8E…C18FE4 forms F(C2D2, X, W). The bypass path uses C2D2. There are other options on the way to BC6A. The probe confirms the subtraction, equality and lower limit at three values of R8 relative to the result of the adjacent curve.
- **0x87AF8**, 32…410. C18A18 retains W in R0. With FD64.8 set and FD74.10 reset, branch C18CB6…C18D08 calculates F(C2DC, RL6×256, W) in R10. With the other three combinations, R10 gets C2DC. The conditions differ from the enable conditions for the 0x87AEA curve, which mixes with C2DA.

Before exiting, C19160…C19178 stores the working registers in C2DC, C2DA, C2D6, C2D2, C2D4, and C2D8. The probe used distinct register values for all six stores. This confirms the state addresses. Intermediate code may still substitute other results. The formula sets the weight per call. The update period and the time constant in seconds remain unknown.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" air \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Air.java
```

The [script](../../tools/ghidra/VerifyI414Air.java) checks the full SHA-256 of the stock image and runs nine call sites at all nodes. It retests the flat stock limit with five distinct asymmetric words in emulator memory. For the C166 module the emulator duplicates the first word-axis node at 0x3B30 for comparison via R0. Separate consumer tests cover saturation, both products in the blend, eight temperature inputs and four ratio inputs. These snippets do not model ECU scheduling.

Expected output is `I414_AIR_MAPS_OK grids=72 factory_curves=22 differential_curves=5 intake_controls=8 ratio_controls=4 word_nodes=21 word_consumers=98 state_stores=6`.
