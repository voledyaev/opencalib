# I414DA01 · RPM-based substitution and the load factor

English · [Русский](i414_flow.ru.md)

One 0x87BE2 curve is involved in two different calculations. For example, at 1200 rpm, it returns 340. If the period is equal to 31248, then in one branch BC08 will get 1416, in the other 340. The test used the stock divisor and limit. This is an example of how code works with given emulator inputs. Whether the vehicle can reach this combination remains untested.

## Curve 0x87BE2

C0C9FE and C1F2F2 call C4F93E with 0x8346E and 0x833D2 descriptors. The 0x87B76 axis contains 400, 800, 1200, 1600, 2000 and 3200 rpm. The first three nodes give 340, the other three give 375. The axis and results are stored in two bytes. The argument comes from [BBDC](i414_rpm.md).

- At C0C9E0 with FDCC.1 clear and both FDDE.2 and FDDE.0 set,
  the curve result replaces BC36. C0CA18…C0CA70 multiplies BC36
  by the period (low word BA6A, high word BA6C), doubles the product,
  keeps the low 32 bits and divides by 15000. The divisor combines 375
  with byte 40 at 0x8076A, loaded at C0BF8E. The quotient is capped
  first at 65535, then at 6000 from 0x80760. BC08 receives the result.
- C1F2DA has a different input in BC36. If FD86.9 and FD8A.9
  are both set, the curve replaces the quotient. Otherwise
  C1F2F8…C1F332 performs the calculation with the same factors and divisor.
  C1F336 caps the low word R2 at 6000. The selected value
  goes to R8 and then to BC08 at C1F42A.

## Multiplier 0x88F42

C47B46 returns a word from the 10×10 matrix. X uses bytes at 0x8B750. Y uses words at 0x8AB78 spanning 800 to 5000 rpm. The cell index is `10 × row + column`. All three descriptors refer to the same data.

| Call | Descriptor | X input | Where results are applied |
|---|---|---|---|
| C0C528 | 0x82D50 | E00C45 or E00906 calculation | Save in the frame at +0x1A, multiply at C0CC62, write BEA2 and E009B4 |
| C0CB62 | 0x82D64 | E00C45 | Multiplication of word from the frame at +6, writing E009AA and E009B0 |
| C1F3D4 | 0x82D1E | E00C45 | Multiply the BC06 value from R10, write BEA2 and BC04 |

In the first call, `min(255, (E00906 × 42799) div 8388608)` is possible in addition to [throttle](i414_air_temperature.md). This branch is tested separately with inputs 0, 1530, 5050 and 65535. The unit of E00906 is unknown.

For an unsigned input V and a coefficient K, the first result is `((V × K) div 32768) mod 65536`. The code subtracts offset B, clamps the result to zero from below, multiplies by G and divides by 131072. B and G are clearly defined. For C1F3D4, the path from the difference between R8 and BC04 through the BA76/BA78 accumulator and the division by 2456 to BC06 was also tested. The regions selecting the result for BC02 are described in [axis-testing](i414_axis_state.md).

## Diagnostic representation

For 33 matrices on 37 different call addresses, BC02’s direct load to R3 has been verified. A separate test traced R3 through two branches [for 0x87112](i414_tables.md). For [0x86265 and 0x86325](i414_vertical.md), BC02 is transmitted to R4 and corresponds to columns. Therefore, the [PID 04 conversion](i414_calculated_load.md) is available for 34 matrices in X and two in Y. In 0x847EC, two out of four calls get a calculated argument. The general axis does not give grounds to show the percentage for this matrix.

## Reproduction

Run from the project root with Ghidra and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" flow \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Flow.java
```

The [script](../../tools/ghidra/VerifyI414Flow.java) checks SHA-256, executes C166 code fragments with controlled register and memory values. For the comparison at C4F94C, emulator memory duplicates the 0x87B76 nodes at low offset 0x3B76. The image does not change. In C0C528, both branches of X are launched after a fork. Between saving the multiplier and reading it on C0CC5E, the intermediate code is omitted, R2 is set explicitly. 300 node and call combinations, 12 substitutions, 24 feedback variants and 74 BC02 transfers are checked. Expected output is `I414_FLOW feedback=24 gains=300 fallbacks=12 inputs=74`.
