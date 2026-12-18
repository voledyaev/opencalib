# I414DA01 · Base term of sum E00C20 and weighted correction E00CFC

English · [Русский](i414_singles.ru.md)

Both 8×8 matrices return u8 by the standard C474C8 interpolator. Each has its own axes. Arguments come from 0xBC02 and 0xBBDC, the second input is RPM. The physical unit of the first input and the final purpose of the values in the engine remain open. [RPM binding I414DA01](i414_rpm.md)

## 0x86C04 – sum base for E00C20

Descriptor 0x82AE4, call C18826, stock value 96…206. The meaning of the first operation is `max(0, map − curve)`. Descriptor 0x83084 supplies the subtracted term, zero-extended into R8. The three further byte additive terms and the result of the matrix with the 0x82AEE descriptor are summed up with saturation to 255. Then the result of the matrix with the descriptor 0x82AF8 is subtracted from the sum, with the lower limit zero. Finally, C188B2…C188D6 adds the signed byte RL7, limits the result to the 0…255 interval, and writes it to E00C20. If FDFE.4 is set, the calculation with the map is replaced by a byte 0x807D8 (44 in the stock image). The final signed correction remains in place.

**Example at the stock nodes.** At X=300 and 800 rpm, the first node is 96. At zero input, the code subtracts 4 from curve 0x83084. At inputs (40, 100) and (51, 100) the next matrices return 23 and 8. With zero other additive terms, the total is 107. The limit at the top with a large addition and the limit at the bottom with a signed correction −128 were also checked. Changing only the node 96 to 2 in the emulator memory zeroed out the initial difference. The output was 15.

## 0x86D04 · weighted correction to 128 for E00CFC

Descriptor 0x82EE0, call C2D33C, stock value 128…141. When FD56.1 is set, the program subtracts 128 from the T result, sign-extends the resulting byte and multiplies by an unsigned byte W from RL0. The arithmetic shift to the right by eight and the return of the displacement give:

```
E00CFC = 128 + floor((T − 128) × W / 256)
E00CF5 = W
```

When FD56.1 is reset, the code bypasses the interpolator and E00CFC receives 128. At X=600 and 1100 rpm T=141; Weights 0, 1, 127, 128 and 255 respectively give 128, 128, 134, 134 and 140. The weight of 255 is still divided by 256. Since there are no values below 128 in the factory nodes, the negative deviation is checked on substitutions in the emulator. For example, T=127 and W=1 give 127 by rounding down.

This correction has a separate confirmed consumer. If FDC4.5 is set, C5263A reads E00CFC, and C5266A writes it to E00BEC without further scaling and without going through the 0xBC12 state. When FDC4.5 is reset, the code of the same procedure selects the smaller of curve 0x8337E evaluated at E00C1B and byte E00D56. [Other sources of E00BEC](i414_gains.md)

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" singles -import images/stock_public/I414DA01.bin \
  -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 \
  -processor C166:LE:16:default -scriptPath tools/ghidra -postScript VerifyI414Singles.java
```

Expected output is `I414_SINGLES_OK cases=32`. Verification checks factory SHA, executes standard interpolators and compares registers and output RAM with expected arithmetic. Six scenarios are related to E00C20, and 26 is related to E00CFC calculation and transmission to E00BEC. Factory values, map circumvention and cell changes in the emulator memory are checked separately.
