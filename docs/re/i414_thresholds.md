# I414DA01 · Smoothing thresholds, lower bound BBC2 and two groups of factors

English · [Русский](i414_thresholds.ru.md)

C48192 calls use two byte coordinates in RL3 and RH3. The result is the word R2. For two matrices 5×7, the first coordinate is taken from [preserved coolant temperature](i414_axis_state.md). The two matrices share axis addresses, but the program substitutes different second coordinates.

| Matrix | Descriptor | Call | X | Y | Participation in the calculation |
|---|---|---|---|---|---|
| 0x869B8 | 0x82B02 | C18C34 | E00C24 | high byte BE40 in R8 | Threshold E0077C, FD64.8 check |
| 0x86972 | 0x82B0C | C18E32 | E00C24 | high byte BE42 in R9 | Threshold for FD68.12 |
| 0x86E38 | 0x82F26 | C1A870 | E00BFB | current coolant E00C1B | Lower boundary BBC2 |

For the first two matrices, the nodes X over 0x87EAC correspond to −31, 0, 20, 60 and 80 °C. Nodes Y over 0x87DE2 are equal to 4, 7, 10, 15, 24, 60 and 130. [How to calculate BE40 and BE42](i414_timing.md)

## How E00C20 enables state updates

C188D0…C1897E stores [byte E00C20](i414_air.md) and processes 32-bit accumulator BA8E/BA90. At FDA2.14, `4 × BC36 × max(0, E00C20 − 34)` is added with saturation. FD74.9 clears the accumulator to zero. Otherwise, the result is capped at 0x74820000. The high word is available in BC8C and at frame offset +2. It's compared to thresholds.

- C18C14…C18C78. For cell T of the first matrix, the code computes
  `B = (T × K) div 256`. With FD9C.5 set, K = 78 from 0x80816.
  Otherwise K = 255. The threshold is `(B × (256 + 26 × E00DFB)) div 256`.
- C18E20…C18E60. For the second matrix, the threshold is
  `(T × (256 + 32 × E00DFC)) div 256`. Both branches impose a limit
  of 0x7482. The stock nodes and tested counter values stay below it.

The comparison is true at or above the threshold. Let F be the former flag and L be local byte 0 at [R15]. At L = 1, the flag is clear. When L = 0, it is set if the comparison is true, otherwise it retains F. Therefore, one drop below the threshold is not enough to turn off. The first branch changes FD64.8, the second FD68.12. According to C18EA8…C18EBA, FD68.12 is needed to transfer permission to R0.0 when FD74.10 is reset. [Mixing and subsequent recording of six states](i414_air.md)

## BBC2 limits

In 0x86E38, all 25 cells contain 24576. C1A898 translates the word into R9. When R8.1 is clear, the C1AD04…C1AD36 section writes it to BC76 and limits the R13 candidate from the bottom to this value, from the top to word 40960 at 0x80806. The other branch selects 32768. FDCE.5 and FDCE.6 mark the equality with the lower and upper bounds, respectively. [Change in BBC2 and step size](i414_rect.md)

## Additive term BC8A

| Cell data | Descriptor | Call | Input | The result |
|---|---|---|---|---|
| 0x87E15 | 0x830BA | C18D8A | E00BEB | A |
| 0x87E69 | 0x830C0 | C18D98 | local copy of E00C1F | B |
| 0x87DCD | 0x830C6 | C18DAE | BC36 | C |

C18D60 retains the original word in BC6E. If it is less than 24576 or FDFE.4 is set, BC8A is the constant 8192. Otherwise, BC8A gets `2 × min(A, B) × C`. For factory nodes, this is a positive or zero additive term. R8 receives the sum with BC6E, capped at 65535. When E00BEB = 115, E00C1F = 70 and BC36 = 400, `2 × min(114, 80) × 22 = 3520` is obtained.

## Two multipliers for E00CF3 and coordinate BD5A

C3F8BA reads 0x87D76 from the current coolant temperature through 0x8310E. C3F8CC reads 0x87ECA using E00DFD and descriptor 0x83114. C3F8FE divides the product by 128, rounds down, caps it at 255 and stores it in E00CF3. Both factory curves are constant and yield 128. Therefore, 0x86C84 in the next multiplication retains its value.

C3F8E8…C3F928 computes `BD5A = min(65535, (BC02 × E00C4D) div 200)`. The axis X of the matrix 0x86C84 and conditionally called 0x8786E receives BD5A. You can't show PID 04 percentage here as you would for BC02 direct entry. [Multiplier application and limitation of E00BF9](i414_selectors.md)

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" thresholds \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Thresholds.java
```

The [verification script](../../tools/ghidra/VerifyI414Thresholds.java) verifies the exact SHA-256. Separate fragments with specified inputs are executed. For C18E6C…C18EBA, instead of unsupported PUSH/POP hardware, their bytes are checked and the probe explicitly preserves R7. For comparison the test duplicates the first axis word at 0x3B30. Between the R9 record and the BBC2 constraint, explicit register writes in the p-code and 14 calls are checked. The two interpolators have been separately tested for R9 recovery. The full cycle with hardware events was not emulated. For the three constant tables, different values in the private memory of the emulator are additionally substituted.

```text
I414_THRESHOLDS accumulator=60 thresholds=315 decisions=3780 floors=250 additions=252 factors=80
```
