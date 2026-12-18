# I414DA01 · Correction selection and limits

English · [Русский](i414_selectors.ru.md)

The checks below refer to the exact [pre-production image](m74_prototype_grids.md). Array addresses with the prefix 0x are counted from the beginning of the file, command addresses begin with C0…C5. The names in the directory reflect the application of a number in the program. E00C45 corresponds to [throttle](i414_air_temperature.md). To convert the D code into percentages, 100 × D / 255 is used. The physical units of BC02 and output corrections have not yet been established.

## Why the transition between three maps is not noticeable

In the "transition correction" group, there are three signed matrices 16×16. They have the same axes and all 256 cells, although the axes are stored at different addresses. At the same coordinates, the factory values give one result in the entire transition.

| Array | Call | Participation in the calculation |
| --- | --- | --- |
| 0x8574C | C40636 | Initial correction A by default |
| 0x8594C | C40650 | Initial correction B with both FD70.1 and FD6E.6 set |
| 0x8584C | C4066A | Final correction C |
| 0x87C1E | C40618 | Beginning of the transition S in terms of RPM |
| 0x87C7E | C40606 | The width of W is equal to 13 in all 12 nodes |

At 6000 rpm, S is equal to 51 (20%), the upper bound is 64 (about 25.1%). When D of E00C45 is less than 51, the initial correction of P is taken. Above 64 is C. Within the interval, including the boundaries, the result is `C + trunc((P − C) × (S + W − D) / W)` with division rounded toward zero. In the sample, FD86.9, FD8A.9 and FDA2.1 were clear. On entry to C406DC, R9 contained 3. After summation, the signed byte is limited to the −51…80 range.

To distinguish branches, after 28 factory runs in the emulator memory, the last cells A, B and C are assigned −20, 35 and 6. Four flag combinations and all 16 positions from S−1 to S+W+1 were tested. In a separate fragment C5281C, when FDA2.1 is clear, E00BEA receives A. When the flag is set, E00BEA retains its previous value. In BC84, this number is multiplied by 256.

In C19EAC, when FD86.9 was clear, the comparison of D ≥ S for FDF8.13 was checked. The same curves are used in [calculation of the E00BEC target](i414_gains.md). For three start calls and two width calls, all 60 nodes have been checked. Another 52 checks fall on two calls of the 0x8A1A8 curve over the 26 nodes. In C39FA6, the input comes from [0x88402](i414_words.md), in C3C470 from E0091C.

## Mixing signed quantities

C2396E reads A from 0x863E5. C2399A receives C from 0x860E5 and stores it in E00C60. When FDFE.4 is clear, the E00C4C ≤ C condition is checked. At non-zero weight w, the C23A6E call gives the B from 0x861A5. Here sat clamps to −128…127. `M = sat(A + ((sat(B − A) × w) >> 16))` is calculated with an arithmetic shift. At zero weight, A remains. The probe supplies the weight in E806 at entry to the consumer. The conditions of its formation were not checked here.

In C23AE6, the 0x87E2D curve gives the coolant temperature addition from E00C1B. In nodes −31, −15 and −1 °C it is equal to 7, in nodes 20, 51 and 80 °C is equal to zero. E00C5F receives the saturated sum of M and the additive term. R5 receives `sat(E00C5F − C)`. 649 combinations were tested, including equality, inhibition and weights 0, 1, 32768 and 65535. A separate signed curve 0x87DBE is disassembled in [verification of BD52](i414_vertical.md).

## Limitations and coefficients

- In FDF4.14, the C3F6BA call sets a 0x86B84 target multiplied by 128.
  From the previous C2A6 per call, an increase in 20 or a decrease in 263 is allowed.
  Checked the new value in R9, its division by 128 for E007EA and a separate
  recording in C2A6 at site C3F894. Total 192 cases.
- In C3F93A, the multiplier of 0x86C84 gives `min(255, input × cell / 128)`.
  The difference between 200 and this result is stored in E00CF2 modulo 256.
  At FDC2.5, C3F96A reads the limit of 0x8786E, where all cells are equal to 200.
  In another branch, the constant 200 is used. For the given value on C3F9E2
  `E00BF9 = max(E00C5E, min(200, value))` is tested in 1152 cases.
- C058C8 and C0A442 copy the word from 0x847EC to BCB8. In C260DC and C33E64
  the test checked `BC92 = cell × RL6 / 200` at RL6 values 0, 120 and 200.
  C05B0E and C0A5B0 add the 0x85E4C result to two words for BCBC modulo
  65536. Total 110 cases.
- In C4659A, the low byte R3 sets X from E00C24, the high byte sets Y from E00C1B.
  These are [stored and current coolant temperature](i414_axis_state.md) encoded as °C+40. Cell T from 0x865F1 and weight W from 0x86711
  at C46580 give `E00C3E = min(255, 128 + ((T × W + 128) >> 8))`.
  With FD74.9 set the result is 128. Both paths were checked for
  `BCA6 = (BCA4 × E00C3E) >> 8`. Total 289 cases.
- With R10.1 clear, BFD2 retains its value. Otherwise FD50.2 selects R13 when set
  and BC7E when clear. After C3366E, BFD2 contains the low 16 bits
  of the product of the input and cell 0x8A0D4 divided by 128. Tests covered
  all 56 cells, three state sources and three inputs for 504 cases.

## Reproduction

Run from the repository root with the project's C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" selectors \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Selectors.java
```

Line `I414_SELECT switches=92 blends=649 ramps=192 clamps=1152 curves=112 words=110 thermal=289 scale=504` is expected.

The [probe](../../tools/ghidra/VerifyI414Selectors.java) executes snippets of code and connects calls to returns explicitly. To handle CMP via R0 in the C166 model, the 0x8740A…0x87439 axes are duplicated in the 0x340A…0x3439 of the emulator memory. The input states are set separately. The full path through the scheduler, peripheral devices and engine operation are not covered by these checks.
