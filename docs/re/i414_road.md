# I414DA01 · Throttle, intake air temperature and RPM to road speed ratio

English · [Русский](i414_road.ru.md)

The [stock image](m74_prototype_grids.md) has 11 additional matrices and two curves available for inspection. X selects rows and Y selects columns. Addresses starting with 0x are file offsets. Instructions and working data use C166 memory addresses.

## RPM on X

C484AE calls read a word using a word and a byte as coordinates. X comes from [BBDC](i414_rpm.md), Y comes from [E00C45 or E00C1C](i414_air_temperature.md).

| Array | Size | Calls | What's tested |
|---|---|---|---|
| 0x867A2 | 8×8 | C2CE10 | Lower boundary E00A26 |
| 0x86822 | 8×8 | C2CE32 | Upper boundary E00A24 |
| 0x89D28 | 6×6 | C054FC, C0A10C | Base by RPM and intake temperature |
| 0x8B4D6 | 6 | C05510, C0A120 | Addition by RPM through C4F93E |

In C2CDEE…C2CE5A, the pair of values R8 and R9 is ordered. FDCC.0 is equal to one when this interval overlaps the interval defined by the bounds. On the first node 500 rpm and throttle code 9 (about 3.5 %) the segment is equal to [19, 200]. One point 18 gives zero, 19 and 200 give one, 201 gives zero. Both orders of reference values have been checked. The physical unit of the boundary is unknown.

The base and the additive term use a single 0x8B3CE axis. The Y base codes are 40…120 by 0x8BAE2, which corresponds to 0…80 °C at the inlet. At 600 rpm and 0 °C, the stock sum is 3900 + 1115 = 5015. FDF6.5 leaves 3900. In both implementations, there is a carry check that saturates the sum at 65535. Factory nodes do not reach saturation.

## Throttle on X and RPM on Y

All five matrices have a size 16×16. For each factory node, the call and the immediate use of the result are checked. Specific values without a confirmed scale remain codes.

| Array | Calls | Action |
|---|---|---|
| 0x8554C | C0C2D0, C1F2BA | The input of R6 or R8 is multiplied by the byte of the cell. After dividing by 128, the low word enters BC38 or BC36, respectively. BC36 was traced to [PID 10](i414_air_temperature.md). |
| 0x84D4C | C4F262 | Zero cells (192 of 256) and FD86.9 or FD8A.9 flags lead to E00C0B reset, BC2E gets 5, BBFC gets 65535. The 1…64 codes pass through C615 and C614. If the code has changed and the coolant temperature is not higher than 120 °C, C4FBE0 writes it in E00C0A |
| 0x8504C | C1B30E | On the C28C7C…C28C9E portion, the full E00C5D code is copied to E00CBE, the four lower bits to E00CBF |
| 0x8514C | C1B35A | The E00CBD index equals `(min(7650, BBDC) × 4369) >> 18`. From a series of 0x84A4C words, the base is selected. BE68 receives `min(65535, (base × cell) >> 7)`. |
| 0x88AA2 | C1BAAA | The throttle is saved in the local byte on C1B8FC. The intermediate word is `((R8 × cell) >> 4) & 65535`. After multiplying by a second byte and shifting to the right by seven, the low word enters BD1A |

For 0x8554C on the first path, preservation of BBDC across the call to C54472 is checked. Factors for checking arithmetic are set separately. For 0x84D4C, the transmission of the changed code at temperatures 120 and 121 °C has been checked. The coincidence of the range with the [0x86AC3](i414_clock.md) axis does not prove the relationship between the two.

## Selecting a row by speed

C2BFD8…C2C034 and C44E00…C44E5A store the integer mean of three previous words and one new value in E00880. History starts at C3C8 or C3AA. With FDFE.5 set only the new term becomes zero. In the tested cases with this flag clear the new term equals the low word of 37,497,600 divided by the period. C4AE60…C4AED4 computes X as `min(255, E00880 div E00C1E)`, using speed E00C1E in km/h. Zero speed gives X = 255. The code stores X in E00C3F.

At X ≤ 15, the E00BED index is immediately zero. Otherwise, C4AEB4 calls C4FBE8 for the 0x87DE9 curve with nodes 0, 27, 34, 47, 67, 120, 255. The index is equal to `((cell + 5) × 51) >> 9` for factory values. All 256 input codes have been checked, including the curve bypass.

| X | E00BED | Row in the editor |
|---|---:|---:|
| 0…15 | 0 | 1 |
| 16…29 | 5 | 6 |
| 30…39 | 4 | 5 |
| 40…55 | 3 | 4 |
| 56…88 | 2 | 3 |
| 89…174 | 1 | 2 |
| 175…255 | 0 | 1 |

At E00880 = 2000 and speed 50 km/h, the code 40 gives the fourth row. The link between the index and the actual gear has not been established. The three 6×7 matrices use this index for X and BBDC for Y. They have separate copies of the same axes. At both sites of each matrix, C476F6 is followed by `min(255, ((cell × weight) & 65535) >> 7)`.

| Array | Calls | The result |
|---|---|---|
| 0x8A31A | C07086, C2D636 | E00D5B. In the second case, this value is divided by R8, the quotient is written in E00984 |
| 0x8A2C6 | C07194, C2D758 | Value in R6 |
| 0x8A398 | C0725A, C2D7F2 | E00D5C |

### Limits of emulation

For periods 6000, 15000 and 65535, the short branch C4ED6E ran. For the 66000 period, the C166 local model yielded zero instead of 568. In the long branch after NEG R10, the SHR instructions in C4EDA6, C4EDAC, and C4EDAE receive the 16-bit representation of a negative number. In an additional check, only the four lower bits of the counter are taken for these three instructions. The R10 is then restored. Under this condition, the result matched integer division for 65536, 66000, 75000, 131071, 131072, 37497600 and 37497601. It's a test of the shift model hypothesis. It wasn't checked on the ECU. Curve checks and matrices specify E00880 and E00BED separately and are independent of this correction. The emulator also reproduces the values of the axes at untranslated addresses for comparison instructions in C4F93E and C4FBE8.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
for probe in Road Ratio; do
  "$GHIDRA_HOME/support/analyzeHeadless" "$work" "check$probe" \
    -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
    -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
    -scriptPath "$PWD/tools/ghidra" -postScript "VerifyI414$probe.java"
done
```

[Road](../../tools/ghidra/VerifyI414Road.java) and [Ratio](../../tools/ghidra/VerifyI414Ratio.java) check SHA-256 before execution. Check lines

```text
I414_ROAD intervals=384 sums=144 scaled=512 indices=384 gains=256
I414_RATIO_OK means=80 knots=7 ratios=267 indices=[0, 1, 2, 3, 4, 5] grid_outputs=510 saturated=4
```
