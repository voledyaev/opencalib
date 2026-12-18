# I414DA01 · Two RPM scales and calculation bounds

English · [Русский](i414_bounds.ru.md)

The four [pre-production](m74_prototype_grids.md) tables are available for viewing by exact SHA-256. Table addresses are listed from the beginning of the file. The values of the cells are unsigned, two bytes each. The physical unit of results has not been established. Inputs and individual sections of the program are checked in the emulator.

| Cell data | Descriptor | Nodes | Call | What's tested |
|---|---|---|---|---|
| 0x88002 | 0x82DB4 | 16×16 | C39EB0 → C47D64 | X from E00A3C, Y from current BBDC RPM |
| 0x8A8E0 | 0x831D4 and 0x834E0 | 12 | C21204 and C39CEC → C50B94 | Threshold and limit by BBDC |
| 0x8900A | 0x82BFC | 12×8 | C20FF4 → C47D64 | X from E00732, Y from smoothed E00AE4 RPM |
| 0x892F2 | 0x82C06 | 4×16 | C211E6 → C4829C | Two byte axes and lower boundary |

## Why the value of 0x88002 may not reach the output

In C39E92…C39EA6, the value stored in E00A48 is subtracted from E00A4C. Negative differences are clamped to zero. The resulting X is written in E00A3C. The code stores the matrix result in E00A46 and the 0x8A8E0 result in E00A44. The smaller one passes through C3DC to E00A4E.

| X at 600 rpm | Cell | Limit | E00A4E |
|---:|---:|---:|---:|
| 1815 | 7250 | 7700 | 7250 |
| 2355 | 8000 | 7700 | 7700 |

After further computation of R8, the stock zero byte at 0x80529 causes C39F40 to load E009F8 into R8. The minimum is recorded in E00A4E. In 424 of 768 input combinations, the R8 value before the substitution differed from E009F8. This is a test counter, the frequency of such an event on the vehicle is unknown. Under the tested conditions for variant 8 of C4A3C0, setting FD9E.12 gives E0077E = 0. When the bit is clear, the upper limit [0x8A8F8](i414_speed.md) for E009F8 acts, in particular 17500 at 600 rpm.

Elsewhere, C21204 reads the same 0x8A8E0 curve. When FDB8.4 is clear, the R1.1 bit is set if R10 ≥ 30000 and at least one of the two conditions is met - E009C4 ≥ threshold or R0.0 is set. For each node, equality and deviations per unit in both directions at both thresholds are checked.

## How to read 0x8900A

With stock 0x80323 = 0, [scale E00732](i414_pedal.md) is used. The 25000 code corresponds to 50 % of the internal scale. At Y = 800 the result is
47253. For a transition from 800 to 864 rpm one step adds
(864 − 800) × 4/256 = 1. The column is selected by E00AE4, the fractional residue is stored in the state of C11C and C11E. Therefore, filtering for a direct BBDC axis does not show this table.

The result before smoothing is recorded in E00AE6. For a value below C316, the proportion of difference 128/256 is used, otherwise 51/256. With FD90.9, the result is taken directly. Both the site to C21082 and the state transfer from C21606 were checked separately. Tests used an integer previous state. The interval between calls is unknown.

## When 0x892F2 is in effect

With a zero word at 0x80276, R3 receives E00DFD in its low byte and coolant temperature E00C1B in its high byte, encoded as °C + 40. For X = 77 at −35 °C, the cell is equal to 7000. R8 receives the larger of this value and R10. With stock word 0x80288 = 0, the C20F68…C20F75 section clears R1.8. C213B6 then loads another value into R10. In the C213FE…C2144B portion, all eight combinations of the three input bits have been tested. For each of the 64 nodes, values were taken one unit below the boundary, exactly at the boundary and one unit above. Instead of a second source in R10, 12345 was given to distinguish branches.

| FD3A.14 | R1.0 | FD2A.13 before selection | What's recorded in E00A8C |
|---|---|---|---|
| 1 | either | either | New value of R10 |
| 0 | 1 | either | Maximum from R8 |
| 0 | 0 | 0 | Maximum from R8 |
| 0 | 0 | 1 | New value of R10 |

Branches with a maximum set FD28.11. The input calculation and the selection area were checked separately. The reachability of combinations on the engine has not been tested. The E00DFD search also shows [curve 0x87ECA](i414_thresholds.md). All five values are equal to 128.

## Reproduction

Run from the project root with Ghidra 12.2 and the [C166 module](../REVERSE.md).

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" checkBounds \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Bounds.java
```

The [verification script](../../tools/ghidra/VerifyI414Bounds.java) compares SHA-256, uses copies of data for indirect CMP without page translation in the C166 model, and executes snippets with specified inputs. Check line

```text
I414_BOUNDS limits=768 gates=216 pedals=1152 floors=192 routes=1536 substitutions=424
```
