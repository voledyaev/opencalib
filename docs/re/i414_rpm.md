# I414DA01 · Engine speed and mode-dependent limit

English · [Русский](i414_rpm.ru.md)

Pre-production M74 has two different limits. The word 0x808D8 limits the regulator's setting to 6000 rpm. The word 0x808DA defines the upper cutoff threshold 6500 rpm. The code sets the cutoff flag only **above** the threshold. In two branches, the threshold also depends on the 0x8B4CA curve.

In the editor, only inspection and plots are available for the exact [I414DA01](m74_prototype_grids.md) file. Addresses with the prefix 0x in the calibration description are given from the beginning of the file. The addresses of instructions and working data refer to C166 memory.

## From period to both coordinates of matrices

C19F66 reads the word pair BA6A and BA6C. For a non-zero period, the dividend is obtained from **byte** 40 at 0x8076A and the constant 0xE4DE0. After an integer division in C4ED6E, the result is 37,497,600/period. With FDFE.5 clear and the result above the lower bound, C1A066 stores it in BBDC. Periods 62500, 31250, 12500, 6250, 5768, and 5000 with a zero high word were tested. For example, 6250 results in 5999.

Before each of 26 direct calls to C474C8, the R2, R3, and R4 registers are checked. There's a choice of descriptor in two places. We obtained 28 bindings to 25 matrices. When 840, 3000, and 6501 are substituted in BBDC, one coordinate changes in all cases. At C2383E, C31286 and C315D8, R3 changes, selecting X rows of the 0x86D44, 0x86325 and 0x86265 matrices, respectively. In other cases, R4 changes, i.e. columns Y. The meaning of the second coordinate is not established.

## Curve 0x8B4CA

In C4D8EC, R2 gets the 0x74B6 pointer to the 0x834B6 descriptor. R3 receives word E00732. The C4D8F8 call transmits them to the C4F93E interpolator, which returns the word to R2. Both sequences are composed of u16.

| Input at 0x8B2EA | 0 | 10000 | 20000 | 30000 | 40000 | 50000 |
|---|---:|---:|---:|---:|---:|---:|
| Result: rpm | 1216 | 2200 | 3200 | 3700 | 3700 | 3700 |
| Related byte E00C18 | 0 | 51 | 102 | 153 | 204 | 255 |

In three fragments, the store of word E00732 in C1D10A, C48D60 and C49922 is accompanied by the calculation of the byte E00C18. For verified inputs, it is equal to `min(255, (word × 42799) >> 23)`. The last two probes apply the 50000 limit from 0x802E2 first and skip the intermediate R8 selection. The first probe runs with FDD6.5 clear. For each fragment, 12 inputs including 49999, 50000, 50001 and 65535 are checked. The interpolator gets the full word. The X nodes correspond to 0, 20, 40, 60, 80 and 100% of the internal [normalized pedal position](i414_pedal.md) scale. The connection with the mechanical movement of the pedal is not measured.

## How to choose a threshold

In C4D8FC…C4D932, priority is given to FDA6.7. The word 0x80508 is equal to 1700 and the 0x80506 correction is equal to zero. The following limits apply to an input of 10000.

| FDA6.7 | FDC2.2 | Selected value of U | Setpoint | Cut-off threshold |
|---|---|---|---:|---:|
| 1 | either | minimum of result and 1700 | 1700 | 1900 |
| 0 | 1 | curve | 2200 | 2400 |
| 0 | 0 | 65535 | 6000 | 6500 |

In E009E0, the minimum of U and 6000 is recorded. In C409AA, BBDC is subtracted from this setting, the difference comes in E00AB0. In E009E4, the sum of U and 200 from 0x8034C is written with saturation up to 65535. FDCE.11 is set if BBDC is larger than the smaller of E009E4 and 6500. Checked all four flag combinations at six nodes, three intermediate inputs and above the last node. For each case, tests cover equality and a value one unit above the threshold.

Another 33 trials with U equal to 4200, 6200, and 65535 test the limits, difference, and jumps in the four C3D3D4, C3D60C, C3DED6, and C3E54E handlers. With BC0C equal to 20 and other inhibits removed, the choice between BCLR and BMOVN is checked before the output command is executed.

## Reproduction

Run from the project root using Ghidra with C166 and EXTP support.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" rpm \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Rpm.java
```

Expected output is `I414_RPM periods=6 limits=33 grid_inputs=84 curve=80 writers=36`. The [VerifyI414Rpm.java](../../tools/ghidra/VerifyI414Rpm.java) script checks SHA-256 and executes fragments of the original instructions with specified memory contents. Calls and returns between the individual fragments are explicitly connected. The speed scale is set according to the calculation from the period, the regulator, four channels and comparison with the production axes. The frequency of the timer, the conditions for switching on modes and the operation on the engine on the bench were not checked.
