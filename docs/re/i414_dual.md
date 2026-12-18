# I414DA01 · Limiting the step toward target E00782

English · [Русский](i414_dual.ru.md)

The two signed matrices set how much E0097A can change in a single update. Tests ran the stock I414DA01 code in a C166 emulator. The physical unit of step, cycle duration and effect on the vehicle have not been established.

## How to read maps

The C2DCA2…C2DCD8 section records the target from R10 to E00782. Both paths call C47A34 from the same C2DCD4 address. The branch selects the descriptor in R2 before the call. Addresses with the prefix 0x are listed from the beginning of the file.

| Conditions | Cell data | Descriptor | Axis X | Axis Y | An example from the first node |
|---|---|---|---|---|---|
| Target no lower than C320 | 0x89272 | 0x82C1A | 0x8AF80 | 0x8AE20 | At X = 1500 and 600 rpm step +628 |
| Target below C320 | 0x893F2 | 0x82C24 | 0x8AE60 | 0x8AEF0 | At X = 2500 and 1000 rpm step −500 |

Both matrices are 8×8, the column changes faster. R3 gets E00812, R4 gets [RPM BBDC](i414_rpm.md). The axes are unsigned, and the result in R2 is processed as signed. For example, on `opencalib maps file.bin --at @0x893F3`, a second byte of the first word with a value of −500 is visible. From row six onward the step is −2500.

## What happens after reading

1. C2DCD8…C2DD1C compares the step magnitude with the distance from C320 to the target.
   If the step is smaller, the code adds the signed result to C320 and clamps it
   to 0…65535. Otherwise it takes the target directly.
2. When `C320 ≤ target < C322`, the code sets FDA4.6 and retains C320.
   For example, with an attained value of 10000, previous target 13000 and
   new target 12000, the value stays at 10000. If the previous target was
   12000, the first node of the rising matrix gives 10628.
3. C2DD48 stores the result in E0097A. The code adds R8, saturating
   at 65535. It then applies the [conditional lower bound 0x89372 and ceiling E00B04](i414_speed.md)
   to E009F8.
   C2DF1A…C2DF22 saves the target in C322 and the attained value before
   the addition in C320 for the next call.

## Where does X come from?

With stock byte 1 at 0x80274, C34496 and C344BA read ADC 10 and 11 in E00738 and E00736. Controller C374FA transfers control to C376E2 and C37718, ten bits are extracted from E040 and E148, respectively. [Diagnostic branch](i414_adc_faults.md) connects this pair to throttle sensors. A PID 11 percentage reference for E00812 has not been established.

C2AA76…C2AB44 calculates two estimates. When FDDA.9 is clear, the differences E00830 − E00736 and E00738 − E00832 are used, when set, E00824 and E00822 are used instead of E00830 and E00832. Negative differences are replaced by zero. Once multiplied by E00828, bits 8…23 are taken and the result is limited to 50000 at the top. The first estimate U goes to E00744, the second V in E00742.

| FDDE.2 | FDDE.0 | Value stored in E00812 at C2AB80 |
|---|---|---|
| 0 | 0 | A half-sum with the discarding of a fractional part. The first term U or V for FDDC.15, the second term V or U for FDDE.1 |
| 0 | 1 | V |
| 1 | 0 | U |
| 1 | 1 | Previously calculated R3. The probe supplied 1234 |

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" dual \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Dual.java
```

[VerifyI414Dual](../../tools/ghidra/VerifyI414Dual.java) checks SHA-256. The selection of inputs and processing of maps are checked by individual fragments. The words of the ADC result are substituted without waiting for the peripherals. For example, in the first node of both matrices, the result of calculating X from ADC readings is stored in memory. With the reference values 900 and 100, the values of 125 and 875 with the coefficient 15360 give the code 1500, and 150 and 850 with the coefficient 12800 give 2500. For other nodes, X is set separately. All 128 nodes were checked, including distances one unit below the step, equal to and one unit above it, retention and state recording. To distinguish the identical rows and check saturation after factory data, labels are used only in the emulator memory.

Expected output is `I414_DUAL inputs=311 steps=842`.
