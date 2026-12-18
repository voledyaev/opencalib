# I414DA01 · RPM window next to matrix 0x85D4C

English · [Русский](i414_window.ru.md)

**The matrix is calculated with both open and closed windows.** Upon reaching C0D172, the code sets R8.1 under the strict condition `3500 < BBDC < 5600`. The lower boundary is in the file word 0x8028E, the upper boundary is in 0x806AA. Exactly at 3500 and 5600 rpm the bit is reset. Address BBDC is verified as [the engine speed signal](i414_rpm.md).

C0D18E records the bit. Immediately thereafter, C0D192…C0D19E passes C474C8 the same descriptor 0x82EA4, X from BC02, and RPM from BBDC to Y. C0D1A6 records the returned byte in E00D24. There is no conditional transition in this area between calculating the bit, calling and writing. This holds once execution reaches this site. The frequency of calls on the vehicle was not measured.

The emulator tested 600, 3499, 3500, 3501, 4500, 5599, 5600, 5601 and 7500 rpm at X=180, 1000 and 2700. Each of the 27 pairs is repeated with the thresholds changed **only in emulator memory** so that at the same coordinates the bit is changed to the opposite. In all 54 cases, R8.1 has been preserved through the interpolator, and the code wrote E00D24. In each pair, the same result was recorded. The dependence on coordinates is visible at the factory corners:

| X from BC02 | 600 rpm | 7500 rpm |
|---|---:|---:|
| 180 | 12 | 11 |
| 2700 | 49 | 25 |

## First reading of R8.1 after writing E00D24

Following direct control-flow edges from C0D1AA to the first explicit reference to R8.1 covers 1148 positions, including three direct call targets. C0DE3C changes the neighbouring bit R8.2. For R8.1, the graph gives three possible first checks: C0DE58, C0DEFE, and C0DF20. The graph allows both sides of each conditional branch without enforcing consistency between repeated checks of the same inputs.

With stable inputs, execution gives a narrower result. In the range from C0DE3C, both states of R8.1 and all 32 combinations of FDB0.4, BFFE.0, FDBC.8, FD3C.1 and FD90.3 are crossed. The first read occurred at C0DE58 in 4 of 64 cases and C0DF20 in the remaining 60. C0DEFE was not the first in this situation. All three instructions are jumps when R8.1 is clear. C0DE58 in this case jumps to C0DED4; On C0DF20, the reset bit leads to C0DF2E, where R4 gets zero. There are additional conditions for the set bit. The frequencies of combinations in the sample are not the frequencies of the engine modes.

Information about R8.1 describes a separate branch of calculation. The physical meaning of the cells of the matrix and the use of its output byte in the application calculation remain undetermined. [Recording the result](i414_weights.md) · [Indirect reading and restoring words](i414_page.md)

## Reproduction

Factory SHA-256 is checked before execution. Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" window \
  -import images/stock_public/I414DA01.bin -noanalysis -loader BinaryLoader \
  -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra \
  -postScript VerifyI414Window.java
```

The expected output starts with `I414_WINDOW_OK runs=54`. Graph traversal reports `instructions=1148 helper_targets=3`. The matrix lookup and subsequent branch tests use separate emulator state snapshots.
