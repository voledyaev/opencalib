# I414DA01 · RPM selection, delays and sum limit

English · [Русский](i414_speed.ru.md)

In the [stock catalogue](m74_prototype_grids.md), these 13 tables are available for viewing using exact SHA-256. Offsets prefixed with 0x are counted from the beginning of the file, the remaining addresses are related to C166 memory. The conclusions below are obtained on fragments of the program in the emulator. The physical assignment of ADC channels and the time between calls are not measured.

See also [limitation of E00A4E and smoothing of RPM in 0x8900A](i414_bounds.md).

## Two inputs of the 0x890CA matrix

**Row X** comes from E00DC9. [Diagnostics for this pair](i414_adc_faults.md) identify an internal accelerator pedal code. Its percentage scale remains unknown. C383B0 first copies the previous E00DC6 to this byte. With stock byte 1 at 0x8049C, calls C4C496 and C4C4A6 pass channel numbers 4 and 3 to C374FA. Dispatch table 0x82922 selects C375A6 and C375DC, which extract ten-bit values from E140 and E144. The probe supplies readings as in the [channel 5 test](i414_channel.md). It skips the conversion wait and electrical signals.

| C374FA input | Word | Working byte |
|---|---|---|
| 3 | E00B70 | E00DC2 = (word >> 1) & 255 |
| 4 | E00B72 | E00DC3 = word >> 2 |

In the studied branch, both bytes for discrepancy verification are first limited from the bottom to 60. In E00DEC, the absolute difference is retained after being limited by a signed byte. The limit is 79 when both values are higher than 86, and 35 in other cases. If the limit is equal, an update is allowed. With E00D2E = 0, E00B78 = 1500, the initial flags clear and the counters at an acceptable divergence, C38624…C3862A selects the smaller of two **baseline** bytes. If the limit is exceeded, the old code is retained under these conditions. For example, inputs 102 and 204 get 51. For inputs 102 and 716 at the previous value of 67, 67 is stored. The selected value is seen on X the next time you copy E00DC6 to E00DC9. Other flag states can change the choice.

**Column Y** is given by E00B78. C37DE4 loads [RPM BBDC](i414_rpm.md). When FD68.6 is clear, the same RPM are recorded in E00B78. In another branch, the program can choose the larger of two values if BBDC is above 520 and the second estimate exceeds BBDC by at most 320. The boundaries of 520/521 and the addition of 320/321 are checked. The probe supplied the second estimate after the timer calculation. The axis therefore uses the label “E00B78 code”.

## Smoothing E00DD9

| Array | Call | Role |
|---|---|---|
| 0x890CA | C4404A | Target value for E00DC9 and E00B78, 12×12 |
| 0x8AF60 | C3923C | E00DC9 threshold for a separate comparison with E00B78 |
| 0x8B914 | C4400E | Temperature-based addition with an optional lower limit on coolant temperature |
| 0x8B84C | C44020 | Addition based on E00B78. All eight stock nodes are zero |

For X = 76, the 0x8AF60 curve gives 2800. With any of FD94.15, FD94.14, FD90.13, there is an additional ceiling 1960. FD92.14 is set only when E00B78 **exceeds** the selected threshold.

After C4404A, the high byte of state E00DD9 is subtracted from the target. The difference is multiplied by 255 for a rise or by 28 for a fall. The step is limited to the interval −32768…32767 and is added to the number `256 × E00DD9 + E00DDB`. After limiting to 0…65535, the high and low bytes are written back. To the new high byte, the values of 0x8B914 and 0x8B84C are added, another 5 at FD92.2 and constant 18. No more than 255 gets into E00DD8. Tests checked saturation at 255 for each of the three bytes.

In C4CB62…C4CC12, the FD6A.11 flag is set at E00B78 ≥ 520 and removed at E00B78 ≤ 80. The flag retains its state between the limits. The E00B82 counter grows to 65535 when the flag is set, otherwise it is reset. With FDC4.5 and a counter below 3125, FD92.2 is set. Once the counter reaches 15000, E00DDA stores a temperature of at least 45 °C for 0x8B914. For example, at −30 °C, before the counter reaches 15000, the node gives 13, and after reaching the limit, the code 85 is transmitted to the curve and the additive term is equal to 3.

## Verification of overspeed

The 0x8B326 and 0x8B28A curves use six common coolant temperature nodes over 0x8BA88. The second curve compares only the low byte of the result. The displacement of `@0x0008BA8A` can be compared to both at 0 °C.

| Threshold | Delay | Counter | Flag |
|---|---|---|---|
| C20EFE | C213DE | C571 | FD3A.14 |
| C2DAC0 | C2DBB8 | C574 | FD42.8 |
| C37B00 | C37C6E | C570 | FD5C.12 |

In each pair, RPM at or below the threshold clears the counter and flag. When exceeded, the delay is checked. In the stock file, it is zero in all nodes, the flag is set immediately. At 0 °C, the value of 1000 rpm drops the flag, 1001 sets it. In the sample, the result of the first call is transferred to the comparison site through a stored register or stack. Passage of all intermediate branches is not included in this test.

A single C306 counter receives the C308 limit on the C37D94 branch. In [index E00BED](i414_road.md), a word from the 0x8B302 series is loaded. To this is added the result 0x8BA40 on BBDC (C37DA0). Index 1 at 800 rpm gives 35 + 5 = 40.

## Sum E0077E and lower bound E009F8

| Array | Calls | Application |
|---|---|---|
| 0x8A594 | C2DB7A, C37BBA | Base on E00732 or E007AC after step limitation |
| 0x8A8F8 | C20ECE, C37B24, C39EEA | C37B24 sets the upper limit for BBDC |
| 0x8A534 | C2DC5E, C37CF6, C48D3A, C498FC | Supplement E00780 by coolant temperature |
| 0x8A414 | C37D12 | Alternative additive term E00780 over BF30 |
| 0x8B610 | C1DB76 | Recalculation of the absolute difference between E0077E and C382 |
| 0x89372 | C2DADA | Matrix 8×8 over BF30 and BBDC for separate E009F8 calculation branch |

On the C37B24…C37D5C path, the change in E00732 relative to C30C is limited to steps of 25000 in both directions. Based on the resulting code E007AC, a base capped at 50000 is selected. Two alternatives have been tested for a given FD4C.1. When the flag is set, an additive term is taken from temperature. When clear, BF30 supplies the term. Other branches with substitutions are not excluded. The sum is limited to the word and then the value of 0x8A8F8. For example, for X = 25000, the base is 20000. At −35 °C, 5500 is added. At 600 rpm, the result is limited to 17500, at 6000 rpm, 25500 remains.

On C1DB24, the difference between E0077E and C382 is limited to −32768…32767. Its magnitude supplies X for curve 0x8B610. When the result is above C380 in E0084C, the result itself is written, otherwise it is mixed with C37E with weights 6899 and 58637 and the addition of 32767 before shifting to the right by 16 bits.

R11 is getting [step-limitation result](i414_dual.md). On C2DD5A…C2DD92, the 0x89372 value in E00956 acts as the lower limit for R11 only at R10 > E00956. The upper limit of E00B04 is then applied. For example, with E00956 = 500, R10 = 501 and R11 = 50, 500 is obtained for E00B04 = 65535 and 300 for E00B04 = 300.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
for probe in Speed Ramp; do
  "$GHIDRA_HOME/support/analyzeHeadless" "$work" "check$probe" \
    -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
    -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
    -scriptPath "$PWD/tools/ghidra" -postScript "VerifyI414$probe.java"
done
```

[Speed](../../tools/ghidra/VerifyI414Speed.java) and [Ramp](../../tools/ghidra/VerifyI414Ramp.java) check the SHA-256. For indirect CMP, the C166 model copies data to addresses without a page translation. To check the zero 0x8B28A and 0x8B84C after running the factory data, distinguishable reference values are set only in the emulator memory. For two-channel input, the number selection and extraction of the result are checked, the selection and copying areas are processed separately from the exchange with the peripherals. Check lines

```text
I414_SPEED pairs=36 sources=36 gates=192 floors=144 filters=864 delays=162 holds=36
I414_RAMP_OK nodes=188 sums=37 chains=36 grid=64 clamps=512 deltas=21 direct=7 blends=14
```
