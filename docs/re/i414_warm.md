# I414DA01 · RPM threshold, temperature and throttle

English · [Русский](i414_warm.ru.md)

In the [pre-production image](m74_prototype_grids.md), five more matrices with different axis widths and seven curves were tested. Input scales follow the studies of [RPM](i414_rpm.md), [coolant temperature](i414_fan.md), [stored temperature](i414_axis_state.md), [throttle](i414_air_temperature.md). Addresses beginning with 0x are file offsets. C… indicates the address of the instruction.

## The threshold of the FD74.9 mode

C4A4B6 reads from **0x87092** the speed threshold at the current coolant temperature. At nodes −35…75 °C the threshold is 800 rpm, at 85 °C - 815, at 95…115 °C - 830. When FD74.9 is reset, the block is skipped. When the flag is set, the program compares the threshold to BBDC. Equality or excess resets FD74.9, FD82.8 and FDFE.11. At lower speeds, the following calculations are performed.

| Call | Curve | What's tested |
|---|---|---|
| C4A504 | 0x8B854 | The input is the current coolant temperature. Codes in nodes are equal to 0 or 4 |
| C4A516 | 0x87ABE | Input BBDC. Signed additions from −8 to 11 |
| C52A70 | 0x87A8E | On the path from C4A576, coolant temperature sets initial E00BEC. BC12 receives the same byte × 256 |

The sum of the first two results is limited to the −128…127 range. E00BEA receives the byte and BC84 receives its product with 256. For example, at 20 °C and 480 rpm, 4 + 0 = 4 is obtained. In BC9C, the threshold is maintained. For FD82.8, a separate comparison is made with 400 rpm for the word 0x8071C. The test skips the intervening call to C54D50. The 0x83366 descriptor is transmitted from the calling code. A link to a specific engine mode has not been established.

## Preserved coolant temperature

When FD74.9 is reset, BCA4 is calculated before [scale-up BCA6](i414_selectors.md). Three tables are involved in this calculation.

| Address | Call | Inputs and stock values |
|---|---|---|
| 0x86681 | C46554 | X is the stored coolant temperature, Y is BCA2. Cells 0…192 |
| 0x86E9A | C465F2 | X - BC02, Y - stored coolant temperature. All 48 cells are equal to 128 |
| 0x87C06 | C46604 | At the stored coolant temperature, all 12 nodes give 64 |

In the case of factory multipliers, `BCA4 = 8192 + 32 × cell 0x86681` is obtained. With FD74.9 set, BCA4 is equal to 8192. In the sample, the final multiplier is set to 128, so BCA6 is equal to half BCA4. The physical units BCA2 and BC02 are unknown. The order of the cells of the constant arrays is checked by different values in the emulator memory after checking the original data.

On a separate path, with FD74.9 set and FD90.8 clear, the C4B06A call receives the V code from **0x8B792** at the stored coolant temperature. With both flags set, V is equal to 64. In E00CD9, V is recorded, in C3CE, V × 256 is recorded. With stock multiplier 186 from 0x8082E, E00CDA receives `min(255, 64 + floor(max(0, V − 64) × 186 / 128))`.

## One matrix, two ways of reading.

In **0x85B4C**, both procedures receive X from E00C45 (throttle position), Y from BBDC (rpm). At 600 rpm, the first two rows are 23 and 39. At intermediate throttle code 2 the result is **23** via C437E2 and **29** via C4CD8E. The input of the **0x8798E** curve also differs.

| Branch | Matrix | Multiplier | Further application |
|---|---|---|---|
| C437E2 | 0x82B20, step selection | C437F4, coolant temperature | In R12, before C4381A, the product of the cell, multiplier and byte E00DFD is moved to the right by 10 |
| C4CD8E | 0x82B16, interpolation | C4CDA0, air temperature at inlet | The product of the cell and multiplier serves as a divisor |

The first result is in [choice BBFC](i414_axis_state.md). In the second branch for BC02 = 2700, the division of 2700 × 1024 by the product is tested with the fractional part discarded and the restriction from above to 255. At zero divisor, a separate path gives 255. The code stores the byte in E00D1D and updates the minimum and maximum in E00C07 and E00C08. In a zero divisor run, the first cell was replaced only in the emulator memory.

**0x868A2** by C0A22A also gets throttle and RPM. BCB6 receives the result multiplied by 128. The entire first row at zero position is zero.

**0x89768** uses the current coolant temperature and RPM. C3A122 and C3C5C2 have the same matrix. For a given signed deviation of D in R13, the C3A19C and C3C63C consumers retain D in E007A2, and in E0079C, `floor(D × cell / 8)` with a restriction of −32768…32767. The origin of the deviation at the entrance of these sections has not been established.

## Reproduction

[The first probe](../../tools/ghidra/VerifyI414Warm.java) checks the boundaries, initialization and stored temperature. [The second probe](../../tools/ghidra/VerifyI414Load.java) checks the reading of all nodes, two different temperatures at the same curve addresses, and an intermediate input. For CMP, through a pointer in the C166 model, some axis data is duplicated into untranslated memory. Calls and returns are explicitly linked. Fragments are executed with specified inputs, without scheduler or peripheral emulation. The results do not confirm the behavior of the vehicle.

Run from the project root with the C166 module.

```sh
work=$(mktemp -d)
for probe in Warm Load; do
  "$GHIDRA_HOME/support/analyzeHeadless" "$work" "$probe" \
    -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
    -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
    -scriptPath "$PWD/tools/ghidra" -postScript "VerifyI414$probe.java"
done
```

Expected lines

```text
I414_WARM markers=60 gates=96 sums=128 initial=16 stored=145 scaled=18
I414_BETWEEN step=23 interpolated=29
I414_LOAD throttle=128 products=257 ratios=257 gains=896
```
