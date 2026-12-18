# I414DA01 · Additional matrices and how corrections are applied

English · [Русский](i414_tables.ru.md)

In addition to [25 matrices u8](m74_prototype_grids.md), 17 matrices and four curves have been tested. The data is tied to the exact SHA-256 I414DA01. Calibration addresses are file offsets. Instruction and working variable addresses refer to C166 memory.

| Interpolator | Type X and Y | Cell | Matrix | Direct calls |
|---|---|---|---:|---:|
| C4459A | u16 | s8 | 9 | 11 |
| C47E72 | u16 | u16 | 7 | 11 |
| C45BDA | u8 | s8 | 1 | 1 |

For the first two interpolators, R2 sets a descriptor, R3 a row, and R4 a column. The values of X are in rows, Y in columns. All 22 calls are tested on substitutions 810, 3000 and 6400 in BBDC, R4 contains RPM in all cases. Specifically, in C2396E they come from R14. For C17220, both branches of FDFE.4 have been tested with BBDC reading in R11 and transmission in R4. Here, 0x87112 uses the same operating quantity as [basic matrices](i414_rpm.md).

In C45BDA, two bytes of R3 are the coordinates of a single matrix of 0x89D70. For this axis call, their sources and calculation are checked separately.

## Coolant temperature correction

When selecting a C40680…C406F8 branch, the code consistently uses three tables.

| File | Descriptor | Call | The result |
|---|---|---|---|
| 0x89D70 | 0x82CD8 | C406B0 | Signed correction T |
| 0x89DF0 | 0x82CE2 | C406CA | Unsigned weight W |
| 0x8534C | 0x82CEC | C406F8 | Signed term B |

RL3 receives [air temperature code](i414_air_temperature.md) from E00C1C. RH3 receives [coolant code E00C1B](i414_fan.md). The axis X starts with 0x8B944, Y with 0x8B934. The columns correspond to −30, 0, 20, 40, 60, 95, 105 and 115 °C. With X equal to 10 (−30 °C), the last column yields −11. The weight of 255 retains −11 because the arithmetic right shift by eight rounds the product down. The weight of 0 completely excludes T.

To the sum of the three signed bytes E00BE6, E00BE9 and E00BE8 is added `(W × T) >> 8`. On the verified branch, when FD86.9 is set, B is added at C4078E. First, byte addition occurs. The signed result is then limited to the bottom of −51 and the top of 80 over 0x8077A and 0x8078D. The C50EE6 function translates the target into 1/256 counts and limits the change in BC84 in one call to +250 or −2560 counts. E00BEA receives the high byte of the result after the restriction. The sample starts with BC84 equal to zero.

Tests covered each of the 64 nodes of 0x89D70 with four weights (0, 71, 163, 255) at 5370 rpm and three initial sums (−90, 0, 90). Total 768 options. Calculation branch confirmed. The physical unit of the result is unknown.

## Choosing a goal and limiting a step

The two routines at C25EFE and C33C8E have the same choice. With FDC0.10 = 1 and FDC0.14 = 0, 0x84E4C is chosen with a constant value of 200, otherwise 0x85A4C with 154…200 values. The first branch reads the previous value of C568, the second C567. When FDC0.10 is clear, E00C4E receives the target directly. When the bit is set, the step limit applies.

| Direction | Table | Descriptors | Calls |
|---|---|---|---|
| Down | 0x87CDC | 0x8313E, 0x83102 | C26182, C33F22 |
| Up | 0x87CD2 | 0x83144, 0x83108 | C261AA, C33F4A |

Both curves depend on RPM. The lower limit is equal to the previous value minus step down with saturation to zero, the upper - the previous value plus step up with saturation to 255. 96 combinations of two fragments, four states of flags, two nodes and six previous values were tested. The physical meaning of the target is not established.

## Sum E00C39

C25FA6 and C33D1C calls select one 0x864A5 array via 0x82B84 and 0x82B48. The code adds the 0x8BB3F result for coolant temperature to the signed result, then adds the 0x87CFA result for E00BEB. After each addition, the −128…127 limit applies. For 0x8BB3F, the descriptors 0x8312C and 0x830EA, for 0x87CFA, 0x8311A and 0x830DE. Both curves are read via C4F9B2. 180 standard combinations and four substitutions of limit values in the memory of the emulator are tested. For all four curves from the last two sections, 70 nodes have been checked, taking into account both copies of the descriptors.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" tables \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Tables.java
```

Expected result `I414_TABLES arrays=16 bindings=66 nodes=3742 choices=96 sums=184 controls=198 weighted=768 curves=70`.

The arrays, bindings and nodes counters cover two interpolators with u16 axes. For each descriptor, nine nodes with markers in the emulator memory are additionally checked. The matrix with u8 axes is tested in weighted. The [script](../../tools/ghidra/VerifyI414Tables.java) executes individual sections of commands with a given memory. Calls and returns are explicitly linked. The probe saves and restores R7 explicitly because the model does not implement PUSH and POP for R7. To read the first node directly through R0, the original word is duplicated at the logical address 0x3530. The scheduler, intermediate sections of the code and the operation on the engine were not checked.
