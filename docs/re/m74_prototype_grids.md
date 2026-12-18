# Preproduction M74 · I414DA01

English · [Русский](m74_prototype_grids.ru.md)

The editor opens 72 grids and 60 curves for the exact file in the inventory.
This report covers 25 grids with u8 cells. Separate analyses cover the following groups.

- [17 grids and four curves](i414_tables.md)
- [Engine speed limit curve](i414_rpm.md) and [coolant temperature sensor](i414_fan.md)
- [Grid 0x865F1 and five more curves](i414_selectors.md)
- [ADC channel 5 curve](i414_channel.md)
- [Five grids with mixed axis widths and seven curves](i414_warm.md)
- [Load multiplier and engine speed substitution](i414_flow.md)
- [Two grids and seven curves in E00C20, BE40 and blending calculations](i414_air.md)
- [Three curves in C2D2, BE40 and BE42 calculations](i414_timing.md)
- [Three threshold grids and five curves](i414_thresholds.md)
- [11 grids and two curves for throttle, intake and vehicle speed](i414_road.md)
- [Two curves in averaging and weighting calculations](i414_clock.md)
- [Two grids and 11 curves in threshold, delay and sum calculations](i414_speed.md)
- [Three grids and a curve in limit and smoothed engine speed calculations](i414_bounds.md)
- [Two grids for upward and downward steps](i414_dual.md)
- [P2138 pedal sensor tolerance curve](i414_adc_faults.md)

[Pedal normalization](i414_pedal.md) explains the scale of 0x8B4CA and 0x8900A.
Another [eight curves](i414_blend.md) contribute to BBFA, BC30 and BF16 calculations.

The code establishes how 71 of 72 grids and all 60 curves are used. These reports follow specific program fragments.

- [Throttle position, intake and diagnostic parameters](i414_air_temperature.md)
- [Engine speed threshold and two throttle calculation branches](i414_warm.md)
- [Stored and current coolant temperature, BC02 calculation](i414_axis_state.md)
- [Correction selection, step limiting and temperature addends](i414_selectors.md)
- [Three E00BEC targets](i414_gains.md) and [E00C20 and E00CFC calculation](i414_singles.md)
- [Target limit and BD52 product](i414_vertical.md)
- [Five 6×7 grids](i414_rect.md) and [three grids with word cells](i414_words.md)

For 0x85D4C the write site is known. Subsequent use remains unresolved.
The [3500…5600 rpm window](i414_window.md) sets a separate bit and does
not restrict reads of this map. To isolate the map in the list select
“без названия” (unnamed) or add `--unnamed` to the `maps` command.

The designation I414DA01 comes from the SHA-256 inventory. No internal
software identifier was found. Selection ignores the filename. The editor
leaves `sw_id` unset, [checks the checksum with a separate algorithm](../CHECKSUM.md#preproduction-i414da01)
and disallows saving.

## From code to table

This version calls C474C8 in place of the production routine that takes
R12. The code before file offset 0x60000 contains 26 aligned direct calls.
R2 receives the descriptor address, R3 and R4 receive the coordinates and
RL2 returns the result byte. Execution at C515B0…C515BB sets DPP0…2 to
0x321, 0x320 and 0x322. The descriptor contains the row count, X pointer,
column count, Y pointer and cell pointer. Both axes consist of increasing
unsigned words. In the byte array the column index varies fastest.

At both C25F2C and C33CBC there are two possible R2 loads.
Descriptors 0x82B70 and 0x82B34 point to 0x84E4C, while 0x82B7A and
0x82B3E point to 0x85A4C. Two descriptors also reference 0x86B04.
This gives 28 references to 25 arrays.

The [engine speed input](i414_rpm.md) is confirmed for all references.
It supplies X rows for 0x86265, 0x86325 and 0x86D44 and Y columns for
the other 22 grids. For grids with a confirmed BC02 input, the editor
displays [PID 04 calculated load](i414_calculated_load.md) beside the
node code. The physical unit of BC02 itself remains unknown.

## Comparison with production I444GI04

For 17 of 25 byte arrays, exactly one grid in the main stock I444GI04
catalog matched dimensions, types, both axes and every cell. The other
eight have no such match. The matches include seven 16×16 grids sharing
axes 0x87232 and 0x87392. For example, 0x85D4C matches
[0x87446 in I444GI04](m74_seventh.md). Call C0D19E is followed by a write
of RL2 to E00D24. Subsequent use of this byte remains unknown.
The [indirect access check](i414_rows.md) has yet to identify a consumer.
The [read at C51D20](i414_page.md) writes the original word back to memory
without computing anything from its contents.
[Block copy checks across 120 images](i414_d24_blocks.md) ruled out two
RAM processing loops in each version. A [search across all four EXTP and EXTS positions](i414_d24_windows.md)
found only writes.

Other formats yielded another 29 matches with I444GI04.
These include grid 0x8534C → 0x849FA and curves 0x86F90 → 0x85310, 0x86FB1 → 0x85640,
0x87CDC → 0x86B5A, 0x87CD2 → 0x86B50, 0x87C7E → 0x84F1C,
0x87A8E → 0x851F7, 0x8B792 → 0x88D0A, 0x8798E → 0x85384, 0x87BE2 → 0x876B4,
0x87EFA → 0x8573C, 0x8B6E2 → 0x8A342, 0x87DDB → 0x85788,
0x87AEA → 0x85750, 0x87B22 → 0x8577A, 0x87ACE → 0x8576C,
0x87AF8 → 0x8575E, 0x8B1DA → 0x8ABDA, 0x8BA58 → 0x8862E,
0x8BA9A → 0x88634, 0x87E15 → 0x857AA, 0x87E69 → 0x8579D,
0x87DCD → 0x8578F, 0x87D76 → 0x85FED, 0x87ECA → 0x85FFB, 0x87DE9 → 0x85087,
0x877DE → 0x85CD4, 0x879BE → 0x84FEE and 0x87292 → 0x85100.
The comparison covers complete axes, types, dimensions and every value.
A match does not transfer names, units or editing permissions from I444GI04.

## From threshold to the sum of four accumulators

The I414DA01 code itself confirms [two roles](i414_factors.md) for 0x84B4C
and 0x85C4C. The first grid contributes to threshold 0xBE78. The second
uses it to update a separate value. On an enabled branch
[event weight 0x88BA2](i414_weights.md) is added to one of four accumulators.

For [0x84F4C and 0x8564C](i414_terms.md) the analysis traces multiplier
selection and an addend in the threshold calculation. [0x84C4C](i414_four.md)
contributes to another threshold at 0xBD26 used in four comparisons.
This establishes roles for six of the seven grids sharing a pair of axes.

`VerifyI414Decision.java` executed the original fragments for 864 combinations.
The probe explicitly links the interpolator call and return. It samples
three diagonal nodes from stock 0x88BA2 with values 19, 62 and 254. After
writing the result to E00CCB it clears the working registers. For each
index 0…3 the probe checks six signal values from −1 to 32767 and thresholds
0, 100 and 32768. Checks cover setting and clearing a bit in E00CC3,
combination with E00CC2, masking via RH6 and separate inhibition of each
channel. Initial accumulator values 65530…65533 exercise overflow. Each
case checks all four words, their sum modulo 65536 and a zero high word.

The probe performs weight lookup, decision against a supplied threshold,
mask application and summation in sequence with shared memory. It omits
the scheduler, code between fragments, call order in a driving cycle and
the physical cause of the event.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" prototype \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyM74Prototype.java
"$GHIDRA_HOME/support/analyzeHeadless" "$work" decision \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Decision.java
uv run pytest tests/test_m74_factory_grids.py -k prototype
uv run opencalib maps images/stock_public/I414DA01.bin
```

Expected Ghidra results are `PROTOTYPE arrays=25 nodes=4140 controls=308` and `DECISION_CHECK 864`.
The first script independently locates direct calls, executes the fragments
from each R2 load to CALLS and invokes the interpolator separately for
every pair of nodes in each descriptor. Repeated references are checked
individually. On a copy of the array in emulator memory it replaces the
bytes with consecutive indices and checks nine row/column combinations
plus inputs (0, 0) and (65535, 65535). This verifies cell order even for
a constant table. The probe leaves intermediate values between nodes,
branch reachability on a vehicle and table purposes unverified.
