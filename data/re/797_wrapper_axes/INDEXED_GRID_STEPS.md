# 797 — strides and bounds in two data address expressions

English · [Русский](INDEXED_GRID_STEPS.ru.md)

All 378 [two-word reads with an indexed near base](INDIRECT_GRID_BASES.md) were analyzed across
42 factory SHAs. In every case the first word is read at `base + 2 + 18 × row + 4 × column` and
the second two bytes later. The two working base constants found per image lie exactly 90 bytes
apart. In B120EQ16 with initial DPPs they give 0xBC236 and 0xBC290.

| Index derivation | Sites | Established range |
| --- | ---: | --- |
| Two reads of a working byte, shift and mask | 42 | Row 0…63, column 0…3. Bounds hold even if the byte changes between reads. |
| Two working words, local paths bounding both counters | 210 | Row 0…4, column 0…3 on those paths. A path from reset or comparison alone cannot bound all inputs. |
| Two working words, only column locally bounded | 42 | Column 0…3 on the identified path. Row limit unknown. |
| Two working words, no established local bounds | 84 | Full address unknown. |

In the byte form the row comes from a two-bit right shift and the column from mask 3. This
gives 256 combinations for each possible base. In the word form code multiplies the column by
four and the row by eighteen as `2 × (8 × row + row)`. The RAM counters are independently
cleared and incremented. Each SHA has nine local comparisons with unsigned branch conditions
for each bound, 4 for columns and 5 for rows.

To associate bounds with a read, Ghidra checks paths from a reset or taken comparison branch to
the start of the expression. The search extends 512 bytes in either direction per site. A call,
indirect jump, page change or unverified memory write ends a path. Two comparisons in the same
program therefore cannot by themselves establish both indices. A conditional path establishes a
bound only when its branches are followed. The eight JSON lists correspond to the eight word
sites in discovery order. The low two bits of each result describe the column and the next two
describe the row. Value 0 means no established bound, 1 a reset to zero and 2 a taken branch
enforcing a strict upper bound. An empty list means no suitable local path was found. Actual
ECU inputs were unmeasured. [Paths by image](indexed_grid_paths.json)

All four bytes of each pair were checked for both known constants and established ranges. The
5×4 domain yielded 40 distinct pair starts per image and 64×4 yielded 276 because some
addresses coincide across bases. All bytes are in calibration ROM under initial DPPs. None
overlaps any of **1040** distinct previously confirmed vector slots, even by one byte. Factory
offset/page and associated calibration object address were rechecked in each known slot as a
control. Overlap remains possible for unknown indices or other working bases. Stride 18 and
spacing 90 are consistent with five records of four pairs after an initial two-byte field. The
byte expression maximum of 63 reflects index width. Actual table length remains unknown.
[Geometry and address checks](indexed_grid_steps.json)

```sh
uv run python tools/audit_797_indexed_grid_steps.py
uv run python tools/audit_797_indexed_grid_steps.py --headless PATH/TO/analyzeHeadless --jobs 3
```
