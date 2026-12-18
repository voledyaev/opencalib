# Bosch 797 — step selection on two unsigned axes

English · [Русский](FLOOR_GRIDS.ru.md)

On each axis, function 0x238C8 in B120EQ16 selects the last point at or below the input. Inputs
below the first point select the first and those above the last select the last. Equality with
an internal point immediately selects it. The function returns one byte cell without blending
adjacent values. Input coordinates are the low bytes of r14 and r15. Returned word r4 contains
the zero-extended byte.

The first two descriptor bytes give row and column counts, followed in order by ascending u8
row points, u8 column points and u8 cells. The cell address is the start of the values plus the
row index times the column count plus the column index. In the reference image, comparisons and
row search occupy 0x238D8..0x238FA, column search 0x238FE..0x23922 and address calculation and
read 0x23924..0x23936. The complete body 0x238C8..0x23937 inclusive matched byte for byte
exactly once in each of 42 factory images.

## Factory calls and tables

Enumerating every aligned direct CALLS to the respective target in code below 0xB0000 yielded
168 sites. Address preparation is unambiguous at all 88 immediate pointer sites. Both ROM slots
were identified at 80 indexed sites for selector values 0 and 1. All 248 selected (image SHA,
header address) pairs are distinct. The [previous structural candidate
sample](CANDIDATE_CALLS.md) covered 84 direct references to this type. This search started from
code in each image.

| Rows × columns | Tables |
|---|---:|
| 6×6 | 84 |
| 6×8 | 82 |
| 12×12 | 82 |

Three B120EQ16 examples illustrate addressing and selection.

- CALLS at 0xA0230 passes header 0xB07D0 followed by a 6×6 table. The first row points are 0
  and 25. At column coordinate 0 and row coordinate 24 the function selects the first cell,
  value 0. Input 25 returns value 1 from the next row. At row 0 and column coordinate 54 the
  selected value is 0. The next point 55 returns 2.
- CALLS at 0x38C2A selects header 0xB15FE or 0xB163E and reads a 6×8 table.
- CALLS at 0x38CB0 selects 0xB16B2 or 0xB175C for two 12×12 tables.

## Native comparison

Each site runs stock argument preparation and the call with original coordinates. At indexed
sites the probe first writes the chosen selector to private memory. Each descriptor is then
checked for all combinations of points on both axes, nearest integers below and above each
point, and 0 and 255. Checking **the exact selected cell address** and r4 distinguishes
adjacent identical factory values. Checks are repeated with a distinct control byte per cell.
Coordinates have nonzero high bytes. The stack pointer is checked after normal return.

All 318 208 native checks passed across 42 factory images. The evidence applies to processing
the specified factory bytes from normal function entry. Physical table meanings and coordinate
units remain unknown. [Direct sites, pointer sources, dimensions and check counts by
SHA](floor_grids.json).

```sh
uv run --frozen python tools/verify_797_floor_grids.py --headless PATH/TO/analyzeHeadless
```
