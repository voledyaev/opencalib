# Bosch 797 — unsigned axes and signed byte cells

English · [Русский](SIGNED_CELL_GRIDS.ru.md)

Function 0x231F0 in B120EQ16 receives an immediate far descriptor pointer, computes two
coordinates using the same u8 axis search and passes them to the interpolator at 0x23590. After
a byte is loaded from the array, MOVBS sign-extends it. Signedness applies to the cell value.
Both axes increase strictly within 0…255.

All aligned CALLS to the respective function entry in code below 0xB0000 were checked for each
of 42 factory images. Each image has five sites with five different descriptors. Nested targets
and complete function bodies were compared with reference bytes. At each site the C166 emulator
executed stock argument preparation and the full call. On return R4 was checked as a signed
16-bit word.

| Rows × columns | Tables |
| --- | ---: |
| 5×4 | 84 |
| 5×5 | 42 |
| 8×5 | 42 |
| 12×12 | 42 |

Negative factory cell bytes occur in 24 of 210 tables. For example, in B105DQ09 call 0x29B1E
passes descriptor 0xB355A. At row coordinate 216 and column coordinate 24, cell value 0xF8
returns as −8 (R4 = 0xFFF8). For tables with positive factory cells, a distinguishable control
pattern in emulator memory verified signed reads.

Additional trials supply coordinates directly at entry to the verified procedure. They cover
all axis nodes, one intermediate coordinate per interval where representable, and both byte
range extremes. Every combination checks the result and stack restoration with factory and
control cells. The independent calculation obtains a discrete fraction from 0 to 255 in each
axis interval. It blends two signed cells along the column, then the results along the row,
rounding each fractional increment down. The total including calls with original argument
preparation is 94 568 checks.

The inventory records preparation start, CALLS address, descriptor, dimensions, minimum and
maximum factory cell values and check count for each site. These trials established neither a
physical quantity nor an entry to the s8 axis wrapper under study. [Comparison by SHA and tool
fingerprints](signed_cell_grids.json)

```sh
uv run python tools/verify_797_signed_cells.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3
```
