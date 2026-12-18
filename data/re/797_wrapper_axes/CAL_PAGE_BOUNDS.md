# Conditional bounds on far reads using a calibration page

English · [Русский](CAL_PAGE_BOUNDS.ru.md)

Of 210 [previously identified far reads](INDIRECT_GRID_BASES.md), 84 have a stock write of a
constant pair specifying a base in calibration ROM. Executable code on each of 42 SHAs uses
this base in two ways. The following bounds assume the corresponding written values reach the
read.

- One site reads four bytes from the base itself. Both consecutive words fit within the
  calibration page.
- The second adds four times an unsigned byte to the base. Previous setup copies the input
  register's low byte, uses it to read a byte from another far table and zero-extends the
  result. SHL shifts the result left two bits. Without assuming a specific byte value, the
  four-byte read offset therefore ranges from 0 to 1020 inclusive.
- Immediately after writing the first calibration pair, stock code writes a second pair to the
  working words that supply the byte table base. If both writes persist, the full input byte
  range covers 256 factory ROM bytes on one page. Enumerating the window yields **46–49
  distinct possible offsets** for the four-byte read, depending on SHA. The exact upper end of
  the enclosing interval lies 868–1020 bytes above the base. Gaps between possible four-byte
  reads prevent interpreting this number as object size.

In B120EQ16, for example, factory pairs specify base 0xB2296 and byte window start 0xB231E. The
direct read conditionally spans 0xB2296..0xB2299. The full input byte window yields 46 distinct
indexed read offsets. Both word instructions read on the same page. Reproduction compares
interval positions and lengths against annotations without interpreting the four-byte records.

**The reads could not be linked to a specific known calibration table.** On the corresponding
SHA, neither the direct read, any possible four-byte read nor the 256-byte window overlaps
verified ranges of cataloged 1D/2D maps, established axes and matrices, 400 selected unsigned
tables or 1040 known ROM vector slots. Separate checks covered [766 tables with u8
values](literal_grid_nodes.json) and [210 tables with s8 values](signed_cell_grids.json). Each
two-byte header was checked in its own ROM. The comparison included the entire interval from
header through final cell, including both axes. This added 976 distinct intervals to the
previous 7636. None of the 42 direct reads, 2001 possible indexed reads or 42 byte windows
overlaps these 976 objects. In total 8612 intervals were checked by SHA.

Both working pairs may depend on prior state. The same consumers also have a base write with
another page. Consecutive writes of calibration constants establish that such initialization
exists. These local sections cannot establish which value reaches a specific read or which
external inputs occur in operation. For the other 126 sites the previous inventory confirms
only literal writes with other pages.

[Per-image bounds, possible read counts and comparison results](cal_page_bounds.json). The JSON
upper bound is exclusive. The verifier checks full SHA, bytes and operands for both
preparations, adjacent paired writes, calibration window bounds and both sides of interval
overlap comparisons.

```sh
uv run --frozen python tools/audit_797_cal_page_bounds.py
```
