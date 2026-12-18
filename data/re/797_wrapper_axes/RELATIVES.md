# 797 — searching for related interpolators with a signed axis

English · [Русский](RELATIVES.ru.md)

Across 213 factory ROMs, 88 matrices of shape 8×6 have a confirmed signed **16-bit** axis. All
88 have direct callers using factory pointers. In the 42 original ROMs a [5×4 table with a
signed 8-bit axis](NEAR_SIGNED.md) is called through a near pointer. Callers of wrappers using
far pointers and the same coordinate widths remain unknown. The new results concern offline
format analysis.

## Search limits

Three local factory directories were checked, with 120 distinct SHA-256 hashes in
`stock_public`, 48 in `stock_public_c166` and 45 in `stock_public_797`. For each SHA the search
counted aligned matches for four complete B120EQ16 bodies (s8/u8/u16 axis helpers and a
two-dimensional byte lookup), three parts of the known wrapper and a shorter pattern of three
ordered comparisons with signed conditional branches. In 169 images all four reference bodies
and the short pattern were absent. Other compilers, ABIs and implementations with different
comparisons may evade this search. The [inventory](relatives.json) gives full SHA, size and
each search result.

A separate comparison of the full 58-byte body up to RETS allowed changes only to the three
absolute CALLS addresses. It occurs three times on each of 42 original SHAs and never in the
remaining 171 images. Actual axis routine call targets were therefore checked to determine
signedness.

Each remaining image among the 44 has one copy of each full body. These include all 42 original
ROMs and the 512 KiB B103EQ09 and B1C02Q05 images based at 0x800000. Direct far, intrasegment,
relative and bit branches to the s8 helper were measured. In every original image both
one-dimensional and two-dimensional wrappers call it. In the two additional images only the
one-dimensional wrapper calls the s8 helper. For all 44 one-dimensional routines a separate
search checked direct external transfers to every aligned body position including normal entry.
No such references occur in the measured range. Checks of [internal positions in
two-dimensional wrappers](REPORT.md) and [indirect matches](REFERENCES.md) are documented
separately. Reachability via unknown indirect references remains open.

## Another signed axis with direct callers

In each of 44 images a separate routine calls three independently matching full bodies in
sequence, an axis with signed 16-bit points, an axis with unsigned byte points and a word cell
lookup. Each routine has two direct calls using different matrices. All 88 row axes strictly
increase as s16 and cross zero. Unsigned interpretation breaks ordering at the sign change. All
88 matrices have eight rows, six columns and 48 original 16-bit cells. The consumer uses the
values as lower and upper bounds of a signed interval. Physical units remain unknown.

- In the 42 original versions the caller passes a single descriptor reference, 16-bit row
  coordinate and byte column coordinate. The two dimension bytes are followed by s16 row and u8
  column points, then word-aligned values. In B120EQ16 call 0x27CD6 reaches routine 0x232E4
  with descriptor 0xB3374 and values at 0xB338C. Rows range from −18022 to 18022 and columns
  from 0 to 5. The second call at 0x27CEE uses descriptor 0xB32FC.
- In the two additional ROMs, row, column and value pointers, dimensions and coordinates pass
  separately through registers and stack. Each caller's operands agree with the structure in
  its own image. In B103EQ09 call 0x83C1B8 reaches routine 0x83157E with descriptor 0x81A8F8.
  In B1C02Q05 the corresponding call 0x83D86A reaches 0x831038 with descriptor 0x81AC40. JSON
  stores static addresses for external ROMs as file offsets. The `base` field supplies the base
  for physical address conversion.

Each array is checked at all 48 nodes and both signed coordinate extremes (−32768 and 32767 for
each of six columns). The same cases run again with distinguishable markers in emulator memory
to verify the 12-byte stride, orientation and result high byte. This gives 120 cases per array
and 10 560 across 88 arrays. On the original 42 ROMs stock instructions prepare arguments and
the full call runs. On external ROMs arguments are supplied at the measured CALLS boundary
according to the ABI. Separate static checks verify factory caller pointers. Both probes
execute the respective DPP setup, axis routines and cell lookup. A software return stack models
CALLS/RETS. These checks establish coordinate types and node addressing. See the [word matrix
analysis](WORD_PAIRS.md) for a comparison of 11 pair variants and separate checks between nodes
in the 42 original ROMs. [Original 42 images](signed_word_native.json), [two external
images](relatives_native.json)

The two external ROMs also have four used two-dimensional procedures with mixed unsigned u8/u16
or u16/u8 axes and byte cells. Five calls pass literal data. One more supplies values from a
pointer vector checked at two specified indices 0 and 1. This gives seven distinct matrices,
three 8×8 and four 5×3. Separate tests covered 70 compositions at nodes, boundaries and an
intermediate point with factory and marker values. In B1C02Q05 the stock producer was
separately confirmed to reduce its source byte to indices 0 and 1. Coordinate preparation and
the result write to RAM were checked for all seven matrices. [Matrix selection and
use](MIXED_CONSUMERS.md)

## Reproduction

Run from the opencalib root with factory ROMs available and the project's C166 processor module
installed.

```sh
uv run python tools/audit_797_wrapper_relatives.py
uv run python tools/verify_797_signed_word_relative.py --headless PATH/TO/analyzeHeadless --jobs 3
uv run python tools/verify_797_wrapper_relatives.py --headless PATH/TO/analyzeHeadless
```

All commands compare results with the report in this directory. The second command accepts
`--software B120EQ16` to check one original image.

[Tracing RAM inputs and the consumer of both tables](WORD_CONSUMERS.md) established how all 44
versions use both results in inclusive signed comparisons.
