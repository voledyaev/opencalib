# Bosch 797 — native verification of all 400 tables for the selected interpolator

English · [Русский](UNSIGNED_VECTORS_NATIVE.ru.md)

The full [list of stock calls](unsigned_vectors.json) was built from machine code selecting an
offset/page word pair by selector. Across 40 of 42 factory images, 240 sites and 400 separate
descriptors were found. All sites call the function located at 0x22C46 in B120EQ16. Its data
structure includes two dimension bytes, an ascending u8 row axis, an ascending u8 column axis
and a rectangular row-major u8 array. Physical quantities and table units remain unknown.

| Size | Previous filter | Additional tables from calls | Total |
|---|---:|---:|---:|
| 4×4 | 0 | 80 | 80 |
| 6×3 | 80 | 80 | 160 |
| 10×8 | 80 | 0 | 80 |
| 14×14 | 14 | 66 | 80 |
| **Total** | **174** | **226** | **400** |

### Why the previous search missed 226 tables

The [previous search](VECTOR_GRIDS_NATIVE.md) assumed a strictly increasing **s8** row axis. In
the 226 additional tables both axes strictly increase as **u8**. In each table exactly one
adjacent row point pair crosses 127/128. Under s8 interpretation the second point becomes
negative and breaks ordering. The remaining 174 descriptors preserve ordering under both
interpretations. All 400 passed the other original filter conditions, including minimum point
count, monotonic u8 second axis, full matrix size, permitted calibration window and page
bounds.

For example, in B120EQ16 slot 0xBB872 points to a 14×14 header at 0xB0469. The last two row
points are 125 and 150. Reading them as s8 yields 125 and −106. Actual code correctly reads 150
as an unsigned coordinate. For each previously excluded descriptor, JSON records its address,
the lower point's zero-based index and both factory bytes in stored order.

### Execution

All 400 descriptors ran [the same probe](VECTOR_GRIDS_NATIVE.md) again. For each site and both
selectors it checks the ROM slot, pointer at actual CALLS entry and return value. Each unique
descriptor ran at all nodes, integer midpoints of all rectangles and four corners of coordinate
range 0..255. Checks used factory cells and control values in private memory. At every point
the returned result is compared against a separate u8 calculation with arguments also
containing nonzero high bytes.

| Executions | Original 174 | Additional 226 | Total |
|---|---:|---:|---:|
| Original argument preparation at the site | 254 | 226 | 480 |
| Nodes | 21 168 | 31 312 | 52 480 |
| Rectangle midpoints | 16 412 | 25 348 | 41 760 |
| Input range corners | 1 392 | 1 808 | 3 200 |
| **Total** | **39 226** | **58 694** | **97 920** |

B126ES01 and B126ER02 have no such sites. Verification is limited to the recognized load
sequence and this function. [Addresses and results, image SHAs, Java probe and C166
SLA](unsigned_vectors_native.json).

```sh
uv run --frozen python tools/verify_797_unsigned_vectors.py --headless PATH/TO/analyzeHeadless
```
