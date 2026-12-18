# Bosch 797 — native comparison of 174 tables referenced by ROM pointers

English · [Русский](VECTOR_GRIDS_NATIVE.ru.md)

At the stock sites in the [ROM vector inventory](candidate_vectors.json) selector 0 or 1
selects a far table pointer. After stock argument preparation, Ghidra C166 executes the direct
CALLS and complete interpolator body up to return. Every case checks r12/r13, both words of the
respective ROM slot, physical descriptor address and r4 value. Each table header holds two
single-byte counts followed by u8 row points, u8 column points and byte cells in row-major
order. The stride in bytes equals the second count.

| Rows × columns | Tables on the respective SHAs |
|---|---:|
| 6 × 3 | 80 |
| 10 × 8 | 80 |
| 14 × 14 | 14 |

In B120EQ16 slot 0xBBCE4 points to 0xB069E. The 10×8 header occupies 0xB069E..0xB069F, rows
0xB06A0..0xB06A9, columns 0xB06AA..0xB06B1 and cells 0xB06B2..0xB0701. The next slot points to
0xB0702 where the second descriptor begins. CALLS at 0x9F2E2 and 0x9F378 pass the selected
pointer to function 0x22C46.

In the first table, coordinates 16 and 51 lie between rows 13/20 and columns 38/65. The four
factory cells contain 137, 121, 135 and 119. The executed function returned 130. Interpreting
the byte values as signed would yield byte 252 in the same calculation. The function
interpolates first between columns and then between rows. Each stage multiplies the value
difference by the distance from the lower point and divides by interval length with truncation
toward zero.

Another B120EQ16 table with descriptor 0xB1333 illustrates axis signedness. Row bytes are 131,
144, 157, 171, 184, 197. With both inputs 0, the function selects the first node of value 15.
Treating the same row points as negative would put 0 beyond the final row where the first
column holds 62.

## Probe checks

- Each of 127 sites runs with both selector values. The probe checks that the computed pointer
  agrees with the corresponding factory slot, then passes coordinates loaded by the site itself
  through CALLS. Emulator input RAM is local.
- Each of 174 distinct descriptors is additionally checked at every node, the integer midpoint
  of every rectangle and four corners of input range 0..255. The probe repeats these checks
  with the factory matrix and distinct bytes in private emulator memory. Setting nonzero high
  bytes of coordinate registers also tests use of the low bytes.
- Each probe with supplied coordinates checks stack pointer preservation. In Ghidra 12.1.4
  C166, ROM instructions perform all search and interpolation operations, including
  multiplication and division. CALLS/RETS use the same bridge as in the [original table
  control](REPORT.md).

Tables were found in 40 of 42 images. The inventory contains no such slots for B126ES01 or
B126ER02, so neither has native calls here. Totals are 254 executions with original pointer and
coordinate preparation, 21 168 node checks, 16 412 interior points and 1 392 range corner
checks. This method established neither physical input meanings nor value units. [Results and
respective image, probe and decoder hashes](candidate_vectors_native.json).

```sh
uv run --frozen python tools/verify_797_vector_grids.py --headless PATH/TO/analyzeHeadless
```
