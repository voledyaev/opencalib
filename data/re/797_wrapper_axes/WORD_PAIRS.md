# Bosch 797 — comparing word matrix pairs

English · [Русский](WORD_PAIRS.ru.md)

The 44 factory images contain 11 distinct pairs. Grouping requires both axes and all 48 cells
of each matrix in a pair to match. Addresses of two consecutive calls define pair order. The
table shows signed 16-bit cell values in original units.

| Images with identical pairs | Row axes match | First, min…max | Second, min…max |
|---|---|---:|---:|
| 22XC052S, 33XCO305, B114ER17, B114ER18, B120ER19, B121ER17, B122HR91, B133ER17 | yes | -10486…-1311 | 2294…19661 |
| 22YB072S, 22YC041S | yes | -32440…-655 | 655…32440 |
| B101CR01, B101CR02, B102CR06 | yes | -8192…-2294 | 2294…19661 |
| B103CU03, B103EQ12, B103ER12, B104CR01, B104CR02, B104DQ17, B104DR17, B119DQ01, B119DR02, B126ER02, B126ES01, B1C02Q05 | yes | -8192…-2294 | 2294…8192 |
| B103EQ09 | yes | -3277…-379 | 470…3277 |
| B105DQ09, B105DR09, B105DR10, B108DQ09, B108DR09, B109DR02 | yes | -9503…-1966 | 1966…9503 |
| B11KSS01, B13KSS02 | no | -11469…-2458 | 32767…32767 |
| B120EQ16, B120ER16 | yes | -7142…-1019 | 998…14981 |
| B173CR03, B174CR03, B174CT04 | yes | -13107…-2458 | 32440…32440 |
| B173DR01, B174DR03 | yes | -9830…-1966 | 32767…32767 |
| B174DT05, B174DT06, B174DT07 | no | -14746…-2458 | 32440…32440 |

All 2112 nodes of the first matrix are negative and all 2112 nodes of the second positive. In
ten images the upper bound is constant across the grid. In five of these the row points differ
between lower and upper tables. All 88 tables have column coordinates 0, 1, 2, 3, 4 and 5.

For example, at row coordinate 0 and column 1 in B120EQ16 the first table gives −1741 and the
second 1966. Negating the first bound cannot produce the second. Node values were read directly
from the images. The grids alone cannot establish the physical meaning of one unit.

To reproduce the table, run `uv run python tools/inspect_797_word_pairs.py` from the project
root. With `--software B120EQ16` the command prints both grids with call and descriptor
addresses in processor address space. Every read requires the full SHA-256 to match the
[inventory](relatives.json). The [interpolator analysis](RELATIVES.md) describes pointer
recovery and native calls in the emulator.

## Between row nodes

For the 42 original ROMs the C166 emulator executed stock argument preparation and the call at
five interior coordinates of each of seven intervals for all six columns of both tables. The
result matched the integer model in 17 640 calls. For adjacent row points with coordinates
`lo`, `hi` and cells `a`, `b`, the fraction is `floor(256 × (input − lo) / (hi − lo))`. The
calculation adds `(b − a) × fraction / 256` to `a`, truncating the increment toward zero. For
example, `a = −1475`, `b = −1485` and fraction 63 give −1477. The check covers actual column
axes 0…5 where every valid byte input within range is already a node. This series excludes two
512 KiB images. [Results of each table call by SHA](word_intervals.json)

```sh
uv run python tools/verify_797_signed_word_relative.py --intervals --headless PATH/TO/analyzeHeadless --jobs 3
```
