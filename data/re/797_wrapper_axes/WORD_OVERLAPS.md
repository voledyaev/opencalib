# Thirteen 3×2 candidates and seven words per shared axis

English · [Русский](WORD_OVERLAPS.ru.md)

In all 13 images every byte of the proposed 3×2 pattern participates in native interpolation of
**two adjacent seven-point arrays of 16-bit values**. The first eight bytes belong to the end
of one array and the last five to the start of the next. Testing each byte separately showed
its effect on the corresponding result word. No evidence was found for additional use of these
addresses as a two-dimensional s8/u8 map.

In B105DQ09 the producer starting at `0x27A1C` passes routine `0x222FE` an axis pointer
`0xB32D2`, the word from `0xF85E` and the previous coordinate. The axis starts with count 7 and
contains points 80, 200, 400, 800, 1520, 2400, 3600. The routine returns a Q8 coordinate that
the caller stores at `0xF41D8`. Its high byte holds the index and its low byte the interval
fraction. At and beyond either endpoint the coordinate clamps to the first or last node.

| B105DQ09 argument preparation start | First word address | Overlap with candidate `0xB3F08…0xB3F14` |
|---|---:|---|
| `0x30CB0` | `0xB3EF4` | adjacent array preceding the candidate |
| `0x30C98` | `0xB3F02` | `0xB3F08…0xB3F0F` |
| `0x3080C`, `0x30850` | `0xB3F10` | `0xB3F10…0xB3F14` |

Four sites load the same coordinate and call the word interpolator (`0x22966` in B105DQ09). At
nodes the Ghidra access filter recorded one two-byte read at `base + 2×index`. At interval
midpoints it recorded two consecutive words. R4 matched an independent calculation. In B11KSS01
and B13KSS02 the candidate start shifts by two bytes to `0xB3F06`, the axis lies at `0xB32D0`
and the coordinate at `0xF41D4`. The report lists the respective call targets and all original
words for each SHA.

For each of 13 images checks covered four native sites, seven nodes, six intermediate inputs
and two inputs outside the axis. The calculation ran with previous coordinates 0 and `0x500`,
then with three distinguishable arrays in emulator memory. Totals were 3120 compositions and
4368 verified calibration word reads. In another 169 experiments only the low bit of one
candidate byte changed at a fixed node coordinate. The corresponding bit changed in the low or
high byte of the result word. Separate producer and consumer slices ran linked through native
RAM. External call order on the ECU and physical data units remain unmeasured. [Results for 13
images](word_overlaps.json)

```sh
uv run python tools/verify_797_word_overlaps.py --headless PATH/TO/analyzeHeadless
```
