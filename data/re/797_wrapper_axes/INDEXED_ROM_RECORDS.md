# Two record blocks indexed from a near base

English · [Русский](INDEXED_ROM_RECORDS.ru.md)

Stock code uses the first word in [equality checks that select a
branch](RECORD_HEADER_USES.md). For the shared consumer's first read, [two base selection
branches and index values](ROM_BASE_CHOICE.md) have been identified.

In B120EQ16 with startup DPPs, constants written to working word 0x9156 point to adjacent
blocks 0xBC236 and 0xBC290. Their starts are exactly 90 bytes apart. Each block has five
18-byte records. The pair offset within a record agrees with calculations at nine sites from
the [base analysis](INDIRECT_GRID_BASES.md), with two bytes before the first pair, four bytes
per column and 18 per row.

The five records begin with words 2, 2, 2, 2, 3. Each then contains four pairs of words. For
example, the first pair at 0xBC238 holds 0x7764 and 0x000A. In both blocks every second word is
0x000A, while first words are even and lie in 0x7260…0x784E. At the same stride, the format
changes at 0xBC224 before the first block and 0xBC2EA after the second. This establishes the
bounds of the repeating records. Whether the first word is a count and which indices are valid
at runtime remain unknown.

Across 42 SHAs, checks covered 420 records and 1680 pairs. No pair position matched a known
calibration slot or a data start verified through such a slot in the same image. Stored pairs
fall outside the calibration pointer format of these vectors. The offset exceeds 0x3FFF and the
calibration pages here are 0x2C and 0x2D. Interpreting the words as segment 0x0A and offset
also yielded no inventory matches. Evidence is insufficient to add a calibration descriptor.
The check required no identification of pair targets.

## Where base selection changes the words read

Each valid index pair was compared separately within its SHA. In all 42 images the same 17 of
20 positions hold byte-identical word pairs in both blocks. Only three positions differ, using
zero-based indices.

| Row | Columns with differences |
| ---: | --- |
| 0 | None |
| 1 | 2 |
| 2 | None |
| 3 | None |
| 4 | 0 and 3 |

Of 840 comparisons, 714 matched and 126 differed. In particular, with column 0 established, the
base affects the pair only in row 4. For the verified first read with both indices zero, pair
values match on every SHA despite the 90-byte difference in read addresses. This comparison
applies to the two established bases and equal indices within rows 0…4 and columns 0…3. It
cannot determine which branch runs on a working ECU. [Image fingerprints, bases and differing
positions](record_pair_comparison.json)

Run from the project root to print bases and first word ranges per SHA and check adjacent
records, both bases and calibration slots against factory bytes.

```sh
uv run python tools/audit_797_indexed_rom_records.py
```
