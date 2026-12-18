# 797 — two table results bound a signed interval

English · [Русский](WORD_CONSUMERS.ru.md)

The same computation sequence with [88 s16/u8 tables](RELATIVES.md) occurs in 44 factory
images. For each pair the code reads the same two coordinates from RAM. The first call computes
the lower bound and the second the upper. Both results are written to RAM as full words without
intermediate multiplication, shift or truncation. Elsewhere the code reads both words as signed
16-bit numbers for comparison.

For the tested entry to the comparison section the behavior is as follows.

```text
if lower_bound <= signed16(R7) <= upper_bound:
    result = 0
else:
    result = R7
```

The first comparison checks whether R7 exceeds the upper bound (cc_SGT), the second whether it
reaches the lower bound (cc_SGE). Outside the interval all bits of the original word are
preserved, including the sign. Both paths write the result to the same RAM address. Other
entries to nearby code remain possible. Specific RAM addresses link the two sections. Scheduler
order and table updates on every cycle were outside the checks.

## Addresses and formats

All addresses below are physical. Each version ran its own DPP setup. The first coordinate
loads as a word. The second is zero-extended from a byte. Neither load rescales the value.
Format and physical units before storage in source RAM remain unknown.

| ROM | Row, word | Column, byte | Lower bound | Upper bound | Comparisons with R7 | Result |
| --- | --- | --- | --- | --- | --- | --- |
| B120EQ16 | 0xF09F0 | 0xF0140 | 0xF0A32 | 0xF0A30 | 0x27E44 | 0xF09EA |
| B103EQ09 | 0x380F2E | 0x380904 | 0x380F70 | 0x380F6E | 0x83C35A | 0x380F28 |
| B1C02Q05 | 0x380FE2 | 0x380966 | 0x381024 | 0x381022 | 0x83DA0C | 0x380FDC |

In B120EQ16 the first call at 0x27CD6 receives a descriptor pointer via a register pair.
Immediately after return, 0x27CDA stores word R4 as the lower bound. The next call at 0x27CEE
stores the upper bound via instruction 0x27CF2. In the two images based at 0x800000,
preparation includes two RAM loads, placing coordinates and pointers on the stack and loading
dimensions. On return the code adds 12 to the stack pointer and stores R4. Native verification
for these two ROMs executes all argument preparation from the first coordinate load through the
second result write. [Addresses for all 44 versions](word_consumers.json)

## Controls on the respective images

All eight row nodes match in 39 pairs. In B13KSS02, B11KSS01, B174DT05, B174DT06 and B174DT07
the lower and upper tables have different row axes despite a shared input. Each pair was tested
with the union of nodes from both axes and all six factory columns. This gives 48 combinations
for each of 39 pairs and 72 for each of the other five, totaling **2232**. Both stored results
were read after both calls ran using stock instructions. Each result whose coordinate matched a
node in its own table was checked against the factory cell. For the other values in the second
table the interpolation result was measured. In these measurements the lower bound is negative
and the upper positive.

Each measured pair of bounds was tested separately in nine passes through the native
comparisons. Inputs include both bounds, nearest values on either side, zero and the signed16
extremes. Neighbors use 16-bit representation, so incrementing bound 32767 wraps to −32768.
Some checks then repeat representable values. Across **20 088** result checks, the consumer
followed the expression above for the supplied coordinates and R7. Units, the role of R7 in
engine operation and scaling before the input RAM words remain unknown. [Native report and
decoder and probe fingerprints](word_consumers_native.json)

```sh
uv run python tools/audit_797_word_consumers.py
uv run python tools/audit_797_word_consumers.py --headless PATH/TO/analyzeHeadless --jobs 3
```

Option `--software B120EQ16` limits comparison to one image. Writing the report requires the
complete corpus.
