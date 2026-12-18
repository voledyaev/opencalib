# Base selection before the first record read

English · [Русский](ROM_BASE_CHOICE.ru.md)

In B120EQ16 both branches, 0x4077E and 0xA7264, test one bit via JNB operand EA.3 (0xFFD4.3 in
standard SFR space). With the bit set, working word 0x9156 receives the near address of the
first block 0xBC236. With it clear, the word receives the address of the second block 0xBC290.
Selection depends on the bit at the instant of the test. ROM alone cannot identify its physical
cause or state on a particular vehicle.

From entry to either branch, the selected write precedes the first base read on the following
direct paths.

| Branch in B120EQ16 | CALLS site | Condition for reaching the call after selection |
|---|---|---|
| 0x4077E | 0x407E2 | Neither JNB at 0x407D2 and 0x407D6 branches. The subsequent working byte check also falls through. |
| 0x4077E | 0x40802 | One of those JNB instructions branches to 0x407FA. The working byte check there falls through. |
| 0xA7264 | 0xA72B2 | Both selection paths merge and reach the direct call. |

All three paths lead to 0x40552. Before the first read this routine writes ZEROS to both index
words 0x9158 and 0x915A. Indexed byte writes at its start overlap neither 0x9156 nor the index
in use. The first pair is therefore read from 0xBC238 or 0xBC292. Both addresses contain
identical words 0x7764 and 0x000A. Selection changes the first read address while leaving both
values the same in this image.

Across 42 full SHAs, checks covered two branches per image, three direct paths to one of nine
indexed sites in each image, and equality of first pair values within each SHA. The conclusion
applies to execution from these branches without external modification of working memory. Each
image has one more aligned direct call encoding to the same routine (0x40926 in B120EQ16), for
which this link remains unverified. The other eight sites per image and later iterations lie
outside this evidence. The check required no indirect branch targets. [Block
structure](INDEXED_ROM_RECORDS.md)

```sh
uv run python tools/audit_797_rom_base_choice.py
```
