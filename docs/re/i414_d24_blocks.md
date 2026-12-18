# I414DA01 · Block transfer bounds in the search for a consumer of E00D24

English · [Русский](i414_d24_blocks.ru.md)

Pre-production I414DA01 and all 119 production images in the local inventory contain equivalent RAM page transfers. Neither operation touches the result address of matrix 0x85D4C or its production counterpart. The transfer therefore leaves the purpose of the cells unresolved. [Write to E00D24](i414_weights.md) · [Production matrix references](m74_seventh.md)

In I414DA01 the loop at C16D84 reads a word from page 0x380 through R11 starting at 0x3000, clears bit 15, writes the word back and advances the pointer by two. The loop at C16DDE reads the same range with an auto-incrementing pointer and writes sequentially to page 3 from offset 0x1F38. In both loops CMPI1 compares the **old** counter value with 0x3E before incrementing. The 63 words end at E0307C. The affected bytes span E03000…E0307D and 00DF38…00DFB5. The matrix result byte is at E00D24.

In production images, the first operation calculates the address as E03000 + 2×i. The second operation first computes the index using the previous i, increases the byte counter, reads and writes the word, then compares the incremented counter with the limit. For example, in I444GI04, the word is masked by C03BEE…C03BFE, and the indexed read for the copy is done by C03C4E. All intervals below include both boundaries.

| Images | Words | Source bytes | Destination bytes |
|---:|---:|---|---|
| 97 production | 82 | E03000…E030A3 | 00AD00…00ADA3 |
| 13 production | 63 | E03000…E0307D | E03C02…E03C7F |
| 7 production | 63 | E03000…E0307D | E03C40…E03CBD |
| 2 production | 63 | E03000…E0307D | E02CF0…E02D6D |

Each production image supplied its own comparison address, derived from its interpolator call, the exact 256 table bytes and the store instruction. The 25 distinct addresses in E016D1…E0183F fall outside both the source and destination ranges. This result covers only the two loops shown. Another block transfer or an independently computed pointer could still access the result.

From the project root, run `python3 tools/audit_i414_d24_blocks.py`. The [script](../../tools/audit_i414_d24_blocks.py) compares 120 full SHA-256s, machine encoding of base and page loads, stride, loop bounds, and relative backward jumps. Four boundary controls check the intersection for the first and last bytes of the interval and two adjacent bytes outside. The result is `I414_D24_BLOCKS_OK images=120 loops=240 overlapping=0 boundary_controls=4`.
