# M74 · Searching the full EXTP and EXTS windows for reads of the matrix result

English · [Русский](i414_d24_windows.ru.md)

The search covered I414DA01 and 119 production images in the local inventory. It checked all four instruction positions after direct selection of page 0x380 or segment 0xE0. The store instruction in each production image identified its own result address. The prototype uses E00D24. The search included the entire file, even regions without confirmed code.

| Position after prefix | Matches in all images |
|---|---:|
| 1 | 121 |
| 2, 3, 4 | 0 |

Of these, 120 are known interpolation result stores, one per image. The remaining match in I414DA01 came from checking for a word read starting one byte earlier. Prefix C308A4 selects page 0x380. The following instruction C308A8 stores **byte** RL4 at E00D23 and never reaches E00D24. The UI therefore retains the label “Result stored at E00D24”.

## What exactly is excluded?

For EXTP and EXTPR the search tested all four high-bit variants of the 16-bit offset. For EXTS and EXTSR it used the full segment offset. Page selection uses the low ten bits and segment selection the low eight. For windows of one to four instructions the search enumerated all possible distances to the second word of a four-byte instruction. Each preceding instruction could occupy two or four bytes. Including overlapping decodings makes the negative result at positions two through four independent of the completeness of the known call graph.

The search rules out direct reads in these windows, including word reads starting one byte earlier that would overlap the result. A base added via a register, a register-selected page or an address loaded from RAM could avoid encoding the offset in the instruction entirely. One register-based case previously showed a word being restored after temporary pattern writes. Its link to a calibration consumer remains unknown. [Register addressing](i414_page.md) · [Block operation bounds](i414_d24_blocks.md)

## Reproduction

From the OpenCalib project root, execute `python3 tools/audit_i414_d24_windows.py`. The verifier checks all SHA-256 with the factory inventory. Controls check the four positions, the short and long preceding commands, the high-bit alias, the segment variant, the other page and the end of the window. The expected output is `images 120 slots [(1, 121)]`. The [verifier](../../tools/audit_i414_d24_windows.py)
