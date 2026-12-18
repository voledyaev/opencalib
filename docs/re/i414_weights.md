# I414DA01 · Event weight in four accumulators

English · [Русский](i414_weights.ru.md)

For the **0x88BA2** matrix, the label **Weight of event for one of the four channels** is confirmed. On the allowed branch, the selected word is increased by an unsigned byte of the map result. Factory cells give 19…254 in accumulator increments. The physical scale and correspondence of the 0…3 indexes to the cylinder numbers of a particular engine do not follow from these operations.

## From map to sum

On the pre-production M74, the 0x82EAE descriptor indicates the 0x87232 and 0x87392 axes and the 16×16 array over 0x88BA2. The C28356 call transmits the descriptor to R2 and coordinates from 0xBC02 and 0xBBDC to R3 and R4. The standard C474C8 interpolator returns the result to RL2. C2835E keeps it in E00CCB. [Native Testing of Prototype Format and Interpolation](m74_prototype_grids.md)

C27808…C27826 combines bytes of E00CC2 and E00CC3 events through OR, applies a mask from RH6, saves the result in E00CCC and checks it for zero. C2782C reads the index from E00CE2 to the low byte R4. The high byte R4 contains an event mask. For each branch, its own mask bit and an additional inhibit flag are checked.

| Index | Mask bit | Reading E00CCB, MOVBZ | Addition | Word on page 2 |
|---:|---:|---|---|---|
| 0 | 0 | C27840 | C27848 | 0xBE8A |
| 1 | 1 | C27860 | C27868 | 0xBE90 |
| 2 | 2 | C27880 | C27888 | 0xBE92 |
| 3 | 3 | C2789E | C278A6 | 0xBE94 |

The index's association with four events is confirmed by the independent C0E0B2…C0E168 section. It consistently compares the same E00CE2 to 0…3 and sets or removes the corresponding E00CC3 bit. The C160DE…C1611A section generates indexes of the next position on the 0→1→2→3→0 cycle. After adding the weight, C278AA calls C4507E. The function adds the same four words in the order of 1, 0, 2, 3 and writes the lower 16 bits of the sum to the logical address of 0xC150 and zero to 0xC152. When overflowing, the remainder is taken modulo 65536. The condition of the final diagnostic decision was not checked here.

## 0x85D4C · Confirmed store of the result

The 0x82EA4 descriptor specifies another 256 cells on the same axes, with stock values of 7…49. In C0D178, the word 0xBBDC is loaded into R4. The following comparisons use it and leave it in R4. C0D192 then loads the descriptor into R2, and C0D19A loads the word 0xBC02 into R3. After calling C0D19E, the RL2 byte is stored in E00D24 without multiplying or shifting.

The search covered aligned 16-bit literals for offset 0x0D24 throughout the stock file, including all four high-bit variants. Apart from the store, the only match was at 0x26646 inside bit instruction C26644. An independent p-code traversal from C0D1AA tracked reads of both the low byte and the full R2 word along both sides of branches. It checked 418 instructions. On every path C0D348, C0D79E or C0DAC4 overwrites the original low byte before a read. Access through a computed RAM pointer remains possible. The label for this exact image is **Result stored at E00D24**. The purpose and physical unit remain unknown.

## Reproduction

From the project root, run `python3 tools/audit_i414_weights.py`. The verifier checks the SHA-256 stock image, the standard layout of DPP, the body of the interpolator, both descriptors, consumers and 14 negative changes. To repeat the register trace, run `python3 tools/audit_i414_weights.py --headless "$GHIDRA_HOME/support/analyzeHeadless"` with Ghidra 12.1.4 and the project's C166 module.
