# M74 · Where the byte from grid 0x87446 goes

English · [Русский](m74_seventh.ru.md)

In I444GI04 the stock interpolator called at C26CF4 passes the result of grid 0x87446 through RL4 to E01797. The same operation is confirmed on **119 stock images**. The program stores the byte without multiplying or shifting it between return and write. All 119 grids are byte-identical. The 256 nodes contain 26 distinct values from 7 to 49. The result goes to 25 different RAM addresses, with only six images using E01797. The consumer, physical unit and exact role remain unknown.

## Candidates checked

- For each image the search covered all four high-bit variants for the byte address and the address of its containing word. In the first 0x80000 bytes it found 642 additional aligned matches. Five resembled address operands of load instructions with opcodes F2, F3, C2, D2, D4 or F4. Four arose from overlapping instruction decodings. For example, in I484GR15 offset 0x48946 falls inside `MOV R13,[R12+#0x70C2]` and `MOV [R7],R13` starts at 0x48948. In I475DK00 the code at C4D712…C4D71A does load an indexed word from base 0x183C, but EXTP selects page 0x313. Both instruction sequences were checked for correct boundaries in Ghidra.
- The search also checked the first four-byte instruction following an immediate EXTP 0x380 with a duration of 1…4 instructions. In each of the 119 images only the known RL4 store matched. Across every byte of the complete image, the search checked four-byte representations of the physical address in both byte orders and 16-bit page/offset word pairs in both orders. None matched. Of the three-byte matches, 119 extend into the instruction after the RL4 store and another 22 span the boundary between MOV and the next instruction.
- Across all 119 images **223 actual indexed reads** access RAM bytes on the same page. On normal entry the code clears the counter, zero-extends it, uses it to index a byte and then increments it until it reaches ten. Reachable offsets are +0…+9. The result byte would require +177…+227 from the base. In I444GI04 both C58CA6 and C66EC4 read E016D0…E016D9.
- In I444GI04 another actual pointer is formed at C23768 as `0x1698 + R14`. At C23696 R14 receives zero-extended RL1. The loop entry at C237CE…C237D4 compares RL1 with four and C237CC increments it after processing. Reads at C23774 and C2378A cover E01698…E0169B. Reaching E01797 would require index 255.

[Checking every position after EXTP and EXTS](i414_d24_windows.md) across the 119 production images and I414DA01 identified writes only.

The known RAM read patterns and 24-bit matches therefore provide no basis for labeling the map as a threshold, coefficient or weight. A computed address from a more distant base, a block transfer or another access mechanism would require separate evidence of a connection. In all 119 production images both R4 bytes are overwritten before any read of the result remaining in the register. Traversal from the instruction after the RL4 store checked 475 instructions per image on 97 images and 457 on 22. An indirect read of the RAM copy remains an open question. [Register analysis and a separate ROM match](i444gi04_cylinder_weights.md#what-happens-to-r4-after-the-e01797-write).

## Reproduction

Run `python3 tools/audit_m74_seventh.py` from the project root. The script checks SHA-256 for all 120 distinct inventory files, then locates the stock interpolator body and group of seven grids using both axis pointers. The target map is fifth by cell file offset within the group. One image lacks this group. Controls on I444GI04 cover four changes to cells or instructions, three injected direct reads including a word at the preceding address and overlap with the last byte of the indexed loop. All changes occur only in memory.

To repeat the register check on all variants, run

```sh
python3 tools/audit_m74_seventh.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```

The [Ghidra driver](../../tools/ghidra/VerifyM74Seventh.java) invokes the [R4 traversal](../../tools/ghidra/VerifyI444CylinderR4.java) after checking the inventory and locating each image's store. For a single run it places 4096-byte fragments starting at the stores in different segments of a temporary file, preserving the low 16 address bits. The original store serves as the control read of RL4. Traversal follows both branches until both bytes are overwritten. Leaving the fragment, making a call or taking an indirect jump with a live value aborts the check. The temporary file is removed after the run. Look for `M74_SEVENTH_OK {457=22, 475=97}`.
