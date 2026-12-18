# I414DA01 · Additive term threshold term for four comparisons

English · [Русский](i414_four.ru.md)

For the factory matrix **0x84C4C**, the label **Addition to the Threshold of Four Comparisons** is confirmed. On the branches of the map, its result is included in the sum with saturation. The final threshold is stored on page 2 at the physical address **0xBD26**. In another section of the program, one reading of the word serves four comparisons. Stock cells range from 22…97. The physical unit and the correspondence of the four comparisons to the cylinder numbers remain unknown.

## Calculation of the threshold

The 0x82EB8 descriptor indicates the common axes of 0x87232 and 0x87392 and 256 unsigned bytes at 0x84C4C. Before calling C283CC, the descriptor is loaded into R2, the working word 0xBC02 into R3, and the word 0xBBDC into R4. C283D0 zero-extends RL2 into R9. [Testing of the I414DA01 interpolator at factory nodes](m74_prototype_grids.md)

Two distinct paths are reachable. In C287F2, the original R9 is added to R11. The result is capped at the value of 255. In another branch, C287C8 replaces R9 with a separate curve. When selecting this branch, the subsequent addition of C287DC uses a new value. Intermediate calls of interpolators are tested on the prototype's own bodies. In particular, C474C8 preserves and restores R9.

C2880E saves the byte of the intermediate sum in E00C63. The next byte is added with saturation to 255, then the result is shifted to the left by eight. The target word comes in E00790. If the previous word in 0xBD24 does not exceed the target, C28850 writes the target there. Otherwise, from the previous value, the factory step with the lower boundary zero is subtracted. In C28858…C2886A, half of the resulting word is added to the signed word R8. A negative sum is replaced by zero. The result is recorded in 0xBD26.

## Four consumers

C0E242…C0E24A loads 0xBD26 into R0. Arithmetic shifts sign-extend the preceding signed words. The threshold has a zero high word. Each CMP/SUBC pair compares these values. A signed conditional branch leaves the flag clear or sets it to one. Equality sets the flag.

| CMP address | Low word of the compared value | Flag immediately after comparison |
|---|---|---|
| C0E258 | R11 | RH6 |
| C0E30C | R11 | RH5 |
| C0E3D0 | R12 | RH5 |
| C0E492 | R2 | RH5 |

Control-flow analysis checked that R0 survives through the fourth comparison, including the intervening arithmetic routine C54472. The emulator independently ran four CMP/SUBC/branch sequences for eight signed inputs and seven thresholds, giving 224 results. Cases included a negative input, equality at 0, 1, 127, 128 and 32767, and thresholds 32768 and 65535. In every case the flag matched “signed input ≥ unsigned threshold”.

## Reproduction

From the project root, run `python3 tools/audit_i414_four.py`. The script compares the exact SHA-256, cell binding, inputs, producer and consumer code. Seventeen negative controls modify the descriptor, interpolation code and register save instructions in emulator memory, saturation branch, RAM addresses, comparison operands, and other path links.

To test in Ghidra 12.1.4 with the project's C166 module, execute `python3 tools/audit_i414_four.py --headless "$GHIDRA_HOME/support/analyzeHeadless"`. Expected output is `I414_FOUR_OK producer=308 consumer=228 cases=224`. The first two counters denote distinct positions visited during traversal, including its endpoints. The result refers to the standard code and does not specify the permissible operating ranges of the engine.
