# I414DA01 · Three word matrices with different consumers

English · [Русский](i414_words.ru.md)

| Matrix | Shape and stock values | Purpose by consumer |
|---|---|---|
| 0x88402 | 16×16, 32…2480 | The nonlinear transformation input and the E0079E signed difference base |
| 0x88602 | 12×16, 0…4571 | Lower limit of the BF36 multiplier |
| 0x87112 | 4×4, 82…656 | Multiplier of a conditional signed term in a 32-bit sum |

The Y axis corresponds to [engine speed](i414_rpm.md) in all three cases. In 0x88402, the axis X receives the word E006E4, in 0x88602, the result of division from MDL, copied to BF38, and in 0x87112, the working word BC02. In this analysis, the physical units of these matrices and their X axes are not established.

**0x88402.** C39F94 computes T. The stock program stores it in E007A4 and passes it to the curve with descriptor 0x836BA, axis 0x8A140 and words at 0x8A1A8. Across 26 nodes the curve rises from 0 to 1500 with plateaus. BC9E receives result U. When the magnitude of the working deviation reaches 153, C3A040…C3A072 computes E0079E = sat_s16(U − C466). Otherwise it clears E0079E. The code takes the magnitude of a signed 16-bit value before comparing. These controls did not cover the edge case −32768. At the first node T=352 gives U=4. With C466=800, deviation 152 gave 0 and 153 gave −796.

**0x88602.** Factory byte 0x80504 is zero, so C0B90A selects the C0B95E call. The other computational path bypasses the matrix. The result of T is copied to E007F2, and BF36 receives the larger of T and stack word [R15+0x64]. It is multiplied by the word [R15+0x6C]. After dividing by 8533, the code subtracts BDAA from the quotient and floors the result at 0. Further scaling and subtraction follow. For example, with T=3100 in the memory of the emulator, an alternative word 0, the multiplier 9000 and BDAA=14 obtains BF36=3100 and an intermediate result 3255. The proven boundary refers to the BF36 operand, not to the final output.

**0x87112.** C17220 returns T. C17224…C17242 multiplies it by the factory word 255 from 0x805FC, shifts the product to the right by eight bits and multiplies the result by the signed R9. The full 32-bit product is saved in the frame. The C174C8…C174F0 block adds it to the C0E4/C0E6 pair only when FDC0.5=1, R8.6=1, FD74.9=0, and R8.7=0 all hold. With other combinations, the block takes the previous pair. The code then selects and limits the result separately. BD14 receives the high word. For example, for the first node T=656, the multiplier is 653. At R9=−100 and the initial pair 75536, 10236 is obtained on the active branch, 75536 on the bypass.

## Reproduction

Run from the OpenCalib root with Ghidra 12.1.4 and the project's C166 processor definition.

```sh
work=$(mktemp -d)
"$GHIDRA_HEADLESS" "$work" words -import images/stock_public/I414DA01.bin -readOnly \
  -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath tools/ghidra -postScript VerifyI414Words.java
```

For comparison, through R0 in the C166 model, the sample duplicates 26 axis words from 0x8A140 to 0xA140 in the emulator memory. Both 0x8A1A8 calls on all nodes on this axis are verified [separately](i414_selectors.md).

The standard interpolators on all 464 nodes were checked, switching at the 152/153 border, selecting each of the two maximum operands, positive and negative R9, and four additive term selection conditions were tested. After that, the first nodes of the three matrices are replaced by distinguishable markers only in the emulator memory. The SHA-256 of the input file and the values of the real registers or RAM are checked after the instructions are executed.

The expected result is `I414_WORDS_OK 1172 PASS`.
