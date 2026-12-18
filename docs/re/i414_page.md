# I414DA01 · Indirect access to word E00D24

English · [Русский](i414_page.ru.md)

The C51D1C…C51D42 section can read **E00D24:E00D25**. The only use of the loaded word in this section is to return it to its original place after two temporary writes. This does not confirm the calculated role of the E00D24 byte, where C0D1A6 saves [result of the matrix 0x85D4C](i414_weights.md).

| Address of the instruction | Action at R9=0x380 and R8=0x0D24 |
|---|---|
| C51D1E, C51D20 | EXTP R9 for one instruction. Read word E00D24 into R11 |
| C51D26, C51D28 | Write 0x5555 at the same address |
| C51D2E, C51D30, C51D32 | EXTP R9 for two instructions. Write 0xAAAA, then the original R11 |
| C51D36…C51D42 | R8 increases by 2, R11 gets the next offset with the 0x3FFF mask. The transition back to C51D18 is determined by this offset |

There is no re-reading of recorded patterns in the body. Neither the pattern nor the original content of the word is involved in the comparison. The `(R8 & 0x3FFF) <= 0x3FFF` return condition is also met when R8 switches from 0x3FFE to 0x4000. The initial assignments of C51D06…C51D0B are given by R8=0 and R9=0x380. On C51D18, there is a separate C549CC call before each iteration. The probe starts after this call and stops before its next execution. It does not establish that the calling code will reach the target offset during normal start-up.

In the first 0x60000 bytes of the stock file, no aligned direct far call to C51D02 was found. Verification does not exclude other forms of control transfer. For this site, the physical purpose of the matrix is not established.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" page \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis -loader BinaryLoader \
  -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra \
  -postScript VerifyI414Page.java
```

The verifier checks the full factory SHA-256. Offsets 0x0D22, 0x0D24, 0x0D26, 0x3FFE and 0x4D24 are tested with each of the words 0x0000, 0xFFFF, 0x9B35 and 0x359B. After each instruction, a word, two bytes on each side and a control word on a normal DPP page are checked. At R8=0x4D24, the page selected through EXTP and the lower 14 bits return to E00D24. The bottom line is `I414_PAGE_OK cases=20 steps=320 direct_calls=0`. All temporary writes were performed in the emulator's private memory.
