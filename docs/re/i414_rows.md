# I414DA01 · Range of four phase registers

English · [Русский](i414_rows.ru.md)

Matrix **0x86D44** specifies the original byte T to calculate the interval in the 0…959 cycle counts. The standard example for the interface is "Four Phase Register Interval", the unit of cells is a raw byte. The X axis contains engine speeds 480…6200 rpm. The Y axis contains eight values of 262…789 and is addressed by the working word BEBE. The physical meaning of Y has not been established. [Verification of the speed source](i414_rpm.md)

The C2383E call reads 8×8 through the 0x82BAC descriptor. The code copies the result to E00D28. By C238A2…C238E8, the regular program multiplies T by the current RPM from BBDC and stores `clamp((T × RPM + 1000) div 2000, 8, 232)` in BBD2. The upper and lower limits are at the 0x8075A and 0x8075C file addresses. Rounding precedes clamping. Branches C4DB72, C517D2, C4DF88 and C5181E add BBD2 to FE60, FE62, FE64 and FE66, respectively. After addition, the code compares to 959 and subtracts 960 when exceeded. With the initial value of the register within the cycle and the standard interval limit, this is sufficient to wrap through zero.

C164F4 also writes BBD2. The trace establishes the action of the matrix on the branches, where the calculated interval has been preserved before addition. The purpose of external outputs, the number of revolutions per full cycle and the physical units of T are not confirmed by this analysis.

## Boundary for 0x85D4C

The exact match of all 256 cells with [production](m74_seventh.md) is confirmed by the block SHA-256. A pre-production C0D19E call leaves the result in RL2 and writes it in E00D24 at C0D1A6. For the 0x0D24 operand with all four versions of the higher bits, another aligned match was found in the first 0x80000 bytes. It is part of the BMOV bit instruction at C26644. After the direct EXTP of the 0x380 page, the search for the byte operand or an overlaid word also marks C308A4, where MOVB writes the neighboring E00D23.

In the entire file, both orders of the three-byte physical address and both page word permutations and offsets are checked. For the first command, after the direct EXTP 0x380, D4/F4 index loads with a base at a distance of 0…255 before E00D24 are also checked. No match. [Indirect reading on C51D20](i414_page.md) restores the previous word without using it in calculation. Earlier pointer preparation, block references, indices outside this window, and calls through other sequences remain open. The name and units of 0x85D4C do not follow from these matches.

## Reproduction

From the project root, run `python3 tools/audit_i414_rows.py`. The script checks the full stock SHA-256, descriptor, boundaries, code sections and eight separately modified control operands. To execute C166 instructions in Ghidra 12.1.4, add `--headless /path/to/support/analyzeHeadless` and use C166 from the project settings. The file is open only for reading.

In the emulator, 64 stock nodes with both coordinates and a copy of T in RAM, two markers of one cell at 480 rpm (0 → 8 and 255 → 61 counts) were checked, as well as 16 comparisons of four phase registers when 40 is added to 200, 919, 920 and 959. Markers exist only in the memory of the emulator. The expected output is `I414_ROWS_OK 82 PASS`.
