# 797 instruction boundaries in 320 disputed windows

English · [Русский](LOCAL_BOUNDARIES.ru.md)

Ghidra's C166 decoder traced all 320 aligned signatures of possible Q8 stores in 14 factory images to instructions beginning two bytes earlier. On each local path the disputed word is an operand of a four-byte instruction. No graph showed another path from the same entry to the second word. This distinguishes two syntactically valid decodings on the tested path. Actual task scheduling and all possible indirect jumps remain unexplored.

| Evidence for path entry | Windows |
|---|---:|
| Address after RET/RETS/RETI targeted by a separately decoded direct CALL | 177 |
| R9-saving prologue after a return, with a 32-bit ROM pointer to this entry | 85 |
| Same prologue after a return, no known pointer or direct caller | 52 |
| Local target of a separately decoded branch | 6 |

In the first group the CALL type and destination were verified. Whether the ECU executes the caller is unknown. In the second group a pointer supports the choice of entry without establishing how or when it is used. For the remaining 52+6 windows the finding applies to the local path from the indicated prologue or branch target. Traversal stays near each window, preserves decoding order and follows fallthroughs and decoded branches. Calls resume at the return address without exploring the callee. Unresolved indirect jumps terminate that branch.

For 55 windows the local path included one indexed jump table. Only edges matching a specific sequence were admitted. CMPB bounds the index and a conditional branch diverts out-of-range values. The code extends the byte, doubles it, adds the ROM table address, reads a word and jumps within the segment. Initial DPP values and available table bounds were checked per image. The other 265 paths contain only fallthroughs and direct jumps. Saved paths span 1 to 108 instructions.

In B174DT07 the call at 0x20374 targets entry 0x29504. From there, a 37-instruction path reaches CALLS at 0x29596. Word 0x29598 is its address operand. In the same image prologue 0xABC82 has a ROM pointer at 0xB23C6. An 18-instruction path reaches MOVB at 0xABCBE, explaining the aligned signature at 0xABCC0.

The sole candidate direct jump to a disputed word received a separate check. In B122HR91 an apparent JMPR at 0xAC0A0 points to 0xABFA2. The local path decodes MOVB at 0xAC09E with 0xAC0A0 as its address operand. This 321st control position is counted separately from the 320 possible stores.

Matching full image SHA-256 and instruction address shows that all 204 windows from the [indexed matrix analysis](../797_grid_selector/GRIDS.md) are already included in the 320. Of those 204, a direct CALL supports 134, a prologue with ROM pointer supports 30 and a prologue after a return supports 40. Indirect RAM writes and other DPP contexts remain possible. None of the 320 signatures confirms a competing direct store.

[Local path snapshots](local_boundaries.json) record image SHA-256, window address, primary and alternative mnemonics, evidence level from the table (1–4), entry address, CALL/pointer/branch address (0 for a prologue alone), instruction and jump table counts, whether a separate path reaches the disputed word, and SHA-256 of the sequence of instruction addresses and bytes. The report excludes full listings and ROM.

```sh
uv run python tools/verify_797_grid_offcuts.py --headless PATH/TO/analyzeHeadless --jobs 3
```

The command reloads the image for each of 14 SHAs into a separate temporary Ghidra project, compares results with the saved report and verifies inclusion of all 204 indexed windows.
