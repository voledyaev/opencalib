# M74 · Addend in the threshold for four comparisons

English · [Русский](m74_four_comparisons.ru.md)

The label **“Addend in the threshold for four comparisons”** is confirmed for 119 stock M74 images. This is the fourth grid by file address in a group of seven with shared axes. Its stock interpolator returns an unsigned byte. The physical scale and correspondence between individual comparisons and cylinders remain unknown. The grid participates in one calculation variant. Other terms, operating mode and prior state also affect the threshold.

| Path | Images | Example | Cells | Call | Threshold in RAM | Four threshold reads at file offsets |
|---|---:|---|---|---|---|---|
| Local byte +1 | 97 | I444GI04 | 0x87326 | 0x23AB2 | 0xE02018 | 0x27E80, 0x27F4C, 0x2800A, 0x280BC |
| Local word +2 | 22 | I414DB02 | 0x87326 | 0x21A66 | 0xE01E4E | 0x259EE, 0x25ABA, 0x25B78, 0x25C2A |

The first path multiplies result T by byte K, shifts and caps at 255. The local byte receives `min(255, floor(T × K / 128))`. The second path zero-extends T and stores it as a word. Both paths read back their local slot when calculating a limited sum. Subsequent instructions add another term, move the target into the high byte of a word and account for the previous state and maximum decrease. Half of the updated value contributes to the sum for the final threshold. See the [I444GI04 analysis](i444gi04_detector_coefficients.md#addend-0x87326) for specific addresses of intermediate values.

In all 119 images the actual address of the final word write matched all four read addresses under EXTP 0x380. Each read participates in a comparison with a sign-extended working word. A sequence of CMP, SUBC and a conditional jump produces a flag indicating whether the threshold was reached. The four fragments transfer these flags to bits 13, 14, 15 and 12 of R12. The checks covered 476 fragments in total.

## Reproduction

Run `python3 tools/audit_m74_four_comparisons.py` from the repository root. The tool checks each file's SHA-256 against the inventory, finds the stock interpolator and groups maps by both axis addresses. Of 120 distinct images, 119 contain a matching group. The remaining image receives no role. The path, write address, four signed comparisons, result bits and load order are checked separately in each image. On two representative images 34 negative controls modify the descriptor, instructions, call target, addresses or comparison register.

`tools/m74_four_comparison_paths.json` stores basic block offsets relative to the call and their fingerprints. The final range contains the threshold calculation and its local branches. Earlier ranges form one connected path from the local store to its read. There are three calls on this path. Separate fingerprints verify their bodies and the nested arithmetic helper. Masks at relative offsets identify operand bits that vary across versions. Branch offsets and local slot references are preserved. The result establishes a structural dependency along this path. Condition values on a running ECU were not measured.

Independent verification of branches, decoded instruction boundaries and preservation of the local slot requires Ghidra 12.1.4 and the project's C166 processor module. The two examples covered 172 and 165 instructions respectively between the store and the consumer, including the continuation after each of the three calls.

```sh
project=$(mktemp -d)
for variant in byte word; do
  case "$variant" in
    byte) sw=I444GI04; pc=0xc23ab2 ;;
    word) sw=I414DB02; pc=0xc21a66 ;;
  esac
  "$GHIDRA_HOME/support/analyzeHeadless" "$project" "$variant" \
    -import "images/stock_public/$sw.bin" -readOnly -noanalysis \
    -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
    -scriptPath tools/ghidra -postScript AuditM74FourComparisonPath.java \
    "$pc" "$variant" "$PWD/tools/m74_four_comparison_paths.json"
done
```
