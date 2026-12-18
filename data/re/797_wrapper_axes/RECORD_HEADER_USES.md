# Bosch 797 — branch selection by the first word of an 18-byte record

English · [Русский](RECORD_HEADER_USES.ru.md)

In both factory blocks, the five rows start with words 2, 2, 2, 2 and 3. Each of 42 source
images contains three sections that compute `base + 18 × row`, load a word there and compare it
with constants. The field value determines the branch. These comparisons cannot establish the
application meaning of 2 and 3. [Block layout](INDEXED_ROM_RECORDS.md)

| Section start in B120EQ16 | Condition tested | Continuation for 2 | Continuation for 3 |
| --- | --- | --- | --- |
| 0x404D8 | Equal to 1 or 2, then equal to 3 | 0x404FA | 0x40506 |
| 0x409C8 | Different from 3 | 0x40A04 | 0x409E0 |
| 0x40B8A | Equal to 2, then equal to 3 | 0x40BA8 | 0x40BB2 |

Each emulator probe first executes startup DPP setup. The working base and row words receive
one of the two identified constants and an index from 0 to 4. Factory instructions then
calculate the address, load the header and compare. Separate checks cover the address in R2,
header in R5 and next code position. Execution stops before the first instruction of the
selected branch. The control verifies behavior on both bases and all five records. Actual
selection frequency during operation remains unmeasured.

Across 126 sections, checks covered 1260 section, base and row combinations. Each observations
row in JSON contains the section start, logical base, row number, header read and observed
continuation address. Address comparisons across versions use each image's SHA-256. [Results by
image and probe fingerprints](indexed_header_uses.json)

```sh
uv run python tools/verify_797_record_headers.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3
```
