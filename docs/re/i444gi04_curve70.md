# I444GI04 · Input and output of curve 0x899DA

English · [Русский](i444gi04_curve70.ru.md)

**Verified viewer label** — “Transform of calculated input E01508”. The input depends on word E022AA and the rotation period. The sensor and the units of the input and output remain unknown. Similarity to engine speed values cannot justify labeling this axis in rpm. Different curve nodes were reached with both the period and engine speed variable held constant.

## Deriving X

At C16A80…C16AAC the processor reads unsigned word `S = E022AA` and multiplies it by calibration byte 0x80004 (40 stock) and immediate constant 0x7A12 (31 250). The first operation multiplies two 16-bit factors. The second calls 32-bit multiplication routine C4FFA2 and retains the low 32 bits. The divisor `P` consists of low word E0214C and high word E0214E. The code calls unsigned division routine C5EA16, saturates the result at 65 535 and writes it to E01508. For positive P the calculation is

```text
N = (S × 1 250 000) mod 2³²
X = min(65 535, floor(N / P))
```

After the write to E01508, R13 retains X. An intervening branch computes a separate byte E01630. C16B04 then calls C16552 with R13 as the argument. The firmware calculates engine speed separately from the same period P as 37 497 600 / P. The common denominator confirms that X depends on rotation period. Before rounding, overflow and saturation, the ratio of X to engine speed is proportional to S (factor 31 250 / 937 440). The source of S is unknown. [Measuring the engine speed variable](misfire_params.md#one-count-per-rpm).

## Values and consumer

Descriptor 0x81DF8 specifies length 70, axis 0x8994E and cells 0x899DA. The axis runs from 1650 to 12000 in steps of 150. Values rise from 28 to 7258. Both the axis and result are u16. The interpolator returns the nearest endpoint outside the axis range. Between nodes it computes a linearly weighted sum using unsigned integer division rounded down.

| S | P in raw units | Calculated X | Result R4 → E0114C |
|---:|---:|---:|---:|
| 1 | 625 | 2000 | 32 |
| 2 | 625 | 4000 | 203 |
| 60 | 12 500 | 6000 | 712 |
| 60 | 25 000 | 3000 | 88 |
| 65 535 | 1 | 65 535 | 7258 |
| 4000 | 64 000 | 11 016 | 5416 |

These examples use stock firmware instructions and inputs supplied by the emulator. The last case distinguishes a 32-bit product from unlimited-precision multiplication. They check arithmetic only. Reachability on a running engine was not measured.

C16B0C writes the result directly to E0114C. Neither branch uses R4 before the next interpolator call at C16B62, which assigns R4 anew on every return path. The first 512 KiB of code contain exactly one aligned 16-bit word 0x114C, the operand of this write. The only occurrences of 0x1508 and 0x22AA are the write and read operands described above. The search also checked alternative high bits of the 16-bit offset and explicit offset/page, page/offset and offset/segment pairs for all three addresses. Matches for 0x514C, 0x62AA and 0xA2AA belong to other instructions, including an indexed byte read with no confirmed link to E022AA. Computed addresses and block transfers remain possible. The source of S and subsequent use of the stored E0114C remain open questions.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
project_dir=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project_dir" curve -import images/I444GI04_stock.bin -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra -postScript ProbeI444Curve70.java
```

The probe checks SHA-256 `166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b`. It runs 70 node checks, 69 between nodes and four outside the range on unchanged data. Another 12 runs trace the reads of S and period through multiplication, division and interpolation to the E0114C write. The numerical tests use P = 1…64 000, exercising only the divisor branch with a zero high word. P = 0 and the separate branch for a nonzero high word remain untested numerically. For `CALLS/RETS` the probe transfers execution between decoded targets and return sites. Ghidra executes the arithmetic.

In a negative control, changing E01C34 from 0 to 65 535 with S and P fixed preserves X=2000 and result 32. Replacing one node in emulator memory changes only that node's result. The neighboring node still returns the stock result. Both the source file and imported program memory retain the stock cell. Success marker is `CURVE70_OK lookup=144 stock_composition=12`.
