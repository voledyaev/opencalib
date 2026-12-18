# 797 — refining the bounds at the remaining 126 sites

English · [Русский](INDEX_PRESERVATION.ru.md)

The [previous check](INDEXED_GRID_STEPS.md) established only the column bound for 42 reads and
found no local path from the counters for 84. Checking native instructions in all 42 images
yielded two results.

**42 sites also have an established row bound.** After resetting the row or taking the `row < 5` branch, the code writes five bytes. Before each write the processor reloads the current row
index. The five arrays start at +5, +10, +15, +20 and +25 bytes relative to the row word. For
rows 0…4 the writes occupy 25 distinct bytes without touching either counter word. The column
is then cleared and execution reaches the address expression without a call. The first read on
this branch therefore admits rows 0…4 and column 0. Reentry via the column check guarantees
`column < 4`. After an arbitrary external call, the row must be verified again. In B120EQ16 the
expression starts at 0x405BC. A negative control excludes the identified path when the five
verified writes are disallowed.

**84 sites have a path through normal direct calls.** In each image two short routines read
working indices from the same loop. Each has one identified direct caller. The loop resets the
row or admits it through the `row < 5` branch, then clears the column on the first read path.
Checks covered two helper calls between checkpoints and argument preparation for both routines.
The first helper preserves counters on paths to normal return. For the second, all local paths
returning 1 or 2 were checked because the caller selects the corresponding routine on those
results. Other results do not lead to either call on the analyzed branch. In B120EQ16 the
expressions start at 0x4026A and 0x4032C.

For these 84 sites the evidence depends on **separate locations for the normal stack and
counter words**. Some prologues save a register to memory through R0. Disallowing the
assumption that this write is isolated stops path verification in the first helper. Local code
cannot establish actual R0 for all entries. The [frame depth check](LOCAL_FRAMES.md) refines
the sufficient R0 range at entry and actual stack write locations. With the stack constraint,
paths establish `row < 5` and first column 0. A taken column check may establish `column < 4`
for the next iteration without confirming that an earlier call preserved the row. The general
bound remains open for unknown RAM state or entry via another path.

Under these conditions read addresses lie in the previously checked domain of five rows and
four columns for the two constant bases. This domain has no overlap with known calibration
slots. Verification used the static Ghidra graph. Unknown calls and computed targets stop
traversal. [Inventory by SHA and decoder fingerprint](index_preservation.json)

```sh
uv run python tools/audit_797_index_preservation.py --headless PATH/TO/analyzeHeadless --jobs 3
```
