# 797 — checking possible references to the signed-axis wrapper

English · [Русский](REFERENCES.ru.md)

Checks across 42 factory ROMs covered specific [previous matches](REPORT.md), short code
addresses, jump tables and structurally suitable descriptors. The factory array for the
original far pointer wrapper remains unknown. Actual consumers of the bytes were identified for
97 candidates whose first axis reaches or crosses zero. [Binding 42 near pointer tables and
analyzing the other 55 intervals](NEAR_SIGNED.md)

The [instruction boundary check in the same segment](SEGMENT_ENTRIES.md) also covers 32
secondary indirect branches. The native near call was reproduced separately in an [additional
archived B13KSS02 variant](LOCAL_ARCHIVES.md).

[Native ROM vectors and consumers](CANDIDATE_VECTORS.md) were traced for 174 candidates.
Separate checks covered the [remaining pair of RAM reads](STORED_GRID_ORIGIN.md) and [other
address preparation methods](KNOWN_VECTOR_ROUTES.md).

Checks for the remaining 1260 sites covered [798 register bases](INDIRECT_GRID_BASES.md), [42
indexed records](INDEXED_RECORD_GEOMETRY.md) and [420 stack and register
transfers](PRIOR_VECTOR_LOADS.md). For the unsigned interpolator, [852 calls passing the
descriptor directly](LITERAL_GRID_NODES.md) were also traced.

For 378 sites the [index formula and bounds along local paths](INDEXED_GRID_STEPS.md) were
recovered and [two sequences of five records](INDEXED_ROM_RECORDS.md) verified in ROM. The 84
far reads were checked for [overlap between possible ranges and annotated
tables](CAL_PAGE_BOUNDS.md). Signed cell reads on unsigned axes were independently established
for [210 tables of another wrapper](SIGNED_CELL_GRIDS.md).

The [selection condition and first read](ROM_BASE_CHOICE.md) were established for two ROM
bases. Separate checks covered [comparisons of each record's first word](RECORD_HEADER_USES.md)
and [tables selecting the lower node](FLOOR_GRIDS.md).

For 126 previously incompletely bounded reads, [paths preserving both
counters](INDEX_PRESERVATION.md) were found. The remaining class of 26 structural matches was
shown to have [a separate axis and reads of 16 data bytes](HIGH_BYTE_INDEX.md).

The full [comparison of 2759 candidates with studied regions](CANDIDATE_COVERAGE.md) includes
all direct calls [reading by the high byte of Q8](ALL_HIGH_BYTE.md). Checks covered [counter
reload conditions](COUNTER_RELOAD.md) for subsequent iterations and [local stack frame
sizes](LOCAL_FRAMES.md) for two direct branches.

## Two adjacent objects in B105DR09 and B108DR09

In both images the four-byte sequence at 0xBBEEA forms words 31B6 and 0008. Interpreted as a
data offset/page pair, it numerically matches entry address 0x231B6. Each word has its own
consumer.

- The word at 0xBBEEA is the last of five 16-bit addresses in a table starting at 0xBBEE2.
  Before JMPI at 0xA3040 the index is checked against upper bound 4, doubled and added to the
  base. Stored words specify addresses in segment A. Index 4 yields **0xA31B6**. All five
  normal index values were checked by stopping at the computed address before executing the
  target instruction.
- Argument preparation at 0xA3304 passes address **0xBBEEC** to separate helper 0x2373C. The
  helper reads first byte 08 as an element count and increments the pointer by one. The first
  byte point 00 is at 0xBBEED. Checks used each image's own bytes to verify the original
  pointer, count load, pointer advance and call completion.

The probe executes startup DPP setup. Decoder operation `c166_switch_load` reads the respective
16-bit ROM slot under DPP only at the measured instruction address. JMPI executes in P-code.
Emulation verified normal handling of both objects. Additional uses of any of these bytes
remain possible.

## Other addressing forms

For each entry the entire image was searched, including odd offsets, for packed three-byte and
four-byte segment/offset representations in both orders. No matches were found. Searching for
two 16-bit offset/page words produced only the two matches above, with none in reverse order.

A separate check found 62 aligned short words matching the wrapper IP, two in segment A tables
and 60 in 22YB072S. In 22YB072S the entry is 0x2325C. As a C166 instruction the same bytes
encode a two-byte shift SHL r2,#3. All 60 positions had a local path to this instruction. Of
those, 21 start at a decoded direct call target, 15 at a prologue after a return with a pointer
in ROM, and 24 at a local decoded branch target. Computations along these paths do not prepare
a wrapper address. [Local path anchors and lengths](reference_controls.json).

A separate search in segment 2 of each image found 246 instances of a bounded pattern
comprising comparison, branch on exceeding the limit, index doubling, base addition, word read
and JMPI within the same segment. Across 1772 checked slots none transfers control to the
respective target entry. Coverage is limited to this pattern and the respective initial DPPs.
The search excluded split tables, addresses computed from multiple values and registers loaded
from RAM in another task.

## Why descriptor shape alone is insufficient

Every possible start in calibration windows B0000..B77FF and B7B00..BFFFF was checked,
including odd addresses. With two u8 counts, requirements included at least two points, strict
increase of the first axis as s8 and the second as u8, all cells present and placement within
one 16 KiB page. **2759 locations** meet these conditions, including 97 where the first axis
crosses zero. For 669 of 2759 locations the code has adjacent immediate offset and page loads
into r12/r13. None of the 97 zero-crossing structures has these loads. For the 669 candidates,
targets of all 713 pointer transfers were established. The first direct call after loading
reaches one of four other procedures. See [site and target analysis](CANDIDATE_CALLS.md). A
binding requires a consumer that prepares the descriptor argument and transfers control to this
wrapper, or independent observation of these registers.

[Sites, SHA-256, tables and counts for each image](references.json) can be rechecked without
writing. Reproducing controls on the three images with short matches requires Ghidra 12.1.4
configured with C166.

```sh
uv run python tools/audit_797_wrapper_references.py
uv run python tools/verify_797_wrapper_references.py --headless PATH/TO/analyzeHeadless
```

## Branches computing slot addresses

In each of 42 images the same code segment has three sites where the processor reads a state
word, multiplies it by 8, adds a base and executes JMPI. Eight executable slots follow the jump
immediately. The first seven branch to a shared continuation and the eighth falls through to
it. In B120EQ16 one vector starts at `0x2928A`. For all 126 sites Ghidra executed the shift,
addition and indirect branch for slot numbers 0 through 7. Each of 1008 checks stopped at the
expected slot instruction before executing it. No slot points to the target wrapper entry.

At 105 sites the wrapper address is incompatible with the slot stride for any 16-bit state
value. For the other 21 sites the dependence on value was checked. On local paths to recognized
direct writes to state words, 294 sources are zero-extended from bytes and another 42 writes
copy a word with the same kinds of local producers. In the range 0 to 255 the computed address
never yields the wrapper entry in any image. Initial RAM contents and other ways to write RAM
lie outside this check. [Instruction addresses and results by image](inline_slots.json)

```sh
uv run python tools/verify_797_slot_jumps.py
uv run python tools/verify_797_slot_jumps.py --headless PATH/TO/analyzeHeadless --jobs 3
```

A search for related implementations across 213 factory ROMs identified 88 arrays with a
different signed axis, including four arrays in two external images. [Verified types and limits
on transfer across versions](RELATIVES.md)

## Target addresses stored as two words

Each of 42 images was checked for a path passing addresses through two memory words. The search
covers code up to file offset 0xB0000. Each image has 62 aligned matches for a direct CALLS to
a three-instruction sequence transferring control via R5:R4. At 27 of these sites adjacent
words load R4 and R5 immediately before the call. For 26 of 27 the image contains immediate
constant pairs stored by code at the same logical addresses. All identified constant targets
lie in segments 1 and 9. The target routine is in segment 2. Across 42 SHAs this gives 1092
sites with an identified constant write and 42 with paired loads lacking a matching constant
write. Another 1470 sites prepare registers differently.

This is a static comparison of short sequences. A shared word address alone cannot identify
which write reached a read on a running ECU. The search does not trace every possible RAM
write, alternative address preparation or DPP change. [Counts by SHA](stored_targets.json)

```sh
uv run python tools/audit_797_stored_targets.py
```

## One table used with two procedures

Each source ROM was checked with its own 5×4 table. A native call with a near pointer supplied
one result. For the second, the emulator explicitly supplied a far pointer to the same
descriptor and the same coordinates at far procedure entry. Comparisons covered 20 nodes, 12
interior points and 10 combinations with column input byte extremes. All 1764 result pairs
matched and the stack pointer was restored. Behavior on these inputs is compatible. Descriptor
ownership is confirmed only for the native near call. [Checked descriptors and function
addresses](signed_grid_abi.json) · [Split pointer load checks](SPLIT_FAR.md)

```sh
uv run python tools/verify_797_near_signed_grid.py --compare-abi --headless PATH/TO/analyzeHeadless
```
