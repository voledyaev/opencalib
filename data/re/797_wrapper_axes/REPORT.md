# 797 — matrix geometry for three wrappers

English · [Русский](REPORT.ru.md)

The [initial survey](../797_indirect_map_sites/REPORT.md) found a direct two-dimensional lookup
call in three wrappers per ROM across 42 ROMs. For 84 of 126 sites the input pointers were
established and both axes and value arrays mapped. These 84 sites receive 213 external calls.
Addresses for 93 matrices are specified directly. Another 120 calls select a pointer from ROM
and yield 240 distinct matrices for inputs 0 and 1. In total 333 (image SHA-256, array address)
pairs were confirmed. Each differs from arrays in [direct calls with two
pointers](../797_grid_axes/REPORT.md). The study left editor catalogs unchanged.

| Rows × columns | Row points | Column points | Matrices |
|---|---|---|---:|
| 5×3 | u16 | u8 | 84 |
| 15×2 | u8 | u16 | 82 |
| 8×8 | u8 | u16 | 82 |
| 4×4 | u16 | u8 | 82 |
| 6×6 | u8 | u16 | 3 |

## Descriptor structure

The first two bytes hold row and column counts. Row points follow immediately. Before u16
column points the corresponding wrapper aligns the address to an even boundary. The
two-dimensional array starts after the last column point and contains one u8 per cell. Lookup
reads row stride from the second header byte. Each axis and array size was checked on its full
ROM, including strict point increase, 16 KiB page bounds and absence of overlap with the
checksum table region. Two nested helpers identified axis widths, subsequently verified by
execution.

For example, in B120EQ16 external call 0xA0A40 passes descriptor 0xB4668 to wrapper 0x2326A.
Five u16 row points start at 0xB466A, three u8 column points at 0xB4674 and a 15-byte array at
0xB4677. Another call, 0x2EF68, uses wrapper 0x2322A and selects descriptor 0xB3DAC for
selector 0 or 0xB3DE0 for 1. Both have shape 15×2. Arrays start at 0xB3DC2 and 0xB3DF6
respectively. At indexed sites both pointer words were read from the corresponding slots under
the image's startup DPPs.

## Wrappers without bindings

The third variant uses signed byte points on its first axis and unsigned byte points on its
second. This format ran on a synthetic structure in emulator memory. All 42 variants lack an
aligned direct call or jump encoding targeting their entry in [0, B0000). RETS precedes the
entry. Aligned direct branch targets were also checked inside the wrapper. The sole extra
candidate leads from 0x2338E to 0x232A2 in B126ES01. The original bytes show CALLS starting at
0x2338C with the disputed encoding occupying its operand.

Two offset/page matches in B105DR09 and B108DR09 belong to adjacent objects, a 16-bit branch
address within segment A and a separate byte axis count. None of 1772 checked entries in
bounded jump tables within the wrapper's own segment points to its entry. The actual factory
descriptor pointer for these 42 wrappers remains unknown. [Checks of references, consumers and
matching descriptors](REFERENCES.md).

## Execution and limits

Each ROM was loaded separately in Ghidra and its full SHA-256 checked. For 333 factory arrays
execution covers external pointer preparation and a full wrapper call with both nested axis
helpers, two-dimensional lookup and return to the caller. Six coordinate pairs at boundaries,
nodes and between nodes are also checked with factory and synthetic values. At the lookup call
boundary both Q8 words on the stack, data address and row stride address were checked. The
result was compared with an independent integer calculation. CALLS and RETS use the emulator's
software return stack.

Each native array has 13 checks, totaling 4329. Each of the 42 wrappers with no direct caller
has six additional synthetic signed axis cases, totaling 252. The combined total is 4581.
Another 336 negative static controls check a corrupted input pointer register, loss of
monotonicity on each axis and page crossing. Emulation used DPP initialization and controlled
input values in memory. Reachability in specific engine modes, physical units and hardware
operation remain unmeasured. Indexed addresses are established for the two specified selector
values.

[Sites, pointer sources and layouts](layouts.json) are saved separately by SHA. Each `grids`
record lists descriptor address, row and column counts, row point address and width, column
point address and width, and values address. The [emulator report](native.json) gives numeric
rows of external call address, selector, descriptor and check count. A zero external call
address denotes a synthetic experiment.

```sh
uv run python tools/audit_797_wrapper_axes.py
uv run python tools/verify_797_wrapper_axes.py --headless PATH/TO/analyzeHeadless --jobs 3
```

Both commands compare results with saved reports. Option `--write` rebuilds the report for the
complete corpus.

The [cross-version comparison of 213 factory ROMs](RELATIVES.md) shows where a similar s16 axis
procedure has two direct callers and how its arguments differ from the s8 axis procedure under
study.
