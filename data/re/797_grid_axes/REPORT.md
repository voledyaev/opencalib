# 797 axes for the remaining 1332 direct 2D lookup calls

English · [Русский](REPORT.ru.md)

After excluding two published matrices per SHA, the 42 stock ROMs in the [direct call inventory](../797_maps_2d/SHARED_AXES.md) have 1332 remaining sites with direct array and stride pointers. Both RAM coordinates and the Q8 producers using local axis addresses were identified at all 1332 sites. They represent 1248 distinct (SHA-256, array address) pairs. Calls to the same array always agreed on axes and shape. Each SHA has 29–34 arrays. This offline analysis leaves the 1248 matrices outside the editor.

| Rows × columns | Arrays |
|---|---:|
| 5×8 | 84 |
| 6×5 | 126 |
| 6×6 | 336 |
| 7×6 | 84 |
| 8×6 | 2 |
| 8×8 | 230 |
| 9×7 | 88 |
| 10×10 | 42 |
| 12×12 | 46 |
| 16×4 | 210 |

## ROM and RAM evidence

Four direct loads set the array offset/page and a separate pointer to the stride byte. Immediately beforehand the consumer loads two words and pushes each through the same register. The complete lookup takes the top word as the Q8 row and the next as the Q8 column. The byte offset is `row * column_count + column`. Each ROM supplies its own matrix, axis and call structure addresses. Checks cover element counts, 16 KiB page limits, no overlap with the checksum table and calibration window boundaries for each array and axis block. All axis points are strictly increasing.

A confirmed RAM link requires a ROM axis → Q8 helper → RAM word store chain and a consumer loading the same word. All recognized writer bindings agree on one axis for each word. Each ROM's instructions at 0x258..0x267 establish startup DPP values. EXTP #3D supplies an explicit page. Near operands use the startup DPP mapping. Call timing and the last actual RAM value in a vehicle remain unmeasured.

B120EQ16 calls the same 6×5 matrix at 0x30354 and 0x3039A. Data starts at 0xB0866. Call 0x30290 via helper 0x222FE stores the Q8 row at 0xF4234 using an axis with header 0xB3ED2 and u16 points. Call 0x302B4 via helper 0x221F6 stores the Q8 column at 0xF4236 using header 0xB0955 and u8 points. The stride pointer also targets 0xB0955, where lookup reads 5. Across the corpus, 84 matrices use a u16 row axis and a u8 column axis. The other 1164 use two u8 axes. Units and parameter purposes remain unknown.

## Checking other stores

Analysis identified 1144 direct Q8 result stores to these RAM words. An expanded search checks both halves of each word for direct MOV/MOVB, MOVBS/MOVBZ, arithmetic and bitwise writes with full 16-bit address operands. It scans every aligned word in `[0, B0000)`, including operands within other instructions. Beyond confirmed stores, 320 windows remain in 14 images.

All 320 windows can also decode as the second word of a four-byte instruction starting two bytes earlier. For 319 windows there is no aligned encoding in the same range of a direct jump or call to the disputed start. In B122HR91 a jump to 0xABFA2 can decode at 0xAC0A0. However, the four-byte MOVB starting at 0xAC09E contains that encoding in its address operand. Linear decoding just before the disputed windows found no EXTP/EXTS with sufficient count to change the page there. Matching bytes alone cannot confirm an executed store.

Disputed windows affect 16 (SHA, RAM word) pairs and 32 matrices with one call each. The remaining 1216 matrices at 1300 sites have no extra direct store signatures under this addressing scheme. All 1248 have confirmed direct ROM operands, axes and writers. Writer exclusivity on a running ECU remains open. This scanner cannot exclude indirect stores, computed jumps, other DPP values or peripheral updates.

For each of the 320 windows, Ghidra traced a local path from a specific entry to the four-byte instruction containing the disputed word. No separate path to its second word appeared in the same graph. These totals already include 204 indexed matrix windows. See [entries, instruction boundaries and limitations](LOCAL_BOUNDARIES.md).

## Execution at factory axis points

Across 42 images the emulator executed 1144 stock axis interpolator calls and their RAM stores. Inputs included factory points, interval midpoints and u8 or u16 limits. Cached interpolators started at the first and last coordinates. All 23646 Q8 results stored in RAM matched calculations. The runner supplied the input signal and stock axis pointer before each call.

A separate run executed argument preparation and 2D interpolation for all 1332 consumers. Checks at interpolator entry covered stack coordinate order, data and row stride pointers and stride value. Factory bytes yielded expected results at 69908 nodes and 51454 interior positions. Each cell used distinct row and column fractions (173/256 and 61/256). Physical coordinate sources and conditions for invoking the consumer on a running ECU remain unknown. See [per-image results](literal_consumers.json).

## Controls and reproduction

Each ROM underwent five negative controls on in-memory copies. The runner independently rejected a changed stride pointer, inconsistent register for pushing a coordinate, array boundary crossing, relocation of every column store to another RAM word and zero axis length. All 210 controls passed. Every source file was checked by full SHA-256.

Five axis helper implementations actually used by B120EQ16 underwent 154 separate native emulation checks. Synthetic increasing axes covered endpoints, exact nodes, fractional positions and the high bit of u8/u16 values. Three cached variants yielded identical results for four starting indices. Other ROMs were checked by comparing complete helper bodies. An explicit software stack links CALLS and RETS. The controls cover ABI and arithmetic. Full scheduler tasks and ECU hardware were not run. See [emulation parameters and fingerprints](native.json).

In [bindings.json](bindings.json), each group row lists array address, row and column counts, header address and element width for each axis and a call list. Calls include the CALLS address, physical RAM row and column addresses and (writer call, helper address) pairs per axis. `other_possible_stores` records the RAM word address, byte address of the write, disputed instruction start, opcode and previous opcode, overlap status, potentially active linear EXTP/EXTS and raw addresses of possible incoming jumps. Addresses are numeric and ROM offsets start at zero.

```sh
uv run python tools/audit_797_grid_axes.py
uv run python tools/verify_797_grid_axis_abi.py --headless PATH/TO/analyzeHeadless
uv run python tools/verify_797_literal_consumers.py --headless PATH/TO/analyzeHeadless --jobs 3
```

By default these commands compare results with the saved report. Use `--write` to rebuild it.
