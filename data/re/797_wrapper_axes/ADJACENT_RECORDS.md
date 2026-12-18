# 797 — a ten-byte 2×2 pattern spans two 14-byte records

English · [Русский](ADJACENT_RECORDS.ru.md)

All 42 source ROMs address records as `base + 14 × index`. The only 10-byte candidate with
ascending s8/u8 axes and a first axis crossing zero starts ten bytes past that base. Its first
four bytes occupy fields 10…13 of record 0, the next six fields 0…5 of record 1. Each image has
individual byte readers and a routine that copies an entire record. Evidence that stock code
addresses these ten bytes as a separate matrix is still lacking.

In B120EQ16 the record base is **0xB55D4**, the pattern begins at **0xB55DE** and the next
record starts at **0xB55E2**. Under the tentative 2×2 layout both dimensions and both row
points fall in the first record. Both column points and the four proposed cells fall in the
second.

- Code at 0x453DC computes `(8i − i) × 2`, executes EXTP with immediate page 0x2D and reads
  field 11 as a byte. Index 0 gives 0xB55DF and index 1 gives 0xB55ED. Code at 0xAB054
  similarly reads field 12.
- Code at 0x4497C loads the base and page into registers, adds 14 times the index and uses EXTP
  with a register page to read field 1. The local sequence from immediate base load to read
  result establishes the correspondence.
- Code at 0xA9744 loads the offset/page pair, computes the selected record address, sets a
  destination in local memory and passes count 7 to routine 0x18C92. For both supplied indices,
  native execution copies all 14 original bytes of the respective record to the destination in
  order.

Each of the 42 ROMs has one such copy site, one register-based reader and 34 indexed read sites
with immediate pages. Together 1428 immediate-page readers verify offsets 0, 1, 2, 3, 4, 6, 7,
9, 11 and 12. Whole-record copying confirms how the remaining offsets relate to record length.
The check covers ROM code at file addresses below 0xB0000. To determine the copy base, all
addresses from 32 bytes before the start of the pattern to its start inclusive were checked.
The layout and independent read methods reproduce for every full SHA-256.
[Inventory](adjacent_records.json)

Each of the 36 sites per ROM ran for indices 0 and 1 on factory data and again with a distinct
byte sequence substituted in 28 bytes of emulator memory. Copy checks cover all 14 output
bytes, preservation of bytes immediately before and after the destination, and stack pointer
restoration. There were **6048 checks**. During copy pointer preparation the selected record
number is supplied after the preceding selector load. Reachability of those indices in specific
operating modes, total record count and field meanings remain unexplored. The probe executes
DPP setup, models calls and returns with a return stack and allows decoder operation `__nop`
only for a NOP encoding. [Emulation results](adjacent_records_native.json)

```sh
uv run python tools/audit_797_adjacent_records.py
uv run python tools/audit_797_adjacent_records.py --headless PATH/TO/analyzeHeadless --jobs 3
```

`--software B120EQ16` limits verification to one SHA. Without `--write` both commands compare
results with the saved versions.
