# B103EQ09 checksum table and missing physical bytes

English · [Русский](REPORT.ru.md)

The B103EQ09 code establishes a word sum and a table of 34 ranges.
**All 32 external ranges matched the independent calculation.** Two ranges
require physical bytes `000000..007FFF`, absent from this file. The full
B103 checksum remains unverified. Neither missing bytes nor an unsupported
editor format establishes a faulty image.

## Reproduction

```sh
.venv/bin/python tools/verify_b103_checksum.py
```

The runner checks size `80000` and SHA-256
`15cd409aab872cda11d923cb267cebf3a7d8de18bee3eaf198684ebd4fcfa623`,
imports the image at `800000` into a separate read-only Ghidra project
using `C166:LE:16:default`, checks 260 disassembly lines against the bytes
and independently sums 32 available ranges. See `B103EQ09.json`.
No emulation or hardware checks ran. The input and product stayed unchanged.

## Evidence

- The local helper at `87020A..870258` reads accumulator `9C1A/9C1C`,
  address `9C20/9C22` and four-byte group count `9C1E`. Its loop at
  `870230..87023C` uses `EXTP r4,#4`, two 16-bit reads, `ADD` and `ADDC`.
  It sums unsigned LE16 words modulo `2^32`. DPP0 remains unchanged
  during data reads, unlike B120.
- Caller `870068` compares the index with hex `22` (34 entries).
  `8700B8` calls the helper and `8700F8..870100` compares the result with
  entry fields `+8/+10`. Each batch has at most hex `80` four-byte groups.
- Selector `87025A..870346` picks page `207`, offset `3C00`, giving physical
  address `81FC00` and file offset `1FC00`. Alternative `1E0` requires a
  separate low address space missing from the file. With `FF12.10` clear
  or index >=2, it selects the primary address without reading the alternative.
- The primary table has 34 entries of 16 bytes each. Each holds a u32 start,
  u32 inclusive end, u32 sum and u32 complement. All 34 pairs agree.
- Entries 2..33 cover physical addresses in `800000..87FFFF`. Subtracting
  base `800000` yields file ranges for which **32 of 32** sums match.
  This supports the external mapping independently of a single vector.
  The precise MCU and complete hardware map remain unknown.
- Entries 0 and 1 specify `0..3FFF`, `4000..7FFF` and sums `0FA0F5CF`,
  `0F4716B3`. Neither range exists in this external image. File offset
  zero corresponds to `800000`. A separate entry covers `800000..803FFF`
  with a different sum.

Do not fill the first two ranges with FF/00, borrow B120 data or substitute
the first 32 KiB of this file. The table itself falls inside `81C000..81FFFF`.
Matching sum/complement pairs make its contribution constant but cannot
reconstruct internal bytes.

The first 64 KiB include 62 bytes other than FF. The first sector is
therefore not empty. The JSON records all external boundaries and gaps.

## Remaining evidence

Full verification requires physical bytes `000000..007FFF` from **this
B103EQ09** and evidence for alternative table selection. The external sums
cannot supply them. A complete dump or reliable ROM from this exact MCU
would qualify. Neither was available. Emulating the external helper would
leave the gap open, so no emulation was run. Keep generic B103 saving
disabled and describe this result as partial external verification.

## Comparison with B1C02Q05

The offline check reads 34 descriptors from each image. All boundaries
match between B103EQ09 and B1C02Q05. External entries 2..33 cover 514264
of 524288 bytes. The two internal sums agree, but both files lack the bytes.

Three 512 KiB BIN/HEX files under `images/` have two distinct SHA-256
digests. In B1C02Q05
(`7e5fadec726df8cc1164600cc3dcaa545dd2f383ec4a3f1b84efcbeb2268c831`)
four stored sums differ from the calculation. The same offsets were
checked across every file found.

| Index | Stored | LE16 sum | Files matching the stored sum by unique SHA-256 |
| ---: | ---: | ---: | ---: |
| 6 | 148A2A04 | 147D75FC | 0 |
| 7 | 0DDA5302 | 0DFAC0BB | 0 |
| 8 | 066FF852 | 0694BA24 | 0 |
| 9 | 15856435 | 157FABC4 | 0 |

For entry 33 (`87C000..87FFFF`), both stored sums match the calculation
despite eight differing bytes. This demonstrates why identical sums for
entries 0/1 cannot establish identical internal ROM. These samples leave
the cause of the differences in entries 6..9 open.

The following command repeats the comparison without Ghidra. It reads
the files and prints a summary.

```sh
uv run python tools/verify_b103_checksum.py --compare-external images
```
