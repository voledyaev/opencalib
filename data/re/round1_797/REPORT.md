# B120EQ16 checksum search, round 1

English · [Русский](REPORT.ru.md)

This static experiment refined the boundaries of several code excerpts.
All 760 disassembly lines matched the input bytes. The experiment did
not establish a checksum algorithm or justify enabling saves. Decoding
alone cannot establish reachability or distinguish code from data.
No emulation or hardware checks ran.

Run from the repository root.

```sh
.venv/bin/python tools/round1_797_checksum.py
```

The script checks the image SHA-256 and uses the installed Ghidra C166
module for a read-only import without whole-image analysis. It writes
`checksum_listing.json` and leaves the source image, editor and definitions
untouched. It expects Ghidra at
`/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless`.

## Evidence

- `0x223C–0x22BC` contains memory write loops including logical addresses
  `E000–E7FE`. This excerpt shows no accumulation of flash bytes. A
  separate checksum routine remains possible.
- An early excerpt contains `CALLS 0Fxxxx`, for example
  `0x23E4 -> 0xF0076`. The targets lie beyond file end `0xD0000`.
  This import cannot show their contents or memory mapping, so those
  bytes provide no evidence either way.
- Linear decoding past `RETS 0x22BC` reaches what look like table entries
  at `0x22BE–0x2324`. Treat those lines as unconfirmed code.
- Bytes `21 10` at `0x40F00` belong to `JB` at `0x40EFE`. They do not
  establish a standalone CRC polynomial constant `0x1021`.
- **Candidate block check.** Code at `0x95554–0x95688` uses index `87C0`,
  table base `87C6/87C8` and a 16-byte stride. Fields `+0/+2` supply a
  32-bit start and `+4/+6` the end. The code stores
  `(end + 1 - start) >> 2` in `87CA`. At `0x955CE` it calls `0x958F0`.
  Then `0x955E8–0x955F0` subtracts `87BC/87BE` from the 32-bit entry
  field `+8/+10` and `0x955F4` branches on equality. A mismatch calls
  `0x956F0`. This resembles a comparison between expected and computed
  block values. The role of `87BC/87BE` as a sum depends on the body of
  `0x958F0`. The index limit `0x30` alone cannot establish 48 nonempty blocks.
- Code from `0x95B5A` converts bounds to pages and offsets. At `0x95C6A`
  it writes `[r1]=r2`. At `0x95CE4` it calls individual cell checks.
  `0x95D4C` saves a word, writes and checks `5555` followed by `AAAA`,
  and restores the word on success. These operations suggest a test of
  writable memory. They give no flash checksum algorithm.

## Next step identified in this round

Inspect the native body at `0x958F0`, reads through `87C2/87C4`, use of
`87CA` and updates to `87BC/87BE`. Trace table base `87C6/87C8` through
the call to `0x9594A`. Once the algorithm and table are known, compare
an independent calculation against every nonempty factory entry.

This round neither examined nor executed those bodies. The field format,
excluded ranges and physical ECU behavior remained open. At this stage
the editor still had to raise `UnsupportedECU` for 797 saves.
