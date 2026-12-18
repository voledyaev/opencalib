# Selecting one of 16 bytes by the high byte of Q8

English · [Русский](HIGH_BYTE_INDEX.ru.md)

All 26 structural matches in the high_byte_index class from the [call
inventory](CANDIDATE_CALLS.md), across 17 factory images, serve as one-dimensional arrays of 16
reachable bytes in the verified stock flow. The first two bytes resemble matrix dimensions but
are returned as values at indices 0 and 1. Axis nodes are stored separately.

In B105DQ09 both preparation sites 0x277B6 and 0x99AFA read a byte at logical address 0xF8A0.
Routine 0x21EFA uses a 16-node axis at 0xB00B2 (10, 20, …, 160). EXTP instructions starting at
0x277C6 and 0x99B0A precede the result write to working word 0xF41E2. Call 0xA3A74 passes this
Q8 and array start 0xB1009 to 0x23848. Inputs 0…10 return the first byte 3 and input 20 returns
the second byte 4. Inputs from 160 to 255 select the last byte at 0xB1018. Inside an interval
the coordinate includes a fraction. The value read uses the integer part.

For each of the 26 arrays, Ghidra 12.1.4 executed both actual Q8 write sequences and the read
sequence for all 256 source byte values. Checks cover the full Q8 word against a calculation
from that image's nodes, the single actual read address and width in calibration ROM, and the
returned byte. The 13 312 combinations account for axis differences across SHAs. Evidence
applies to the two identified Q8 producers and the specified consumer. Adjacent bytes and
possible external writes to the same RAM do not determine the length for this flow. The
[per-image report](high_byte_index.json) records addresses, nodes and reproduction tool SHAs.

```sh
uv run python tools/verify_797_high_byte_index.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```
