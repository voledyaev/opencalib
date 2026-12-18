# 797 — entry to the far s8/u8 wrapper from its own segment

English · [Русский](SEGMENT_ENTRIES.ru.md)

For 42 factory SHAs, the normal continuation of the preceding procedure and aligned 9C/AB bytes
in the same 64 KiB code segment were checked. **32 additional JMPI instructions** select a
second set of eight executable slots. None of the checked vector targets is the wrapper entry.
These findings concern the far ABI. A separate study describes the near ABI with a confirmed
factory matrix pointer.

## Can execution fall through from the preceding procedure?

In each ROM a 64-byte calibration routine of 28 reachable instructions precedes the wrapper.
The graph from its normal prologue contains one local branch and three CALLS. Both branches,
all three CALLS targets and all return continuations were decoded. The only exit from the
preceding routine is RETS two bytes before the target entry. The decoder gives it no
fallthrough. The nested routines contain 29, 32 and 68 instructions with one, one and two
returns respectively. The measured graph has no unchecked indirect jump.

In B120EQ16 the preceding routine starts at 0x23176. The branch at 0x231A2 targets 0x231A8
directly. After the last nested call the code reaches RETS at 0x231B4. The wrapper under study
starts at 0x231B6. This graph leaves reachability of the preceding prologue from an engine
operating mode untested. [All graphs by full SHA](previous_grid.json)

## Instruction boundaries containing bytes 9C and AB

The first count covered all 2968 aligned positions of the two byte prefixes, 2393 with 9C and
575 with AB. As the first byte of an instruction, 9C encodes JMPI and AB encodes CALLI. In the
second word of a four-byte instruction the same byte may be part of an operand. Three groups of
start addresses were traced independently.

- Previously measured calibration routines, their stock calls and verified indexed branch
  starts.
- Starts after a return instruction targeted by a separately decoded direct call.
- Starts after a return whose full addresses appear in calibration ROM among other routine
  addresses. At least two distinct neighboring addresses with a similar boundary are required.

From each start, traversal follows normal continuations, direct jumps and calls remaining
within the segment. Previously analyzed tables use established edges. Unknown indirect jumps
receive no assumed target. The last two groups provide structural reasons to begin decoding.
Actual execution of all such entries on the ECU remains unobserved.

| Main traversal result | 9C | AB |
| --- | ---: | ---: |
| Previously checked JMPI | 372 | 0 |
| Additional JMPI | 32 | 0 |
| Second instruction word on a reached path | 1986 | 573 |
| Position outside these paths | 3 | 2 |

In B120EQ16 all 60 positions were classified as nine known JMPI instructions and 51 second
words. For example, 9C at 0x20380 belongs to CALLS at 0x2037E on the path from 0x202FE. A full
reference to this start lies in ROM at 0xBA0AE. For all 42 versions, records include position,
byte, classification, membership in an earlier vector and evidence from the three groups.
Evidence records the start addresses of paths reaching either the position itself or the start
of the enclosing instruction. Value −1 indicates no path from that group. [Boundary
inventory](segment_boundaries.json)

## Secondary vectors

Each of 16 ROMs has two additional JMPI instructions. On normal primary slot selection R1 holds
its address. A conditional path leads from the shared continuation to the next ADD without
changing R1. Another local path may end earlier. Both control instruction decoding
possibilities were checked. On the path to the next JMPI, 0x54 or 0x4A is added to the first
slot address. The result points to the corresponding slot of the second vector. Both vectors
have an eight-byte stride.

In B13KSS02 the first pair has slot sets starting at 0x2921A and 0x2926E, with secondary JMPI
at 0x2926C. The second pair starts at 0x29340 and 0x2938A with JMPI at 0x29388. For each number
0…7 the first address calculation and jump ran natively. The second addition and jump ran with
R1 preserved. A graph tracking writes to R1 established the local link between sections. The
probe stops before the selected secondary slot instruction. Across 32 secondary jumps **256
targets** were checked. None matches the wrapper address under study. Flag purposes and
operating modes of other subsystems were outside scope. [Native
verification](secondary_slots.json)

## Positions remaining after the main traversal

- **B126ES01 0x2686A and B126ER02 0x26876.** Both positions occupy the second word of CMPB on a
  local path from an identical prologue after RETS (0x26858 and 0x26864 respectively). Before
  that, the preceding body restores registers and returns. A pattern with the same operation
  order and short branches occurs once in each of 42 ROMs. None of the 42 corresponding
  prologues is reached from the three original root groups. Evidence here is limited to
  sequential local decoding and a cross-version match.
- **22YC041S 0x28F6C.** A local path from conditional branch 0x28F56 reaches comparison 0x28F66
  and then the four-byte JMPA at 0x28F6A. The disputed word encodes the jump address. The same
  context with relocated operands occurs four times in each of 42 ROMs. The original roots
  reached the first three blocks in all 42 ROMs. For the fourth block corresponding to the
  disputed location, this succeeded in 16 versions, for example from 0x28604 to second word
  0x28DA0 in B13KSS02. No path from the same groups to the fourth block of 22YC041S itself was
  recovered.
- **B133ER17 and 33XCO305, 0x20012.** In 42 of 42 ROMs, 32-bit words at 0x2000C and 0x20010
  yield 0xFFFFFFFF when XORed. Only in these two versions does byte AB lie in the high half of
  the second word. Immediately after the pair at 0x20014 all 42 ROMs have an entry targeted by
  a direct CALLS. Neither of the two ROMs showed a direct transfer to 0x20012. The
  complementary structure is established. The numbers' purpose remains unknown and indirect
  entry cannot be ruled out.

The [comparison with corresponding sections and normal local paths](residual_context.json)
records addresses by SHA. The identified boundaries and eight-slot range leave open other paths
with different register states or alternative entries.

```sh
uv run python tools/verify_797_previous_grid.py --headless PATH/TO/analyzeHeadless --jobs 3
uv run python tools/verify_797_segment_boundaries.py --headless PATH/TO/analyzeHeadless --jobs 3
uv run python tools/verify_797_secondary_slots.py --headless PATH/TO/analyzeHeadless --jobs 3
uv run python tools/verify_797_residual_context.py --headless PATH/TO/analyzeHeadless --jobs 3
```
