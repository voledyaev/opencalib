# Bosch 797 — near s8/u8 table in 42 factory images

English · [Русский](NEAR_SIGNED.ru.md)

Of 97 structural candidates, 42 tables of shape 5×4 were confirmed, one per factory image. Each
native call uses both axes and all 20 cells. The first axis contains signed bytes −128, −51, 0,
51 and 127. The second axis and cells contain unsigned bytes. Another use of the same bytes was
identified for the remaining 55 intervals. Of these, 42 span the boundary between [two 14-byte
records](ADJACENT_RECORDS.md) and 13 lie in [16-bit value arrays](WORD_OVERLAPS.md). Physical
quantities and units remain unknown.

## Link to code

In B120EQ16 the instruction at 0x3D494 loads near address 0x4138 into r12. Initial DPP1 = 0x2F
maps it to physical 0xBC138. The next instructions sign-extend the input byte at logical 0x82DF
into r13 and zero-extend the byte at 0xF8A0 into r14. CALLS at 0x3D4A0 calls 0x22F9C.

The wrapper reads two counts and passes a pointer to the first axis to near helper 0x21B9A.
This helper compares the input byte with points using signed conditional branches. The next
helper 0x21B66 computes the u8 axis coordinate. The wrapper finishes by jumping to 0x2335A.
This lookup reads the row stride, addresses the matrix in row-major order and returns a byte as
a word in r4. In B120EQ16 the header occupies 0xBC138..0xBC139, the axes 0xBC13A..0xBC13E and
0xBC13F..0xBC142, and the values 0xBC143..0xBC156. The instruction at 0x3D4A4 stores RL4 at
logical address 0x82E6. On a later branch 0x3D4EE zero-extends this byte, 0x3D4F2 shifts it
left eight bits and 0x3D4F4 calls 0x2125A. The native table test excludes the section after
return.

All three wrapper transfer addresses were identified independently in all 42 images.
Normalizing only their address operands yielded a full body match with B120EQ16. The three
complete helper bodies matched byte for byte. In each of 42 images a search for all aligned
bodies with the same instructions found four implementations. Only one uses these three actual
targets. Below offset 0xB0000 each entry has exactly one aligned CALLS sequence targeting its
address. The original [far wrapper](REFERENCES.md) accepts offset/page and uses EXTP. In
B120EQ16 this is a separate entry at 0x231B6. A link between the identified object and this far
entry remains open.

## Comparison with prior annotations

An independent byte scan of two calibration windows reproduced all 2759 structural matches,
including exact addresses of 97 zero-crossing candidates. The original definition permits a
final point of zero. In 42 structures of shape 2×2 the first axis ends at zero. For each SHA,
intervals were compared with the respective compact 1D and both 2D map catalogs, axes and
matrices of direct and indexed lookups, composite descriptors of already linked wrappers and
their s16/u8 relative. Only objects with identified call sites are listed. For split tables the
axis and matrix intervals are compared separately. Inline comparisons cover the entire object.

| Candidate interval result | All shapes | Including those crossing zero |
|---|---:|---:|
| Both ends match a previously annotated object | 0 | 0 |
| Only the start matches | 0 | 0 |
| Other nonempty overlap | 340 | 0 |
| No annotations from checked sources | 2419 | 97 |

For example, interval 0xB0050..0xB005C in B120EQ16 partially overlaps a known axis whose header
is at 0xB004D. This indicates that a previously studied structure uses some bytes. It cannot
establish that the full interval represents a new descriptor.

For all 97 starts, a separate search checked literal pairs of two 16-bit offset/page words in
both orders at every position in the full ROM, with all four settings of the top two offset
bits. There were no matches. The same search reproduced all 240 known four-byte slots at 120
stock indexed sites with independent selector values 0 and 1. The near word search considered
all four initial DPPs. The 42 candidates have 215 raw two-byte matches, of which 42 form the
argument preparation and call described above. Raw match addresses were saved, including 27 in
calibration windows. A short word in a table or instruction alone cannot establish a pointer.

After accounting for the new binding, **42 shapes of 2×2 and 13 of 3×2** remain among the
original 97. They start on pages 0x2C and 0x2D, unmapped by initial DPPs 0x2E, 0x2F, 0x3C,
0x03. Use of these addresses as starts of 2×2 or 3×2 matrices remains unconfirmed.

## Reproduction

The static comparison requires the respective factory files in images/stock_public_797. By
default it checks the saved report. JSON records each object's start, exclusive upper bound,
type and call addresses. Each candidate links to overlapping objects on the same SHA. Field
near_s8_u8 adds separate confirmation for the near wrapper. [Intervals, pointer matches and
calls](s8_u8_overlaps.json).

The native probe uses startup DPPs and executes all argument preparation, both nested routines,
the jump to lookup and the return to the first instruction after CALLS. CALLS/RETS use the same
explicit bridge as in the previous matrix study. For each of 20 nodes, r4 is checked first with
factory cells, then with 20 distinct values in private emulator memory. No other image bytes
need changing. Both variants also check row coordinate −25 in the first column, between −51 and
0. For B120EQ16 factory cells with values 51 and 141, unsigned interpolation gives 96 while
signed interpretation of the same bytes would give −34 (byte 0xDE). Across 42 images, 1764
checks passed, including 840 factory nodes, 840 modified nodes and 84 intermediate results.
Results include the image, probe and decoder hashes. [Native checks](near_s8_u8_native.json).

```sh
uv run --frozen python tools/audit_797_s8_u8_overlaps.py
uv run --frozen python tools/verify_797_near_signed_grid.py --headless PATH/TO/analyzeHeadless
```
