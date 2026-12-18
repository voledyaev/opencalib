# Bosch 797 — all direct calls selecting a byte by the high byte of Q8

English · [Русский](ALL_HIGH_BYTE.ru.md)

The complete 12-byte body of function 0x23848 from B120EQ16 occurs exactly once in each of 42
factory images. Code below 0xB0000 contains 744 aligned direct CALLS to the respective entry
points, all recognized. Before each call, stock code loads the factory offset/page into r12/r13
and then reads a Q8 word from working memory into r14. RL4 returns the single byte at the start
of the values plus the high byte of Q8. The function itself reads no header, axis data or size.
Producers of the same RAM word identify the axis.

| Axis | Native CALLS | Distinct value arrays per SHA, combined | Coordinate preparation |
|---|---:|---:|---|
| 16 u8 points | 630 | 630 | Two sites per image load the same input byte and axis, then write Q8. |
| 8 u8 points | 114 | 84 | One site per image also uses the previous value of the same Q8 word as a search hint. |
| **Total** | **744** | **714** | Each group has its own RAM address in each image. |

Each of the 42 images has 15 distinct arrays of 16 values and two arrays of 8. Some eight-byte
arrays serve multiple calls. Both lengths refer to reachable bytes under the identified
producer chain. The full list reproduces all [26 previously verified
candidates](HIGH_BYTE_INDEX.md) with value and axis addresses and both preparation sites. The
full bodies of both axis helper types match the respective B120EQ16 references.

In B120EQ16, for example, the axis at 0xB2184 contains eight nodes 20, 25, 38, 50, 75, 100,
125, 150. The producer calling at 0x4A190 and writing to 0xF4376 computes Q8. The call at
0x4926C invokes the function under study for array 0xB210C..0xB2113. Input 49 reads the third
byte with value 1. Input 50 reads the fourth with value 0. The Q8 fraction varies between
nodes. The read selects the last point at or below the input, clamping at the ends. The
sixteen-point axis header in the same image is at 0xB00B2. Call 0x3696E reads array
0xB0F27..0xB0F36.

## Native verification

Both kinds of stock preparation and calls run on their respective SHA. The emulator checks all
16 bits of the stored coordinate against an independent calculation, tracks the actual
calibration ROM read (one byte at the expected address) and checks returned RL4. Tracking the
address reveals incorrect selection even when adjacent factory values are identical. The input
byte covers all 256 values. For the eight-point axis, the function shifts the previous
coordinate right by 8 before the initial search (at 0x22200 in B120EQ16). The probe supplies
each valid previous high byte 0..7 with nonzero fraction 0xA5. Arbitrary prior states outside
the axis remain beyond the evidence.

The run made 556 032 checks of the read and returned byte, including 322 560 with 16 nodes and
233 472 with 8. Each of the 26 earlier cases matched on site, value start, axis and producer
addresses. Ordinary site verification is limited to direct CALLS and recognized direct RAM
writes using EXTP page 0x3D. Scheduling between tasks and possible indirect writes to this word
remain unknown. Physical meaning remains open. [Sites, both axes, sources, producers and
results by SHA](all_high_byte.json).

```sh
uv run --frozen python tools/verify_797_all_high_byte.py --headless PATH/TO/analyzeHeadless
```
