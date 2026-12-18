# B120EQ16 DK1 application ROM edits and native RAM outputs

English · [Русский](REPORT.ru.md)

**1058 scenarios passed**, including 1016 application scenarios and 42 MOV/PSW scenarios.
For the recipe variant of each experiment, the emulator loads the complete
existing set of 117 ROM writes. Diagnostic classes are treated separately
from application calibrations. The DTC cache was not reinvestigated.

Run `uv run python tools/verify_b120_dk1_effect.py` to reproduce the tests.
The `--headless` option is available. The runner checks the SHA-256 of
`images/stock_public_797/B120EQ16.bin` and the original bytes of all 117
entries. The original image checksum matches. Each Ghidra import is
temporary and read-only. The modified image exists only in emulator memory.
Its checksum is not recalculated and no firmware file is saved. The
persisted results consist of JSON, [layouts.json](layouts.json) and this report.

## Contents of the set

The 117 entries change 87 bytes and include 30 no-ops. All 30 no-ops
are map edits.

| Group | Addresses | Entries | Observed effect |
|---|---|---|---|
| Diagnostic classes | B99FE+11/12/17/18/27/32/46 | 7 | 3→0, reusing the previous table/cache analysis |
| u8 map, 12×16 | B1BFE..B1CBD | 77 | All 192 cells equal 128 after applying the recipe |
| u8 curve, 10 points | B1AED..B1AF6 | 10 | All outputs are 0 |
| u8 curve, 8 points | B0B5C..B0B63 | 8 | 133→0 at every point |
| u8 curve, 8 points | B0B6D..B0B74 | 8 | 3→0 at every point |
| Configuration fields | B834D, B834E, B8365 | 3 | ROM→RAM bits block the identified sample transfer path |
| Separate threshold | B9845 | 1 | 144→255 at the gate before curve B1AE2 |
| Other thresholds | B0B76, B0B7A, B0B7B | 3 | One sticky RAM bit and two byte-wide hysteresis tests |

Each of the 117 entries occurs in exactly one group. There are 7 class
entries and 110 application entries. The native consumers listed below
were identified and executed for every application group. Other consumers
of each field may exist.

## Measured layouts of one map and three one-dimensional curves

Call arguments, native read widths and execution of the lookup helpers
establish the structures independently of numerical resemblance.
Their purposes and physical units remain unknown.

| Structure | Header/count | Axis | Data | Types |
|---|---|---|---|---|
| Map rows | B00C8 =12 | B00C9..B00D4 | — | count u8, axis[12] u8 |
| Map columns | B0090 =16 | B0091..B00A0 | — | count u8, axis[16] u8 |
| Map | Two separate compact axis blocks | As above | B1BFE..B1CBD | values[12][16] u8, row stride 16 |
| Curve A | B0B53 =8 | B0B54..B0B5B | B0B5C..B0B63 | count u8, axis u8, values u8 |
| Curve B | B0B64 =8 | B0B65..B0B6C | B0B6D..B0B74 | count u8, axis u8, values u8 |
| Curve C | B1AE2 =10 | B1AE3..B1AEC | B1AED..B1AF6 | count u8, axis u8, values u8 |

The map axes are physically separate. There is no contiguous ST10 descriptor
containing two far pointers and a data pointer. The caller passes the data
address B1BFE via r12/r13 and the column count address B0090 via r14/r15.
Two preceding writers compute packed Q8 index/fraction pairs and store
them at F41E0/F41E8. Native helper 221F6 reads the u8 count and axis and
forms `index<<8|fraction`. Native helper 2351C reads values using MOVB
and MOVBZ, establishing unsigned u8 data. Interpolation uses signed
integer differences and Q8 fractions. The row index comes from F41E8
(raw source F85D) and the column index from F41E0 (raw source F8A0).

The three one-dimensional curves use the compact layout
`u8 count; u8 axis[count]; u8 values[count]`.
Helper 22590 reads the count, axis and values using MOVB/MOVBZ and clamps
at the axis endpoints. The axis vectors and helper references are in
`layouts.json`. The edits do not establish a fourth one-dimensional curve.
Another map at B1B3E..B1BFD uses the same axis format through a separate
caller at 3C100. The DK1 set leaves it unchanged and this run does not execute it.

## Shortest chain to RAM and an arithmetic consumer

The following native segments ran in sequence.

```text
F8A0/F85D
  -> 278DA..2791A, native calls221F6
  -> F41E0/F41E8 (packed normalized indices)
  -> 3BFE0..3C016, native call2351C
  -> F42FE = lookup_byte <<5
  -> 3C18A..3C1C4, native calls21140/212E4/20FFA
  -> F42FC
```

The runner transfers the PC explicitly between writers and consumers.
It checks CALLS/RETS for helpers and replaces them with explicit PC transfers.
No RAM or register values are substituted between these stages. The initial
F8A0/F85D, F42FA and incoming r9 are synthetic. Their physical origins
remain unknown.

Example with F85D=107, F8A0=155, F42FA=8000 hex and incoming r9=1000 hex.

| Variant | Lookup byte | F42FE | F42FC |
|---|---|---|---|
| Stock | 104 | 3328 | 7424 |
| Full 117-entry recipe | 128 | 4096 | 8192 |

Here 128 **provably makes the additive term zero in this calculation**.
The next helper, 21140, subtracts 4096 from F42FE. At raw 128 the
difference is 0. Helper 212E4 scales the signed difference, so 0 remains
0 for any scale. The code then adds 4096 and incoming r9 with saturation.
This alone cannot establish that 128 represents physical lambda 1.0 or
that closed-loop control is disabled.

The 406 combined runs cover all 192 nodes, nine interior points and two
clamping profiles on both stock and recipe variants. The independent model
includes both Q8 axis writers and integer bilinear interpolation with
signed differences rounded down. Checks covered the entire F0000..F7FFF
range against expected RAM changes, restoration of r0 and an isolated
stack window.

Another 30 runs check the original and zero deltas and the arithmetic
output for F42FA=0/1/4000/8000/FFFF hex and r9=0/1000/FFFF hex. These
tests exercise unknown numeric operands without assigning physical units.

## Other application consumers

### B0B53 constant RAM value

3516C..35180 calls 22590 with raw input from F031D and stores the result
at F0203. All eight points equal 133 on stock and 0 under the recipe.
The 20 stock/recipe scenarios cover every node and the raw limits 0/255.
The downstream role of F0203 remains unknown.

### B0B64 comparison, countdown and sticky bit

353C6..35406 calls 22590 with F8A0 and compares the result with raw F85D.

- When F85D > threshold, a positive F0201 decrements. An initial F0201=0
  sets F01FE.7.
- Otherwise the code clears F01FE.7 and reloads F0201 from ROM B0B7E.

Changing the threshold from 3→0 makes the comparison true for any positive
u8 F85D. This does not force F01FE.7 to zero. With F85D>0 and a zero
counter, the recipe path can set this RAM bit. Its purpose is unknown.
This observation establishes neither continued lambda control nor a defect
in the set. The 192 scenarios cover six raw curve inputs, four comparison
inputs, counter 0/2, previous bit 0/1 and stock/recipe variants. The entire
RAM window was checked.

### B1AE2 and B9845

The continuous segment 39AC2..39B12 first checks FD10.7 and raw
F031D >= B9845, then calls 22590 with F8A0 and compares its output with
F0292. When the comparisons pass and FD36.13=1, zero F0FBE sets FD4A.2.
Positive F0FBE decrements and retains the previous flag. Failure clears
FD4A.2 and reloads F0FBE from ROM B9846.

The full recipe sets B9845=255 and the curve to 0. Passing requires
F031D=255 and F0292=0. With these synthetic values and a zero counter,
FD4A.2 can still become 1. Whether those values are reachable in practice
is unknown. The 240 scenarios cover stock/recipe, both curve endpoints,
three raw values around thresholds 144/255, five comparison values, two
counter values and previous flag 0/1. These results establish conditional
RAM flag behavior. The physical DK1 function remains unknown.

### B0B76, B0B7A/B

With FD0E.13=1, 351E0..35200 copies F0321 to F4094. If the source is below
B0B76, it **sets** sticky bit F01FE.2. Otherwise it retains the previous
bit. The change 0→255 allows raw 0..254 to set the bit. Raw 255 retains
its previous state.

35268..352D8 runs two hysteresis tests on F031D and stores bits 0/1 of F0204.
The upper limit is `sat_u8(threshold+B0B51)` and the lower limit is the
threshold. At input>=upper the bit is set, at input<lower it is cleared
and in between it retains its previous state. Changing the threshold
111→255 makes both bits equal to the condition `raw==255`. The 104 scenarios
include explicit boundary values and prior states. No physical meaning
is assigned to these application bits.

### Three configuration fields

Native initializer 96018..96092 transfers B8365 bits to FD0A,
mapping bit 0→FD0A.9, bit 1→FD0A.7 and bits 2..7→.3/.5/.10/.8/.4/.6.
The change 3→0 clears the first two bits. The rest were initially 0.
Consumers 961E8..96202 and 96232..9624C copy the low bits of B834D/E
to F07F0.6/F07F2.8.

The native sample transfer at 2FC2C..2FC8C ran after the actual initializer.
FD0A.7 and FD0A.9 enable two sequential operations involving counter F866
and snapshots F868/F86A and F0D22/F0D24. The full recipe skips both
operations, preserving the counter and snapshots. This proves that the
identified RAM transfer path is blocked. It leaves other branches of
large handlers and physical adaptation unverified. The 24 scenarios
cover preservation of unrelated bits, counters 0/1/2 and comparison
source positions 0/1/2. The diagnostic cache was not retested.

## Limits and next blocker

The tests cover actual consumers of all 110 application entries but do
not prove complete DK1 deactivation. The map and curve runs load the
full 117-entry ROM changes without executing the entire shared initializer
and calling controller before every branch. Some paths may become
unreachable after configuration changes. Call order and runtime DPP
values may differ.

Executing startup 258..268 sets DPP0..3=2E/2F/3C/3. A callback then reads
the actual DPP SFRs on every access. This confirms the selected startup
context only. The r0 stack is isolated directly. Hardware CALLS/RETS,
interrupts, transport, sensors, injectors and the engine are not emulated.

A lambda or adaptation interpretation requires identifying the sources
and physical meaning of F8A0/F85D/F031D/F0292/F42FA, the definition of
incoming r9 before 3C18A and the consumer of F42FC through to a measurable
actuator or enable output. The established results are the layouts, raw
baseline 4096, removal of an arithmetic term, several RAM outputs and
conditional flags. The fields remain unlabelled as lambda, enrichment
or fuel correction. Keep `purpose=unknown` in the catalog.

Do not promote the entire set to `semantic verified` based on a single
RAM output or classify it as defective based on a conditional nonzero RAM bit.
Shared src/builders/maps/source/DB, images and the Ghidra installation
were unchanged. At the time of the report, pytest had 147 passes and no
skips. The runner compiled and the whitespace check passed.
