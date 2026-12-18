# M74K controller enable logic and coefficient F40C4

English · [Русский](m74k_permission.ru.md)

Verified on stock `I428RF09` and `I429RF02` on 2026-10-21.
`tools/verify_m74k_permission.py` verifies the SHA-256 of Ghidra memory,
checks machine code signatures for uniqueness and executes instructions
via p-code. Results and listings are in `data/re/m74k_permission/`.

## Enable condition

In both images the code at `0x447F4–0x44836` writes the same result to
`FD04.1` and `FD1A.2`. In terms of the values on entry, the condition is

```text
r12 == 0x80
AND r8.13 AND FD06.15
AND NOT r8.15 AND NOT r8.14
AND FDB6.6 AND NOT FD48.0 AND NOT FD00.15
AND r8.12 AND NOT FD0E.5
```

All 1024 combinations of ten conditions ran on each image. Checks covered
both writes and preservation of the other bits in those words. The equality
test used r12=0x80 and r12=0x81, sampling two of the 65536 possible values
of r12. Initial PSW flags alternate between 0 and FFFF.

The test supplies the inputs to the final condition directly. It leaves
their origin and the reachability of each combination during engine
operation unresolved.

## Path to the neutral coefficient

| Code fragment | I428RF09 | I429RF02 |
|---|---|---|
| BMOVN r8.14, FD04.1 | 4A6C6 | 4A672 |
| Select neutral value | 4AC4E | 4ABFA |
| EXTP / write F40C4 | 4AC9C | 4AC48 |
| Read F40C4 and multiply | 2C300 | 2C2BC |

Separate tests executed BMOVN with the enable at 0/1 and the selection and
write fragment with r8.14=1. In the latter case `0x8000` replaces any of
the tested prior r9 values (0,1,7FFF,8000,FFFF) and is written to RAM
`F40C4`. A long routine separates these fragments. It has yet to be emulated
from entry to exit. The connection rests on static tracing and leaves the
full routine and its operating modes unverified.

The consumer computes the following result.

```text
result = min(65535, (input * F40C4 + 0x4000) >> 15)
```

The 35 combinations covered coefficients 0,4000,8000,C000,FFFF and inputs
0,1,2,7FFF,8000,FFFE,FFFF. Results matched an independent integer formula.
For this operation `0x8000` is the neutral multiplier 1. Other fuel mixture
corrections may remain active. The physical meaning of the input is unknown.

The probe allows direct access to SFR addresses MDH/MDL. It allows the EXTP
read and the write of the coefficient only at the expected instructions.
Other accesses abort the probe.

## Adaptation links and open questions

The byte-verified static listing for I428RF09 in `I428RF09_connections.txt`
shows four connections.

- The first curve of the upstream oxygen sensor (DK1) set is read via
  descriptor `3FFB8`. The subsequent calculation produces r8.14, used in
  the final condition.
- A read of the second curve via `3FFC2` feeds a counter and produces r8.13.
- The code tests `FD04.1` at `47B30` after reading the third curve via
  `47A2C`. It writes the resulting condition to `FD6E.11`.
- The adaptation routine reads `F40C6` and subtracts `0x8000`. A separate
  write to `F40C6` occurs at the end of the controller routine.
  `F40C4` and `F40C6` are distinct variables. Conclusions about one cannot
  be applied to the other.

Separate probes below check these links to adaptation. Full execution is
still pending. “Controller” and “adaptation” are working interpretations
of the related code. The physical channel and behavior on the ECU need
further confirmation.

Further analysis should trace downstream branches involving `F40C6`, consumers
of `FD6E.11` and the effect of edited curves on reachable states. Zeroing
the curves does not establish that closed-loop lambda control is disabled.
The original DK1 set remains blocked. The tests leave production recipes,
the layout source and images unchanged.

## Executing the end of the controller routine and learning conditions

An additional run of `tools/verify_m74k_adaptation.py` produced
`data/re/m74k_adaptation/`. Each image ran 3278 scenarios. These comprised
42 MOV/PSW checks, 320 conditions following the third curve, 80 F40C6 write
variants, 20 checks of coefficient selection and differences, 480 timer
states, 288 two-threshold combinations, 1024 canister purge output variants
and 1024 variants covering the command handler, input clamp and output
together.

The corrected C166 module preserves C/V on MOV. MOVB also sets E for byte
80. Bit accesses to PSW now use the same register as arithmetic flags.
The synthetic test passed 8/42 checks before the patch and 42/42 afterwards.
See [Siemens, pages 82–83](https://docs.rs-online.com/da93/0900766b8002e07f.pdf#page=82).
After applying `tools/ghidra/c166-move-psw.patch` and rebuilding SLEIGH,
the previous 1048 and 1066 scenarios passed again on each image.

**When control is inhibited, F40C6 need not become zero or 8000.** At
`4B216–4B262` / `4B1C2–4B20E` the code selects the saved word A3FA if
FD0C.15=0. The FD0E.2/FD0E.1 branches can override that choice. Tests covered
all 16 combinations of four control bits and five sets of boundary operands,
including retention of the prior value, lower clamping and overflow. The
full state machine preceding this fragment has yet to be emulated.

At `250B8` / `25074` the consumer selects F40C6 or 8000 based on r8.12.
The adaptation routine subtracts 8000 from F40C6, saves the difference
on the stack and writes it to F41A2 only when FD18.14=1. Otherwise it
writes zero there. These independent branches do not establish that
accumulated adaptations are reset.

**Zeroing the third curve does not guarantee inhibition.** The condition
at `47B16` / `47AC2` tests `curve >= RAM[F4132]`, followed by six bit tests.
With curve=0 and RAM=0, 3 of 64 bit combinations pass. With RAM=1, none
pass. The test injected zero at F4132. Whether the engine can reach that
value remains unknown.

Local bit r8.8 from this condition feeds two learning timers at `483F2` /
`4839E` and `4847A` / `48426`. Both also require r8.12=1. The first requires
FD5E.8=1 and the second FD5E.8=0. When their conditions fail, the counter
and corresponding FDBC.9/10 flag are reset. Otherwise the code compares
the counter with byte 7716D. It sets the flag on reaching the threshold
and increments the counter via SUB …, ONES while below it. Tests covered
zero and nonzero thresholds, counter boundaries and both prior flag states.
The subsequent accumulators and persistence of learned values remain
partially understood.

## Testing the first two curves together

Three fragments ran in sequence, preserving the resulting r8.14 and r8.13.
They compared the first curve with F4068, compared the second with the same
word and handled the delay, then evaluated the final FD04.1 condition.
This run skips interpolators and intervening code, injecting curve outputs
and other enables. It tests the fragments together at constant F4068.
The full routine did not run continuously in this probe.

With F4068 unchanged, the enable requires `second_curve < F4068 <= first_curve`
and an elapsed delay. Two zero outputs make the conditions incompatible.
The actual code reads the word twice, so the general conditions are
`L1 <= first_curve` and `L2 > second_curve`. Ruling out interference
between reads requires separate evidence. Zeroed curves remain an
experimental control. The other edits in the set remain unverified.
At the residual point first_curve=2560 and second_curve=0, the window
1…2560 remains open. Tests sampled 288 combinations of thresholds, load
and delay state without exhausting the u16 range.

This window alone cannot describe the complete set, which also changes
three F402A thresholds from 50 to 255. Continuous execution at 444C4…4483A
with the actual interpolators on both images produced no enable for the
full original set in any of the 7168 stable input states. Restoring only
the three thresholds produced an enable in 424 states. The residual peak
alone therefore cannot establish that the enable survives all edits.
Asynchronous F402A/F4068 changes and the overall effect on DK1 remain
unverified. [Matrices and experimental variant](../../data/re/m74k_dk1_composed/REPORT.md).

Static tracing of four intervening calls on both images found writes
confined to SFRs FE0C/FE0E/FF0E. These function bodies leave F4068 intact.
Interrupts could still intervene.
[Listings and verification limits](../../data/re/round2_m74k/REPORT.md).

## Alternative canister purge output

Tests at `4BFAC–4BFDA` / `4BF48–4BF76` covered both states of FD3C.6,
all 256 values of F0F19 and two ordinary r6 outputs (0 and 1234).
When FD3C.6=0 the code writes the ordinary r6. When the bit is set, it uses

```text
RAM[F4122] = (RAM_u8[F0F19] * 655) >> 8
```

An injected byte of 255 produces 652 even with the ordinary r6 at 0.
Zeroing the map leaves this write path available.

**The source of the flag was identified.** On both images the code at
`56922` compares byte A2F4 with 43 and then A2F8 with 7. When both match,
it copies the old F0F19 to F0F1A, writes A2F9 to F0F19 and sets FD3C.6.
When A2F8=0 it clears the flag and both bytes F0F19/F0F1A. The full
transport protocol and the conditions for calling this handler remain
unknown.

Both images then immediately call `1CDD8`. With FD3C.6=1 the routine first
caps F0F19 at 100, then accesses SFRs including FE30. A combined test
executed the handler up to the call, the initial clamp up to peripheral
access and the identified F4122 write. It covered modes 0/7, all 256 input
bytes and both previous flag states. After clamping, the maximum F4122
output on this path is 255. The test excludes peripherals. The physical
output and reachability of the command on a real ECU remain unconfirmed.

To reproduce, use the command below with `tools/verify_m74k_adaptation.py`.
All three module patches are required.

## Writing the adaptation array to RAM and the remaining scalars

Verified on both images on 2026-10-22. Reproduce with

```sh
python3 -I tools/verify_m74k_storage.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

`data/re/m74k_storage/` contains SHA-256 digests, identified signatures,
byte-verified listings and execution results. Each image passed 3242
scenarios comprising 42 MOV/PSW checks and 3200 firmware fragment checks.
Data are injected into isolated EmulatorHelper memory. The image stays
unchanged.

### 16×u32 array

The code at `48620–4866E` / `485CC–4861A` selects one of two modes based
on the current local r8.12. The routine reuses the register, so this bit
can differ from its value in the earlier enable condition.

- With r8.12=0 the code writes two words r9/r6 to one cell at `F0090 + offset`.
  It reads the offset from `[r0+3E]`.
- With r8.12=1 the code clears counter A388 and loops over all 16 cells,
  writing `0x80000000` to each and ending at `F00CC–F00CF`. The final count is 16.

The 384 scenarios covered indices 0…15, both modes, two patterns for the
other r8 bits, three u32 values to write and two prior counter states.
Normal mode preserves the other 15 cells. Both modes preserve the guard
words before and after the array and the high byte of word A388. Caller
bounds checking for an invalid index remains unproven. The tests establish
a RAM write only. EEPROM persistence and the physical u32 scale remain
unknown.

### `773FA` selects sources for F4068

At `2B964–2B988` / `2B920–2B944`, after the preceding F406C=FFFF check passes,
the following table applies.

| 773FA value | FD00.6 | Source written to F4068 |
|---|---|---|
| 0 | Either | r6 |
| 1…255 | 0 | r12 |
| 1…255 | 1 | F406C |

Earlier code starting at 2B956 / 2B912 selects F406C directly when
F406C!=FFFF, bypassing 773FA. A separate test of this check used distinct
source values. The table therefore applies only to the conditional path.

At `2BFB6–2BFD0` / `2BF72–2BF8C` the same byte selects a different source.
When zero it routes F4068 to r12, otherwise F424A. The 512+256 scenarios
covered all 256 byte values, both FD00.6 states in the first branch and
distinct test values for all sources.

The DK1 set changes 773FA from 1 to 0. This changes data sources, including
the value compared with the first two DK1 curves. The full physical meaning
of r6/r12/F406C/F424A remains unknown. An assessment of the complete set
cannot assume that F4068 is a fixed external input.

### `77530` copies the low bit

At `3B4CC–3B4E6` / `3B478–3B492` the low bit of the byte is copied to
FD9E.6 and local r8.11. Tests covered all 256 values and both prior states
of the destination bits, for 512 scenarios. The remaining bits stay intact.
These tests establish specific writes. The effect on the P0133 monitor is
checked below. Effects on actuator functions remain unknown.

### `776F0` and `7716E` equality and arithmetic

At `47ABC` / `47A68` and `47ADA` / `47A86` the code sets r12.15 according
to `input_u8 >= threshold_u8`. The 1024 scenarios covered all 256 inputs,
stock thresholds 90/125 and edited threshold 255. At threshold FF, input
FF passes.
Whether a running ECU can reach this input remains unknown.

7716E also enters a calculation that writes its result to F41B4.

```text
denominator = max(7716E - 7718E, 0)
bounded = min(7716E, max(input_F402A, 77198))
F41B4 = ((7716E - bounded) << 15) / denominator
```

The probe ran the denominator calculation at `47E74–47E90` / `47E20–47E3C`
and the fragment at `47F02–47F72` / `47EAE–47F1E`, skipping intervening
calls and calculations. All 256 inputs were tested at 7716E=125 and 255
with stock 7718E=60 and 77198=40, for 512 scenarios. Results at F41B4 and
`[r0+14]` matched an independent integer formula. These parameters give
denominators 65/195, so division by zero was outside this run. The result
scale and behavior with other calibrations remain unknown.

Editing 7716E therefore changes several mechanisms beyond learning
inhibition. Tests below cover consumers of the local copy of F41B4,
the FD9E.6 diagnostic path and the contents of the serialized block.
The origins of the selected F4068 sources and the complete physical
adaptation write path still need analysis. The DK1 set remains blocked.

## Consumers of the coefficient and diagnostic enable

Verified on 2026-10-22. `tools/verify_m74k_consumers.py` runs 217 scenarios
per image, comprising 42 MOV/PSW checks, 36 u32 multiplication checks,
63 weighting checks, 64 diagnostic branch checks and 12 checks of two
additional RAM reset loops. This gives 434 scenarios across both images.
`data/re/m74k_consumers/` contains hashes, signatures, listings and results.

### `77530` → `FD9E.6` → P0133 monitor

The code at `3B8FC–3B918` / `3B8A8–3B8C4` combines FD9E.6 with three
local r8 bits to produce r8.15 / FD20.12. With FD9E.6=0 the result here
is always 1. With FD9E.6=1 it depends on the local flags.

With r8.15=1 the final fragment at `3B986–3B9CC` / `3B932–3B978` updates
word F0436 as follows.

```text
state = (state & ~0x0301) | 0x0002
```

With r8.15 clear this fragment leaves the word unchanged. The monitor
layout extracted from the image maps F0436 to index 27 and code **P0133**.
Tests covered all 16 input bit combinations and four previous state words.
Other code between the condition and this final fragment also updates the
word. The probe skips it and supplies the previous state immediately before
the fragment. The test covers two linked fragments of the monitor only.

Changing 77530 from 1 to 0 therefore has a confirmed effect on P0133
diagnostic state. These fragments cannot establish that the edit disables
closed-loop lambda control on its own. Other effects remain possible.

### Local copy of F41B4 → correction arithmetic

The F41B4 calculation also stores its result in `[r0+14]`. The same
routine reads it at `48378` / `48324`. The tested fragment at
`4836A–4839E` / `48316–4834A` takes raw via r12 and weight via this
local slot and writes the result to `[r0]` and F002A.

```text
result = (0x8000 + (((raw_u16 - 0x8000) * weight_u16) >> 15)) & 0xFFFF
```

The shift is arithmetic. With weight 0 or raw=8000 the result is 8000.
Weight 8000 preserves raw. At the tested limits the arithmetic wraps
modulo u16 without saturation. This pass left the physical scale of
raw/F002A and the operating input limits unresolved.

The called helper at `4CDE0` / `4CD7C` also ran. It computes the low 32
bits of the product of two u32 values. The helper has a byte-identical
copy, so the script selects the actual CALLS target even when another
signature match comes first. Independent integer formulas verified 36
boundary pairs for the helper and 63 raw/weight combinations. The weights
include 42850 from the previously verified stock calibration calculation.

The probe replaces CALLS/RETS for this single leaf helper with an explicit
jump and return, executing every arithmetic instruction in the helper.
It omits the hardware call stack and the preceding routine. It supplies
the local slot value directly, skipping the path from the F41B4 calculation.

### Two more array write loops

The code at `1AF66–1AF82` (same address in both images) and
`39EE0–39EFE` / `39E8C–39EAA` also writes 80000000 to all 16 cells at
F0090…F00CF. Three initial data patterns and two sets of unrelated
register bits were tested per fragment. Adjacent guard words remained
unchanged. For the first fragment the probe injected a zero counter after
the observed instruction clearing it, with no intervening unrelated write.

These loops reset RAM without reading nonvolatile data. The complete call
conditions and physical EEPROM write of adaptations remain unknown.
The next section checks buffer packing and restoration. The reset alone
does not establish whether adaptations persist or whether the original
set clears them after flashing.

To reproduce, use the command above with `tools/verify_m74k_consumers.py`.
All three C166 patches are required.

## Saved block contents and transfers between RAM and the buffer

Verified on both images on 2026-10-22. `tools/verify_m74k_persistence.py`
locates the descriptor block by signature, checks the call referencing it,
parses all entries and executes the actual packing and unpacking loops.
Results are in `data/re/m74k_persistence/`.

| Fragment | I428RF09 | I429RF02 |
|---|---|---|
| Descriptor block | 399DC | 39988 |
| Call setup for this block | 38DD4 | 38D80 |
| Called routine | 38698 | 38644 |
| Unpack into RAM | 3885A–388BE | 38806–3886A |
| Pack from RAM | 388D6–3894A | 38882–388F6 |

An eight-byte header precedes 45 eight-byte descriptors of the form
`ram_offset:u16, ram_page:u16, size:u16, packed_offset:u16`. A zero-size
entry terminates the list. The code reads lengths as bytes. Every size
in this block fits in u8. The lengths total 340 bytes. The positions are
consecutive and the RAM regions do not overlap.

Two confirmed mappings follow.

| RAM | Size | Offset in packed data |
|---|---:|---:|
| F002A | 2 bytes | 35 |
| F0090…F00CF, all 16×u32 | 64 bytes | 68…A7 |

Addresses and offsets in the table are hexadecimal. The data buffer
starts at F4C38. F002A and the entire adaptation array therefore use
a common transfer format. Offsets 35/68 identify buffer positions.
Physical EEPROM addresses and a direct fuel calculation consumer of RAM
word F002A remain unconfirmed.

The call at 38DD4/38D80 passes mode 2 and a far pointer to the block.
In routine 38698/38644 mode 2 reads into the buffer and unpacks it.
Mode 1 packs the data and continues to the write path. After packing,
the static listing shows write and readback calls followed by a bytewise
comparison. The low-level routines access SFRs. The probe skips them and
records this fragment separately in JSON as `device_boundary` with
`executed: false`.

Each image passed six transfers covering both directions for fills 00,
FF and the sequence `(i*73+19) & 255`. Each transfer was checked against
all 340 buffer bytes, the entire RAM page F0000…F3FFF including data
outside the transfer and guard bytes on both sides of the buffer.
Addresses under EXTP are derived from executed instructions, including
register-specified pages. An unexpected CALLS or access via an unknown
DPP aborts the test. There is no communication with sensors or storage.

A separate run at 3894C–38970 / 388F8–3891C calculated the sum of 340
unsigned bytes modulo 65536. All three fills matched an independent
calculation. FF exercised overflow (86700 → 21164). This checksum covers
the data block separately from the firmware image checksum.

The comparison branch at 3882E–38856 / 387DA–38802 was tested together
with the full unpacking loop that follows. Matching and mismatching
checksums, initial FD70.8=0/1 and three fills yielded 12 scenarios per
image. A match writes status 1. A mismatch writes status 6 and FD70.8=1.
Both paths unpack all described data into RAM. Success leaves a previously
set FD70.8 intact. Checks covered the other bits of the word and the entire
RAM page. The probe supplies checksums directly, skipping device reads
and checksum calculation on the read path.

Transfers and checksum tests give 63 scenarios per image including 42
MOV/PSW checks, or 126 in total. The DK1 set and stock files stay unchanged.
The results confirm RAM/buffer transfers, the write-path checksum calculation
and the local mismatch response. The full caller response, write schedule
and persistence across power loss require separate tests. The following
sections examine local comparison, retry and reset selection branches.
Unpacking under status 6 alone cannot establish the ECU's final response
to data corruption because this test omits subsequent recovery.

`ProbePersistenceFailures.java` also checks the path after readback.
It supplies expected and read-back bytes directly, skipping physical I/O.

| Fragment | I428RF09 | I429RF02 |
|---|---|---|
| Compare read-back bytes | 38A60–38A82 | 38A0C–38A2E |
| Decrement counter and decide whether to retry | 38AC6–38ADA | 38A72–38A86 |
| Check 63 words before the reset call | 38DF4–38E16 | 38DA0–38DC2 |

Comparison ran at lengths 1, 2 and 16 with a full match and a mismatch
at each possible position and initial r8.15=0/1, giving 44 scenarios per
image. A mismatch writes status 3 and r8=8003. The loop continues checking
through the end of the block. A full match preserves the status and r8,
including the old r8.15. Input data stay intact. This test covers local
comparison of one block only. A full device transaction remains untested.

Six scenarios combined 1/2/3 attempts remaining with r8.15=0/1.
The low byte of the counter decreases by one. Packing repeats only when
the remaining count after decrement is nonzero and r8.15 is set. Otherwise
execution proceeds to return the status. The bytes before packing show
counter initialization to 3. These scenarios supply the starting counter
directly and skip the full write loop.

A separate caller test scanned 63 words at F0400…F047D. The 64 scenarios
per image covered all FFFF and one differing word at each position.
Only all FFFF reaches reset call 39F86/39F32. Any difference skips it.
The probe stops before this CALLS, omitting the reset and subsequent
flag clearing. The static listing shows that a read result error changes
r8 to 6 and still allows execution to reach the word check. Word contents
therefore influence the branch decision beyond the checksum status alone.
Full recovery after corruption remains unresolved.

The complete reset body at 39D72–39F80 / 39D1E–39F2C ran separately up to
RETS, without a call stack model. Wrapper 39F86/39F32 contains a CALLS to
this body followed by RETS. Targets were decoded from each image.
`ProbePersistenceReset.java` compares all of page F0000…F3FFF with an
independently specified result for fills 00, FF and `(i*73+19)&255`.
All three scenarios passed on each image.

Confirmed effects include the following.

- F002A/F002C/F002E become 8000.
- All 16×u32 cells at F0090…F00CF become 80000000.
- All 63 words at F0400…F047D are cleared.
- F0048…F0067 fill with byte 80.
- F0018/F001A receive calibration 7739A (3584), F001E receives 773D0 (100)
  and F0034…F0037 receive byte 7748B (43) shifted left by 15.
- Additional internal fields are cleared. F0011 becomes 82 and F0047
  becomes 80. The probe defines the full expected map. Other page bytes
  remain intact.

Calibration values above are decimal. Addresses and other values are
hexadecimal. This test covers the reset body separately from the branch
that calls it. It omits the device read and return from the entire
routine. A combined decision and reset test follows. The reset body does
not call physical storage.

The bytes of both images identify an external call to the wrapper with
mode 1, followed by EXTR, two bit operations, NOP and PWRDN. This fragment
is recorded as `external_write_boundary` with `executed: false` and
`entry_conditions_verified: false`. PWRDN establishes proximity to a
processor shutdown instruction. Write conditions and frequency, the
physical power circuit and successful write completion remain unknown.

`ProbePersistenceRecovery.java` executes the combined fragment at
38DF4–38E1E / 38DA0–38DCA. It scans 63 words, executes both nested reset
calls, returns to the caller and clears FD70.7/FD70.8. The probe connects
CALLS/RETS through an explicit stack of permitted return addresses. It
omits the hardware stack and physical reads. Unexpected calls or returns
abort the test.

Each image ran 72 combinations of three RAM fills, all words FFFF or
one differing word at position 0/62, four initial FD70.7/FD70.8 patterns
and input r8=1/6. All FFFF triggers the full reset and clears both flags.
A difference skips reset and preserves the RAM page and flags. Both paths
preserve r8. Checks compare the entire RAM page and full FD70 word.
The probe supplies status r8 directly. The path from the physical read
to this point remains untested.

The current combined run totals 252 scenarios per image and 504 overall
(42 MOV/PSW + 21 transfer/checksum + 114 comparison/retry/reset selection
+ 3 complete RAM resets + 72 combined recoveries).

Further static tracing of the external call shows that routine 1CB50 in
both images prepares the data and contains the identified mode 1 call
before PWRDN. The only direct CALLS to 1CB50 is in wrapper 33F70 / 33F1C.
This wrapper contains ATOMIC, a PSW bit clear, two NOPs, sign extension
of the argument's low byte, the call to 1CB50 and an infinite loop after
it. All bytes were checked against each image without execution. Three
direct calls to the wrapper were identified from the bytes.

| Image | CALLS sites targeting the wrapper |
|---|---|
| I428RF09 | 188AE, 33914, 3392C |
| I429RF02 | 188AE, 338B4, 338CC |

A direct CALLS search cannot rule out indirect jumps. Conditions at these
three sites and device behavior during power failure remain open questions.
User-facing edit sets have not been expanded.

To reproduce, use the command below with `tools/verify_m74k_persistence.py`.
All three C166 patches are required.

## Reproduction

Apply the C166 patches in `docs/REVERSE.md` and prepare a fresh
`ghidra_work/M74K_followup/audit` project containing both images with
base=0 and `C166:LE:16:default`. Then run

```sh
python3 -I tools/verify_m74k_permission.py \
  --headless /opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless
```

Expect 1066 scenarios per image, comprising 1024 conditions, 2 enable
inversions, 5 neutral value writes and 35 arithmetic operations. Total
2132. Both images are processed read-only. Results are written only
after both pass.
