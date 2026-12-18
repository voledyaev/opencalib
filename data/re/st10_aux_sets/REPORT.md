# ST10 misfire and canister purge consumers beyond individual bits

English · [Русский](REPORT.ru.md)

All six I/A303CD04/CE05/CF06 images passed 544 cases each. I428RF09
and I429RF02 passed 546 each. The **4356** total includes 4020 native
cases and 336 CPU controls. Each image's JSON contains its SHA-256,
addresses, listings and results.

Run `uv run python tools/verify_st10_aux_sets.py --software
I303CD04 I303CE05 I303CF06 A303CD04 A303CE05 A303CF06 I428RF09 I429RF02`.
The default covers I303CE05/I428RF09 only. Supply the Ghidra path through
`--headless`. Imports are temporary and read-only. Current C166 patches
are required.

## Misfire boundaries and alternative consumers

The set changes two u16 values. The lower bound goes from 600 to 65535,
the upper from 4800 to 0 on M73 or 5500 to 0 on M74K. Native code reads
F4062 and computes `r8.14 = input < upper` and `r8.15 = input > lower`
using unsigned comparisons. Both tests then fail for every u16 input.

The probe executed the subsequent conditions through FD1C.12 and the
RAM reason byte. When all other local conditions permit operation, a
stock input inside the window preserves the counter and clears the
identified inhibit flag. The set asserts the flag, resets the counter
and records both failed comparisons in separate reason bits. The flag,
counter and reason byte are FD96.1, A15C and F48EA on M73 CE05 and
FD90.13, A128 and F48E4 on M74K RF09. Each image supplies its own
addresses and bit positions.

Two more consumers of these ROM fields were executed. A second upper
comparison always fails after the edits. An arithmetic path retains r13
only for `input > lower`, input below an additional threshold and
FD10.4=0. With lower=65535 it sets r13=0. This zeroes one term in
a subsequent sum and leaves the total undetermined.

The 80 cases per image cover both stock limits and their ±1 neighbors,
0/65535, stock and edited data, FD10.4=0/1 and locally permissive
downstream conditions. An earlier audit checked the P030x monitor
classes. This one did not repeat the full diagnostic state machine.
The observed paths are suppressed. Computed or alternative paths may
remain.

## Canister map and unresolved M73 anomaly

An 8×8 descriptor has two u16 axes and u8 outputs. Values occupy
65FA4..65FE3 on M73 and 71FA4..71FE3 on M74K. The caller's next native
consumer multiplies the interpolated result by 128 for an intermediate
target.

Every image was tested on all 64 nodes and three interior points, each
with stock and edited data. The independent interior model runs two
integer interpolations along the second axis and then one along the
first. Node tests check the stack window, restoration of r0/r6/r7/r8/r9
and the flag window. PC transfer between helper and consumer is explicit.

**On all six M73 images the recipe leaves 65FBC=21 and changes
85FBC from FF to 00 instead.** At node [3,0] with inputs 960/1250,
the native helper returns 21 and the consumer receives target 2688.
The remaining value also contributes at neighboring interior points.
One cell demonstrably escapes zeroing and one write lies outside the
map. The role of 85FBC is unknown. Do not substitute addresses automatically.

On both M74K images all 64 nodes and the tested interior points return
zero after editing. The result leaves physical valve behavior open.

## Main switch and alternative branch

Another native section reads ROM604B7 on M73 or ROM774B7 on M74K.
The set changes 1→0. The probe ran from the read to the branch join.
Zero clears FD5E.8 and resets two counters even with previous values
1234/5678 hex. With one and permissive local inputs, the first counter
increments and FD5E.8 is set. FD0E.5=1 with FD04.1=0 also enables the
stock branch but cannot bypass the zero ROM switch.

The 32 cases per image cover stock and edited data, previous output 0/1
and eight profiles. These are ordinary conditions, the FD0E.5 alternative,
FD26.1, combined FD6E.11/.12, an input below the temperature threshold,
FD14.11, FD14.4 and absence of both FD04.1 and FD0E.5. Unrelated flags
remain unchanged.

M74K also underwent an entry test at ROM7759B. Changing 1→0 sends code
directly to the common boundary instead of the additional branch.
The branch body remains unverified.

The M73 residual cell is compatible with the main switch result. The
switch suppresses the tested output including its FD0E.5 alternative,
while the map remains partly populated. Another section reads the map
using the earlier FD5E.8 state. A zero switch cannot rule out all
intermediate activity. The complete call sequence and transient behavior
were outside the test.

## Other thresholds and a remaining alternative source

The purge set also changes 600EA/600EB on M73 or 770EB on M74K to 255.
The identified code compares F403B and F402B against these byte thresholds
and selects one of two existing flags. AND with another flag then produces
r8.13/FD06.6 in the condition network examined for DK1.

No u8 input can exceed 255, so the code selects FD06.15.
**FD06.6 can still be 1** when both FD06.15 and the AND input equal 1.
This changes the condition source without forcing zero. The 256 cases
per image cover both stock threshold boundaries, 0/255 and eight
combinations of three flags with stock and edited data. Each version's
native instructions supply the bits, which differ on CD04. Neither
reachability nor controller-wide effects are established.

## Practical implications and limits

- Warn that the M73 map remains partly populated and the separate
  85FBC edit has unknown purpose. Avoid declaring the whole set wrong,
  replacing that address automatically or promoting byte trust to
  independently verified meaning.
- For both families, document the executed effects of the misfire
  bounds, main purge switch and FD0E.5 alternative. The references found
  cannot rule out every alternative.
- Describe the remaining thresholds as a change of source for FD06.6.
  They provide no guaranteed separate switch.
- A full conclusion requires continuous callers, ordering of FD5E.8
  updates and reads, transient states, actual input sources and a link
  between RAM flags and hardware outputs. Diagnostic classes alone
  cannot establish functional deactivation.

Each experiment loaded all ROM edits of its set but executed only the
listed sections with explicit inputs and flags. Misfire and purge sets
were tested separately. The helper ran up to RETS, with explicit PC
transfer in place of CALLS/RETS between helper and caller. Native saves
and restores via r0 executed without a complete hardware call stack model.
Images, shared files, source definitions, database and Ghidra stayed unchanged.
