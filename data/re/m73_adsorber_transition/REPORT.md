# M73 — the 85FBC edit and residual canister purge during transitions

English · [Русский](REPORT.ru.md)

CE05 was checked first. The extension to five more images rests on prior native verification of
the same 8×8 descriptor, identical function structure and matching smoothing constants of
20/256. Code, RAM state and bit addresses are extracted afresh from each image. All six
I/A303CD04/CE05/CF06 images passed **234** scenarios each, comprising 192 transition steps and
42 MOV/PSW cases, for 1404 total. The JSON files contain SHA-256 hashes, addresses, listings,
transitions and an inventory of findings at the disputed address.

Reproduce CE05 with `uv run python tools/verify_m73_adsorber_transition.py`. For all six images
add `--software I303CD04 I303CE05 I303CF06 A303CD04 A303CE05 A303CF06`. Temporary read-only
imports use the existing C166 patches. Override the path with `--headless`.

## Findings at 85FBC

File offset 85FBC is 548796 decimal, EXTP page 21 hex, offset 1FBC. In the zero-based ST10
import it maps to the same physical address. The actual hardware memory map was not
independently verified.

In all six stock images this FF byte lies in an uninterrupted FF run from 6EFF8 through 8FFFB
inclusive, one byte longer in A303CF06. The observed fill pattern **does not establish that the
region is unused or free**. Its purpose remains unknown. Simple searches for EXTP with a
literal address and for packed far pointers found no candidates. Computed or runtime accesses
remain possible.

**The checksum includes this address.** The loop extracted from the native checksum routine
sums 84000..87FFF on page 21. In CE05 the loop is at 1C5F8 and its listing is archived. With
only 85FBC:FF→00 changed, the current checksum algorithm gives a delta of -255 modulo 65536. In
I303CE05 the four expected bytes change from `27 C2 D8 3D` to `28 C1 D7 3E` (C227→C128). A
separate edit to the actual map cell 65FBC:21→00 yields a delta of -21, changing C227→C212.

Inclusion in the checksum range is a reproducible, measurable use of the byte at the disputed
address. This experiment checked the bounds extracted from the image, the listing, the current
algorithm and the independently predicted single-edit delta. It did not re-emulate the full
native checksum loop. Other functional uses of 85FBC remain unknown.

## Actual order within the procedure

The map and the master ROM switch check are **in the same function**. The linear order is
previous FD5E.8 read → map or zero target → smoothing → derived RAM values and selected storage
leaf → ROM604B7 and FD5E.8 update → smoothed state saved. Assuming the switch is read before
the map would be incorrect for this path.

| I/A version | Prologue | Master ROM-switch | Before RETS | State |
|---|---|---|---|---|
| CD04 | 4D4B0 | 4D676 | 4D71A | A494 |
| CE05 | 4D542 | 4D708 | 4D7AC | A494 |
| CF06 | 4E122 | 4E2E8 | 4E38C | A49E |

Direct CALLS candidates targeting the prologue were found at 1D824 / 1D852 / 1DAB2
respectively. These call sites alone establish neither frequency nor all entry paths or initial
conditions.

The native run executes the continuous body from the prologue to RETS, including the actual
interpolator and selected arithmetic leaf. Verified PC bridges replace CALLS/RETS. The hardware
call stack is outside the model. No intermediate flags or data are injected.

The second run executes the master section **before** the prologue. It then runs the native
body up to the normal master position and advances the PC past that section to the tail. This
deliberate counterfactual tests the effect of reordering. There is no evidence for this
alternative order on hardware. Its r13 input is set to FFFF as a locally permissive threshold.
Real parameters for this artificial call are unknown.

## Measured transition with the full recipe

Map coordinates F4068/F4062 = 960/1250 select residual cell 65FBC=21. The native consumer
converts it to target=21×128=2688. State moves toward the target by at most 20 upward or 256
downward per execution. The duration of an execution is unknown. RAM F4122 and F489E receive
the integer part of state/128.

The full recipe starts here with previous request FD5E.8=1.

| Order | Initial state | Step | Target read | State after | RAM quantity | Request after |
|---|---|---|---|---|---|---|
| native map→master | 0 | 1 | 2688 | 20 | 0 | 0 |
| native map→master | 0 | 2 | 0 | 0 | 0 | 0 |
| native map→master | 0 | 3 | 0 | 0 | 0 | 0 |
| native map→master | 2688 | 1 | 2688 | 2688 | 21 | 0 |
| native map→master | 2688 | 2 | 0 | 2432 | 19 | 0 |
| native map→master | 2688 | 3 | 0 | 2176 | 17 | 0 |
| control master→map | 0 | 1 | 0 | 0 | 0 | 0 |
| control master→map | 2688 | 1 | 0 | 2432 | 19 | 0 |
| control master→map | 2688 | 2 | 0 | 2176 | 17 | 0 |
| control master→map | 2688 | 3 | 0 | 1920 | 15 | 0 |

Starting at zero, the residual cell produces an intermediate state of 20. In these profiles the
integer RAM quantity stays zero. With a nonzero history, state persists and decays after the
request clears. Even master-first order does not immediately clear the accumulated state.
Whether this history is reachable on startup with the modified firmware remains unknown. The
result cannot establish actual valve opening.

For a nonzero quantity the executed arithmetic leaf also writes low16(9897 hex - quantity×153)
to SFR storage FE30. This **native write was observed in the memory model**. The model excludes
the peripheral timer, PWM, wiring and valve. The selected input state excludes a separate
EXTR/peripheral-enable branch. The probe fails on encountering EXTR. Do not generalize this
result to all output modes.

## Causal controls and coverage

The 192 steps per image cover four variants × two orders × previous request 0/1 × state 0/2688
× normal enable or FD0E.5 alternative × three consecutive executions carrying RAM and flags
forward.

The four variants are listed below.

1. Stock, a positive control for reading the map and setting the request.
2. The complete existing recipe of 61 ROM edits.
3. The same recipe with an additional experimental zero at 65FBC. This removes target 2688 from
   the first step while preserving any prior nonzero state. It serves only as a control and has
   no approval as a replacement recipe.
4. The same full recipe with 85FBC=FF restored. The tested target, state, request and derived
   RAM outputs match the full recipe. This limits the role of 85FBC in this function. The
   checksum changes, and other consumers may still exist.

Checks cover target, actual map-helper access count, state, two RAM outputs, request and both
master counters. They also cover the whole F0000..F7FFF range with two expected changes,
restoration of r0/r6/r7/r8/r9 and bounds on local stack writes. The selected SFR storage path
is checked arithmetically. Initial registers and inputs are synthetic. The external scheduler
was not executed.

## Implications for the product

The 85FBC edit remains an unresolved anomaly and affects the checksum. Do not replace the
address automatically. The warning can explain that the switch clears the request after the map
reads the previous request and that saved state can then decay. Clearing FD5E.8 does not imply
that all intermediate values immediately reach zero.

The residual 21 alone cannot establish a defect in the full recipe on a vehicle. With clean
state the tested quantity stays 0. Actual initial conditions, reset/startup, scheduling and
hardware execution remain unverified. Further conclusions require the origin and reset behavior
of state, real call conditions and a full model or measurement at the peripheral boundary. Keep
the purpose of 85FBC explicitly unknown even in the absence of simple xrefs. Images, shared
code, source/DB and the Ghidra installation remained unchanged.

The current pytest run had 140 passed and no skips. The runner compiles and the whitespace
check passed.
