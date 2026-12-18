# I327RC07 / I327RA01: upstream writers → event → diagnostic

English · [Русский](REPORT.ru.md)

Both profiles ran the complete source function at 50000 computing **F4450 and F4446**, then the
complete event function and diagnostic callees through their returns via adjacent native CALLS.
Each phase writer derives F4593 from F4131. The runner leaves F4450/F4446/F4593 untouched
between source and event and checks their retention after the event tail.

Each passed **62 complete source-event pairs, 6 separate mode block controls, 1 expected
negative control with a zero divisor and 42 CPU controls**. This totals 69 native cases/cycles
plus 42 CPU per image, 222 overall. The zero divisor case produces neither a successful source
return nor a synthetic result.

**All experiments keep factory ROM intact.** Positive code events arose from synthetic initial
RAM. No external hardware signals were used. Reachability on a real ECU remains unverified.
Recipe, trust, source, database, product, shared code and docs remained unchanged. No BIN files
are created.

## Native boundaries and CALLS

| Field | I327RC07 | I327RA01 |
| --- | --- | --- |
| Source entry..exclusive end | 50000..51826 | 50000..51754 |
| Source bytes /instructions /RETS | 6182 /2096 /1 | 5972 /2027 /1 |
| Actual source CALLS | 1CC78→50000 | 1C9AA→50000 |
| Next actual event CALLS | 1CC7C→51FFA | 1C9AE→51CAE |
| Event entry..exclusive end | 51FFA..52866 | 51CAE..526F2 |
| Event bytes /instructions /RETS | 2156 /653 /1 | 2628 /787 /1 |
| Phase-writer block | 1A732..1A786 | 1A5E8..1A63C |
| Full direct-call closure | 11 functions /36 CALLS sites | 10 functions /34 CALLS sites |

Addresses are hexadecimal. Execution includes source and event prologues, stack locals, tails
and epilogues, ending each pair at r0=A000. The original 8 bytes of caller code execute
continuously between the adjacent CALLS. Verified PC bridges and a probe return stack model
CALLS/RETS. The hardware call stack remains outside the model.

Full closure includes source 2D helper 30ED8..31048 (368B), math helpers RC07 57794/577AC/577D6
(24/42/130B) and RA01 56294/562AC/562D6 (same sizes), plus all previously analyzed
event/diagnostic helpers. Each function decodes all direct branches through every RETS.
Computed flow and unexpected calls cause rejection. Individual fixtures cover only a subset of
static paths.

`native_layouts.json` pins SHA values for complete per-image bodies, CALLS map, phase block,
descriptors, axes, data and significant calibrations. Java checks the observed call graph
against the frozen map before native cases. Full factory SHA binds the remaining ROM. All
listing bytes match the image. Neither a short prefix nor RC07 offsets transferred to RA01 can
confer trust.

| Software | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

## F4593 writer within the phase handler

A block of 26 instructions/84 bytes reads F4131 and writes F4593.

| F4131 | F4593 after block |
| --- | --- |
| 0 | 1 |
| 1 | 2 |
| 2 | 3 |
| 3 | 0 |
| 4 /255 | previous value retained |

The six controls start with 7 to distinguish no assignment from an assumed default. In the
complete chain phase input F4131=3 makes the native writer produce mode 0 without injecting
F4593.

**The block lies inside an earlier handler.** It has no separate RETS and all paths converge at
the indicated stop. The runner then moves PC to the original adjacent CALLS pair. Surrounding
IRQ/scheduler/caller code outside the spans did not execute. Order and period remain
unverified. F4131 is synthetic RAM input with unknown upstream writer and physical source. No
artificial peripheral read response was supplied within these 84B.

## Writers of F4450 and F4446

All setters and clearers below belong to the complete source function at 50000. The table lists
direct writers of the four low bits (OR path / clear path).

| Field | RC07 | RA01 |
| --- | --- | --- |
| F4450 | 511AE/511C4,511E4/511FA,5121A/51230,51250/51266 | 510E4/510FC,5111C/51134,51154/5116C,5118C/511A4 |
| F4446 | 51754/5176C,516FA/51712,516A0/516B8,5164A/51662 | 5167C/51694,51622/5163A,515C8/515E0,51572/5158A |

Source also computes the upper summary/control bits, preserved in the fixtures. Event code
applies its ROM 603F2=FF and mode to the OR of these bytes. No RPM or combustion interpretation
of numeric inputs has been established. The bits alone cannot identify physical misfires.

### RAM threshold inputs

F4450 depends on the signed 16-bit native metric r2, RAM word **F4444**, inhibit FD1C.12 and
current mode. Source performs arithmetic before comparison without a supplied predicate. In
this synthetic fixture the metric saturates at 32767. This is **not representative hardware
data**. Four pairs measured the metric and checked thresholds 32766/32767/32768.

| Metric | F4444 | F4450 | Snapshot0 after full event |
| --- | --- | --- | --- |
| 32767 | 32766 | 17 | 1 |
| 32767 | 32767 | 17 | 1 |
| 32767 | 32768 | 0 | 0 |

Byte value 17 is decimal (0x11). A separate RAM input F4234=FFFF suppresses path B without ROM
edits. The native comparison includes equality under these inputs. Other metric states remain
outside the check.

F4234 enters the native arithmetic and comparisons forming F4446. No general simplified B-path
formula was derived. The 12 factory ROM controls combine F4444=0/FFFF,F4234=0/1/FFFF and
inhibit 0/1. With the same initial RAM, inhibit 0 and both thresholds FFFF produce
**A=0,B=0,raw0=0,snapshot0=0**. With inhibit 1 and F4234=0, source produces **A=0,B=31**. At
F4234=1 it produces A=0,B=0. JSON preserves positive and negative paths. The runner never
assigns A/B between routines.

### Required nonzero divisor

Source reads RAM word **F44AE** as divisor for a calculation passed to the 32-bit division
helper. Standard controls use 1000. Boundary cases 1 and FFFF also complete the pair. Input 0
reaches DIVU at RC07 **577E0**, RA01 **562E0**, where Ghidra reports `Remainder by 0`.

Only an exact PC, message and explicit marker pass this negative control. Other emulation
errors fail. No numeric result is synthesized for 0. The input/model limit establishes neither
a hardware trap nor a factory code defect. A caller may enforce a nonzero divisor. F44AE
writer, physical origin and units remain unknown.

FE0C/FE0E in math helpers are CPU math registers MDH/MDL of the active C166 SLEIGH model
(MUL/DIV). Native instruction modeling computes them without synthetic ADC/timer responses.
This cannot validate the entire hardware model.

## Factory ROM inputs and structures

All ROM bytes remain unchanged. Separate ROM controls from the earlier prefix audit provide no
basis for these positive results.

Both sources check **ROM 60658=3500** and **601E6=5500** against RAM F4062. Four complete pairs
confirmed gate 0/1/1/0 for inputs 3500/3501/5499/5500. Code writes the internal flag to r8.14
on RC07 and r8.13 on RA01. The probe observes the flag before the first source lookup without
supplying its value.

Both 2D source lookups call the same fully bound helper at 30ED8 with different descriptors.

| Field | RC07 | RA01 |
| --- | --- | --- |
| Descriptor | 3FE4C | 4F518 |
| Shape | 16×16 | 16×16 |
| X axis | 64752,16 u16 | 64752,16 u16 |
| Y axis | 64730,16 u16 | 64730,16 u16 |
| Byte data | 67446,256 bytes | 67446,256 bytes |
| Inputs/output | F4068/F4062 →F4830 | F4068/F4062 →F4830 |

Map purpose and physical units remain unknown. SHA guards cover all code/descriptor/data ranges
without creating product catalog entries or transferring trust. The native listing includes
source ROM bytes 603DA/DB/DC/DE and 60655. Their smoothing/control roles carry no physical
labels.

The ROM window controls trigger interpolation in the event u16 helper. The `c166_switch_load`
callback therefore permits **only the exact value ranges of the two bound event curves**,
enforcing PC, opcode and the following 8-byte sequence as well. The installed Ghidra remains
unchanged.

## Factory source → event → diagnostic history

Each image ran 40 complete pairs. Each starts with its mode block at F4131=3 followed by the
actual adjacent CALLS. Execution includes the whole source and event tail with no manual
changes to A/B/mode between spans. Raw counters, snapshots and monitor words start at 0,
primary window at 999, fault visit byte F4591=5, FD04.3=1 and divisor F44AE=1000.

1. Across 39 pairs with inhibit 1,F4234=0,F4444=0, source computes A=0,B=31,mode 0 every time.
   Event increments raw0 from 0 to 39. Snapshot remains 0.
2. Change **only inputs** F4444/F4234 to FFFF and inhibit to 0. Source computes A=0,B=0,mode 0.
   Event adds no new event, captures raw 39 and returns the following after full execution.

```
raw0=0, snapshot0=39, state35=0203, state36=0203
```

Bit 0200 corresponds to monitor 35=P0300/P0363 and 36=P0301/P1301. Tail bookkeeping adds 0003.
These are state writes. Persistent DTC/MIL behavior remains unverified. Conditional 200-window
clears and other limitations of the full event function in `../m73_327_events/REPORT.md` still
apply.

Positive events here arise from **synthetic numeric entry state**, including a comparison
against 0 and saturation. No physical signals were recorded. The computational chain holds
under the given inputs. Hardware reachability remains unknown. Only mode 0 has a full history.
Other mode controls do not establish complete cylinder histories.

## Reproduction and open questions

```sh
uv run python tools/verify_m73_327_event_sources.py
```

Per-image JSON includes full listings, metrics, target retention, the negative zero divisor
marker and history. Each run compiles isolated temporary copies of only
`ProbeM73327EventSources.java`, `VerifyImage.java`, `ProbeMoveFlags.java`. Shared tools/ghidra
stays outside scriptPath. Per-image JSON records SHA values of executed copies, checked against
current sources after execution. `execution_manifest.json` pins SHA values for runner, scripts
and evidence from the final isolated 222 checks. `native_layouts.json` contains byte guards for
both profiles. Each image covers 62 successful full pairs, 6 phase block controls, 1 expected
arithmetic rejection and 42 CPU controls. `--inspect` writes separately and preserves native
evidence.

High RAM F0000..F7FFF and flags are zeroed before each fixture. Initial registers are
r0=A000,r6=1234,r7=5678,r8=A55A,r9=4321,r14=0,r15=FFFF. Other RAM inputs remain identical
across corresponding contrasts aside from those listed. No emulator RAM value represents a
hardware measurement.

Remaining questions cover writers of F4131/F44AE/F4444/F4234 and other numeric inputs, the full
phase handler and IRQ/scheduler/caller conditions. Execution confirms the order of **two
source/event CALLS**. The phase handler's position relative to that pair remains unknown. An
explicit PC gap therefore separates the mode block from the caller pair. This work grants no
off recipe, hardware effect or new product trust.
