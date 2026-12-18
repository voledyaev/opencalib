# I327RC07 / I327RA01 · raw events through the complete event function to RETS

English · [Русский](REPORT.ru.md)

Each history visit executes the full tail, from the image's own entry through selected
branches, callees and epilogue to the top-level RETS. **RC07 passed 336 complete returns and 42
CPU controls, RA01 passed 136 and 42, totaling 556 checks.** Original images,
product/source/shared core/docs and trust remained unchanged. No BIN files are created.

Full runs confirm raw accumulation under inhibit and capture after release **under the tested
conditions**. The tail adds 0003 to the studied monitor words and contains a second
capture/reset path that clears raw counters under certain inputs. Unlimited backlog retention
and full hardware effects remain unproven.

## Images and complete CFGs

| Software | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

| Field | RC07 | RA01 |
| --- | --- | --- |
| Main entry..exclusive end | 51FFA..52866 | 51CAE..526F2 |
| Main code /instructions /RETS | 2156 B /653 /1 | 2628 B /787 /1 |
| Direct caller | 1CC7C | 1C9AE |
| Call-graph closure | 6 functions /10 CALLS sites | 5 functions /8 CALLS sites |

Hex addresses. All static branches, fallthrough paths and direct callee bodies decode through
every RETS. Computed flow and unexpected calls cause rejection. Main prologue, register saves,
stack locals and epilogue execute. Each visit restores r0 to A000. During main, tail and
callees the test makes no manual changes to RAM, flags, mode or PC except for modeling **actual
CALLS/RETS** with verified targets and a probe return-PC stack. The hardware call stack remains
outside the model.

Complete callees

| RC07 | Size /instructions /RETS | RA01 | Size /instructions /RETS |
| --- | --- | --- | --- |
| 2FE1C..2FEAA | 142 /62 /3 | 2FDEE..2FE7C | 142 /62 /3 |
| 51826..51AA0 | 634 /185 /1 | included in main | — |
| 186B4..18780 | 204 /72 /2 | 186AC..18778 | 204 /72 /2 |
| 51AA0..51E96 | 1014 /288 /4 | 51754..51B4A | 1014 /288 /4 |
| 51E96..51FFA | 356 /94 /1 | 51B4A..51CAE | 356 /94 /1 |

`event_flow/native_layouts.json` pins per-image SHA values for main, all callees, both
descriptor/axis/data bindings and significant ROM gates. Full factory SHA covers other ROM
operands. Java checks the fixed CALLS targets before native histories. All listing bytes match
the image. Neither a matching 128-byte prefix nor the first RETS establishes complete function
boundaries.

The u16 lookup helper uses the previously measured `c166_switch_load` callback, checking the
specific PC/EXTP, opcode and following 8-byte sequence. Ghidra installation stays unchanged.
Full C166 model fidelity to hardware remains unproven.

## Native calculations

Main starts with

```
F44D0 = (F4450 | F4446) & ROM[603F2]   // stock u8 mask FF
```

Mode F4593=0/1/2/3 selects input bit 0/1/2/3 and u16 raw counter F46D0/F46D2/F46CC/F46CE.
Increments wrap modulo 65536. F4450/F4446 are input bytes whose physical origin before main
remains unknown. F4446 and monitor word F0446 use different EXTP pages.

Main calls the first diagnostic capture routine. With mode 0/2 and FD1C.12=0 it increments
F458C to ROM 60476=1000, captures raw counts into F4586/F4588/F4582/F4584 and their sum into
F458A, then can set 0200 in states 35..39. FD1C.12=1 skips capture while increments at main
entry continue. Remaining main branches, the second capture/reset routine, additional monitor
handlers and epilogue execute after CALLS.

The current parser and previous native translator give
35=P0300/P0363,36=P0301/P1301,37=P0303/P1303,38=P0304/P1304,39=P0302/P1302. Paired codes are
translation alternatives. Simultaneous DTC writes and persistent DTC/MIL effects remain
unverified.

## Histories after the full function returns

Raw counters and snapshots start at 0. Set primary window F458C=1000−N before the first visit.
Native code then increments and resets it. Event input bit 0 stays at 1 in mode 0. Every visit
runs the entire main through RETS including the tail.

| Native events | Raw0 after full return | Snapshot0 /total | State35 | State36 |
| --- | --- | --- | --- | --- |
| 38 | 0 | 38 | 1040 | 1050 |
| 39 | 0 | 39 | **1243** | **1253** |

State words are hex. ROM 6047E=38 and ROM 6047C=5 participate in the observed 0200 path. Fault
visit byte F4591 starts at 5. The tail adds 0003, changing the pre-tail words 1240/1250. Before
final capture raw0 takes values 1..N−1 and snapshots stay 0. Other raw counters stay 0 and no
other monitor words receive 0200.

With inhibit 1, window 999 and other reset inputs clear, 39 full visits yield raw0=39,
snapshot0=0 and state35=1040. Releasing inhibit and supplying event input 0 on the next full
visit gives raw0=0, snapshot 39, **state35=1243** and state36=1253. Raw/window/snapshot/monitor
state persists between visits.

Repeating mode history 1,1,1,0 in full gives raw1=3 after three native increments. Switching to
mode 0/input 0 captures snapshot1=3 and resets raw1 to 0. Per-image JSON preserves intermediate
mode/event inputs and final results. This demonstrates conditional function behavior
independent of ECU scheduling.

## The second window can clear raw counters at 200

The second callee, RC07 51E96..51FFA / RA01 51B4A..51CAE, has a separate **F44BE** counter and
writer.

| Field | RC07 | RA01 |
| --- | --- | --- |
| Native increment F44BE | 51EFA | 51BAE |
| ROM compare input | u8 603F3=200 | u8 603F3=200 |
| Primary counter, separate mechanism | F458C /ROM60476=1000 | F458C /ROM60476=1000 |

With mode 0/2 and inhibit 0 the native writer increments F44BE and resets the second window on
**equality with 200**. If FD68.5=1 or F0456.0=1, the reset branch clears raw counters. Other
inputs select a different capture path. With inhibit 1 the callee neither increments F44BE nor
passes this reset gate. Other external reset routines may exist.

Each image ran 12 full controls with the following entry values.

- F44BE=198/199/200 to compare 199/200/201 after increment.
- FD68.5=0/1, inhibit=0/1, mode 0, F0456=0.
- Primary F458C=0 to keep the first capture at 1000 from masking tail effects.
- Raw counters 0, event input 1. The native producer creates a raw count of 1 before the clear
  under test.

Results with inhibit 0

| F44BE before entry | Compared value | F44BE at RETS | Raw0, FD68.5=0 | Raw0, FD68.5=1 |
| --- | --- | --- | --- | --- |
| 198 | 199 | 199 | 1 | 1 |
| 199 | 200 | 0 | 1 | **0** |
| 200 | 201 | 201 | 1 | 1 |

With inhibit 1, F44BE retains its initial value and raw0=1 in all six controls. Only
**initial** F44BE and reset flags were injected. Comparison, raw increment, clear and full
return executed natively. The complete listing contains the F0456.0 branch. These 12 controls
hold it at 0.

### Complete 200-visit positive control without injecting a ready counter

RC07 started with F44BE=0, FD68.5=1, inhibit 0, mode 0, event bit 0=1 and ran 200 full calls.
At visits 1..199 raw0 and F44BE equal the visit number. At visit 200 the tail clears both.
Final values follow.

```
raw0=0, F44BE=0, primary F458C=200, snapshot0=0
```

The first 1000 window has yet to complete. The second mechanism causes the clear with no
injection of 200 immediately beforehand. Thus backlog retention depends on gates and inputs.
The tail can discard raw counts before the first capture at 1000.

## Inputs and evidence limits

Besides varied mode, event bytes, inhibit and reset flags, initial inputs are
FD04.3=1,FD46.10=0,FD4E.2=0,FD44.6=0,F0456=0,F4591=5. High RAM F0000..F7FFF and the 256-byte
flag window are cleared before loading inputs. Registers start at
r0=A000,r6=1234,r7=5678,r8=A55A,r9=4321,r14=0,r15=FFFF. Additional ROM lookups execute under
these conditions. CPU controls run and stack balance is checked on every full return. Static
CFG covers all direct flows but histories exercise only selected branches. Other inputs may
yield different results.

Scheduler/caller conditions, writers F4450/F4446 and mode origin were outside execution. This
covers the **event function**, leaving full ECU/controller and hardware cycles untested. These
experiments establish no DTC masks, firmware recipes or physical units. Findings do not
transfer to other I/A327 versions.

## Reproduction and limited checkpoint

```sh
uv run python tools/verify_m73_327_event_flow.py
```

Full evidence resides in `event_flow/I327RC07.json`, `event_flow/I327RA01.json`,
`event_flow/native_layouts.json`. RC07 covers 3 pilot + 121 history + 12 reset controls + 200
positive visits = 336 full returns. RA01 covers 3+121+12=136. Each image adds 42 CPU controls.
This is the current full-function result.

Earlier after-CALL evidence remains in **[CHECKPOINT.md](CHECKPOINT.md)**, two original
187-case JSON files and `verify_m73_327_events.py`. These end **before the tail**. Their 458
checks should not be added to the 556 as independent full runs. `--inspect` writes separate
`*.inspect.json` files and preserves native evidence.
