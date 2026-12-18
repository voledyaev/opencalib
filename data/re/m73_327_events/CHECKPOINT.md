# I327RC07 / I327RA01: limited pre-tail checkpoint

English · [Русский](CHECKPOINT.ru.md)

This checkpoint stops immediately after the first diagnostic CALLS, **before the tail and
RETS**. See [REPORT.md](REPORT.md) for the full function result including conditional clearing
at the 200-window boundary.

Each image ran its own producer of four raw counters. In the selected CFG **the producer itself
calls diagnostics**, so input bytes→raw increment→capture→monitor state write requires no
manual PC jump from producer to diagnostics.

Each passed **66 producer controls, 121 state history visits and 42 CPU controls**, totaling
**458** across both images. Raw counters start at 0 and code accumulates 38/39 without
injecting counts. Physical event byte sources and the caller's complete cycle remain unverified
here. Off recipe/trust/product/source/docs stayed unchanged. No BIN files are written.

## Images, CFG and execution boundaries

| Software | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

Check SHA values against inventory, the new `native_layouts.json`, prior downstream binding and
imported Ghidra bytes. Stored SHA values cover per-image prologues, entire studied prefix, full
diagnostic callee, CALL instructions, ROM mask and thresholds. Prior binding also guards the
full callee, its calibrations and four DTC tables. Each listing byte matches the source image.

| Field | I327RC07 | I327RA01 |
| --- | --- | --- |
| Actual function entry | 51FFA | 51CAE |
| Direct caller | 1CC7C | 1C9AE |
| Prefix entry after prologue | 52004 | 51CB4 |
| CALLS diagnostic | 520B6→51AA0 | 51D66→51754 |
| Stop after returning from CALLS | 520BA | 51D6A |

Hex addresses. The prefix CFG covers **182 bytes/51 instructions**, including all branches to
stop. The full callee CFG covers **1014 bytes/288 instructions/4 RETS**. Unexpected CALLS and
computed flow cause rejection. The CALLS/RETS bridge checks actual bytes and targets without
executing the hardware call stack.

**Only part of the event function ran.** Its prologue and tail from 520BA/51D6A were excluded.
The separately identified prologue is bound to its caller and SHA-guarded. RC07 saves four
registers and allocates a stack local, RA01 saves three registers. Execution begins after the
prologue with known r0. The callee requires no manual argument substitution. Histories restart
PC at prefix entry, skipping tail, epilogue and scheduler between visits. Subsequent state
changes in the tail remain outside this measurement. Monitor words describe the checkpoint
after the original CALLS. They cannot establish the final ECU function or hardware cycle
outcome.

## Producer and ROM input

Both prefixes compute this u8 value.

```
F44D0 = (F4450 | F4446) & ROM[603F2]
```

Stock ROM 603F2=FF is an AND mask, distinct from a numeric threshold or DTC monitor mask.
F4450/F4446 serve as test input bytes. Their pre-entry role as speed, acceleration or
combustion events remains unverified. **F4446 and monitor state F0446 occupy different RAM
addresses and EXTP pages.**

Next the code reads mode byte F4593. If the corresponding masked input bit is set, exactly one
u16 counter increments.

| Mode | Bit input | I327RC07 increment | I327RA01 increment | Raw counter |
| --- | --- | --- | --- | --- |
| 0 | 0 | 5204C | 51CFC | F46D0 |
| 1 | 1 | 5206E | 51D1E | F46D2 |
| 2 | 2 | 52090 | 51D40 | F46CC |
| 3 | 3 | 520B2 | 51D62 | F46CE |

`SUB [counter],FFFF` increments modulo 65536. A separate check measured wrap FFFF→0. Even input
0F increments only one counter per visit, selected by mode. Upper input bit 80 lies outside the
four increment bits.

With masked input 0 execution calls the callee immediately. Nonzero input and mode 0..3 lead to
CALLS after the selected branch. Nonzero input and tested invalid mode 4 skip CALLS. The
observation covers only the tested branch, leaving general mode values and meaning open.

The 50 controls cover modes 0..4, absent/matching/nonmatching input bits, 0F/80 and each OR
source separately. Another 12 controls changed **only the emulator ROM mask** to 0/1/80 with
input FF and four valid modes. Four controls confirmed wrap. These causal tests of AND do not
recommend firmware changes or disabling diagnostics.

With capture inhibit FD1C.12=1 in all 66 cases, the producer still incremented raw counts on
the appropriate input bit. Inhibit **does not stop this accumulation** even when the callee
skips capture.

## Native events → snapshot → monitor states

The previous downstream probe verified the complete callee and layout, both guarded here.
Current `dtc.find_layout/read` rechecks the mask and four tables. State array F0400, mask
694EF, 62 records. Indices 35=P0300/P0363, 36=P0301/P1301, 37=P0303/P1303, 38=P0304/P1304,
39=P0302/P1302. Paired codes are translation alternatives. Simultaneous DTC recording is
unproven. Bit 0200 records state. Persistent DTC/MIL/hardware effects remain unverified.

Histories use the mode 0/input bit 0 producer. All raw counters and snapshots begin at 0. Other
enabling inputs are FD1C.12=0,FD04.3=1,FD46.10=0,FD4E.2=0,FD68.5=0,F0456=0, ready summary
FD44.6=0 and fault visit byte F4591=5. Set initial capture window counter F458C=1000−N before
the first visit. Only executed code changes it thereafter. The code reads three ROM fields.

- 60476=1000, u16, capture window boundary.
- 6047E=38, u16, snapshot sum threshold for the selected 0200 path.
- 6047C=5, u8, subsequent fault visit gate. Native code increments the initial 5.

Two history results

| Native input visits | Raw0 at end | Snapshot0 /total | State35 | State36 |
| --- | --- | --- | --- | --- |
| 38 | 0 | 38 | 1040 | 1050 |
| 39 | 0 | 39 | 1240 | 1250 |

State words are hex. Initial 1040/1050 bits persist. At 39, code adds 0200. Before the final
capture raw0 takes values 1..N−1 and snapshot stays 0. Other raw counters stay 0 and other
monitor words receive no 0200. Code computes events and snapshot without supplying counts of
100 as in the downstream experiment. RAM counters, snapshot, window and monitor state persist
between visits.

## Backlog under inhibit

With mode 0/input 1 and **FD1C.12=1**, 39 visits start with raw0=0 and window 999. The native
producer accumulates raw0=1..39. The callee keeps snapshot 0/window 999 and state35 stays 1040.
Only external inputs then change. Event bytes drop to 0 and inhibit clears. The next native
CALLS performs three operations.

- Capture raw 39 in snapshot 39 without another increment.
- Reset raw0.
- Set state35=1240 and state36=1250.

Inhibit freezes capture but accumulated raw values can be processed after release. The duration
and actual flags governing this state in the ECU remain unknown because the event tail and
scheduler did not run.

## Mode also controls capture

Prefix modes 1/3 have their own increment writers, but diagnostics permit capture at F4593=0/2.
Four extra visits tested modes 1,1,1,0. Three visits with input bit 1 accumulate raw1=3 while
window stays 999. The fourth at mode 0/input 0 captures snapshot1=3 and resets raw1 to 0. No
raw values or snapshots were injected between visits. A physical cylinder/phase interpretation
of mode remains open.

## Open questions and integration limits

Upstream writers of F4450/F4446 and origin of F4593 remain outside execution here, with
physical meaning unknown. After this checkpoint the actual function tail at 520BA/51D6A
includes further routines which can affect flags, counters and diagnostic state. The complete
function result is beyond this test.

Product logic cannot equate FD1C.12 with stopping raw event accounting or preventing subsequent
diagnostics. ROM 603F2 is a measured u8 AND mask in one producer, insufficient for a full off
recipe. Code establishes four counter bindings. Complete end-to-end threshold history covers
only one mode 0 producer per image. Other I/A327 images require separate native checks.

## Reproduction

```sh
uv run python tools/verify_m73_327_events.py
```

Only per-image JSON and listings/guards in this directory are written. Per image, 66 controls +
38/39 threshold visits + 39 inhibited visits/1 release visit + 3 mode 1 visits/1 capture visit
= 187 native plus 42 CPU controls. `--software I327RC07` selects one image. `--inspect` writes
a separate `*.inspect.json` preserving native evidence. Factory BIN files,
product/source/shared core/docs and Ghidra installation remain unchanged.
