# I327RC07 / I327RA01 · how inhibit affects diagnostic state

English · [Русский](REPORT.ru.md)

Both factory images executed **FD44.10 writer → inhibit/counter producer → counter capture →
P030x/P130x monitor state bits**. Tests also exercised a previously prepared summary with
inhibit already set. **107 native cases and 42 CPU controls per image passed, totaling 298**.
The study establishes no off recipe, physical input meanings or hardware effect.
Source/database/product/shared core/docs remained unchanged.

## Images, boundaries and individual guards

| Software | SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |

SHA values match inventory and prior producer probes. Before native execution `VerifyImage`
checks loaded bytes. `native_layouts.json` pins SHA values of complete code bodies, per-image
helpers, required calibrations, mask and all four DTC tables. Prior producer bindings are
rechecked independently of prefix matches.

| Scope | I327RC07 | I327RA01 | Size / instructions / RETS |
| --- | --- | --- | --- |
| Diagnostic routine | 51AA0..51E96 | 51754..51B4A | 1014 B /288 /4 |
| Producer from old-state source to barrier write | 2C3DC..2C678 | 2C502..2C660 | late668 B /197; early350 B /108; stop before RETS |
| Producer source helper | 2FE1C..2FEAA | 2FDEE..2FE7C | 142 B /62 /3 |
| Producer gap helper | 55D66..55DFC | 55150..551E6 | 150 B /66 /3 |
| FD44.10 writer | 3D310..3D38C | 3D310..3D38C | 124 B /39 /3 |
| Index→DTC translator | 2E3DA..2E42C | 2E3AC..2E3FE | 82 B /28 /1 |
| Bounded byte-copy | 4E244..4E254 | 4DD90..4DDA0 | 16 B /4 |

Hex ranges have exclusive ends. The CFG includes every direct branch through every RETS,
including paths beyond the first return. Unexpected CALLS and computed flow cause rejection.
Direct CALLS to diagnostic entry occur at RC07 520B6 and RA01 51D66. Byte searches found CALLS
to the writer at 1D4D2 and 1D206 respectively. Caller and scheduling were outside execution.
Each listing matches its image byte for byte.

Producer helpers use verified explicit CALLS/RETS bridges without a hardware call stack. The
existing limited `c166_switch_load` callback checks the image-specific PC, EXTP, opcode A8 22
and following 8-byte sequence. MOV-load preserves flags and SUB executes. Installed Ghidra
remains unchanged. Full C166 operation correctness remains unproven.

## Consumers of producer outputs

Per-image producer outputs

| Field | I327RC07 | I327RA01 |
| --- | --- | --- |
| Local inhibit | FD8E.5 | FD8E.2 |
| Shared copy of inhibit | FD1C.12 | FD1C.12 |
| Producer counter | A14A | A150 |
| Old-state barrier | FD8E.6 | FD8E.3 |

The direct bit instruction pattern found nine conditional readers of FD1C.12 in each image,
including event snapshot capture, numeric contribution/predicate conversion and auxiliary bit
copying. Computed, word and indirect consumers may remain. JSON preserves every matching
bit/operand candidate with exact bytes, including readers beyond the one studied.

The complete diagnostic routine reads FD1C.12 and updates monitor states directly. The tested
direct word reference form found A14A/A150 inside the producer. Other access methods remain
possible. Composition confirms downstream counter effects. At input 601 and initial producer
counter 0 capture fails. At the same input and counter 20 a snapshot is captured and monitor
state changes.

The late barrier **also has a writer** at `2C674 BMOV FD8E.6,r8.12`. The early writer is `2C65C BMOV FD8E.3,r8.14`. This study extends the late producer through that write. The shorter span
ending at 2C626 missed a barrier update present in firmware.

## Per-image monitor layout and native code translation

The study uses `opencalib.dtc.find_layout/read`, checking the entire mask and four tables with
their respective EXTP pages. The state array base derived independently from dispatcher code
cross-checks this layout.

Both images use state array F0400, mask 694EF, count 62 and code tables
6960A/69688/69706/69784. All five selected mask bytes equal 3. **20 native translations** ran
each image's translator for indices 35..39 and all four selector branches (selectors 1/2/4/0),
including FFFF/no-code. Native u16 results matched each corresponding table.

| Index | State word | Code variants |
| --- | --- | --- |
| 35 | F0446 | P0300 /P0363 |
| 36 | F0448 | P0301 /P1301 |
| 37 | F044A | P0303 /P1303 |
| 38 | F044C | P0304 /P1304 |
| 39 | F044E | P0302 /P1302 |

Table order differs from cylinder order 1..4. Each row lists two possible translations of a
shared monitor index. Simultaneous DTC storage remains unverified.

## New counter capture and monitor states

The diagnostic routine receives RAM counters F46D0,F46D2,F46CC,F46CE. Their sources before
entry were outside execution. The code adds them and, in RAM mode F4593=0/2, checks FD1C.12.
With inhibit=0 it increments window counter F458C. On reaching ROM 60476=1000 it captures the
values into F4586/F4588/F4582/F4584 and their sum into F458A, resets raw counters and the
window counter and sets FD44.6. With inhibit=1 capture is skipped and raw counters and snapshot
persist.

Execution continues. With FD04.3=1, FD46.10=0, FD4E.2=0 and a ready summary FD44.6=1, code
examines the snapshot, uses ROM 6047E=38, ROM 6047C=5 and other conditions, then applies **OR
0x0200** to state 35 and corresponding per-channel words. The contrast enables all other
conditions. This establishes a state bit write only. Stored DTC, MIL, EEPROM and hardware
decisions remain unverified.

The 40 cases combine inhibit, prior summary readiness, window 999/998 and five patterns. Four
activate a single channel at 100 and one sets all four to 100. The previous snapshot belongs to
a **different** channel to distinguish fresh capture from prior summary consumption.
Independent checks covered all five state words and retention of initial bits, snapshots, sum
and resetting or retaining the raw and window counters.

Example with new raw channel0=100 and previous snapshot channel1=100

| Inhibit | Prior FD44.6 | Snapshot channel0 after | State35 | State36 | State37 |
| --- | --- | --- | --- | --- | --- |
| 0 | 0/1 | 100 | 1240 | 1250 | 1060 |
| 1 | 0 | 0 | 1040 | 1050 | 1060 |
| 1 | 1 | 0 | 1240 | 1050 | 1260 |

State words are hexadecimal. The initial 1040/1050/1060 bits persist and 0200 is added. Inhibit
blocks a new snapshot while allowing an earlier summary to be processed.

### Retained state from an earlier execution

Two consecutive native calls per image demonstrate this without injecting the ready flag.

1. With inhibit=0 and FD04.3=0, capture of raw channel0=100 sets FD44.6 to 1. The reporting
   gate stays closed and state35 remains 1040.
2. Change only external inputs to inhibit=1, FD04.3=1 and new raw channel1=100. **The snapshot
   and summary persist without injection.** The previous channel0 adds 0200 to state35/36. New
   channel1 state37 remains 1060 and new raw 100 stays uncaptured. Processing clears FD44.6.

This measures a delayed path using the real previous summary writer. Caller, period and
physical reachability of the input changes remain unknown.

## Producer to diagnostic routine composition

An additional 20 cases initialize data before the producer, run its full studied CFG and
helpers, then move PC to the corresponding diagnostic entry **without changing RAM/flags
between scopes**. This explicitly combines two spans. The actual caller/scheduler did not run.

Inputs 600/601 and initial producer counter 0/20 with prior permissions clear gave these
results.

| F4062 | Initial producer counter | FD1C.12 after producer | Snapshot | State35 |
| --- | --- | --- | --- | --- |
| 600 | 0/20 | 1 | 0 | 1040 |
| 601 | 0 | 1 | 0 | 1040 |
| 601 | 20 | 0 | 100 | 1240 |

Five raw patterns checked states 35..39 individually. The counter and inhibit therefore affect
diagnostic accounting beyond the producer.

## FD44.10 writer and alternative path

Both complete writers at 3D310..3D38C read byte F402A, ROM 605C4=40, ROM 605C5=170, ROM 605C0=1
and ROM 605C2=700. Their counters are **A280 on RC07 and A28C on RA01**. With 40<F402A<170 and
enabling FD10.4, FD44.9/.12, F402D, F0478.0 and FD04.0, the counter increments up to 700. When
already at 700 it sets FD44.10. A blocked path clears the flag and resets the counter. Physical
input roles, units and the duration of 700 counts remain unknown.

The 18 cases tested 40/41/169/170, counter 699/700/701 and six independent blocking inputs
FD10.4=0,FD44.9=1,FD44.12=1,F402D=3,F0478.0=1,FD04.0=1. Clearing tests began with FD44.10=1.

Two further contrasts ran **writer→producer→diagnostic** from one initial RAM state with no
intermediate injection of FD44.10 or any other state. Inputs were F4062=600 (outside the
ordinary window), producer counter 0 and enabling writer conditions.

| Initial writer counter | FD44.10 writer | FD1C.12 producer | State35 diagnostic |
| --- | --- | --- | --- |
| 699 | 0 | 1 | 1040 |
| 700 | 1 | 0 | 1240 |

Stock ROM provides an alternative producer enable path through the monitor state write while
the ordinary window is closed. The test imposed the three-scope order. ECU scheduling in this
order and with these states remains unverified. This supplies neither a disable recipe nor
evidence of hardware bypass.

## Reason byte roles in early and late versions

On RC07 the producer writes F48E4 and reader 4E244..4E254 copies it to F4941. Five controls
used 0/1/55/80/FF. In composed cases the producer result is also copied after diagnostics
without intermediate injection. This verifies a RAM byte copy. External transport and
diagnostic packet origin and format remain unknown.

RA01 uses **the same address F48E4** differently. Writer 4DD90..4DDA0 copies a byte **from
F0F3F** into it. The 350B native producer lacks RC07 reason writes. Address equality cannot
transfer the late reason role to RA01. Additional consumers or producer fields may exist. The
RA copy's role beyond the measured span remains unknown.

## Evidence limits and implications for integration

Raw counters, modes, report gates and some other RAM/flag inputs are set before entry. Their
hardware sources and full caller/scheduling chain remain unexecuted. The state writes do not
verify dispatch, DTC recording, persistent memory or engine behavior. ROM masks remain
unchanged. Indirect readers and additional branches remain open.

Future I327 recipes should distinguish two effects. Inhibit stops new capture but an old
diagnostic update may still occur. Writer FD44.10 can enable the producer through the old-state
path. Thresholds 600/5500 or a single counter cannot establish a full off recipe. Related
fields and reason labels need per-image binding, as shown by RA01 F48E4.

The [follow-up study](../m73_327_events/REPORT.md) executed the actual raw counter producers
F46D0/F46D2/F46CC/F46CE and full event function to RETS. Its tail adds monitor bits and
conditionally resets raw counters. This report stops at the diagnostic checkpoint. Remaining
questions include sources of F4450/F4446/F4593, FD04.3 and other gates, routine scheduling and
the path from state bit 0200 to DTC storage/reporting. The remaining seven I/A327 images
require their own bodies and layouts for downstream verification.

## Reproduction

```sh
uv run python tools/verify_m73_327_downstream.py
```

Outputs include two per-image JSON files, `native_layouts.json` and this report. The **107**
native cases per image cover 40 monitor contrasts, 2 deferred visits, 20 producer compositions,
5 byte copies, 20 native translations, 18 writer controls and 2 triple compositions, plus 42
CPU controls. `--software I327RC07` selects one image. `--inspect` writes a separate
`*.inspect.json`, preserving native evidence and providing no execution proof. The study only
reads source images. No BIN files are written or published.
