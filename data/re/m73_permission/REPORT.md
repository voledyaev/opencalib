# M73 — oxygen sensor 1 (DK1) permissions and two sets of scalar thresholds

English · [Русский](REPORT.ru.md)

Six I/A303CD04, CE05 and CF06 images were checked. Each passed **6150** scenarios covering 3420
isolated permission checks, 1260 compositions of two curves with downstream code, 1428 scalar
checks and 42 MOV/PSW checks. The total was 36900 scenarios across six images. Adjacent JSON
files contain results with SHA-256 and listings. The tests excluded real ECUs, actuator outputs
and hardware units of measurement.

## Reproduction

```sh
uv run python tools/verify_m73_permission.py
```

Supply the analyzeHeadless path via --headless and select specific software with --software.
The run requires the project's three existing C166 patches, images in images/stock_public_c166/
and original m73_consumers JSON files to bind previous addresses. Each import is temporary and
read-only with the original SHA-256 checked. Code and images remain unchanged. Proposed DK1
edit bytes load only into emulator RAM.

## Identified two-curve path

The immediate consumers from m73_consumers were traced to a common FD04.1/FD1A.2 result and two
additional consumers of that result.

| I/A version | Timer network | AND/latch | Other inhibits | Final gate | Consumers of FD04.1 |
|---|---|---|---|---|---|
| CD04 | 45D2C | 45DAE | 45E00 | 45E24 | 491AE, 4A1DA |
| CE05 | 45DBA | 45E3C | 45E8E | 45EB2 | 49242, 4A26E |
| CF06 | 469AE | 46A30 | 46A82 | 46AA6 | 49E34, 4AE60 |

Let T be the counter result, true when the initial value is >= the threshold from curve 65964.
Below the threshold the code increments the counter by one and leaves T=0 until the next
execution. The units of a step are unknown.

The CE05 timer network computes the following values.

```text
Z = FD00.7
A = FDBA.15, B = FDBA.8, C = FDBC.2, D = FDBA.12
P = (!Z && A) || (Z && B)
r8.12 = FD0C.6 = T && ((P && !C) || (C && D))
```

For CD04, bits A/B/C/D/T shift by -2 to FDBA.13/.6, FDBC.0 and FDBA.10/.9. CF06 replaces
FDBA/FDBC with FDBC/FDBE and uses CE05 bit numbers. Addresses and bits are extracted from each
image. The next computation follows.

```text
r8.13 = FD0C.3 = previous_r8.13 && r8.12 && E
```

E is FDBA.14 on CE05, FDBA.12 on CD04 and FDBC.14 on CF06. A separate OR network of five
inhibits computes r8.12 and FD6A.7. All 32 combinations were checked. The final gate requires
all of the following.

- F400A == 128
- r8.13 == 1 and FD06.15 == 1
- previous r8.15 == 0
- r8.14 == 0, the first curve result meaning F4068 <= the threshold
- G == 1, using FDBA.6 on CE05, FDBA.4 on CD04 and FDBC.6 on CF06
- FD48.0 == 0, FD00.15 == 0, r8.12 == 1 and FD0E.5 == 0

The result is written simultaneously to FD04.1 and FD1A.2. The next two executed consumers give
FD6E.11 = FD04.1 && !FD04.0 and FD2E.13 = FD04.1 && !FD16.9 && !FD16.10. This confirms the
curves contribute to downstream conditions while leaving the physical meaning of the flags
unknown.

## Meaning of the disputed bytes on the executed path

The composition loads all ROM edits in the existing DK1 set. It runs both actual interpolators,
their immediate consumers, the timer network, AND/latch, other inhibits, final gate and two
downstream consumers. The PC moves explicitly between sections. Other input flags are set to a
locally permissive combination whose reachability on a running ECU remains unverified.

| Input 65978 | F4068 | Input 65964 | Initial counter | Stock FD04.1 | Recipe FD04.1 |
|---|---|---|---|---|---|
| 125 | 2560 | 0 | 176 | 0 | 1 |
| 125 | 2561 | 0 | 1200 | 1 | 0 |

In the first row stock thresholds are 2700/1200 and recipe thresholds 2560/176. The set
therefore does not always yield zero on this conditional path. The residual point 2560 passes
the comparison at F4068 <= 2560 with input 125, and 1200→176 enables T earlier. In the second
row the residual curve inhibits the result at F4068 > 2560 while stock still permits it. These
results cannot establish a defect in the full recipe on a vehicle. Earlier edits may alter
reachable inputs and flags before these sections.

The composition matrix is stock/recipe × first curve input 0/125/140 × second input 0/20/100 ×
F4068 0/1/175/176/177/2559/2560/2561/2700/2701 × initial counter 0/175/176/177/1199/1200/1201 =
1260. Curve outputs are checked independently against expected exact axis points. The previous
m73_consumers work covers all 256 inputs and interpolation between points. Those checks were
omitted here to avoid duplication.

The 3420 isolated checks comprise three flag fills 00/FF/A5 × (64 timer combinations + 8
AND/latch + 32 other inhibits + 1024 final gate combinations + 4 first downstream + 8 second
downstream). After each section the entire FD00..FDFF window and r8 are compared against
independent logical expectations. Synthetic success counts in JSON carry no information on ECU
event rates.

## Ind_FuelOff — two thresholds for one flag

| I/A version | Executed section |
|---|---|
| CD04 | 1D8A0..1D8C8 |
| CE05 | 1D8CE..1D8F6 |
| CF06 | 1DB2E..1DB56 |

Both words 604CA=6500 and 604CC=6490 are compared with the same input F4062.

```text
if F4062 > u16[604CA]: FD6E.1 = 1
if F4062 < u16[604CC]: FD6E.1 = 0
```

Equality preserves the previous state. The second if runs after the first. An artificial
control with the upper threshold below the lower confirms clearing takes priority when both
trigger. Tests covered stock, 7000/6800 and experimental 100/200, boundaries +/-1, 0/65535,
prior flag 0/1 and three fills of the flag window. Input F4062 is preserved.

The categorical M74 labels “injection cutoff” and “speed governor” misdescribe these two M73
words. They change one flag. No separate regulators were identified. This section cannot
identify the actuator controlled by FD6E.1. Pending further analysis, prefer “upper threshold”
and “lower threshold” with a note identifying their shared flag. The RPM scale in the current
annotations remains independently unverified.

## Ind_Vent — hysteresis with conditional correction

| I/A version | Native correction selection | Threshold calculation | Hysteresis |
|---|---|---|---|
| CD04 | 4D212 | 4D222 | 4D2C2 |
| CE05 | 4D2A4 | 4D2B4 | 4D354 |
| CF06 | 4DE88 | 4DE98 | 4DF38 |

A separate flag selects correction 0 or byte[606C8]=2. Native selection of both values ran. The
actual source of the flag remains unexplored. The next steps follow.

```text
off = max(byte[60072] - correction, 0)
on  = max(byte[60073] - correction, 0)
if inhibit: state = 0
else if byte[F402A] >= on: state = 1
else if byte[F402A] <= off: state = 0
else: state is preserved
FD70.7 = state
```

State/inhibit bits are FDCC.13/.10 on CE05, FDCC.11/.8 on CD04 and FDD0.1/.3 on CF06. These
bits come from native instructions. An explicit PC transfer skips the intermediate logic
computing inhibit, leaving it unverified. Stock 138/141 gives effective thresholds of 138/141
or 136/139. Under the original minus40 scale these become 98/101 or 96/99. This experiment
establishes neither the physical °C scale nor a connection between FD70.7 and an actual relay.

Tests covered ROM pairs 138/141, 130/135 and 0/0, corrections 0/1/2/138/139/141/142/255, each
effective threshold +/-1, 0/255, inhibit 0/1, prior state 0/1 and three flag fills. Corrections
other than 0/2 are injected as experimental saturation controls. Their normal reachability
remains unknown. Combined with the limiting thresholds this gives 1428 scalar scenarios per
image.

## Integration and remaining blocker

1. Correct the M73 Ind_FuelOff labels. Execution confirms two thresholds for one flag. Two
   independent M74 subsystems remain unconfirmed here.
2. The Ind_Vent note should describe hysteresis with conditional subtraction of a correction.
   Avoid promising fixed physical activation at 101 °C.
3. Keep full DK1 below semantically verified status. Current edits change permission unevenly
   and leave some positive results on the tested path. A separate warning about the residual
   point and partial threshold reduction is justified. It is too early to declare the recipe
   defective on a real ECU.
4. Retain the existing set. Full experimental zeroing would be a different recipe and has no
   approval from this study.

A full DK1 conclusion requires executing the entire calling controller including the origins of
F402A/F403B/F4068 and other gate/latch flags under all ROM edits in the set. Reachability of
the permissive profiles shown remains unknown. Physical interpretation of scalars additionally
requires the source and scale of F4062/F402A, the actual consumer of FD6E.1/FD70.7 and inhibit
conditions. Byte checks at individual addresses cannot resolve those questions.

The helper runs up to RETS, then the PC is moved explicitly. CALLS/RETS and the hardware stack
between sections are omitted. The model excludes the full controller, its call frequency,
hardware outputs and engine. Images, src, original annotations, distributed DBs and shared
build/tools remained unchanged. The current full Python run had 125 passed and no skips. Runner
compilation and whitespace checks passed.
