# I373DB04 — active gate sources and limits of the positive path

English · [Русский](REPORT.ru.md)

## Summary

The native producer chains for F2478/F247C/F0CF8 and local conditions leading to selected 2D
descriptor 684F2 were identified. Stock instructions checked some predicates without host
writes to the gate, cache, counters or divisors. **The full positive scheduler→both
axes→selected 2D consumer/store path remains unverified.** No substitutes were supplied for
numerical continuation after DIVLU with a zero divisor or hardware completion FF62.7. The
result was not extended to A308. Product, source, catalogs, images and Ghidra remained
unchanged.

Two fresh read-only Ghidra projects produced identical control and execution records. **45 176
listing/trace rows** were checked against the factory BIN. `result.json` contains 13 new full
CFG roots and five byte-checked full CFGs from the previous flow audit. Coverage is limited to
critical bodies within the ECU's broader transitive graph.

## Exact gate value at the relevant point

Addresses below are physical. For operands 8000..BFFF actual DPP2=3C. The notation `s16`
denotes a signed raw word without physical units.

At **28720**, F2478 receives the following predicate.

```
P = (F0CAC != 0 OR s16(F05FC) > 1000)
    AND F062A != 0
    AND F0E80 != 0
    AND s16(F0268) > s16(ROM[72870 + 2*F0F18])
```

F0F18 is produced as a Boolean at 26C4A. Its normal values 0/1 select raw thresholds
**2560/3584**. The final comparison is strict. F0268 has producer 40030, writer 4425E and
initialization writer 859A6.

At **287DA**, F247C receives `R AND P AND NOT S` with the following terms.

- R is the result of native block 2864A..286A8. Seven Boolean prerequisites
  F246E/F246D/F2468/F2466/F2465/F24D8/F24D9 must be nonzero, bit2 of F08820 clear and F08EA2=0.
- S is the inhibitor at 28758..28786, `F08FA4 != 0 AND byte(F082A2) < 3 AND F08A76 == 0`.

**28800/28806** select based on history.

```
if F0CF8 != 0: F0CF6 = F247C; F0CF4 is preserved
else:          F0CF4 = F247C
```

Reader **2880A** and branch **2880E** test F0CF4. The correct address is F0CF4. Using F08CF4 would be incorrect. At
zero the path 28810..28842 → 28B1E skips the selected caller.

**F2478 and F247C are reusable working cells.** Later the same function writes a different
condition to F2478 at 28BDA and another to F247C at 28C18. Their end-of-task RAM values cannot
be interpreted as persistent active flags.

On the enclosing path studied, the call 21442 → 20002 → index 641 also requires F0D08=2,
F0D04∈{0,1} and F0AE2=0. At 21442 the change in F0AE2 relative to F0624 selects between first
and second loop counts F2489/F2438. With F0AE2=0 exactly one count is nonzero. Branches
21524/2153A then call 20002. The next r4 consumer at 20022 adds F22CE. Stores at 20026/2002A
update F2312/F0F38. These local conditions follow from native CFGs. Whether hardware reaches
such an active state remains unverified. The normal transition at 2894C produces F0D08=2
internally, so it is unavailable as a free external input.

## Sources of the factors in P

### F0CAC: filtered-state predicate

Native caller **1D40A** and writer **1DA46** implement `s16(F0C36) <= signed ROM7298C (150)`.
Initialization 82686/8268A reads ROM7298E and sets **F0C36=3750**. The code at 1D7A0..1D7BC
filters F0C36 toward target F0C30 with coefficient ROM728CC, fixed-width
multiplication/division and scale 8192. The target producer for F0C30/F0C32 is in the same
function. The physical source of this filtered state remains unknown. This native RAM result
cannot be seeded arbitrarily.

Native leaf **1DA36..1DA4A** ran on the actual initialization snapshot. Comparing 3750 with 150
gives F0CAC=0. Native CMP/branch bytes confirm the inclusive `<=` comparison. A positive
hardware state remains unverified.

### F05FC: hysteresis/counter

Producer **28408..28478** uses F04E2 and persistent byte F0486. It sets F0486=1 when
`s16(F04E2)<=41` or `>=123` and preserves prior F0486 inside the open interval (41,123). With
F0486=0 it clears the counter. Otherwise it adds E0EA, clamping at 10000. The first factor
requires **strictly F05FC>1000**.

Actual initialization **82592/82596** sets F04E2=93 with prior F0486=0. The actual initializer
**8D20C** sets E0EA=2. Three bounded native producer runs after actual initialization task 3
give F05FC=0 and first factor=0. The host left the counter and signal untouched throughout.

F04E2 has actual writers 4DD92/4E298 in 4C854 (task 15), using native signal F04E8 and IIR
state F141E followed by division by 4. Access to these RAM results does not qualify as external
hardware input. Enclosing X also resets F05FC at **262AA**, as does initialization at 825EE.
The local counter producer alone cannot establish monotonic accumulation across complete caller
cycles.

### F062A: sticky enable

Writer **28590** sets F062A=1 if `s16(F0404) <= ROM726BE (4800)`. Otherwise it preserves the
previous byte. **40030 → 422EA** produces F0404, with initialization writer 86016. These are
raw code values. Names alone imply neither speed nor temperature. The numerical upstream result
for the scheduler state under study remains unknown because of the DIVLU boundary below.

### F0E80: invocation counter prefix

Producer **22FAE** begins with a native increment of F053C, a saturated result in F2374
(0..32750) and storage of the updated persistent counter at 23014. At **2302A..2303E** the
stock lookup for index **675** is compared with F2374. Native slot 5AA0C → descriptor 68944 has
eight raw16 values at 7BC02, all **150**. With a valid cached index the interpolator returns
150, and the producer sets F0E80 at **F2374>=150**.

Actual initialization task 3 was followed by **150 native prefix invocations** at 22FB4..23042
with actual nested lookup/axis helpers. The host supplied neither the persistent counter nor
the enable flag.

| Prefix invocation | F2374 | F0E80 |
|---:|---:|---:|
| 1 | 1 | 0 |
| 149 | 149 | 0 |
| 150 | 150 | 1 |

SP/ABI guards passed. These units left F2478/F247C/F0CF8/F0CF4 unchanged. **The runs do not
represent 150 complete controller cycles.** Full 22FAE contains 2591 instructions and 79 CALLS,
including 77 after unit end 23042. The tail at 23860/23870/2387A reuses F2374 for other
calculations. Enclosing X resets persistent F053C at **27110** before calls to 22FAE.
Initialization also resets it at 81CD8. There is no evidence that 150 consecutive real cycles
avoid reset and preserve the remaining conditions. The tail did not run 150 times. No physical
or cyclic conclusion about reset avoidance follows.

## F0CF8 and the periodic producer

Only direct reader 287FA and direct clear **29A34** were found for F0CF8. The clear runs in
reset body 29A2A when the low byte of r8 is nonzero. No direct nonzero writer was identified.
The full reset CFG is guarded. Literal reference searches leave computed pointers, copy aliases
and interrupt writes open. F0CF8 therefore cannot be assumed globally zero or used as a
permitted control input.

Actual periodic producer **8D274** calls request helper 58D8. Actual initialization 8D20C sets
default periods. A native unit of 100 calls to 8D274 requested task 15 on every call, task 16
every 2 calls, task 17 every 10 and task 20 every 100. On call 100 pending words were E002=0001
and E004=C800. These are verified **handler invocation counts**. They do not represent
milliseconds or 100 executed scheduler cycles. E0EA may also be updated at 4E2B4 from selector
418, so default 2 need not apply universally. The hardware timer/IRQ contract for these
invocations remains unknown.

## Actual upstream path and first numerical unknown

With actual initialization and the native queue, the scheduler ran **3 → 9 → 15 → 16 → 17**. No
substitutions were made for gates or denominators. The path passed the previous DIVLU at 41426
and reached the following sequence before the F0404 writer.

```
414EC  mov r4,F04FE
414F8  DIVLU r4                ; native divisor = 0
414FA  mov F061E,MDL           ; immediate read of invalid quotient
```

Between DIVLU and the read there is **no V/overflow branch and no MDL overwrite**. Later
arithmetic cannot undo the unknown already stored in F061E. F04FE has a native clear at 27480
under factory feature byte ROM728E8=0. The probe preserved the zero and supplied no arbitrary
quotient.

The [Infineon C166 manual](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf), printed
p74 / PDF p78, and the [ST10 programming
manual](https://www.keil.com/dd/docs/datashts/st/st10_pm.pdf), p72, specify V for a zero
divisor. Numerical MDH/MDL values are invalid. Therefore **the numerical value of F0404 after
this path remains unknown**. This limits the numerical evidence. It implies neither a firmware
defect nor an inability to continue on hardware. The native artifact stops **before** this
DIVLU to avoid inventing numbers.

A separate original scheduler baseline (3 → 9 → 16 → naturally queued 19) retained selected
gate=0 and the same I/O stop **8D166**. FF62.7=0 after BCLR FF62.7, a write to FE42 and BSET
FF42.6. No completion was injected. **Initialization task 3** queues task 19 via 8DD46.
Priority places its execution after 9/16, which alone cannot establish task 16 as the request
source. Interrupt preemption of this wait and subsequent hardware events were outside the
model.

## Controls, guards and boundaries

Each fresh project runs 42 MOV/PSW controls. For PRIOR, 18 distinct native cases pass and 17 of
18 alias native cases disagree with the manual. All 36 manual bridge checks and register/RAM
guards pass. The negative control is stored separately. The exact PRIOR bridge applies only to
**596E / 2B22** with the SHA of the stock scheduler body. The installed Ghidra remained
unchanged.

Physical-SP ABI bridges and bounded native CALLI tables are retained. ATOMIC uses an exact
PC/opcode guard in the model without injected interrupts, including request helper 58FE. SRVWDT
3FB8C has an explicit watchdog-unmodelled bridge preserving flags while excluding reload,
timing and reset effects. Timers, watchdogs and MMIO may still affect hardware reachability.

Controls cover RAM baseline, R0/SP, initial request queue and entry/invocation count of bounded
units. Native RAM results comprise the counters themselves, flags, enables, indexed outputs and
gates. **This batch identified no qualified external sensor input controls.** There are no
arbitrary writes to F0CF4/F247C/F2478/F0CF8, counters or divisors. Unit PC windows are
explicitly separated from continuous scheduler paths.

`uv run python tools/verify_m73_bosch_map_gate.py` reproduces two fresh read-only projects. An
isolated temporary scriptPath prevents interference from unfinished Java edits in other RE
tasks. `--reuse` checks SHA, factory bytes, summaries, source/control guards and
reproducibility.

Each project covers 100 periodic unit invocations, three cold counter units, one CAC leaf, 150
enable-prefix units and three separate scheduler scenarios. None of these counts represents
hardware trials. Final files comprise one native/CFG artifact, a result manifest, negative
PRIOR controls and this report. Intermediate attempts are excluded.

Further work needs a valid upstream/IRQ and peripheral completion contract while retaining the
explicit DIVLU unknown boundary. The full positive path to the selected consumer, physical
purpose and units, and edit/save scope remain unverified.
