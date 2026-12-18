# M74K DK1 full edit set combined with native consumers

English · [Русский](REPORT.ru.md)

## Conclusion

The retained point at 2560 alone cannot determine the effect of the original
set. On both images the complete set, including its F402A threshold changes,
blocks FD04.1/FD1A.2 in all 7168 states tested for that variant during
continuous execution of the segment without asynchronous intervention.
These runs execute machine instructions with the actual interpolators.
No interpolator outputs are substituted. This does not prove complete
deactivation of DK1, all corrections or adaptations on the ECU. The original
set remains blocked because of axis damage. These tests give no grounds
for lifting the block.

A research variant with the stock axis and an entirely zero first curve
also blocks this output throughout the matrix. It removes the structural
defect and the dependence of the first threshold on F402A. It has not
been verified as a user recipe. Its declarative edits are stored separately
with explicit `hardware_verified=false` and `whole_DK1_effect_verified=false`.

## Reproduction and model limits

```sh
python3 -I tools/verify_m74k_dk1_composed.py
python3 -I tools/verify_m74k_dk1_composed.py --followup-only
```

The runs use the existing `ghidra_work/M74K_followup/audit` project, Ghidra
12.1.4 and the previously installed C166 module fixes. Both runs verify
the SHA-256 of imported memory and perform 42 MOV/PSW checks per image.
The original bytes of each edit are checked against the local image.
Changes exist only inside EmulatorHelper. No output image is created.

The main path runs from 444C4 → 4483A and stops before the caller restores
r8 and executes RETS. Five CALLS enter the actual interpolator bodies.
Checked PC transfers with a separate return address stack replace CALLS/RETS.
The machine stack and final RETS are not exercised. No curve values, local
enable bits or FD04 values are injected between entry at 444C4 and exit.

RAM, GPR, PSW and entry conditions are synthetic. Entry r12=0 allows the
first curve to be reached. A348/A34A=FFFF and A34C/A34E=FF select ready
counters. FD06.15=1 and FD08.5=1, with all other input inhibits cleared.
Distinct initial states FDB6.15=1 and FDB6.8/.12=0 allow the hysteresis
test at F402A=51. FD00.7 and the previous FDB8.2 vary. Entry PSW is zero.
Interrupts, peripherals, scheduling and reachability of entry states are
outside the model.

A separate preceding step runs the known F4068 write selector from
2B964 / 2B920 to its end with equal injected values of r6/r12. The PC
then transfers to 444C4 and the runner sets its separate entry r12.
Execution is discontinuous between the F4068 producer and the enable
check. Additional cases below test the actual guard preceding the selector.

## Main matrix

**Each** image covers 4 variants × all 256 values of byte F402A ×
F4068={0,1,420,421,2560,2561,65535} × 4 combinations of FD00.7/FDB8.2
= **28672** cases. Checks cover both output bits, preservation of the
other FD04/FD1A bits, preservation of F4068 and exactly five entries
into actual interpolator bodies. RAM checks are limited to these outputs
and this cell.

| Variant | Contents in memory | Enables out of 7168, identical on both images |
|---|---|---:|
| stock | Factory data | 2451 |
| original_recipe | All 60 original DK1 edits | 0 |
| research_zero_curve_axis_restored | All DK1 edits with the stock axis and an entirely zero first curve | 0 |
| control_original_thermal_thresholds_restored | Original edits with 770E6/E7/E8 restored to 50 | 424 |

Counts are synthetic and do not measure ECU operating frequencies.
An independent formula uses integer hysteresis conditions and either the
stock first-curve constant 2700 or the 256 previously measured outputs of
the original edited curve. The formula checks the combined result while
the native interpolators supply their own values.

### Why the retained 2560 point fails to enable the full set in this matrix

The set changes 770E6, 770E7 and 770E8 from 50 to 255. Code updates FDB6.15,
FDB6.8 and FDB6.12 using their respective thresholds and hysteresis 770E5=2.
The sum 255+2 overflows a byte, and the actual branch saturates the enable
threshold to FF. Inputs F402A<255 clear these bits and 255 sets them.
The intermediate r8.12 and then r8.13 require these bits. With stable
F402A the only enabling value, 255, corresponds to a **zero** output of
the first modified curve. With stable F4068 the comparisons are then
mutually exclusive.

Restoring only the three thresholds confirms the causal relationship.
F402A=125 and F4068=1 enable the output while retaining the 2560 point,
all other original edits and the damaged axis. This is a research control
only. The earlier isolated enabling case cannot represent the result of
applying the entire set.

## Additional guard in the F4068 producer

Eight additional cases per image execute the **actual** path from
2B956 / 2B912 to the F4068 write. Inputs distinguish r6=1111 from
r12=2222 and cover F406C=FFFF/1234, 773FA=0/1 and FD00.6=0/1.

| F406C | 773FA | FD00.6 | F4068 source |
|---|---:|---:|---|
| !=FFFF | Either tested value 0/1 | Either | F406C |
| FFFF | 0 | Either | r6 |
| FFFF | 1 | 0 | r12 |
| FFFF | 1 | 1 | F406C, i.e. FFFF |

Thus 773FA=0 selects r6 only after passing the additional guard F406C=FFFF.
The earlier isolated test started at 2B964, after this guard. The physical
meaning of r6/r12/F406C and the origin of FFFF remain unknown.

## Third curve and nearest learning enable

Eight additional combined cases per image cover four variants with F402A=125
and F4068=1/421. The actual main path runs first. With FD04 retained,
execution then starts at 47B02 / 47AAE and runs the actual third curve
and condition through FD6E.11. The other procedure receives injected
enabling values for local r8 and other entry conditions, with F4132=0.
This explicit break between procedures leaves scheduling and the full
learning process unverified.

Stock at F4068=421 yields FD04.1=1 and FD6E.11=1. The complete original
set and research variant yield zeros for both. The control with three
restored thresholds yields 1 for both bits at F4068=1 and 421 **even with
a zero third curve**. A zero third curve alone therefore cannot prove
that learning is blocked.

In the third interpolator the Ghidra module represents ordinary
`MOV r4,[r4]` via `c166_switch_load`. A narrowly scoped callback reads ROM
under the active EXTP for the two specific addresses 2FF56 / 2FF12.
The runner checks machine bytes A844 and the following MOV/CMP. CMP
overwrites the flags before the conditional branch. The callback supports
no claims about MOV flags. Other addresses, unexpected EXTP or access
outside ROM are rejected. The Ghidra installation was unchanged.

## Limits of the evidence under asynchronous intervention

Scanning aligned `F6 ?? 68 00` sequences found six candidates per image.
The additional listings were checked against the original bytes for
132 instructions per image.

| I428RF09 | I429RF02 | Finding |
|---|---|---|
| 24CB6 | 24C72 | Explicit EXTP 3D writes zero to F4068 in a block resetting several words |
| 2B988 | 2B944 | Explicit EXTP 3D writes the selected r9 value to F4068 |
| 1AEE4, 1B030 | Same addresses | Direct word 0068 without explicit EXTP active at the write. DPP context is required |
| 3A244, 3F08E | 3A1F0, 3F03A | EXTP 3C addresses F0068 instead of F4068 |

This inventory covers one direct machine encoding. **The writer list is
incomplete** because it excludes other addressing modes, pointers and
the DPP context of two candidates. Whether interrupt handlers can reach
these writes remains unknown.

Three additional **synthetic** interventions test the limits of the
conclusion on actual code. They establish neither real IRQs nor state
reachability.

1. With the complete original set, F402A=125 and F4068=1, the external
   test changes F402A to 255 after the first comparison, before 4450C.
   The result is FD04.1=1.
2. The same intervention with the research variant's zero first curve
   yields FD04.1=0.
3. With the research variant, F402A=255 and F4068 initially 0, the test
   changes F4068 to 1 after the first comparison. The result is FD04.1=1.

Stable F402A is therefore also essential to the conclusion about the
original recipe. An entirely zero first curve removes this particular
dependency. A change to F4068 between its two reads still prevents an
unconditional proof that the output is blocked. These tests omit IRQ
entry/exit, priorities, execution timing and the actual writer of these values.

## Integration decision

- Keep the original DK1 set blocked in the product. Testing the complete
  set's enable logic gives stronger evidence than examining an isolated
  peak, but neither justifies axis damage nor proves the final engine effect.
- The two `*_research_candidate.json` files contain a reproducible control.
  The original 60 edits drop the damaging change at 71971 and add zeroing
  at 71985. All 16 first-curve bytes are zero and the axis remains stock.
  The other edits have not been reinterpreted or approved. Keep this
  manifest out of user recipes.
- Update the RE wording. The retained peak can satisfy a local condition
  when the other inputs permit it. With stable inputs the F402A thresholds
  suppress that enable in the complete set tested. 773FA has an additional
  F406C=FFFF guard. A zero third curve is insufficient to block learning
  on its own.
- Before approving a recipe, determine when F402A/F4068 update relative
  to the enable call and bench-test FD04.1, FD6E.11, F40C4, F40C6 and the
  accumulators for the selected variant. Known downstream paths can retain
  F40C6/A3FA. Zero gate bits do not imply an adaptation reset. Even a full
  IRQ graph analysis cannot replace that test.

Totals per image were 28672 main cases and 19 additional cases, with
42 MOV/PSW checks in each run. Both images produced identical main and
additional results. Images, product, original definitions and the Ghidra
installation were unchanged.
