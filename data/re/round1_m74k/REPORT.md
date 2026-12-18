# M74K I428RF09 and I429RF02 feature parity audit, round 1

English · [Русский](REPORT.ru.md)

## Scope

This bounded review used the source, local images and saved results
available at the time. It involved no new firmware execution, bench or
engine tests. Images, definitions, src and Ghidra stayed unchanged.
The comparison uses the studied M74 I444GI04 only. Its behavior cannot
be generalized to all M74 software.

| Editor feature at the time | M74 I444GI04 | Both M74K versions | M74K evidence |
|---|---|---|---|
| Identification and trust | Available | Both checked | Bytes and checksum matched. No bench confirmation implied |
| Checksum verification, correction and save | Available | Available | Algorithm derived from code, values checked against images and table. No hardware test this round |
| DK2 set | Available | Available, 13 edits | Earlier byte checks passed. Some bit consumers analyzed, full effect unproven |
| DK1 set | Available | Blocked | Planner rejects the set. No corrected user recipe |
| Misfire set | Available | Available, 9 edits | Earlier byte checks passed. Full ECU effect unproven |
| Canister purge set | Available | Available, 61 edits | Earlier byte checks passed. An alternative FD3C.6 output leaves complete deactivation unproven |
| Cutoff thresholds | Two different mechanisms | Two thresholds for FD6E.1, 6188/6178 | Roles confirmed by code, RPM scale lacks independent proof |
| Fan thresholds | Available | 101/98 by definition formula | Code confirms FDA6.11 hysteresis. The °C+40 scale lacks independent derivation |
| DTC monitor listing and editing | Available | Available | ST10 code layout supported. Disabling a monitor cannot establish that a function is off |
| Arbitrary byte edits | Available | Available | Shared atomic engine with expected-byte checks. Each effect needs separate analysis |
| Map catalog | 212 for I444GI04 | No user catalog in this round | Several recovered descriptors and interpolators alone do not constitute a catalog |
| ECU identity records and VIN | Layout checked | Layout unsupported | Module requires EEPROM up to D0000. Local M74K images contain 90000 bytes. Format compatibility unknown |

The earlier `data/re/existing_sets/audit.json` covers application, saving
with checksum correction, reopening and atomic refusal for the three
available sets on each M74K. It establishes byte handling only. This round
did not rerun it or establish functional parity with M74.

## Do both DK1 comparisons see the same F4068 value?

`python3 -I tools/round1_m74k_audit.py` matched the SHA-256 of both images
to the saved probes. It checked 241 consecutive instructions per image
across 444F4…447F3 without gaps in the existing listing. On I429RF02
it separately verified four descriptor offsets relocated by -54h and
the actual CALLS targets. The other machine bytes match the I428RF09
listing. These instructions were compared statically.

The first comparison at 444F8 reads F4068. The second at 44742 reads it
again. Calling these values L1 and L2, the two curves require

```text
L1 <= first_curve
L2 > second_curve
```

Only L1=L2 yields the familiar window `second_curve < F4068 <= first_curve`.
Four direct calls intervene.

| CALLS | I428RF09 | I429RF02 |
|---|---|---|
| 4454E | 4B2BE | 4B26A |
| 44582 | 3C296 | 3C242 |
| 446D8 | 4B2BE | 4B26A |
| 4473A | 30924 | 30924 |

The archived `ProbeAdaptation.java` moves the PC between sections, injects
curve outputs and holds F4068 constant. Neither the probe nor this audit
excludes writes by nested calls or interrupts between reads. Neither
demonstrates that such writes actually occur.

With both curves all zero, L1=0,L2=1 satisfies these two inequalities
alone. This logical example limits the conclusion. It establishes no
reachable ECU state and involved no new emulation. Even with interference
excluded, the other FD04.1 conditions and the separate F40C6 and
adaptation consumers remain open.

For the existing recipe, the saved curve execution returns 2560 at input
125. A second curve of 0 and constant F4068=1 pass both conditions.
This was rechecked against the earlier probe JSON. It required neither
a new hardware result nor another demonstration of axis damage.

## Follow-up and integration

Determine whether the four CALLS, including nested calls and pointer
accesses, can write F4068. Separately check interrupt handlers that could
run between 444F8 and 44742. Until both sources of interference are
excluded, the claim that zero thresholds are incompatible requires L1=L2.

Keep DK1 blocked and checksum correction mandatory. Keep the all-zero
control out of user recipes. Describe the three available sets as checked
against bytes only. Retain the specific M74K cutoff labels without assuming
M74 soft regulator semantics. The map catalog and ECU identification
records were separate outstanding features despite successful low-level probes.

`audit.json` records hashes, call addresses, descriptor differences, set
status and explicit flags for the absence of hardware execution.
