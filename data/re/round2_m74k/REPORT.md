# M74K writes by the four calls between F4068 reads

English · [Русский](REPORT.ru.md)

## Result

On both images, the four direct CALLS between comparisons 444F8 and 44742
**do not write F4068**. A bounded static traversal of machine code and
p-code settled the round 1 question about the callees themselves. It
involved no ECU execution or new emulation. Interrupt interference
remains open.

| CALLS site | I428RF09 target | I429RF02 target | Writes beyond CPU registers and flags |
|---|---|---|---|
| 4454E | 4B2BE | 4B26A | SFR FE0C, FE0E, FF0E |
| 44582 | 3C296 | 3C242 | SFR FE0C, FE0E, FF0E |
| 446D8 | 4B2BE | 4B26A | Same body as 4454E |
| 4473A | 30924 | 30924 | SFR FE0C, FE0E, FF0E |

All three distinct targets are leaf interpolators. The traversed control
flow graph contains no nested calls or computed branches. Data and axis
addresses affect reads without creating arbitrary write addresses.

## Coverage

This reproducible audit was rerun while refining automatic STORE address
resolution.

```sh
python3 -I tools/round2_m74k_writes.py
```

It requires the existing read-only project `ghidra_work/M74K_followup/audit`
and Ghidra 12.1.4 at the path set by the script. `Round2M74kWrites.java`
follows every direct branch and fallthrough from three roots to RETS,
without selecting paths based on injected values. The hard limit is
1500 instructions per image. The import SHA-256 is checked. Python
independently verifies each reported instruction against the image file.

| Image | Distinct instructions reached | Explicit p-code STORE | Nested CALL | Computed branches |
|---|---:|---:|---:|---:|
| I428RF09 | 201 | 4 | 0 | 0 |
| I429RF02 | 193 | 4 | 0 | 0 |

Explicit STORE operations use temporary address expressions. A search
for the literal F4068 in p-code would miss indirect addresses. The
verified machine instructions resolve them.

| Image | FE0C write | FE0E write |
|---|---|---|
| I428RF09, first target | 4B354: `mov FE0C,r15` | 4B358: `mov FE0E,r14` |
| I428RF09, third target | 309B2: `mov FE0C,r15` | 309B6: `mov FE0E,r14` |
| I429RF02, first target | 4B2F4: `addc FE0C,r13` | 4B2F0: `add FE0E,r14` |
| I429RF02, third target | 309A6: `addc FE0C,r10` | 309A2: `add FE0E,r13` |

The second distinct target has no explicit STORE. MUL/DIV operations in
all three targets also produce direct p-code memory outputs at FE0C,
FE0E and FF0E. The script rejects any other such address or STORE
operation. FF0E controls MD. These SFR writes provide no evidence of
adaptation writes in XRAM.

General-purpose outputs, arithmetic flags and EXTP state can change.
The audit did not cover the CALLS/RETS hardware stack, interrupts,
peripherals, scheduler context or complete caller execution. Conservative
traversal included all direct branches regardless of whether their
conditions are reachable on a running engine.

## Remaining questions

Each comparison still reads F4068 separately. Excluding the four callees
as sources of changes cannot establish stability across interrupts.
A claim that all-zero curves unconditionally inhibit the loop remains
unsupported.

A separate step must identify interrupt handlers eligible between 444F8
and 44742 and check their calls and pointers for writes to F4068. This
round did not do that. Even if interference is excluded, the full meaning
of F40C6, adaptations and the remaining original DK1 edits still needs work.

DK1 remained blocked, checksums mandatory and product code unchanged.
No new recipe was created. The analysis used `-readOnly -noanalysis` and
left images and Ghidra unchanged. `I428RF09.txt` and `I429RF02.txt`
contain complete listings and p-code writes. Their companion JSON files
contain hashes, counts and write sets.
