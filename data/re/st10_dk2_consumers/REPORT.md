# ST10 DK2 from runtime flag to RAM output word

English · [Русский](REPORT.ru.md)

## Result

On both M74K versions and all six M73 images, the probe executed a
continuous path from the read of edited byte 02B9/32B9 through its flag
to the write to **F4648**. It executed the original arithmetic and, on
the enabled branch, the bodies of two calls to the u32 multiplication
helper. No intermediate result was substituted.

**Clearing this flag need not zero F4648.** With the full DK2 set,
the branch resets the counter and flag, reads a remembered u32 from
RAM and writes `(remembered >> 8) & FFFF` to F4648. This result depends
on supplied state. It establishes neither the values seen in a vehicle
nor failure of the full DK2 set. The physical meaning of F4648,
reachability of the remembered value and preceding call conditions are
unknown.

One native F428A consumer writes `(F428A >> 5) & FF` to local byte `[r0]`.
The test links the producer and consumer by **explicit PC transfer**.
It omits the outer caller. This bounded study found no confirmed
consumer of FD22.6.

## Reproduction

```sh
python3 -I tools/verify_st10_dk2_consumers.py
# Representative images only
python3 -I tools/verify_st10_dk2_consumers.py --software I428RF09 I303CE05
```

Each of eight images passed 210 native cases, 180 for the continuous
option-to-F4648 path and 30 for F428A to local byte. Each also underwent
42 MOV/PSW and 8 BMOV/BMOVN controls. Temporary read-only/noanalysis
imports check Ghidra memory SHA-256, the stock bytes for all 13 edits,
the exact multiply helper signature, the structure of both CALLS,
fallback sources and the final F4648 store. Every saved listing
instruction is matched byte for byte against the image.

All changes stay inside EmulatorHelper. Disk images, product, definitions
and Ghidra remain untouched. No output image is created.

## Continuous path from option to F4648

| Software | Start | Stop before | Flag | Counter | Remembered u32 | Multiply helper |
|---|---|---|---|---|---|---|
| I428RF09 | 3A368 | 3A462 | FD9C.10 | A200 | A20C | 4CDE0 |
| I429RF02 | 3A314 | 3A40E | FD9C.10 | A200 | A20C | 4CD7C |
| I/A303CD04 | 3B80E | 3B908 | FDA0.13 | A250 | A254 | 4F4EC |
| I/A303CE05 | 3B87E | 3B978 | FDA0.15 | A250 | A254 | 4F826 |
| I/A303CF06 | 3C3BC | 3C4B6 | FDA2.14 | A256 | A25A | 4FEB6 |

This **selected section of the original handler** starts at an internal
point whose role as an entry is unproven. Execution stops after the
first output channel writes F4648 and before the next similar branch.
Earlier call conditions and processing of other channels are excluded.

The probe supplies these initial conditions.

- F4062=3500 or 3501. F412C equals the stock threshold 2500.
- The counter equals T or T−1. T=150 on M74K and 240 on M73.
- Initial r2 takes 8000, FFFF, 0, 1 and 7FFF, covering negative signed16,
  zero and positive values. Its physical source remains unknown.
- The remembered u32 takes 0, 100, 12345678 and FFFFFFFF in hex.
  Its origin and valid runtime range remain unproven.
- Three profiles cover a ready counter, a counter below threshold and
  F4062 above the limit. The last two start with the flag set to test
  an actual reset.
- Three variants cover stock, all 13 DK2 edits and just the four monitor masks.

This gives 3×3×5×4=180 cases per image. Interrupts, scheduler, hardware
stack, peripherals and the engine are outside the model. Checked PC
transfers with exactly one return address stand in for CALLS/RETS.
Only the two specific CALLS and exact RETS of the identified leaf helper
are allowed. Its multiplication and addition instructions execute through
native p-code. Unexpected calls, addressing or step limit overruns abort
the check.

### Arithmetic under test

With the flag clear the output is `(remembered >> 8) & FFFF`.
With the flag set the calculation uses stock coefficient C=250.

```text
X = (abs(s16(r2)) * 256 * C) modulo 2^32
Y = (((65536-C) & FFFF) * remembered) modulo 2^32
S = min(FFFFFFFF, X+Y)
R = FFFFFFFF if S > FFFF8000 else (S+7FFF) modulo 2^32
F4648 = (R >> 24) & FFFF
```

This independent integer model reproduces the specific machine operations,
including overflow, saturation and rounding. The coefficient's meaning,
units and timing remain unknown. The model carries no physical
interpretation of the regulator.

For identical injected ready inputs with r2=1 and remembered=12345678,
all eight images gave these results.

| Variant | Final flag | Helper CALLS | Counter | F4648 |
|---|---:|---:|---:|---:|
| stock | 1 | 2 | T | 008F |
| masks only | 1 | 2 | T | 008F |
| full set | 0 | 0 | 0 | 3456 |

The last row demonstrates selection of the stored source with the flag
clear under this input state. It provides **no** hardware evidence of
continued mixture correction and cannot disprove the set's effect on an ECU.

### Write scope

Each case independently compares all 32 KiB F0000…F7FFF, 1 KiB A000…A3FF
and 256 flag bytes FD00…FDFF. The continuous section may change only
F4648, the expected counter and its flag. The remembered u32 and every
other byte in these regions must stay unchanged. The check also covers
r2 and helper call count. Arithmetic SFRs, PSW and other GPRs may change.

## F428A consumer through the local byte

| Software | Producer at 022C/322C | Byte read, shift and store |
|---|---|---|
| I428RF09 | 2A454 | 2E958…2E965 |
| I429RF02 | 2A410 | 2E914…2E921 |
| I/A303CD04 | 2B490 | 30520…3052D |
| I/A303CE05 | 2B4BE | 30520…3052D |
| I/A303CF06 | 2B7D2 | 3084C…30859 |

The producer reads 022C/322C and writes either input r13 or zero to
F428A. Retaining F428A, the test separately enters the consumer
`EXTP 3D; MOV r12,[028A]; SHR r12,#5; MOV r4,r12; MOVB [r0],RL4`.
Injected r0=A000, r13={0,31,32,8191,FFFF}, two previous F428A values
and three variants give 30 cases per image. Only F428A and one byte at
A000 may change. All remaining bytes of the specified regions are
compared, including unchanged FD00…FDFF flags.

The full set yields zero in both F428A and the local byte. Masks alone
preserve stock propagation and shifting of the input. Transport, diagnostic
replies and hardware output were outside scope. The outer caller's purpose
is unproven.

## FD22.6 and the limits of static search

The prior native audit identified FD22.6 writers including 3BDCA/49FC8 on
I428RF09 and 3D2CA on I303CE05. The bounded search found no matches for
four direct read forms covering JB/JNB of this bit, selected bit copies
and direct MOV/MOVB of FD22. This **does not** exhaust possible readers
or prove the flag unused. Pointers, other addressing modes and instruction
forms remain possible. JSON records `search_is_complete_reader_inventory=false`.

Likewise, bytes `F2 ?? 8A 02` alone cannot establish an F428A read. On
I428RF09 the candidate at 4AAF0 falls inside the actual JMPA target
operand `EA 00 F2 AB`. The next bytes `8A 02` start another instruction.
The probe therefore executes only the verified 14-byte read/shift/store
block identified by an exact signature. JSON retains other matches as
raw candidates only.

## Findings and remaining questions

The earlier result ended at the option flag reset. This check reaches
F4648, including the stored-source selection and original multiplications
on the stock branch. The F428A consumer reaches a local byte with the
explicit producer-to-consumer gap described above.

The full DK2 effect remains unknown for three reasons.

1. No FD22.6 reader was established. The large procedures bypassed by
   switch 0310/3310 were outside the execution.
2. The origins of remembered-u32 and r2 and the outer conditions for
   reaching the option-to-F4648 path with all edits are unknown.
3. Further F4648 readers have not been traced to a physically identified
   calculation or command. The F428A local byte has no established
   transport or hardware role.

The next focused step is to identify writers of the retained u32 and
F4648 consumers in their calling context, or analyze one large bypassed
procedure. The retained output alone justifies neither declaring the set
ineffective nor changing the user recipe. No hardware tests ran.
