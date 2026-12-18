# B120EQ16 DK2 across stock, classes-only and full22

English · [Русский](REPORT.ru.md)

**756 cases passed**, 714 native cases and 42 MOV/PSW controls. The audit
found native consumers for all 18 application bytes, separating four
error classes. The old DTC cache tests were not repeated. This first
application-level check leaves full DK2 runtime behavior open.

Run `uv run python tools/verify_b120_dk2_effect.py` with the Ghidra path
in `--headless`. The runner verifies SHA-256, original values for all 22
edits and the stock checksum. Ghidra uses a temporary read-only import.
Only emulator memory changes, with no checksum recalculation or firmware
file output. B120EQ16.json and layouts.json contain results and structures.

## Edit groups and overlaps

| Group | Addresses | Bytes | Change |
|---|---|---|---|
| Classes | B9A0D/B9A0E/B9A11/B9A1D | 4 | 3→0 at indices 15/16/19/31 relative to B99FE |
| Counter threshold | B1D3D | 1 | 3→2 |
| Separate branch threshold | B1D40 | 1 | 48→56 |
| Upper window boundary | B0BCF..B0BD6 | 8 | All nodes 255 |
| Lower window boundary | B0BD7..B0BDE | 8 | All nodes 0 |

DK2 shares no exact addresses with DK1/misfire/adsorber in this database.
Interactions remain possible. F8A0/F85D also appear in the DK1 study and
the full controller was outside scope. No addresses were substituted or
new values selected.

Each experiment compared stock, four class changes with stock application
bytes, and the entire existing 22-edit set. Classes-only matched stock
on the tested application paths. Earlier research supplies the evidence
for diagnostic effects independently of these matching outputs.

## Boundary arrays and the path to RAM

These unsigned u8[8] arrays share an external packed Q8 coordinate.
They lack the adjacent count and axis of compact curves.

```text
F8A0
 -> writer2783E..2784E, helper21E06
 -> F09B2
 -> A23BE..A23FC, helper2291A for B0BD7 and B0BCF
 -> F020B.5
```

The axis block has u8 count B83EF=8 and u8 nodes at B83F0..B83F7 of
20, 25, 50, 60, 75, 100, 125 and 150. Executed startup code sets DPP0=2E,
so the writer reads address 03EF from B83EF. Helper 21E06 forms
`index<<8|fraction` with index clamped to 0..7. Helper 2291A reads u8
values via MOVB/MOVBZ and interpolates the signed difference between
neighbors, rounding down. The last node has zero fraction, avoiding reads
beyond the array. Separate layouts and helper references retain `purpose=unknown`.

The native consumer sets F020B.5 exactly when

```text
lower <= byte[F85D] <= upper
```

The full recipe yields lower 0 and upper 255. This **sets the RAM bit
to 1** for any u8 F85D and valid writer coordinate. The bit's meaning
and its role in physical DK2 permission remain unknown.

For F8A0=20 and F85D=0 the results are

| Variant | Lower | Upper | F020B.5 |
|---|---|---|---|
| stock | 67 | 67 | 0 |
| classes-only | 67 | 67 | 0 |
| full22 | 0 | 255 | 1 |

The 390 cases cover all eight external nodes, three interior points,
two clamping profiles, inputs below, inside and above the stock window
plus 0/255, old bit states 0/1 and three ROM variants. An independent
model checks normalization, both interpolations and the inclusive predicate.
Only F09B2 and F020B may change in F0000..F7FFF. FD00..FDFF stays intact.

## Factory bypass, counter and RAM history

Continuous execution of 3C8B2..3C978 covers selector, F02D8.3, counter
and FD52.0/FD52.1. The original latch at 4148C..414A6 then records history
in F40EB using those actual outputs.

**Unchanged ROM B1D38.0 equals 0.** The selector bypasses the branch
reading B1D40, so 48→56 has no effect on this factory path.
Other computed entries or consumers remain possible.

The selected branch follows this logic.

```text
active = F02D8.7 || F02D8.5 || word[startup-mapped F3078].0
F02D8.3 = active
if !active:
    counter F1043 = 0
    FD52.0 = 0
else if counter < ROM[B1D3D]:
    counter += 1
    FD52.0 is unchanged
else:
    FD52.0 = 1
FD52.1 = active && !FD52.0
```

Next F40EB accumulates bit 0 by OR when FD52.0=1 and bit 1 when FD52.0=0.
The separate check in `data/re/797_flags/` preceded this combined execution
with the actual ROM selector and full22/classes-only.

Starting at active=1, counter=0, FD52.0=0 and F40EB=0 gives

| Variant | Call | Counter | FD52.0 | F40EB |
|---|---|---|---|---|
| stock/classes-only | 1 | 1 | 0 | 2 |
| stock/classes-only | 2 | 2 | 0 | 2 |
| stock/classes-only | 3 | 3 | 0 | 2 |
| stock/classes-only | 4 | 3 | 1 | 3 |
| full22 | 1 | 1 | 0 | 2 |
| full22 | 2 | 2 | 0 | 2 |
| full22 | 3 | 2 | 1 | 3 |
| full22 | 4 | 2 | 1 | 3 |

The conditional RAM flag transitions one call earlier. It is not forced
to zero. Timing units and the physical role of FD52.0 remain open.
Earlier work in `data/re/797_consumers/` already tested the isolated
3→2 threshold for every u8 and retention of sticky FD52.0. Those
thousands of cases were omitted here.

The 288 combinations cover all eight alternative gate states, initial
counter 0/2/3, previous FD52.0=0/1, history 0/3 and three variants.
Another 12 sequential steps produce the table above. Each step checks
RAM, the other FD52 bits, the history byte and its neighboring guard.

F020B.5 and F02D8.5 are **different fields**. No connection was proven
or injected. These are two verified paths with a gap between the window
calibration and FD52.0.

## B1D40 on its own branch

Another 24 controls enter directly at 3C8BE after the factory selector.
ROM B1D38 remains unchanged. This cannot establish reachability with
the stock selector at 0.

If F02D8.7=0 and word F3078.0=0, this branch asserts active only for
F02D8.5=1 and F402B < B1D40. The change 48→56 extends the condition
to raw values 48..55. Six more controls confirm that an override via
bit 7 or word F3078.0 bypasses the temperature comparison. F402B and
override have no established physical meaning.

## Findings and remaining questions

The probe covered native consumers for all 18 application bytes, all
22 ROM edits and classes alone. Findings include two externally indexed
u8 arrays, raw input conversion into Q8, a RAM window bit, a factory
bypass of the temperature branch, a counter and flags and downstream OR
history. This distinguishes diagnostic masking from application changes.

Neither nonzero F020B.5 nor FD52.0 establishes physical catalyst or DK2
activity or a defective recipe. Further work must trace the origins of
F02D8.5/.7 and F3078.0, links from F020B to other fields and downstream
FD52.0/.1 consumers through a functional result. Actual scheduling,
the full DTC cache and transport, and the engine were outside the model.

Startup instructions set DPP0..3=2E/2F/3C/3. The callback reads them on
each access. Runtime DPP context remains unproven. Explicit checked PC
transfers model lookup helper CALLS/RETS without a hardware call stack.
Initial RAM inputs and history are synthetic. Shared src, source,
registry, maps, images and Ghidra remained unchanged. At the time of the
audit pytest reported 164 passed without skips. The runner compiled and
the whitespace check passed.
