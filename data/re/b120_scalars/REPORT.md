# B120EQ16 structure and native consumers of two parameters

English · [Русский](REPORT.ru.md)

## Product implications

`Ind_FuelOff` contains two **u16 LE mode-dependent setpoints**. The M74
interpretations of hard cutoff and soft regulator, or cutoff and resumption,
lack evidence here. `Ind_Vent` contains four **u8** values forming two
strict hysteresis pairs driven by one input byte. This image establishes
**neither RPM** for the first parameter nor °C, the minus40 formula or
a physical fan assignment for the second pair. An RPM/4 scale or a
familiar Bosch formula would need independent evidence.

Use raw units with precise slot roles and explicit uncertainty about
physical purpose and scale. The u16 values 24960/24960 and u8 values
189/195/223/224 are stored codes. The apparent temperatures
149/155/183/184 °C come solely from an unverified inherited formula.
Do not display them as established temperatures.

## Exact API and GUI slot order

### `Ind_FuelOff`

The source byte list is `[BAD87,BAD86,BAD89,BAD88]`. Assembling each
u16 LE pair by increasing address gives these slots.

| Slot | u16 LE start | Stock raw | Verified role |
|---:|---|---:|---|
| 0 | BAD86 | 24960 | Setpoint when logical bit `[8A84].0=0` |
| 1 | BAD88 | 24960 | Setpoint when `[8A84].0=1` and separate counter threshold |

With DPP0=2E, logical reads 2D86/2D88 reach BAD86/BAD88. With DPP2=3C
the chosen word goes to F0A80 and F0A84 supplies the selection bit.
The physical meaning of the modes remains unknown.

Both slots accept 0…65535. The code **does not require** `slot1 < slot0`.
Factory values are equal. Neither the M74 two-regulator recommendation
nor the M74K cutoff/return interpretation applies. Keep independent raw
slots labeled by mode. RPM-based SAFE_RANGE recommendations do not apply.

### `Ind_Vent`

**Preserve the four u8 values in source order.** Sorting or combining
them as u16 words would lose the slot structure.

| Slot | Address | Stock raw | Role established by code |
|---:|---|---:|---|
| 0 | B1D3B | 189 | Channel 1 clears below threshold |
| 1 | B1D39 | 195 | Channel 1 sets above threshold |
| 2 | B1D3C | 223 | Channel 2 clears below threshold |
| 3 | B1D3A | 224 | Channel 2 sets above threshold |

Both sections read the byte at logical 831D. Their outputs are logical
bits 82D8.7 and 82D9.0. With DPP2=3C these map to F031D, F02D8.7 and
F02D9.0 respectively. A channel here denotes a bit result. Physical
outputs and fan stages remain unidentified.

Use 0…255 without subtracting 40. In the existing API `raw` means u16,
so replacing `minus40` with `raw` would turn four addresses into two
words. Use an explicit raw-u8 format, remove the °C SAFE_RANGE and
display a u8 code unit.

For ordinary hysteresis editing require `slot0 <= slot1` and
`slot2 <= slot3`. Equal thresholds are valid because equality retains
the previous bit. Native code handles inverted limits by giving the
first set branch priority when conditions overlap. This departs from
ordinary ordered hysteresis. Any research use of inverted limits should
be deliberate and never result from swapped labels.

Read and apply the four values atomically with the usual expected-byte
checks and mandatory checksum. Native consumer tests cannot replace
validation of the save path.

## Execution

```sh
python3 -I tools/verify_b120_scalars.py
```

The local B120EQ16 image has SHA-256
`ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`.
The temporary C166 import uses base 0, read-only mode and no autoanalysis.
Checks cover the Ghidra memory hash and every saved instruction's bytes.

| Group | Native cases passed |
|---|---:|
| Two u8 hysteresis pairs, factory and control thresholds | 360 |
| BAD88 comparison and counter | 48 |
| BAD86/BAD88 selection → sum → FD14.11 | 64 |
| Negative DPP0 addressing controls | 4 |
| Total | 476 |

Another 42 MOV/PSW and 8 BMOV/BMOVN controls passed. There were no
hardware tests. Calibration changes stayed in EmulatorHelper. The original
image, product and Ghidra installation remained unchanged.

### Hysteresis width, order and equality

Channel 1 spans 3C884…3C8B1 and channel 2 spans 3C9D0…3C9FB. Native
`MOVB/CMPB` operations establish unsigned u8 behavior. Both follow

```text
if input > ON: bit = 1
else if input < OFF: bit = 0
else: retain previous bit
```

Tests used 0, 255, each threshold and its neighbors, both previous bit
states, stock pairs 195/189 and 224/223 and distinct control pair 100/90.
The strict `>` and `<` conditions preserve the previous state at either
threshold and between them. Neither temperature nor the physical channel
identity follows from these checks.

### BAD88 also drives a counter threshold

Code at 9D282…9D2B1 reads segment 0 word F8A2 and compares it with BAD88
under DPP0=2E. Above threshold, the counter at logical 8A82 increments
while below BAD8C. Once at the limit, bit 2 of logical 8A84 is set.
Increments preserve the bit even if it was already set. Inputs **at or
below** threshold clear both the counter and bit 2.

Stock uses BAD88=24960 and BAD8C=300. Controls use 1000 and 2. Tests cover
threshold−1, threshold, threshold+1, counter T−1/T and both prior bit
states. Input units, counter units and call period remain unknown.

### Both u16 values from selection to the output flag

Continuous execution covers 9D2F2…9D32B or the branch to 9D464.

1. Bit 0 of logical 8A84 selects BAD86 when clear and BAD88 when set.
2. The selected u16 goes to logical 8A80.
3. Native helper 20FDC adds BAD84 (stock 400) with saturation.
4. When `F8A2 > min(65535, selected+BAD84)`, code sets FD14.11 and
   FD14.10, zeroes logical 8A7C and branches to 9D464.
5. Otherwise it clears FD14.11. Execution stops before the unexamined
   branch at 9D32C.

Checked PC transfers model the helper CALLS/RETS. Arithmetic executes
natively without a hardware stack model. Tests include factory pair
24960/24960, distinguishable pair 1000/2000, saturating pair 65500/65535,
both modes, values at and near the sum and both previous FD14.11 states.
They establish mode selection and the request flag, leaving physical
fuel or ignition suppression open.

A further static BAD86 consumer at 45AA0…45AC1 uses it as a normalization
denominator through helper 21530 (`MULU; DIVLU`), clamps to FF and writes
a byte. This shows a ratio only. The path was outside the native matrix
and contributes no independent evidence for RPM.

## Addressing and write scope

On every ordinary access the callback reads **actual DPP0…DPP3 SFRs**
in EmulatorHelper memory. EXTP 2C applies only to the specified number of
following instructions.

- Hysteresis tests varied DPP0 across 0, 2E and 3FF. Explicit EXTP 2C
  kept calibration reads in B1Dxx. DPP2=3C/3D exercised distinct RAM
  aliases for the input and bits, F03xx/F02xx and F43xx/F42xx.
- For u16 consumers the probe supplied DPP0=2E, DPP3=3 and DPP2=3C/3D.
  The actual caller's runtime DPP state remains unproven.
- Four separate probes set DPP0=2C/2F with distinct values at the
  corresponding alternative physical addresses. Native selection used
  those values instead of BAD86/BAD88. **The stated u16 addresses
  depend on DPP0=2E.**

Each run compares all 32 KiB of XRAM F0000…F7FFF with an independent
expected buffer and checks preservation of all four DPP SFRs and F8A2.
Only the designated output bits and words may change. The combined u16
path also checks the full FD14 word. Other SFRs and GPRs may change.
Scheduler, interrupts, actual state reachability and hardware peripherals
are outside the model.

## Evidence still needed for physical units and names

The listings show at least three writers of logical byte 831D.

- 435C6/435C8 shifts r4 by 8 and stores its low byte.
- 43642…4364A reads F40F5 through EXTP 3D and writes logical 831D.
- A8D8E…A8D96 reads F40F3 through EXTP 3D and writes the same location.

These writers were outside the execution matrix. Their physical quantity,
source calculation and substitution, scaling into a byte and downstream
hardware consumers of 82D8.7/82D9.0 remain unknown. For F8A2 the hardware
period or frequency and conversion to RPM remain unresolved. A familiar
vendor formula cannot fill those gaps.

Until that evidence exists, expose only formats and measured roles in
raw units. Avoid claims of verified temperatures, rotational speed or
physical fan control.
