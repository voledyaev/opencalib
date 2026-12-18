# I327RC07 · threshold window and consumers

English · [Русский](MISFIRE_I327RC07.ru.md)

The runner identified I327RC07's own ROM operands, executed three consumers and conditionally
connected the window to the joint decision and its RAM outputs. This software lacks existing
markup, so the study produced no product recipe. The [combined RC07/RD08
study](../m73_327_composed/REPORT.md) measured the continuous path and dependence on the
previous call. This report covers a separate runner with bounded slices.

## Calibrations and exact comparisons

| Field | ROM | u16 LE stock | Executed consumer |
| --- | --- | --- | --- |
| Lower threshold | 0x601E4 | 600 | Window 0x2C41C and arithmetic 0x51112 |
| Upper threshold | 0x601E6 | 5500 | Window 0x2C41C and second consumer 0x5006A |
| Alternative upper limit | 0x6066A | 1800 | Arithmetic 0x51112 |

The values are raw codes. Physical units and input purpose remain unknown. EXTP 0x18 with
operands 0x1E4/0x1E6/0x66A determines the ROM addresses. The first window and arithmetic read
RAM 0xF4062 (EXTP 0x3D, operand 0x62). The second consumer receives r9. Its source before this
slice was outside the study.

All slice bytes matched previously executed I303CE05 slices. The window covers 56 bytes
(0x2E01E), the second upper consumer 20 bytes (0x46802) and arithmetic 36 bytes (0x478B2).
These bounded sections contain no CALLS and invoke no complete helper. I303CE05 uses upper
threshold 4800 and alternative 2000. The shared structure cannot justify transferring those
values from I303 to 327.

Explicit EXTP references show two reads per main threshold and one read of 0x6066A. JSON
records the exact reference addresses and bytes. Computed or other consumers may exist.

## Measured native behavior

`tools/audit_m73_327_misfire.py` runs an isolated read-only Ghidra import, `VerifyImage`, 42
MOV/PSW controls and `Probe327Misfire.java` from this directory. **220 native cases and 42 CPU
controls passed.**

The test compared stock with three isolated causal controls in emulator ROM only. It set just
the lower threshold to 65535, just the upper to 0, then both together. **These controls offer
no disable recipe.** Each variant used 11 inputs,
0,599,600,601,1799,1800,1801,5499,5500,5501,65535.

- The window sets r8.14=(input<upper) and r8.15=(input>lower), excluding equality. Other r8
  bits and the 256-byte flags window remain intact.
- The second upper consumer sets r8.14=(r9<upper) while preserving all other r8 bits and flags.
  It independently consumes the same ROM threshold.
- Arithmetic preserves initial r13=123 only for input>lower, input<1800 and FD10.4=0. Otherwise
  r13=0. Both FD10.4 states were tested and flags preserved. The main upper=5500 does not enter
  this branch.

## Conditional composition through RAM

The joint slice `0x2C546..0x2C626` ran with I327RC07's own bytes. Its counter/reason addresses
and bit operands differ from I303. The JSON gives its listing and SHA. Full byte equality is
not claimed.

In 44 cases the runner executed the window, kept the resulting r8.14/.15, set the remaining
local enable conditions and explicitly moved PC to the joint decision. The intervening
`0x2C454..0x2C546` did not run. **The explicit PC jump breaks continuity across the function.**

Injected inputs were r8.10=0/.11=1/.13=0, r12=2,r14=0,r15=65535, FD1C.11=1,FD44.10=1,FD04.7=0,
F4016=255,F0456=0, initial counter A14A=5 and reason F48E4=0x54. Other flags started at zero.
Input origin and reachability remain unproven.

Measured results

- Inside the stock window A14A stays at 5, FD8E.5=0, FD1C.12=0, reason F48E4=0xD4.
- At input<=600, counter=0, both flags=1, reason=0x55.
- At input>=5500, counter=0, both flags=1, reason=0x56.
- Either lower control 65535 or upper control 0 prevents both window bits from being enabled
  together on the tested inputs. Both bits false give reason=0x57. The control cannot establish
  recipe completeness.

## Open questions

Neither reconstruction of a misfire recipe nor disabling the full monitor has been established.
A source recipe and verification of required companion edits and masks are missing. The linked
study executed the continuous intermediate code and sources of r8.11/.12. External enable
sources and call timing remain unknown. A retained flag permits transient window bypass.
Assessing the alternative arithmetic requires tracing the next r13 consumer. These limits
cannot disprove markup that does not yet exist for this software. Hardware effects remain
untested.

## Reproduction

```sh
uv run python tools/audit_m73_327_misfire.py
```

Source, database, product trust, original images and installed Ghidra remain unchanged.
