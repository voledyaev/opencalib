# Additional factory ST10 curves

English · [Русский](REPORT.ru.md)

All 24 previously omitted 1D calls refer to distinct data arrays. Each
now has a read-only factory view selected by the full image SHA. Curves
have 6–20 cells. Physical inputs, purposes and units remain unknown.

| Images | Curves per image | Checks per image | Signed arrays per image |
|---|---:|---:|---:|
| I428RF09, I429RF02 | 5 | 2632 | 2 |
| I303/A303 CD04, CE05 | 3 | 1536 | 1 |
| I303/A303 CF06 | 1 | 512 | 1 |

Three input forms read a stack byte at offset 4, 0x3A or 0x4C. Two
more take the low byte of r6 or r9 through r1. The last reads a word
through r0. The probe supplies only the input register or stack contents,
places control values in r12–r14 and executes the original loads. At CALLS
it checks the descriptor pointer, argument and target, moves the PC into
the original interpolator and stops at RETS. It checks the low byte of r4
and restoration of r0. The CALLS/RETS pair and enclosing ECU task were
outside the execution scope.

Two functions with the same entry signature load byte cells using MOVBZ
and MOVBS respectively. For example, the I428RF09 curve at 0x72316
contains 9, 9, 9, 9, 9, 8, −128, −128. Input 91 between nodes 90 and 96
returns −14. The two array **value** loads determine cell signedness.
All 24 curves have unsigned axes. With byte axes, the measured formula
adds the signed, truncated-toward-zero quotient of the increment to the
left value. The tested word-axis curve adds two unsigned products before
division.

All 256 u8 inputs were tested. For both u16-axis curves, tests covered
every input from 0…290 and the upper bound 65535. A factory-array pass
was followed by a control array that changes slope direction in emulator
memory only. This distinguishes load behavior even on an all-zero factory
curve. Totals were 12 432 table checks and 336 separate MOV/PSW controls.
On the two word axes, two original MOV instructions with identical address
and destination registers use a restricted `c166_switch_load` model.
It accepts only the two verified instructions with EXTP active and an
address inside the corresponding axis.

On I428RF09 and I429RF02 the cells of the existing 0x74FCC form the axis
of the new 0x74FF5 and vice versa. Writing 0x74FCC still checks the
affected axis after the factory SHA changes.

## Reproduction

The environment and c166.sla checksum match the
[2D check](../st10_factory_maps/REPORT.md).
The SHA-256 of ProbeSt10FactoryCurves.java is
`ddcb0f499106d46b0d2eebac37f147f52202ebeed5c7414ab8de49bfdc42f1e8`.

```sh
uv run python tools/verify_st10_factory_curves.py --headless "$GH/support/analyzeHeadless"
uv run python tools/build_st10_maps.py
uv run pytest tests/test_st10_factory_curves.py
```
