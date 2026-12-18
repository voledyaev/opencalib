# I414DA01 · Why the pedal branch leaves the product unchanged

English · [Русский](i414_blend.ru.md)

The stock program reads curve 0x87A9E at three sites using E00C18. This input differs from [the previous code E00DC9 and word E00732](i414_pedal.md). The table has 16 nodes. Codes 74 and 77 store 255 and 0 respectively. Running both interpolators in Ghidra yielded the intermediate values.

| E00C18 | 74 | 75 | 76 | 77 |
|---|---|---|---|---|
| Coefficient 0x87A9E | 255 | 170 | 85 | 0 |

Both BBFA calculations multiply the result by a zero coefficient from 0x877DE. The BC30 calculation uses a zero coefficient from 0x877EE. These paths therefore suppress the curve's contribution. An independent term can still make BF16 nonzero. The physical units and the conditions under which the vehicle runs these fragments remain unverified. The editor shows these maps read-only for the exact image.

## Calls and inputs

Addresses prefixed with 0x are file offsets. Instruction addresses use the C166 address space.

| Cell data | Calls | Input and observable role |
|---|---|---|
| 0x87A9E | C2B432, C2B9EC, C49300 | E00C18. The first two calls use C4FBE8, the last C50D70 |
| 0x87072 | C2B444, C2BA08 | Base by coolant temperature E00C1B |
| 0x828A2 | C2BA08 | Other base on the same axis when FDFA.3 is set |
| 0x877DE | C2B464, C2BA3E | E00C1B multiplier. Byte is zero-extended for the word axis 0…1200 |
| 0x879BE | C2B482, C2BA5C, C2BB40 | The BC9C ratio in the first two calls. The third uses engine speed BBDC |
| 0x877EE | C49324 | Factor by coolant temperature E00C1B |
| 0x8BAB2 | C49312 | [counter BE34](i414_timing.md) multiplier, 255 at all six nodes |
| 0x87292 | C2B728, C2BD1C, C4936A | In all three cases, the code is BEBE. In the last call a quarter of the result is added to the calculation of BF16 |

## Computation chains

We denote the pedal coefficient through P, the selected base through B, the weight of 0x879BE through W, the coefficient of 0x877DE through T. With FD74.9 set, both operations discard the low bits on the tested inputs.

```text
V = (P × B × W) >> 16
BBFA = (V × T) >> 8
```

When FD74.9 is clear, the old BBFA is retained. An example for −35 °C on C2BA08 gives B = 65250 when FDFA.3 is clear and 25088 when set. For the factory T = 0, both bases give a zero product. In the first copy, the result is saved by C2B4E0, in the second by C2BA8E.

In C492F4…C4939C, computation is different. Let C be the coefficient of 0x877EE, D be the coefficient of 0x8BAB2, A be the result of 0x87292. Offset 0x8076B holds byte 234 and 0x807C6 holds the upper bound 65535.

```text
BC30 = ((P × C) >> 8) × D
BF16 = min(65535, (((BC30 × 234) >> 9) + (A >> 2)) & 65535)
E00B36 = 65535 − BF16
```

At BEBE = 246 and stock coefficients, A = 3053, BC30 = 0, BF16 = 763 and E00B36 = 64772.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" blend \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Blend.java
```

[VerifyI414Blend](../../tools/ghidra/VerifyI414Blend.java) checks SHA-256 and runs fragments with predefined RAM inputs. For indirect comparisons, copies are created at short addresses 0x3000 and 0xA000 in the emulator. After the stock run, the test replaces zero and constant coefficients with distinct markers in emulator memory only. For 0x877DE, all 16 nodes are additionally fed directly to R3. This checks the reading step without assuming that codes above 255 are achievable in two regular calls. Tests at C2BB40, C2B728 and C2BD1C checked the arguments and the result of interpolation.

Expected output is `I414_BLEND products=290 additions=82 other=48`.
