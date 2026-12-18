# I414DA01 · Two matrices with RPM on the row axis

English · [Русский](i414_vertical.ru.md)

| Cells, descriptor, call | Confirmed role | Factory values |
|---|---|---|
| 0x86265, 0x82F4E, C315D8 | Weighted correction to the word BD54, from which the E00BEC target limit is calculated | 107…128, neutral value of 128 |
| 0x86325, 0x82F44, C31286 | Multiplier of the signed curve in the calculation of the word BD52 | 0…255 |

Both 16×12 matrices with u8 cells use C474C8. R3 receives the word BBDC and selects a row on the 0x873D2 axis (2240…6000 rpm). R4 receives BC02 and selects a column on the 0x873F2 axis (180…2400 in codes). The physical meaning of BC02 has not been established. [RPM source](i414_rpm.md)

## 0x86265 and the upper limit of the target

After the call at C315D8, the code subtracts 128 from the output byte and sign-extends the difference. C315E2…C31600 multiplies it by unsigned word R9, shifts the product right by 7 and adds 0x8000, retaining the low word. C31604…C3163E adds the signed low word of the product of signed R10 and the same R9 after a right shift by 15. Sums above 65535 saturate. BD54 receives the low word of the result. C31642…C3164C sets FDB0.12 when BD54 < 0x8000. An earlier FD74.1 branch bypasses the map and yields 0x8000.

For example, with R9=16384 and R10=0, cell 107 gives BD54=30080 and cell 128 gives 32768. C44B26…C44B4E converts these words to byte values 107 and 128, respectively: at a value below 16384 returns zero, otherwise subtracts 16384, divides by 128 with rounding down and caps the result at 255. C44BF6…C44C24 takes the minimum of this byte and the preliminary target and builds a second variant with additional E00CFD and E00D56 limiters. With a preliminary target of 128 and both 255 limiters, the tested words 16384, 24576, 32768 and 65535 gave both branches 0, 64, 128 and 128, respectively. Subsequent branches can replace the target. [Selection and processing of the E00BEC target](i414_gains.md)

## 0x86325 and a signed term of BD52

C3123A…C31272 adds four unsigned bytes of BA92…BA95, limits the sum on top to the value of 255, and divides it by four rounded down. The resulting byte in RL7 enters the one-dimensional curve C4F9B2 on the descriptor 0x83780. Its axis in 0x87D7E contains eight nodes from 6 to 20, the values in 0x87DBE are 0, −3, −5, −6, −7, −8, −9, −10.

C3128A retains the unsigned matrix result in R8. C31296…C312B2 sign-extends the curve output, multiplies by R8 and doubles the result. For factory values, BD52 contains the signed number from −5100 to 0 within the arithmetic bounds of the inputs. If the positive product exceeds 16383, the code substitutes 32767; This branch is verified only by replacing one node in the emulator memory. The downstream consumer of BD52, the meaning of the four bytes and the physical units remain unknown.

## Reproduction

Checked by factory SHA-256 `dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce`. Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" vertical \
  -import images/stock_public/I414DA01.bin -noanalysis -loader BinaryLoader \
  -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra \
  -postScript VerifyI414Vertical.java
```

Expected output is `I414_VERTICAL_OK products=193 offsets=207 compact=7 aggregates=7 caps=4`. For each matrix, all 192 nodes with factory axes, standard calls and subsequent arithmetic are executed. Individual samples distinguish between zero and non-zero weight, positive and negative second term, curve saturation and limiter threshold values. Tests with controlled registers and RAM cover individual sections of code. The tests do not establish which combinations occur on the vehicle.
