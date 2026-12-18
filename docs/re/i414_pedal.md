# I414DA01 · Two pedal position scales

English · [Русский](i414_pedal.ru.md)

Label the axes of 0x890CA and 0x8AF60 **Pedal position, last accepted code**, retaining the raw breakpoints. The code computes E00DC9 before subtracting the lower reference. It cannot uniquely determine pedal travel as a percentage. The diagnostic routines identify channels A and B independently. [Fault code analysis](i414_adc_faults.md)

## Same axis code for different readings

The test runs two consecutive calls to the input path, then separately runs the stock filtering, normalization and store fragments with the same inputs. In the fault-free branch, the program takes the smaller of A >> 2 and the low byte of B >> 1. The next call copies this byte to E00DC9. The working calculation for channel A retains more bits.

| ADC A | ADC B | E00DC9 | Working word E00732 | Compact representation of E00C18 |
|---:|---:|---:|---:|---:|
| 464 | 232 | 116 | 24792 | 126 |
| 467 | 233 | 116 | 25103 | 128 |

The working word uses stock references with output enabled. Two results for the same axis code rule out an exact conversion from the axis to E00732 or E00C18.

## Reference values and normalization

* C1CCC0…C1CD34 compares the selected input with the previous E00802. With stock parameters 2 and 4, changes of 0…2 counts retain the previous estimate. At 3…4 the estimate moves two counts in the direction of the change. At five or more the new input replaces it. Tests covered both directions around 466.
* C1CDAA…C1CEB4 stores the estimate in E00802, limits it to the upper reference H=707, and selects the lower reference L. Factory value L=225. Depending on the condition, E00A9E is also used. For H>L, the result is equal to the integer part of `50000 × max(0, min(E00802, H) − L) / (H − L)`. At the input 466 and L=225, the result is 25000, with the selected L=210, 25754 is obtained. Verification of the second case substitutes the reference value already available in RAM.
* C1D06A…C1D10E selects the output. Tests covered the normal branch and inhibit flag FD66.0, which at the same input gives zero. When writing a word and a byte together, `E00C18 = min(255, floor(E00732 × 42799 / 8388608))` acts. There are also C2DDBA and C37C52 byte writes in the image, so the matching refers to the tested write paths.
* Both C48CD4 and C49896 initialization fragments use a different denominator. At factory values, the result is equal to `min(50000, floor(max(0, A − 225) × 50000 / 786))`. At A=466, 15330 and 78 are obtained here, in the working branch with factory references - 25000 and 127.

The same scale is used for X in [matrix 0x8900A](i414_bounds.md), where the code 25000 corresponds to 50 %. For a single 0x8B4CA curve reading E00732, nodes 0, 10000, 20000, 30000, 40000, 50000 divide the program range into five equal intervals. For these nodes, a portion of the 0…50000 range can be specified. Binding to a mechanical angle or percentage of full pedal stroke would require independent measurements.

## Diagnostic presentation

C2F35C…C2F37C reads E00732 and writes the integer part of `E00732 × 20000 / 15259` to E00AFE. For 0, 25000, and 50000, RAM yields 0, 32767, and 65535, respectively. In the standard Mode 01 handler, the 0x20 response from C14EB4 declares the 80 00 00 00 mask, i.e. only the PID 0x21 in the 0x21…0x40 group. Verified instructions set the conversion for RAM. For E00AFE, no proven link has been found to the output descriptor record or to a specific pedal position PID.

## Reproduction

You need Ghidra 12.1.4, a corrected C166 module from the project and a stock image with a SHA-256 `dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce`. Run from the repository root.

```sh
project_dir=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project_dir" pedal \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Pedal.java
```

[VerifyI414Pedal.java](../../tools/ghidra/VerifyI414Pedal.java) executes local snippets on C166 p-code. It checks its own factory constants, a consistent pair of channels and the transmission of the received byte between calls, the filter boundaries, the output with an alternative reference, output inhibition and independent initial conversion.
