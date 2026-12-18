# I414DA01 · ADC channel 5 and the row of matrix 0x89D70

English · [Русский](i414_channel.ru.md)

Curve **0x86FB1** converts a 10-bit input to a working byte. After processing, this byte selects a row of [matrix 0x89D70](i414_tables.md). Coolant temperature selects the column. [Service 01 PID 0F](i414_air_temperature.md) confirms that the row input is intake air temperature encoded as °C+40. The sensor model is unknown.

## How to read a chart

The file has two descriptors of one curve. They have the same number of nodes (33), the axis X on 0x86A40 and the array of values. The input code 40 gives 165, 159 gives 115, 871 gives 40, 984 gives 10 and 1023 gives 0. The graph shows the curve itself. When reading through C50F98, a substitution is applied outside the valid range.

| Input | The value of E00C1C in section C50F98 | Reason |
|---|---|---|
| 0…19 | 73 | Below the 20 threshold of 0x80720 |
| 20…1000 | Interpolator result | Both thresholds are in the range |
| 1001…1023 | 73 | Above the 1000 threshold of 0x80722 |

The substitute value is at 0x807FC. For example, the point 1023 on the graph gives 0, but in this branch, an input of 1023 writes 73 to E00C1C. In degrees it is +33 °C instead of −40 °C. On another branch, a [filter](i414_air_temperature.md) is applied, so the current temperature at the input of the matrix may differ from the instantaneous value on the graph.

## Code linkage

- At C3785E, C41A6C, C41AB2, C41AF8 and C41B3E, the program calls C374FA
  with RL2 equal to 5. Table 0x82922 selects C3750E. C37538 extracts
  bits 2…11 from the word at E04A. The caller stores the result in BC64.
- At C35C10, descriptor 0x8320A maps BC64 to a value stored in E00C59
  before substitution. Out-of-range inputs then set RL2 to 73.
  The test followed the path to E00C1C with FD90.8 set and FD90.11 clear.
  Other paths may apply additional processing.
- The call at C50FCE with descriptor 0x83210 runs only for inputs in range.
  Other inputs use the substitute value. C50FD6 stores the result in E00C1C.
  If FD90.0 is set it also updates E00E06. Otherwise E00E06 retains its value.
- Before C406B0, the value of E00C1C enters RL3. RH3 transmits E00C1B.
  Tests used eight stock inputs corresponding to the eight X nodes and
  checked all 64 signed matrix cells with the byte passed through RAM.

## Reproduction

The [Ghidra script](../../tools/ghidra/VerifyI414Channel.java) checks the stock SHA-256, both references, all 33 nodes and all 1024 input codes. For comparison via R0, the emulator duplicates the first axis node at 0x2A40. The input word has nonzero bits outside the ADC field. The test covers channel selection, extraction of ten bits and storage of the result. It skips peripheral access and the wait for hardware readiness. The test connects the fragments manually. Their normal execution order remains unknown.

Run from the project root with the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" channel \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Channel.java
```

Expected output is `I414_CHANNEL_OK knots=33 inputs=1057 cells=64`.
