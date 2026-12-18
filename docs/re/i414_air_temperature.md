# I414DA01 · Intake air temperature and the channel 5 filter

English · [Русский](i414_air_temperature.ru.md)

The values of curve **0x86FB1** and the X axis of matrix **0x89D70** represent **intake air temperature in °C**. The stored byte A encodes A − 40 °C. The curve input is a 10-bit ADC code. At ADC=159 the curve returns 115 (+75 °C), at 871 it returns 40 (0 °C), and at 984 it returns 10 (−30 °C). Outside the stock range 20…1000 the prototype substitutes 73 (+33 °C) before selecting a filter branch. The [channel conversion study](i414_channel.md) links channel 5 to both curve references and all 64 matrix cells.

In the stock image, service handler C14934 checks for 01, writes positive response code 41 and copies the parameter selector. For 0F, C14CD4…C14CDE copies **E00C1C** directly into the first data byte. This identifies the signal reported by the prototype as intake air temperature. The sensor model, connector pin and individual fault code assignments remain unknown. See the [J1979 parameter table](https://www.csselectronics.com/pages/obd2-pid-table-on-board-diagnostics-j1979) for definitions and scales.

| PID (hex) | Source in I414DA01 | Reported value and unit |
|---|---|---|
| 04 | E00E27, C14A96 | Calculated engine load, 100A/255 % |
| 05 | E00C1B, C14ADA | Coolant temperature, A − 40 °C |
| 0C | BBDC, C14C06 | Engine speed, two bytes H:L equals the lower word 4×BBDC, the result of the protocol (256H+L)/4 rpm |
| 0D | E00C1E, C14C4C | Vehicle speed, A km/h |
| 0F | E00C1C, C14CD8 | Intake air temperature, A − 40 °C |
| 10 | BC36, C14D04 | Air mass flow rate, (256H+L)/100 g/s. The H:L code is equal to the integer quotient obtained by dividing the low word 25×BC36 by 9 |
| 11 | E00C45, C14D66 | Absolute throttle position, 100A/255% |

For example, BC36=36 gives 1.00 g/s. The product first exceeds 16 bits at BC36=2622. The stock DIVU instruction divides the low word, so BC36=3000 gives 10.51 g/s. Whether the vehicle can reach such inputs remains unknown. PID 04 receives a byte [derived from BC02](i414_calculated_load.md). The physical unit of BC02 itself remains unknown. The PID 11 scale applies directly to the throttle position nodes and argument E00C45. A transition width or coefficient in later calculations needs independent evidence of its scale.

## Filtering by C35CBA

With FD90.8=1 and FD4E.11=0, the byte passes without smoothing. For the other three combinations, the stock blending coefficient 0x8063C is 3277. The previous state of S is the unsigned word C324, in a format with eight fractional bits. For the verified range of states from 0 to 255×256 inclusive, the new state is

```text
Q = (A × 256 × 3277 + S × (65536 − 3277) + 32768) div 65536
E00C1C = (Q + 128) div 256
```

Bypassing the filter, Q is equal to 256A. For example, in the transition from 0 °C to +100 °C in a single call, the filter outputs +5 °C, in the reverse transition +95 °C. The call period was not measured. C35F2C retains the word R13 in C324. In the disassembled interval C35D08…C35F2C, there are no other explicit operations on R13. This filter refers to one branch of calculation. The second known C50F98 procedure separately records the result in E00C1C.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" air \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414AirChannel.java
```

The [script](../../tools/ghidra/VerifyI414AirChannel.java) checks SHA-256. For five single-byte parameters it enumerates all 256 values, placing distinct control bytes in adjacent signals. For two-byte fields it verifies byte order and product limits. For PID 10 it also checks 19 nodes across the three BC36 axes at 0x87B30, 0x87BB2 and 0x87B82. Code 3600 gives 27.18 g/s. A different service leaves the response control byte unchanged. Execution stops when the code stores the result in local memory. Separate filter tests cover four flag combinations, seven inputs and seven previous states.

Expected output is `I414_AIR_OK parameters=1317 filter=196 other-service=1`.
