# I414DA01 · Coolant temperature and two temperature-based fan requests

English · [Русский](i414_fan.ru.md)

In the prototype, both requests read the coolant temperature from **E00C1B**. On the verified branch, the request is set at a temperature equal to or exceeding the upper threshold, removed at the lower threshold and below it. The previous state is maintained between the thresholds.

| Request | Lower threshold, file | Upper threshold, file | Stock off / on | Stored bit |
|---|---|---|---|---|
| 1 | 0x80741 = 138 | 0x80740 = 141 | 98 / 101 °C | FD26.15 |
| 1 with correction | same address | same address | 96 / 99 °C | FD26.15 |
| 2 | 0x8000F = 138 | 0x8000E = 143 | 98 / 103 °C | FD2C.5 |

**Correction 0x80011** is equal to 2 °C. In C2C8AC…C2C8D4, FD22.9 selects this correction or zero. The code subtracts the selected value separately from both thresholds of the first request. If the threshold is exceeded by the correction, the result is limited to zero. C2C93E…C2C956 compares one byte of temperature to the results. The previous transition, when FD2E.8 is set, forcibly resets this request. C2C958 and C2C95C copy the bit to R11.1 and FDD2.6. In C2C5F8…C2C614, the second request compares the same input to two direct calibrations, without the specified correction.

Channel names follow the assignment of the same two [production M74](m74_fan_channels.md) requests. The prototype has its own addresses, conditions, states and units confirmed. The file does not establish the matching of two relays, speeds, or individual electric motors, nor the actual state of the correction bit on the vehicle.

## How the temperature is confirmed

C5276C reads ADC result BC54. From 20…1000 inclusive, C52782 loads pointer 0x723A into R2 and C52786 calls C4F3B6 with the ADC input in R3. Outside that range the routine selects byte 0x8024F, which is 50 (10 °C) in the stock image. Three consecutive stores copy the result to E00C55, E00C24 and E00C1B. C5279E performs the last store. C2942C also writes E00C1B during an intermediate calculation. The request logic compares the current byte, so the sensor curve alone cannot establish switching times.

The second C290FC call gets the word BC54 through R3 and the descriptor 0x8322E through R2. It uses the same curve and records the result in E00C55. In this branch, even outside of 20…1000, the interpolator call has been tested. Further processing may change the value.

The 0x8323A descriptor consists of three little-endian words `33, 0x29FE, 0x2F90`. With standard DPP, they denote **33 u16 ADC nodes at 0x869FE and 33 u8 temperature bytes at 0x86F90**. The result scale °C = byte − 40. Both sequences matched the table of the I444GI04 coolant sensor. For example, with ADC 640, the node contains 60 (20 °C), with 416, 80 (40 °C). Translation to degrees is based on this characteristic, and not only on the values of thresholds. [Verification of the production sensor scale](misfire_params.md#the-40-offset)

## Reproduction

Run from the project root.

```sh
python3 tools/audit_i414_fan.py
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" fan -import images/stock_public/I414DA01.bin \
  -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 \
  -processor C166:LE:16:default -scriptPath tools/ghidra -postScript VerifyI414Fan.java
```

Python compares two factory SHA and 23 negative controls. The emulator performs standard DPP initialization, an interpolator with both descriptors on all 33 nodes and writing on nine ADC inputs, including 19, 20, 1000 and 1001. All 256 temperature codes are checked for both previous request states. For the first channel, the correction bit is varied as well and the forced reset is checked. Substituting the 255 correction in the emulator memory checks the lower bound of both subtractions. The native control line is `I414_FAN_OK nodes=33 second_copy=33 sensor_writes=9 first=1024 inhibit=1024 second=512 clip=1`. Verification separately performs the preparation of thresholds and final comparisons. Intermediate enable conditions and delays are not modeled.
