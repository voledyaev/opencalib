# Two temperature requests and a conditional correction on M74

English · [Русский](m74_fan_channels.ru.md)

The survey checked 120 stock images in `images/stock_public`. It identified two requests based on the same temperature input in 119 images, including all 51 available software versions with M74 layout definitions and 68 without them. No match was found in preproduction I414DA01. The directory lacks an image for one other ID in the layout definitions, L646AF06.

| Channel 1 off/on, °C | Channel 2 off/on, °C | Conditional correction, °C | Images |
|---|---|---:|---:|
| 98 / 102 | 98 / 103 | 2 | 55 |
| 98 / 102 | 98 / 105 | 2 | 22 |
| 98 / 102 | 99 / 104 | 2 | 15 |
| 98 / 102 | 99 / 103 | 2 | 15 |
| 95 / 99 | 96 / 102 | 2 | 5 |
| 98 / 102 | 98 / 104 | 2 | 3 |
| 96 / 100 | 98 / 103 | 10 | 3 |
| 95 / 99 | 95 / 100 | 2 | 1 |

In 109 images the first channel selects zero or a calibrated correction according to a mode bit, then subtracts it from both raw thresholds with saturation at zero. This covers all 51 available images with layout definitions. For example, I444GI04 contains 98/102 °C for channel 1 and 99/104 °C for channel 2. Setting the first channel's mode bit changes its thresholds to 96/100 °C. The file reveals the calibration and both scenarios. The current bit state in the vehicle remains unknown.

For I455ADK2, I455AE07, I455AEK3, I455AEK4, I465AH06, I474GH05, I475DK00, I475MCK6, I475MCK7 and I475MD02, direct conditional subtraction of the calibration is confirmed only for switching channel 1 on. The lower threshold uses a separately prepared operand. The correction is 10 °C on I474GH05, I475MCK6 and I475MCK7 and 2 °C on the other seven. There is insufficient evidence to recalculate the lower threshold using the same correction for these ten images.

## Matching criteria

- Calibration operands are resolved through each image's DPP values. The initial DPP0…2 setup sequence is checked. In 118 images channel 1 thresholds are at 0x80072/73, the correction at 0x806E0 and channel 2 thresholds at 0x806E2/E3. In I465XX01 all five bytes are shifted by two.
- For channel 1 the checks cover loading the correction or zero, saturating subtraction and threshold registers. Two comparison instructions access the same input via EXTP 0x380. Branches set the request when T ≥ the upper threshold and clear it when T ≤ the lower threshold. The modified bits are verified.
- Independent checks for the second request cover two loads of the same temperature input, direct comparisons with two ROM bytes, conditional branches and a write to its own bit. In I444GI04 this sequence starts at file offset 0x1D3D4. The final checks for the first request start at 0x1D772. Their order in ROM varies by version.
- The mapping distinguishes two logical requests. Wiring, whether a second motor or speed is involved, physical output activation and the exact physical condition enabling the correction were not checked for each of the 119 images. Additional enables and delays may apply to threshold comparisons. See the [I444GI04 code analysis](misfire_params.md) for the interpretation.

`tools/audit_m74_fan_channels.py` prints values separately for each full SHA. The function `derive_fan_channels(im)` accepts an `Img` from `tools/derive_misfire_params.py` and returns file addresses and the limits of machine code verification. `corrects_off=False` means that applying the same correction to the lower threshold remains unconfirmed. The function returns `None` when it cannot identify a unique mapping.

```sh
uv run python tools/audit_m74_fan_channels.py
```
