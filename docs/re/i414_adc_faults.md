# I414DA01 · Pedal position from two ADC channels

English · [Русский](i414_adc_faults.ru.md)

The M74 diagnostic manual assigns ADC channels 4 and 3 to the two pedal sensors. Maps 0x890CA and 0x8AF60 use the [last accepted value E00DC9](i414_speed.md). Table 0x8B638 compares the sensor readings before the ECU combines them. The pedal travel scale in percent and the prototype ECU pinout remain unknown. No bench tests were performed.

## Distinguishing the pedal from the throttle

| Pair and branch in I414DA01 | Inputs checked | Status words and factory codes |
|---|---|---|
| Pedal track A, ADC 4 | C37828 → E0070E. Another reading of ADC 4 feeds E00B72 → E00DC3 | E0301A, index 13 · P2122 (low), P2123 (high), P2138 (difference) |
| Pedal track B, ADC 3 | C37838 → E00710. Re-reading ADC 3 feeds E00B70 → E00DC2 | E0301C, index 14 · P2127 (low), P2128 (high) |
| Separate throttle position pair, ADC 10 and 11 | C34496 → E00738, C344BA → E00736 | E03002, index 1 · P0122/P0123/P2135. E03004, index 2 · P0222/P0223 |
| Additional control in the E00DC6 selection procedure | In C383C0…C383CA, the procedure gets the word E0305A. C3867C returns the modified word, then saves the new E00DC6 | For index 45, the fourth table selector returns P1388. The other three selectors have 0xFFFF |

Track names are tied to the diagnostic charts of the production M74 for the 16-valve LADA Granta and Kalina 2. In them, P2122 and P2127 belong to the pedal tracks A and B, P2138 compares A/2 to B, P2135 refers to the throttle. The P1388 chart describes an additional check of the pedal signal ratio in drive monitoring. For the prototype, the ADC channel numbers, ratio, program addresses and the result of the code translation were separately checked. The 2014 service manual describes the production controller. [TI ITC AVTO 3100.25100.12052 maps P2122, P2127, P2138, P2135 and P1388](https://ru.scribd.com/document/1100664672/58-Elektronnaia-sistema-upravleniia-16-klapannym-dvigatelem-avtomobilei-LADA-GRANTA-LADA-KALINA-2-s-kontrollerom-M74-ustroistvo-i-diagnostika-pdf)

## Prototype fault conditions

With the stock value 1 at 0x8049C, C37826…C37844 stores ADC 4 in E0070E and ADC 3 in E00710. Once the counters reach their thresholds, channel 4 reports a low signal **below 92** and a high signal **above 979**. Channel 3 reports low **below 33** and high **above 489**. All four limits are inclusive for valid readings. C1C89A…C1C8E2 compares the two signals separately and sets distinct fault types in E0301A/E0301C.

## Curve 0x8B638 and P2138

C1C854 divides signal A (ADC 4) by two, discarding the remainder. The smaller of this result and B (ADC 3) supplies X for the call to C50B94 at C1C886. Descriptor 0x834EC specifies five pairs of unsigned words.

| X at 0x8B6F6 | 116 | 175 | 176 | 295 | 296 |
|---|---|---|---|---|---|
| Tolerance at 0x8B638 | 37 | 37 | 67 | 67 | 154 |

The comparison clamps both codes to a minimum of 104. For X = 116, a difference of 37 is acceptable and 38 exceeds the threshold. For example, with B = 116 the flag is clear for A = 306 or 307 and set for A = 308. C1C8E2…C1C908 also checks flags and individual limits. On confirmation, C1CF56…C1CF66 sets the P2138 fault type in E0301A.

For the [separate ADC 10/11 pair](i414_dual.md), with 1 at 0x80274, a reading below 51 sets a low-signal fault type in different words, E03002/E03004. The firmware routine at C52A2E…C52A66 confirmed the indices.

C3D7EE…C3D896 also compares the two calculations directly. It stores three absolute differences in separate words. E00B66 receives the difference between twice E00DC2 and E00710, E00B64 between four times E00DC3 and E0070E, and E00B50 between four times E00DC9 and E00800. Tests used moderate values for which the difference fits in a signed word. C1CD30 computes E00800 when evaluating the same pair. The program samples the channels at different points, so the test makes no assumption that successive physical readings are equal.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" adc_faults \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414AdcFaults.java
```

The [verifier](../../tools/ghidra/VerifyI414AdcFaults.java) checks the full SHA-256 and injects ADC readings into the return register. It executes branches with stock thresholds for 36 ADC 3/4 boundary combinations, 79 correlation checks, nine negative ADC 10/11 cases and 16 independent cross-checks. The code lookup test sets four selectors separately for each of five indices in emulated RAM. Fault-state tests start the counters at the confirmation threshold. They verify the fault type only. They do not reproduce the registration delay or storage of the full code. For comparison via R0, the emulator duplicates the tolerance axis at the short address 0xB6F6.

Expected output is `I414_ADC_FAULTS_OK channels=36 residuals=16 selectors=20 correlation=79 negative_pair=9`.
