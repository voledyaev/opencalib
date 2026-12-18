# I414DA01 · Computed word BC02 and stored coolant temperature

English · [Русский](i414_axis_state.ru.md)

Both axes of **0x865F1** can be labelled in degrees Celsius. **X is the stored coolant temperature** and **Y is the current coolant temperature**. For **0x86711**, use **Calculated value BC02, raw code** for X. The sources and selection rules are known. No conversion to pressure, flow or cylinder filling has been established.

## How the matrix inputs differ

In C46580, the C474C8 interpolator receives the word BC02 in R3 and [RPM BBDC](i414_rpm.md) in R4. This matrix sets weight W. The following C4659A matrix uses a different C48ED6 interpolator: the lower R3 byte is loaded from E00C24, the high byte from E00C1B. The 0x82AA8 descriptor refers to 12 X bytes at 0x87C5A, 12 Y bytes at 0x87C66, and cells at 0x865F1. Both arrays have the same physical nodes: −30, −25, −20, −15, −7, 0, 12, 20, 31, 50, 85, 110 °C. After two calls, the value of this matrix and weight W are multiplied. [Formula E00C3E and native testing of nodes](i414_selectors.md#limitations-and-coefficients)

In the code prior to the 0x60000 file offset, there are two aligned MOV/MOVB writes to E00C24. Both are byte stores under explicit EXTP 0x380. In C52796 and C5279E, the same RL2 enters E00C24 and E00C1B after an ADC conversion or substitution. For example, ADC 416 gives both bytes 80 (40 °C), ADC 640 gives bytes 60 (20 °C). [Sensor Characteristics, ADC Boundaries and the °C + 40 Scale](i414_fan.md#how-the-temperature-is-confirmed)

On another path, C2942C writes RL4 to E00C1B. From the next instruction to the fork in C2957A…C2958A, all 104 reachable instructions were checked and none overwrites RL4 or the entire word R4. If R11.0 or R8.6 is set, C29586 copies the same RL4 to E00C24. When both are reset, E00C24 retains its original value. For example, with the old byte 60 and the new 80, **X=20 °C, Y=40 °C** can appear on the axes, and after updating the snapshot, **X=40 °C, Y=40 °C** can appear on the axes. The write condition is known. Its timing relative to engine start remains unknown.

## Where does BC02 come from?

All four direct MOV/MOVB stores with 0x3C02 offset at even positions in the first area of code (0…0x5FFFF) turned out to be word writes under EXTP 0x2. This search includes four variants of the higher bits of the operand. Indirect writes through the index were not listed separately.

| Write (CPU) | Source by code |
|---|---|
| C16A42 and C44262 | Both initializations load the factory word 2700 from 0x80784 |
| C0CCC0 | Bit 0 of the local byte [R15+0x26] selects one of the computed words, also stored in E009B0 and E009B4. The same selected word is copied in BC04. The R11 preservation check included the intermediate division call and nested helper |
| C1F4AA | Use BBFC if BBFC ≠ 0xFFFF. For BBFC = 0xFFFF and stock byte 1 at 0x808BD, select BBFC if FDFE.13 is set. Otherwise select R13, previously stored in BC04 at C1F40E. A different policy byte permits a path through working word BC00 |

BBFC itself may depend on the previous BC02. In addition to the four direct writes of 0xFFFF, one computational writer, C438B6, was found. In C437D6…C43818, a K candidate is formed. In this branch, the 0x82B20 call result, the byte obtained from 0x830D8 from the current coolant temperature, and the E00DFD byte are multiplied as unsigned numbers, then the product is divided by 1024 and rounded down. This sets up a numerical operation. The unit of measurement K does not follow from it. According to C43868…C438B6, there are three separate rules:

- At weight 0, 0xFFFF is recorded.
- At weight 255, K is recorded.
- For other weights w, the code stores `(K × w) div 256 + (previous BC02 × (255 − w)) div 256`. Rounding is applied to each product separately. For example, K=2300, the former BC02=1700, and w=128 yield 1150 + 843 = 1993.

Thus, the BC02 axis can use both the initial constant and the calculated value selected by the mode, including with feedback. Evidence of a physical unit requires a separate reference to the measured value or a factory definition of the scale.

## Reproduction

Run from the project root.

```sh
python3 tools/audit_i414_axis_state.py
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" axes -import images/stock_public/I414DA01.bin \
  -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 \
  -processor C166:LE:16:default -scriptPath tools/ghidra -postScript VerifyI414AxisState.java
```

A static audit checks the factory SHA-256, the write ranges and widths, two matrix bindings and eight negative controls. Native run includes 20 selector combinations, 100 feedback options, and 42 temperature retention or replacement checks. Both initializations, both C0CCC0 sources, K calculation, three DPP banks and two snapshot update request inputs are further verified. In C0CCAA/C0CCB4, the processor language describes PUSH/POP hardware as external operations. The check confirms their bytes, and the R11/R13 selection test runs three adjacent fragments, omitting the two operations that save and restore R7. Expected output is `I414_AXES_OK selection=20 feedback=100 snapshots=42 RL4_instructions=104`.
