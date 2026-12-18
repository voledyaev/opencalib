# I414DA01 · Engine load reported from word BC02

English · [Русский](i414_calculated_load.ru.md)

In pre-production M74, **word BC02 supplies the calculated engine load for PID 04**. Axes that pass BC02 directly to the interpolator can use the label **Calculated load, internal code BC02**. A tooltip can show the equivalent PID 04 percentage at each node. The conversion is stepwise and can wrap. The PID 04 percentage alone cannot identify the physical units of the internal signal in terms of pressure, mass or cylinder filling. [Origin of BC02](i414_axis_state.md) · [PID 04 byte read](i414_air_temperature.md)

## Value of PID 04

C2F29C…C2F2A0 loads BC02 into R13 and preserves it across two calls. C2F58E…C2F594 multiplies by three with 16-bit wraparound, then shifts right by one bit. C2F5A8 stores the intermediate word in E00BDA. Multiplying by 153 yields a 32-bit product, which C2F5BA divides by 2560. C2F5C2 stores the low **byte** of the quotient in E00E27. C14A96 copies that byte in the PID 04 handler.

```text
W = ((3 × BC02) mod 65536) div 2
A = ((153 × W) div 2560) mod 256
Load PID 04, % = 100 × A / 255
```

| BC02 | Byte PID 04 | Load PID 04, % |
|---:|---:|---:|
| 180 | 16 | 6.27 |
| 450 | 40 | 15.69 |
| 1000 | 89 | 34.90 |
| 1950 | 174 | 68.24 |
| 2400 | 215 | 84.31 |
| 2700 | 242 | 94.90 |
| 2855 | 255 | 100.00 |
| 2856 | 0 | 0.00 |

The last two examples test the byte boundary. They do not determine whether such values occur on the vehicle. At BC02=21846 the first 16-bit product wraps independently. In the matrix 0x85D4C, the input coordinate X is directly related to this signal. The value of its cell is written separately in E00D24, the physical unit of the cell remains unknown.

## Verification of composite references to E00D24

In all 851,968 bytes of the image, including odd positions, six literal representations of the pointer are checked: three bytes of the physical address in both orders, two 16-bit words “offset 0x0D24 and page 0x0380” in both orders, and two words “offset and segment 0x00E0” in both orders. None matched. This search covers adjacent fields with specified exact offset. A record with a separate base address and relative index, or a table with separate arrays of high and low words, remains outside the scope of verification. The relationship of E00D24 to PID 04 has not been established. [Verified store of the matrix result](i414_weights.md)

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" load \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414CalculatedLoad.java
```

The [Test script](../../tools/ghidra/VerifyI414CalculatedLoad.java) verifies the complete factory SHA-256. Each of the 16 inputs runs from loading BC02 to writing E00E27 through standard arithmetic and both intermediate calls, including nested division. Each example is repeated with different values for BC04, E00BB2 and E00D24 in the emulator memory. Controls compare R13 before and after calls, the intermediate word E00BDA, the full division result, and the written byte. Expected output is `I414_LOAD_OK native=32 absent_literal_forms=6`.
