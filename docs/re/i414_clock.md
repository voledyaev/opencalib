# I414DA01 · Handler enable conditions and the source of coordinate E00C1F

English · [Русский](i414_clock.ru.md)

[Smoothing](i414_air.md) depends on enabled events. The frequency in hertz and the time constant in seconds remain unknown. The X axis of matrix 0x86F48 represents the **mean of accumulated samples from curve 0x86AC3**. With no samples, X defaults to 255.

## How does the request appear?

C001B8 → C021B8 → C51F08 leads to a handler ending in RETI. C51F32…C51F48 checks bits 5, 7 and 9 of extended short operand 0x86. If any is set, C51F46 sets bit 7 of extended operand 0x9D. The three original bits remain unchanged here. A separate [handler at C51C6E](i414_timing.md) processes and clears each bit individually. The image confirms the vector path and compatible flag logic. Mapping the asserted bit to a specific hardware vector requires the interrupt controller specification.

BCLR at C41A24 clears FDD0.7 during initialization. The routine calls C4E624, where C4E65A calls setup routine C51C24. C51C58 writes 5 to extended operand 0x86. C51C64 and C51C68 write 0x48 and 0x44 to two other extended operands. After preparing the inputs, C41BE2 sets FDD0.7 and enters the main loop. C3F210 also clears the flag directly. The flag enables the call to C343F4 at C51F14…C51F18. On entry to C343F4, word E007E6 can increment until the comparison with 50 succeeds. This counts handler events. The code establishes the order of setting and clearing requests but gives no basis for equating 50 events to one second. The source frequency remains unknown.

## 0x86AC3 · A common set of 65 bytes

The 0x86A82 axis contains all integer codes from 0 to 64. Values decrease from 200 to 27. The standard function C51FDE selects the lower node between breakpoints, the matching cell at an exact breakpoint and the last cell at the upper bound. There are no intermediate whole codes on the factory axis. Five copies of a six-byte descriptor refer to the same axis and values.

| Descriptor | Call | Distance to MOV R2 | First consumer |
|---|---|---:|---|
| 0x8317A | C23D72 | 4 | Recording E00C5E |
| 0x83138 | C2609A | 4 | Write E00C35 and accumulate in BC90/E00C34 |
| 0x8314A | C263DC | 6 | Write B966 at the beginning of the byte sequence |
| 0x830F0 | C33DA0 | 4 | Recording E00C4A |
| 0x830FC | C33E22 | 4 | Write E00C35 and accumulate in BC90/E00C34 |

In the accumulation branches, X is calculated as `clamp(s8(RL1 − E00C4C), 0, 64)`. Subtraction is done in the byte. For example, 127 minus 255 gives 128, which is interpreted as −128 and limited to zero. RL1 was previously stored in E00C39 as a result of [signed sum](i414_tables.md). The selected X code is transmitted via E00C37. With each of these two calls, the byte of the curve is added to the 16-bit BC90, and E00C34 is incremented modulo 256. On C18726…C1877C, a non-zero number of counts results in `min(255, BC90 div E00C34)`. After saving E00C1F and a local copy for the matrix’s X coordinate, both accumulators are reset. For example, results of 200 and 27 in the same series give 113. Overflowing the number of counts or the sum can distort the usual average. Whether the stock schedule permits this has not been measured.

The E00C4C is independently linked to the PID 0E ignition timing advance parameter. C2F4F6…C2F512 forms the transmitted byte `A = (128 + floor(3 × s8(E00C4C)/2)) mod 256`, and C14C92 takes it from E00E28. Representation PID - `A/2 − 64` degrees. With codes from −85 to +85 inclusive, the addition of 128 does not overflow the byte. All 0…64 coordinates are in this numerical range. However, the coordinate of two cumulative calls is already a limited difference, and the cells are other byte values, so the formula of absolute PID does not give a scale of degrees for the graph. For example, the code E00C4C=40 is transmitted as 30°, but at RL1=40 the same sample of the curve gets X=0 and gives a value of 200. [Quantity scale J1979](https://www.csselectronics.com/pages/obd2-pid-table-on-board-diagnostics-j1979)

## 0x8BB12 · Blend weight by the signed word E00A36

The only exact 0x83132 descriptor indicates six bytes at 0x8BB12 and the signed 16-bit nodes at 0x8B37A (−2949, −1311, 0, 200, 1966, 3604). MOV R2 starts 12 bytes before the call at C26064. C26060 transmits E00A36. C4F4A6 coordinate comparisons are signed. The difference between byte cells for interpolation is processed in an unsigned representation. All factory values are 128. In the pair sequence, C33E22 has no second reference to this descriptor. There, RL7 previously gets the result of another curve in C33DA4. The values of the E00A36 axis extend well beyond the range of the signed PID 0E input byte. There is no reason to give this axis degrees.

In C26068, the result W is transferred to RL7. On the branch with FDA2.1 clear, the C26326…C2639A consumer mixes the current value with the previous C0F8:C0FA word pair using W and the eight-bit `(−W) mod 256` complement. After addition, it adds 128 and shifts by eight. The word E00B4A is formed from the result. The stock value W=128 gives equal contributions. For example, for 20000 and 40000, after the first rounding, 30000 is obtained, and for E00B4A, 117 is obtained. The probe reproduces the calculation of the node and the consumer section separately, specifying different inputs for checking the arithmetic.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" clock \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Clock.java
```

The [verifier](../../tools/ghidra/VerifyI414Clock.java) checks the full factory SHA-256. Eight event masks, three enable flag changes, all 256 PID 0E codes, all 65 nodes of five bindings and six word axis nodes were passed. Tests covered overflow, an empty window, the upper limit, an intermediate coordinate in an artificial gap and four unequal control weights. For EXTR, the emulator specifies the same inputs in both bank projections of the short operand. For a special p-code at C4F4EE, the verifier only allows the word of the current factory axis to be read at the calculated address. Control changes of nodes live only in the memory of the emulator.

Expected output is `I414_CLOCK_OK relay_masks=8 latch_writes=3 pid_values=256 sample_paths=142 average_controls=3 step_gap=1 other_step_nodes=195 blend_cases=10`.
