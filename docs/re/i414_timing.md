# I414DA01 · Smoothing call, counter BE34 and three curves

English · [Русский](i414_timing.ru.md)

The path from the vector to [smoothing](i414_air.md) has been established. On the stock image, you can express the rate of change as a share for one allowed update. For translation into seconds, the interval between permitted events is unknown.

## When the procedure is called

The 0x174 file offset contains a far jump to C02174. There, the second far jump leads to C51C6E. At the end of the handler, C51CB6 executes RETI. To call C51C84 → C4BC12, two conditions must be met simultaneously:

- In C51C7A…C51C7C, the EXTR instruction selects an extended bank while bit 5 of the 0x86 short operand is being checked. When the bit is clear, the control goes to check the other branch.
- FDD0.7 must be set at C51C80. Otherwise the code skips the call. By C51C88…C51C8A, the handler clears bit 5 of the extended register. The bits 7 and 9 of the same operand cause separate procedures.

Within C4BC12, the conditional paths before C4BC52 converge. After four other calls, C4BC6A calls C1863C exactly once along the way in normal returns. Individual filters inside the C1863C also check their flags. In the full image, each of the four direct transition/call encodings given occurs once at even offsets. This calculation refers to verified direct routes.

The frequency requires the origin of the event setting bit 5, its frequency, and the FDD0.7 pass conditions. Inside the handler there is no divisor with the call counter of this branch. The individual initialization constants and vector number do not establish an interval in milliseconds. The periodic occurrence of the event and the actual time between updates on the equipment were not measured.

## Smoothing inputs

| File address and role | Descriptor | Call/interpolator | Axis and values of factory nodes |
|---|---|---|---|
| **0x8B1DA**, correction subtracted before smoothing C2D2 | 0x830CC | C18F7E / C4F93E | X uses seven BC36 words at 0x87B30. Cells u16: 3584, 1792, 3072, 3072, 1792, 1024, 0 |
| **0x8BA58**, weight of increase of candidate BE40 | 0x830AE | C18B00 / C4F3B6 | X uses six BE34 words at 0x8B3FE. Cells u8: 249, 226, 194, 110, 52, 0 |
| **0x8BA9A**, weight of increase in BE42 | 0x830B4 | C18B70 / C4F3B6 | Same axis BE34. Cells u8: 255, 251, 238, 174, 96, 0 |

In each of the three sites, MOV R2 with a descriptor starts 12 bytes before CALLS. The first curve has the input R3, the word BC36. On the enabled path, the result is subtracted from R8 with a zero limit from the bottom. It is the positive difference that is further mixed with C2D2 by the weight of the 0x87ACE curve. For example, for BC36=200, the correction is equal to 1792: the candidate 1000 is converted to 0, and 2000 is converted to 208. The physical unit of correction remains unknown.

With R1.0=1, another pair of curves uses a common source R9 and different target words. For 0x8BA58, the caller gets an excess of E00BB6 over R9, for 0x8BA9A, an excess of E00BB8. Candidate is `R9 + (max(0, target − R9) × W) div 256`. In the first curve, BE40 gets the smaller of the candidate and the limit of 0x8B6E2. In the second case, BE42 receives the candidate directly. The limit at the bottom is applied separately to [R15+8], where the maximum of the candidate and the word [R15+0xE] are written. Both curves can use the axis label **Internal counter BE34, raw code**. Its nodes are 10, 60, 180, 900, 1800 and 3600.

## Why BE34 cannot be labelled in seconds

In C42888…C428AE, R9 receives a stored C2E4 or that value incremented by 1 with 65535 saturation. The solution depends on the bits R11.0, R11.1 and FD70.5. In C428AE…C428D2, individual conditions can replace the result with 0 or 65535. C428D6 copies R9 into E00BCA. C428DA…C428EA retains the former C2E2 in BE30 and BE32 **before** a possible C2E2 recalculation. When FDF6.11 is set, C42946 writes the value of R9 to BE34. Otherwise, C4293E…C42950 selects the larger of R9 and BE30 as unsigned words. C42954 saves R9 back to C2E4. Thus, the axis can be held, jumped to the boundary or followed by a separate lower boundary. Its 3600 node does not, by itself, define its duration.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" timing \
  -import images/stock_public/I414DA01.bin -readOnly -noanalysis \
  -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI414Timing.java
```

The [script](../../tools/ghidra/VerifyI414Timing.java) checks SHA-256, four jumps, four combinations of handler selection bits, 18 count cases, all 19 nodes, and 57 consumer output cases. For branch EXTR, the short operand is modeled by the same input bit in both bank representations. The EXTR bytes themselves are checked and the call is reached, without a peripheral source model. For comparison, through R0, the C166 module has the first word axis node duplicated at the corresponding short address in the emulator memory. Separate sections of the producer, consumer and branch selection are carried out according to standard instructions. Expected output is `I414_TIMING_OK interrupt_gates=4 counter_cases=18 nodes=19 consumers=57`.
