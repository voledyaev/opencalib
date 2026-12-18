# I373DB04: continuous scheduler/cache flow

English · [Русский](REPORT.ru.md)

## Measured result

Two runs in **independent temporary Ghidra projects** produced identical execution and event
sequences (flow SHA256 in `result.json`). The **continuous ROM CFG with explicit PRIOR/ABI
bridges** follows the actual scheduler → standard initialization task 3 → producer task 9 →
producer task 16. Actual helper calls updated both axes of the selected 2D table. The final run
used no artificial PC gaps between producer slices or manual cache/denominator seeds. **The
selected 2D lookup and its RAM consumer did not run.** The normal cold-state gate closed this
path. The next naturally scheduled task reached a specific peripheral-ready wait. This batch
excluded A308DA01. Product and catalog trust levels remain unchanged.

Execution covered 11 899 unique instruction addresses. Including the full CFGs of critical
enclosing bodies, 25 114 listing rows were checked against factory bytes. `result.json`
contains full direct CFGs for 19 roots, CALL edges, computed boundaries and SHA hashes of
continuous code spans. The full transitive graph of the controller remains beyond this
analysis.

## Native callers and scheduling

Entry conditions specify only the RAM/ABI baseline and request queue, E002=1040 and E004=8000
(tasks 3, 9, 16). XRAM EC000..F7FFF and internal RAM are cleared, with R0=BEF0 and SP=FD80.
Actual instructions 426A..4288 set runtime DPP **3B/1C/3C/3** and CP. The actual initializer
19382 sets indexed base **0005:9038** and relocation byte E67A=0. This limited preparation
before entry 595A excludes full cold boot and hardware sources of scheduler requests. After
entry, RAM inputs remain under program control.

Scheduler 595A reads ready words E002.., selects priority through PRIOR 596E and reads a far
pointer from `30800 + 4*task_index`.

| Task | Slot | Wrapper | Actual subsequent path |
|---|---|---|---|
| 3 | 3080C | 6FC66 | standard initializers including 81B28 and 856F8 |
| 9 | 30824 | 6FCC8 | 2BD46 → 29A8C, producer Y |
| 16 | 30840 | 6FD24 | 24F88, producer X and conditional map caller |
| 19 | 3084C | 6FD62 | 57AC0 → 3FB88 → peripheral routines |

Program execution itself queued task 19 without host intervention. Initialization task 3
generates the necessary initial parameters including F0936 via 81CC2 and F0472=2000 hex via
85F7C. The positive bootstrap flow uses no manual divisor values.

Enclosing X body 24F88 has 6279 decoded instructions, Y body 29A8C has 2903 and map caller
20002 has 871. The final trace shows the following update order.

- Task 9 uses CALLS to the word-axis helper for index 1A, descriptor 5CC48. It writes
  **F0068=0206** and the original signed input **0831** to the adjacent word.
- Task 16 uses index 19, descriptor 5CBC0. It writes **F0064=0000** with input **0000**.

The packed results were independently checked against signed16 inline axes 5CC6E/5CBE6 and an
integer bracket/fraction model. Y has index 2 and fraction 6. X saturates at the lower bound.
In this isolated run there is no host intervention or interrupt injection between these stores.
Actual interrupt timing and cache coherence in all other modes remain unknown.

## Why the consumer did not run

The gate's physical address is **F0CF4** (instruction operand 8CF4 with DPP2=3C). F08CF4 would
be incorrect. Its writer is at **28806**, reader at **2880A** and branch at **2880E**. The
result includes the full CFG enclosing 24F88 and a separate byte guard for 286D0..2885A.

In the executed state F0CF8=0, so 28806 updates F0CF4 from RL7 copied from F247C. The result
was **F247C=0, F0CF4=0**. Native trace 286D0..28720 sets F2478=0 because F0CAC=0 and the signed
comparison of ROM word **72782** with RAM **F05FC** prevents the active branch. Then
287C8/287CC read zero from F2478 and 287D8/287DA write F247C=0. At the gate RL6 is 1. The other
condition remains false. The general local logic for F247C also depends on F2480. Additional
prerequisites F062A/F0E80 and a table comparison appear in the CFG but are skipped on this
short-circuit path.

At 2880E the NE condition fails. Flow follows 28810..28842 → 28B1E, bypassing 21442 → 20002 →
selected index 641 / descriptor 684F2. No arithmetic lookup was observed here. Its next actual
consumer at 20022 adds F22CE and stores r4 in **F2312/F0F38** (20026/2002A). These addresses
are established statically, with no native result on this path. The gate was left unforced.

Further work needs the actual upstream conditions for F0CAC/F05FC and the remaining enable
gates for an active state, or reproduction of a saved valid machine state. A zero result in
this single bootstrap model cannot establish that the map or function is inoperative.

## Specific I/O blocker

After producer task 16 the program naturally queued task 19. Its actual CALLS ran and execution
stopped before self-loop **8D166**.

```
8D15E  bclr FF62.7
8D160  mov FE42,r8
8D164  bset FF42.6
8D166  jnb FF62.7,8D166
```

At the boundary **FF62=0000, FF42=0040, FE42=0000**. The offline model lacks the hardware-ready
transition FF62.7. No transition was injected. The full ROM contains the read and comparison.
This work neither identifies the peripheral's specific purpose nor suggests missing ROM.
Continuing requires the actual completion input and timing model or a separate, explicitly
bounded peripheral bridge. Watchdog/reset and real interrupts may affect hardware reachability
of this boundary.

## CPU and ABI boundaries

**The defect was traced to the backend.** The Infineon C166 Instruction Set Manual V2.0,
printed p110 / PDF p114, specifies that PRIOR snapshots the source before writing the
destination. For source=0 the result is 0 with Z=1. Otherwise the result counts leading zeros
with Z=0. E/V/C/N are cleared and other PSW bits preserved. See the [original Infineon manual
hosted by Keil](https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf).

`PRIOR_backend_control.txt` records all 16 single bits plus 0/FFFF, alias/nonalias, flags and
guards. **18 native cases with distinct operands passed. Of 18 native alias cases, 17 disagreed
with the manual.** For 8000/FFFF the result may happen to match while Z is still wrong. The
installed SLEIGH writes the destination before reading the aliased source. The Ghidra
installation remained unchanged.

All 36 manual bridge comparisons and RAM/register guards passed. The bridge applies **only at
596E / opcode 2B22**, with the SHA of the full stock body 595A..5A3A. The backend executes
other nonalias PRIOR instructions. An unknown alias stops the probe. A separate set of 42
move/PSW controls passed. Verification of the complete C166 ISA lies outside these checks.

CALLS/CALLA/RET/RETS and the single scheduler RETI 59F8 use an explicitly modeled physical-SP
ABI stack. CALLI is allowed only for native ROM table operands 30894 (7 near targets, checked
setup) and 307F0 (44EA, phase index bounded to 0..7). This resolves actual indirect calls
without jumps between unrelated producer slices. Same-register MOV uses an address callback and
an NZE/CV model. EXTS/EXTP and actual DPP SFRs are handled explicitly. ATOMIC uses a callback
without effects only for five known opcode/PC pairs in the model with no injected interrupts.

SRVWDT **3FB8C / A7 58 A7 A7** has a separate **watchdog-unmodelled bridge**. PSW is unchanged.
Timer reload and the inability to disable the watchdog afterward are omitted. Manual p124 / PDF
p128 describes those real effects. This assumes no clock or reset and falls short of full
semantic equivalence. Real watchdog, timer and interrupt timing may affect reachability of the
I/O wait. Timer/MMIO dependencies beyond the boundary remain unexplored.

## Reproduction and final scope

`uv run python tools/verify_m73_bosch_map_flow.py` runs controls and flow in two fresh
read-only projects. Traces and events must match. `--reuse` checks the artifact SHA, factory
bytes, controls, task order, both cache results, selected gate, CFG guards and exact peripheral
stop. The factory BIN SHA is be44fee171178b685f8ea9f9d909875f52f68ac73ae74cd0d97136aa7a1cd246.
Shadow memory preserves ROM outside 8000..17FFF. The source BIN remains unchanged.

These results establish conditional bootstrap scheduling, coherence of both axes and the normal
skip of the selected consumer. The full scheduler→both axes→2D consumer/store path **remains
unverified**. The next narrow step is to examine active gate conditions together with FF62.7
completion while retaining all CPU and timing assumptions above. This result grants no approval
for A308, hardware effects or editing and saving.
