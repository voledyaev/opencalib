# Verifying the `dk2` downstream oxygen sensor and catalyst set against firmware

English · [Русский](dk2.ru.md)

Analysis of the `I444GI04` stock binary confirmed all 30 addresses in `dk2`. For each, the consuming code and the effect of the replacement value are understood. The same seven sites were found in 118 additional stock images. The code-derived address sets matched all 51 images with definitions.

**RAM `0x1BA2`, the input to `FUN_c34d02`, carries the downstream sensor signal** (confirmed in §1). Thus `0x80310 = 0` leaves the primary upstream loop closed. It disables downstream signal diagnostics and everything that requires downstream readiness, including secondary adjustment of the upstream threshold and the catalyst test.

DK1 denotes the upstream sensor and DK2 the downstream sensor. Evidence labels follow `docs/I444GI04.md`. Addresses are file offsets, except physical code addresses `0xC0xxxx`. DPP translates 16-bit operands (`0x4xxx` → `0x80xxx`, `0x0xxx–0x3xxx` → `0x84xxx–0x87xxx`).

Reproduction commands

```
GH=/opt/homebrew/Cellar/ghidra/12.1.4/libexec
P="$GH/support/analyzeHeadless <ghidra_proj_copy> m74 -process I444GI04_stock.bin -noanalysis -readOnly -scriptPath tools/ghidra"
$P -postScript DK2ListAll.java /tmp/all.lst      # full listing for grep
$P -postScript DK2ByteRefs.java 0x4236 0x4238 0x423e 0x425e 0x42b9 0x4310 0x64e2
$P -postScript DK2Dis.java 0xc0eab4 70           # regions outside analysis
uv run python tools/derive_dk2.py images/stock_public data/markup.json
```

## Address summary

| Address | Stock → off | Consumer | Role | Verdict |
|---|---|---|---|---|
| `0x80310` | 1 → 0 | `FUN_c35196` @ `0xC35196` | Bit 0 indicates DK2 presence and calls DK2 signal diagnostics `FUN_c34d02` | Confirmed |
| `0x80236–37` u16 | 25600 → 65535 | `FUN_c352ee` @ `0xC3559A` | Lower temperature model threshold (RAM `0x1AB2`) for the secondary DK2 loop | Confirmed |
| `0x80238–39` u16 | 1200 → 65535 | `FUN_c352ee` @ `0xC355E8` | Secondary loop lower RPM bound | Confirmed |
| `0x8023E–3F` u16 | 3500 → 0 | `FUN_c352ee` @ `0xC355DA` | Upper RPM bound of the same window | Confirmed |
| `0x87FDC–EB` u16[8] | 1447…585 → 0 | `FUN_c352ee` @ `0xC35608`, descriptor `0x824E2` | Upper load bound by RPM | Confirmed |
| `0x8025E–5F` u16 | 25600 → 65535 | `FUN_c34d02` @ `0xC34E3E` | Same temperature model threshold for DK2 diagnostics | Confirmed except that at `0x80310 = 0` this code is skipped |
| `0x802B9` | 1 → 0 | `FUN_c24328` @ `0xC243FA`, `FUN_c4eb10` @ `0xC4EB1E` | Catalyst test enable (P0422) | Confirmed |
| `0x894FE`, `0x894FF`, `0x89502`, `0x8950E` | 3 → 0 | Monitor mask | idx 15, 16, 19, 31 | Confirmed — `docs/I444GI04.md` §4, `docs/re/monitors.md`. No repeat analysis here |

No address was refuted or left unidentified. No address errors were found. Interpretation requires some qualifications (§7).

## 1. Four independent links identify `0x1BA2` as DK2

**1.1. Fault word.** Diagnostic routine `FUN_c34d02` reports through wrapper `FUN_c35196`, which sets bits 0, 1 and 8–11 in RAM word `0x303E`.

```
c351d8  d7408003  extp 0x380,#1
c351dc  74fd3e30  or 0x303e,r13        ; plus 9 other sites with or/and 0x303e
```

The monitor fault word is at `0x3000 + 2·idx`. Dispatcher `FUN_c32918` reads `[r12+#0x3000]` with `r12 = 2·idx` (`0xC3292C shl r12,#1` → `0xC32932 mov r8,[r12+#0x3000]`). The checksum check writes P0601 (idx 49) to `0x3062` (`0xC03F94`). Thus `0x303E` corresponds to idx 31, which maps to `P0138, P0137, P0140, P0136`, oxygen sensor circuit faults for bank 1 sensor 2 (DK2).

DK1 has the same arrangement. Gated by bit 0 of `0x80304`, `FUN_c34b8e` calls `FUN_c343aa`, which writes `0x3040` = idx 32 (`P0132, P0131, P0134, P0130`, sensor 1). `FUN_c343aa` checks RAM `0x1896`.

**1.2. Heaters.** Heater fault idx 16 (`0xC34DEE movb RL1,0x3020`, P0036/37/38, DK2) blocks `FUN_c34d02`. Index 18 (`0xC3497E movb RL1,0x3024`, P0030/31/32, DK1) blocks `FUN_c343aa`. Secondary loop `FUN_c352ee` checks both heaters at `0x301E` (idx 15, P0141) and `0x3022` (idx 17, P0135).

**1.3. From ADC to `0x1BA2`.** No interrupts or PEC participate. Software routine `FUN_c0eab4(n)` starts conversion and polls for the result. Jump table `0x0EDE2` maps logical channels.

| Logical channel | ADC module and channel | Result register | Store (`FUN_c07608`) | Next (`FUN_c30808`) |
|---|---|---|---|---|
| 9 | ADC0, channel 9 (`0xC0EC48 mov r15,#9`) | `0xE044` | `0xC076B8 mov 0x1c46,r4` | → `0x1BA2` @ `0xC30A90` |
| 8 | ADC0, channel 8 (`0xC0EC12 mov r15,#8`) | `0xE048` | `0xC076C8 mov 0x18c8,r4` | → `0x1896` @ `0xC30994` |

The result has 10 bits (`and r4,#0xfff; shr r4,#2`). `FUN_c30808` processes both channels identically. It scales each by `0x812FE` when `fd14.9` is set. Bit 0 of `0x8022C` passes the value when set. When clear it writes 0, retaining the previous value during the delay (`fdb2.e`). Each channel also has a plausibility check. Channel 9 uses `0x80222–0x80228` and channel 8 uses `0x803A6–0x803B0`. Code cannot determine the connector pins wired to ADC0/8 and ADC0/9. Sections 1.1 and 1.2 establish channel identity.

**1.4. The primary loop reads `0x1896`.** `FUN_c1ed9a` filters `0x1896` into `0x119C` using different rise and fall constants (`0x806A1`/`0x806A2`). Comparing the filtered signal with switching threshold `0x21D4` (`0xC1F0A0 cmp r7,r12`) produces rich/lean flag `fd58.d`. The threshold is formed as follows.

```
c1f014  movbz r9,0x1efe          ; operating range index
c1f01e  mov r9,[r9+#0x2428]      ; secondary DK2 correction (§3)
c1f02a  cmpb RL1,#5 ... mov r9,#0 ; no correction for range ≥ 5
c1f042  calls 0xc1895a           ; base map 6×7 0x8A012 (load × RPM)
c1f04c  add r4,r9
c1f06a  ... min 0x806BC (149), max 0x806BA (98)
c1f07c  mov r9,0x1ba2 ; cmp r9,0x4896 ; jmpr cc_NC   ; DK2 < 0x80896 → threshold 0x80898
c1f09c  mov 0x21d4,r12
```

Stock `0x80896 = 0` prevents direct DK2 substitution. DK2 affects mixture only through `[0x2428 + 2·range]`.

**Conclusion.** `0x1BA2` is DK2 (ADC0/9). `0x1896` is DK1 (ADC0/8). DK1 drives the main loop through `FUN_c1ed9a`, unaffected by `0x80310`. The earlier description of `FUN_c34d02` as a lambda correction loop in `docs/I444GI04.md` §5 confused it with DK2 signal diagnostics. No direct readers of its “coefficient” `0x1194` (0x8000 or `0x8000 − [0x80312]`) appeared in either Ghidra references or byte searches (`DK2ByteRefs.java 0x1194`).

## 2. DK2 presence at `0x80310`

```
c35196  f3f21043  movb RL1,0x4310       ; 0x80310
c3519a  4af1fc0f  bmov r12.15,r1.0
c3519e  4afc20f2  bmov 0xfd40.2,r12.15  ; bit visible to other code
c351a2  9afc06f0  jnb r12.15,0xc351b2
c351a8  dac3024d  calls 0xc34d02        ; DK2 signal diagnostics
```

**Confirmed.** Only bit 0 is tested. A code-bank byte search found no other references. When the bit is zero the following applies.

- `FUN_c34d02` is skipped. Each cycle the wrapper clears fault bits 0 and 8–11 of word idx 31 (`0xC351E0–0xC352AE`, branch `r12.15 = 1`). The code supports a configuration without DK2.
- DK2 ready flag `fd0c.1` stays zero. Only `FUN_c34d02` writes it (`0xC35162`). Startup clears `0xFD00–0xFDFF` (`FUN_c02200` called at `0xC023B8`).
- Without `fd0c.1` the following conditions cannot hold.
  - Secondary loop integration (`0xC35662`).
  - Catalyst test (`0xC243BE`).
  - DK2 > `0x808DC` in `FUN_c383f2` (`0xC384FC`). Its purpose remains unknown. Without DK2 the branch terminates only on counter `0x1EDE`.
  - A condition in `FUN_c2422c` (`0xC24272`).
- DK1 diagnostics in `FUN_c343aa` read `fd40.2` at five sites (`0xC344A8`, `0xC3468C`, `0xC346E6`, `0xC3481E`, `0xC3499E`). Without DK2 they switch timing thresholds from `0x802FE` to `0x8030C` and skip checks requiring DK2 readiness. This independently supports the configuration interpretation.

## 3. Secondary DK2 loop (`FUN_c352ee`) using `0x80236`, `0x80238`, `0x8023E` and `0x87FDC`

Scheduler `FUN_c07d50` calls `FUN_c352ee` immediately after `FUN_c35196`. The code confirms that DK2 adjusts the DK1 threshold.

- Filtered DK2 `0x1862` (written by `FUN_c30808` from `0x1BA2`) is compared with upper bound `[0x8A10E + 2i]` (140…154) and lower bound `[0x8A11C + 2i]` (37…148). Step −1 applies above the upper bound (rich), +1 below the lower bound (lean), and 0 between them (`0xC354B4–0xC354D2`).
- The step accumulates in `[0x2428 + 2i]`, saturating at `0x806AE` (6) and `0x806B0` (−10). Range index `i` is RAM `0x1EFE`.
- Writeback (`0xC35748`) requires `fd64.8`. Otherwise the old value remains (`0xC3572A mov r12,[r0+#2]`).

`fd64.8` requires `fd48.2` and further conditions. The inputs to `fd48.2` include the following.

```
r8.15 := timer fdc8.8 (0x8023D ticks after fd20.6)
         ∧ 0x1AB2 ≥ [0x80236]        ; c3559a cmp r12,0x4236 ; jmpr cc_C → false
         ∧ ¬fd20.7 ∧ (¬fd68.1 ∧ ¬fd58.1 ∧ ¬fd08.1)
r8.15 := r8.15 ∧ fd0c.1 (DK2 ready) ∧ no DK1/DK2 heater faults
         ∧ no catalyst fault (fd2e.9) ∧ …
r8.14 := [0x80238] ≤ 0x1C34 ≤ [0x8023E]                       ; c355da, c355e8
         ∧ T_low(0x1C34) ≤ 0x1D68 ≤ T_up(0x1C34)              ; c355fa, c35614
         ∧ ¬fd16.c ∧ ¬bit0[0x8023B] ∧ ¬bit4[0x8023B]
fd48.2 := r8.15 ∧ (accumulated 0x139A > [0x80234]·1024) ∧ r8.14
```

`T_up` is a 1D u16/u16 table with descriptor `0x824E2` (`08 00 cc 3f dc 3f`, 8 points, axis `0x87FCC` and data `0x87FDC`). `T_low` uses descriptor `0x824E8` with the same axis and data `0x87FEC`. The interpolator is `FUN_c16552`.

| Axis `0x87FCC`, RPM | 800 | 1000 | 1680 | 2000 | 2400 | 2800 | 3400 | 4500 |
|---|---|---|---|---|---|---|---|---|
| `T_up` `0x87FDC` | 1447 | 1578 | 1590 | 1890 | 1980 | 2100 | 2100 | 585 |
| `T_low` `0x87FEC` | 1447 | 1146 | 630 | 630 | 630 | 630 | 630 | 630 |

**Strong hypothesis.** `0x1C34` is RPM and `0x1D68` is load. The same variables supply Y and X to map `0x823AA` with axes 800…6000 and 300…2400. `0x1AB2` is the 8.8 output of a first-order filter (`FUN_c2bbf4`) on load × RPM map `0x856F8` (96…206). An exhaust or catalyst temperature model is a hypothesis. Threshold `0x80236` is 100·256. The unit is unknown.

**Replacement effects confirmed from branches**

| Address | Off | Effect |
|---|---|---|
| `0x80238` | 65535 | RPM ≥ 65535 excludes all lower speeds |
| `0x8023E` | 0 | RPM ≤ 0 makes the window strictly empty together with `0x80238` |
| `0x87FDC` | All 0 | `T_up ≡ 0` requires load ≤ 0, attainable only at zero load |
| `0x80236` | 65535 | Model ≥ 65535 is practically unreachable given the map maximum of 206·256 = 52736 |

Under the operating conditions considered each change individually prevents `fd48.2` and `fd64.8` from being set. Even without these four edits, `0x80310 = 0` forces `fd0c.1 = 0` (§2). The edits duplicate the gate.

**The correction freezes.** With integration off, `[0x2428 + 2i]` retains its last value and still contributes to the DK1 threshold in `FUN_c1ed9a`. Three reset paths clear it, namely `FUN_c02ee4`, `FUN_c081f0` (5 cells) and unanalyzed code at `0xC0D626`. Persistence after ignition off in adaptation region `0xC0000` is unknown. On a vehicle previously run with DK2, the residual correction is bounded at −10…+6 threshold units against a base around 134…140.

## 4. DK2 diagnostic temperature model threshold `0x8025E`

```
c34e3a  f2fdb21a  mov r13,0x1ab2
c34e3e  42fd5e42  cmp r13,0x425e      ; 0x8025E
c34e42  8d0d      jmpr cc_C,0xc34e5e  ; below → reset timer, fdc6.7 = 0
c34e44  9a300b10  jnb 0xfd60.1,…
c34e48  …         ; delay 0x80256 (900) ticks → fdc6.7 = 1
c34e64  bmov 0xfd48.1,0xfdc6.7
```

The same `0x1AB2` variable as in §3 has the same 100·256 threshold. DK2 diagnostics require `fdc6.7` (“exhaust warm”, `0xC34E90`). Through `fd48.1` it enables channel 9 plausibility checks in `FUN_c30808` (at `0xC3082C`, stock `0x80244 = 0` selects `fd48.1`). At 65535 the condition is practically unreachable. This is confirmed.

When `0x80310 = 0` the only consumer, inside `FUN_c34d02`, never runs. This edit matters only if the gate is restored.

## 5. Catalyst test at `0x802B9`

Catalyst monitor `FUN_c24328` writes word `0x3026` for idx 19 (P0422) and compares DK1 activity `0x1896` with DK2 `0x1BA2`. Any failed prerequisite branches to `0xC2442A` (conditions unmet, `r8.15 = 1`).

```
c243f0  movb RL6,0x1400 ; cmpb RL6,0x44fe ; jmpr cc_C,c2442a
c243fa  f3fcb942  movb RL6,0x42b9     ; 0x802B9
c243fe  2d15      jmpr cc_EQ,0xc2442a ; zero → block
```

This chain also checks DK2 readiness (`0xC243BE`) and idx 31 fault `fd2a.1`. A second consumer, `FUN_c4eb10` (`0xC4EB1E`), resembles IUMPR test execution counters (hypothesis). For `0x802B9 ≠ 0` it takes bit 1 of `0x3026`. At zero it uses word `0x3082` (idx 65) if `0x812A0 ≠ 0`, otherwise nothing (stock 0). Zero disables the catalyst test, confirmed in code.

## 6. Complete set

Code confirms these effects of `I444GI04_EVRO2_track.bin` unless noted otherwise.

1. Monitor handlers 15, 16, 19 and 31 are skipped. DK2, heater and catalyst faults are suppressed.
2. DK2 signal diagnostics are disabled and fault bits cleared every cycle. DK1 diagnostics use the standard no-DK2 branch.
3. The DK2 loop stops integrating for four independent reasons (gate, window, table and model threshold). The DK1 threshold correction freezes at its last value (§3).
4. The catalyst test cannot start (gate and `0x802B9`).
5. The primary DK1 loop (`FUN_c1ed9a`, `0x1896`) is untouched.

This agrees with field observations of a season without errors and an active DK1 loop.

**Possible explanation of P0172 with only monitor edits** (`docs/I444GI04.md` §5). This code-based hypothesis has not been tested on the vehicle. The mask suppresses fault handling while `FUN_c34d02` and `FUN_c352ee` still run. If DK2 is ready (`fd0c.1`) and indicates lean (below `[0x8A11C+2i]`), correction moves toward +6. The DK1 threshold rises, lean flag `fd58.d` sets more often and the controller enriches the mixture. Readiness is uncertain. A DK2 heater fault (`fdc6.d` ← bit 0 of `0x3020`) clears it. Heater diagnostics `FUN_c32e38` run independently of the mask, and removing the sensor likely opens the circuit. Whether this explains P0172 remains unknown. The proposed check logs `0x2428…0x2430` and `fd0c.1` on the monitor-only build.

## 7. Other versions

`tools/derive_dk2.py` finds seven sites per image from consumer signatures. Addresses are wildcards. Opcodes and registers are fixed except for known version differences. Addresses use the image's DPP. The checks include semantics.

- **Gate.** Of two identical DK1/DK2 wrappers, choose the one whose `or W,r13` targets P0136/37/38/40. Derive code tables and base `0x3000` from `FUN_c31b9e` and `FUN_c32918`.
- **Window and table.** One signature covers both RPM comparisons and both interpolator calls with the same RPM variable. Read the table address from the descriptor referenced by code.
- **Model threshold.** The first precedes the window in the same function. Accept the second (`0x8025E`) only for the same RAM variable.
- **Catalyst test.** The same RPM variable is read before the byte. Where `FUN_c4eb10` exists, cross-check against the P0422 monitor word.

| Measurement | Result |
|---|---|
| Images | 120 |
| All seven sites | 119 (preproduction `I414DA01` lacks the expected code tables) |
| With `dk2` definitions | 51 |
| **Derived addresses match definitions** | **51 of 51**, all 30 addresses including monitor mask |
| Stock definitions match image bytes | 1530 of 1530 |

| Variant | Images | Gate | Window | Table | Model | Catalyst |
|---|---|---|---|---|---|---|
| Main | 86 | `0x80310` | `0x80238`/`0x8023E` | `0x87FDC` | `0x80236`, `0x8025E` | `0x802B9` |
| | 29 | — | — | `0x87BDC` | — | — |
| `I466AIK2`, `I466GIK2` | 2 | — | — | `0x87FDA` | — | — |
| `I475MD02` | 1 | — | — | `0x87BF8` | — | — |
| `I465XX01` | 1 | `0x80312` | `0x8023A`/`0x80240` | `0x87BDC` | `0x80238`, `0x80260` | `0x802BB` |

A dash means the main layout. `I465XX01` shifts the entire layout by 2 bytes. It has no definitions. Its addresses come solely from code.

Other families have 22-address `dk2` sets (`B1xx`, 44 versions) and 13-address sets (`I303/A303/I428/I429`, 8 versions). This audit had no such images and left them unverified.

## 8. Interpretation of the definitions

No address or stock-value errors were found.

1. **Redundancy.** With `0x80310 = 0` the window, table and model threshold edits add nothing (§3). The code using `0x8025E` never runs (§4). No additional harm was identified here. The gate controls the loop and the remaining edits provide redundancy.
2. **Residual correction.** Stopping the second loop freezes the correction (§3). The definitions omit this. On a vehicle previously run with DK2, the DK1 threshold offset remains until adaptations reset.
3. **Zero at `0x87FDC` alone leaves a boundary case** at load 0. The RPM window makes it immaterial.
4. **Earlier `docs/I444GI04.md` §5** called `FUN_c34d02` a lambda correction loop and left sensor identity open. Section 1 resolves that question. Updating the other document was outside this analysis.
5. **DK1 observation outside this audit.** Its `0x8022C` edit (255 → 0) zeros both DK1 and DK2 signals in `FUN_c30808` (§1.3).

## 9. Open questions

- ECU connector pins for ADC0/8 and ADC0/9.
- Units of `0x1AB2` and `0x1D68` and physical meaning of model `FUN_c2bbf4`.
- Persistence of `0x2428…0x2430` between trips.
- Purpose of DK2-dependent branches in `FUN_c383f2` and `FUN_c2422c`.
- Mapping between bits of fault word idx 31 and the four codes. Table selection uses byte `0x296B + idx` (`FUN_c31b9e`). Its writer was outside this investigation.

## Scripts

| File | Purpose |
|---|---|
| `tools/ghidra/DK2ListAll.java` | Text listing of 95.5 thousand instructions for grep searches of `[rX+#off]` and `fdXX` references that Ghidra leaves unlinked |
| `tools/ghidra/DK2ByteRefs.java` | All 16-bit address occurrences in the code bank marked as instruction, outside code or accidental boundary crossing. Checks for additional consumers |
| `tools/ghidra/DK2Dis.java` | Disassemble regions outside analysis in place without modifying the project (`FUN_c0eab4` jump table and `0xC0D626`) |
| `tools/derive_dk2.py` | Derive seven sites per image and compare with definitions (§7) |
