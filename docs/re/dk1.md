# DK1 upstream oxygen sensor set · I444GI04 code analysis

English · [Русский](dk1.ru.md)

We checked 71 addresses from `data/markup.json` → `I444GI04` → `functions.dk1.edits` against machine code in `images/I444GI04_stock.bin` and searched for the same addresses in 120 stock images.

**Confirmed** means traced in code, **measured** means checked on images, **hypothesis** indicates indirect evidence and **unknown** marks an unresolved question. Calibration addresses are file offsets. Code addresses are physical (`0xC00000 + offset`). RAM variables use 16-bit addresses under `extp 0x380`.

## 1. Results

All 71 addresses are confirmed calibrations with identified consumers.

| Effect | Addresses |
|---|---|
| Active with known purpose (loop, adaptation, protection, configuration and monitors) | 46 |
| Mechanism known but no reads of the output flags found. Effect unknown | 20 |
| No effect because configuration disables the code on all 119 images | 5 |

`tools/derive_dk1.py` derived all 26 fields on 119 production images, excluding preproduction `I414DA01`. **On all 51 defined ECUs, all 3621 addresses lie within the derived fields, every stock value matches and no additional fields remain** (measured).

The code confirms the following effects except where qualified.

1. **Closed-loop lambda control stays off.** Controller coefficient `0x1F94` stays neutral at `0x8000`. Fuel calculation relies on maps.
2. **Adaptation learning stops.** Learned multiplier `0x22AC` goes to `0x8000` when the loop is off. The additive component `0x180E` remains unresolved.
3. **Protective enrichment stays enabled.** The overtemperature condition becomes continuously true. At high RPM and load, target λ comes from protection map `0x87E24` (down to λ ≈ 0.84 at 6000 RPM), plus enrichment from average knock-related ignition retard. The stock base λ map `0x84556` is all 128 (λ = 1). Without this edit an open-loop engine would still target λ = 1 at full load.
4. **Both sensor signals go to zero** through `0x8022C`, affecting DK1 and DK2.
5. **Monitor handling stops** for DK1 (P0130–P0134, P0133, P0135, P0030–P0032) and **mixture** (P0171/P0172, P2187/P2188). DK2 and catalyst mask entries remain intact, but `0x804FE` separately blocks entry to the catalyst monitor.

The analyzed path uses ordinary map-based Euro 0 operation with continuous protective enrichment at high power. No limp mode was identified on this path.

## 2. Locating DK1 in code

**Signal, confirmed.** ADC channel 8 → RAM `0x18C8` (`FUN_c07608` at `0xC076C8`) → `FUN_c30808` → `0x1896`. Channel 9 → `0x1C46` → `0x1BA2` is DK2. The monitoring routines distinguish the channels.

| Variable | Evaluator | Fault word | Index and DTC |
|---|---|---|---|
| `0x1896` (ADC 8) | `FUN_c34b8e` → `FUN_c343aa` | `0x3040` | 32: P0130–P0134 — **DK1** |
| `0x1BA2` (ADC 9) | `FUN_c34d02` → `FUN_c35196` | `0x303E` | 31: P0136–P0140 — **DK2** |

The fault word is at RAM `0x3000 + 2·idx`, checked on P0601 (idx 49 → `0x3062`, `FUN_c03f6a` at `0xC03F94`).

**This resolves the question in `docs/I444GI04.md` §5.** The input of `FUN_c34d02` (`0x1BA2`) is DK2. That routine performs DK2 signal diagnostics. `FUN_c35196` combines its flags in the P0136–P0140 word (`or 0x303e,#…` at `0xC351DC…0xC352D2`).

**The lambda controller is `FUN_c1ed9a` with DK1 input.** The following trace confirms the path.

```
c1ee08  bmovn r8.0xe,0xfd56.0xc     ; r8.e = NOT loop_enabled
c1ee9a  mov   r9,0x1896             ; DK1 -> filter -> 0x119C
c1f09c  mov   0x21d4,r12            ; switching threshold 98…149 (0x806BA/0x806BC)
c1f0a0  cmp   r7,r12                ; DK1 vs threshold -> rich/lean bit
...       (P step / I ramp, jump table 0x1F7F6, branches c1f0d0…c1f1c6)
c1f254  jnb   r8.0xe,0xc1f25e
c1f258  mov   r9,#0x8000            ; loop disabled -> neutral
c1f2a0  mov   0x1f94,r9             ; controller coefficient
c1f7a8  mov   0x1f7a,r12            ; average -> adaptation input
```

Ghidra analysis missed the tail after `0xC1F0BE` (jump table `jmpi [r9]`). `DisasmFunc.java` decoded the table targets.

DK2 (`0x1BA2`) appears directly in the controller only as a condition. For `0x1BA2 < [0x80896]` the threshold becomes constant `[0x80898]`. Stock `0x80896 = 0` makes the branch unreachable.

**Fuel, confirmed.** `FUN_c17570` multiplies base injection duration by `0x1F94/0x8000` (`0xC1790E`), `0x180E/0x2000`, `0x22AC/0x8000` and `0x2004/0x8000` (`0xC179A8`). Adaptation writes `0x22AC` and `0x180E` (`FUN_c2ab6a` at `0xC2B502` and `0xC2B890`).

**Loop enable flag `0xFD56.12`** is set in `FUN_c29d0a` (`0xC2A088`). Confirmed conditions at `0xC2A042…0xC2A084` include target λ `0x2112 == 0x80`, no injector faults (idx 7–10), warm-up and timers based on `0x1FA8`, `0x2114` and `0x1400`, and **load `0x1D68` within the ceiling** (bit `r8.12`, §3.1).

## 3. Individual addresses

### 3.1. Loop conditions in `FUN_c29d0a` (22 addresses)

| Address | Stock → off | Code | Finding |
|---|---|---|---|
| `0x85978–0x85987` | u16[8] 2700 → 0 | 1D data, descriptor `0x82300`, u8 axis `0x8596F` for temperature `0x2114` in °C+40. At `0xC29D96`, `r4 = T(temp)`. With `cmp r4,0x1d68`, load above `T` sets `r8.12`. Then `0xC2A060: jb r8.0xc` clears `0xFD56.12` | Confirmed **principal edit**. With `T = 0` any positive load exceeds the ceiling, keeping the loop off |
| `0x800E0–0x800E1` | u16 7000 → 0 | `0xC29D76 cmp r6(0x1C34, RPM),0x40e0` sets the same `r8.12` when `0xFD44.6` is set, RPM exceeds the threshold and load exceeds `[0x800E2]` (= 0) | Confirmed. Redundant with the zero table above. Meaning of `0xFD44.6` unknown |
| `0x859A8–0x859B7` | u16[8] 420…300 → 0 | 1D, descriptor `0x82306`, RPM axis 600…6000. At `0xC29F9A` load exceeding `T(RPM)` for 3 cycles (`0x800ED`) sets `0xFDA2.12` → `0xFD04.0` and `0xFD64.6` | Mechanism confirmed. A byte search of bit instructions across the entire image found no reader of either output flag. Effect unknown |
| `0x800E6` | 70 → 255 | Temperature threshold `0x2114` with hysteresis `[0x800E5]` = 2. `0xC29DB6 addb` and `0xC29EE8 cmpb` → `0xFDA2.13` | Only outputs `0xFD52.3`/`0xFD64.6`, no readers. Effect unknown |
| `0x800E7` | 58 → 255 | Same for `0xFDA2.6` (`0xC29DC8`, `0xC29F24`) | Same |
| `0x800E8` | 70 → 255 | Same for `0xFDA2.7` (`0xC29DDA`, `0xC29F06`) | Same |
| `0x800EC` | 30 → 255 | `0xC29DF0 cmpb RL2(0x1400),0x40ec` → latch `0xFDA2.15` → `0xFD10.7` and same `r8.13` logic | Same |

A temperature threshold of 255 corresponds to 215 °C in a °C+40 byte. It is unreachable under the analyzed conditions, leaving the flags clear. They do not participate in final loop enable. Their common destination `r8.13` at `0xC29F86` is overwritten before use (`0xC2A03A bmovn r8.0xd,…`).

### 3.2. Mixture adaptation learning in `FUN_c2ab6a` (12 addresses)

`FUN_c2ab6a` integrates deviation `0x1F7A − 0x8000` into RAM zone table `0x239A` (`0xC2B3A2…0xC2B5E6`) and outputs multipliers `0x22AC` and `0x180E`. Learning enable is `r8.13` → `0xFD3E.8` (`0xC2AC4A`). Conditions at `0xC2ABC0…0xC2AC46` include an active loop (`0xFD56.12`).

| Address | Change | Code | Finding |
|---|---|---|---|
| `0x8016E` | 110 → 255 | `0xC2ABE6 cmpb RL6(0x2114),0x416e` requires temperature ≥ 70 °C | Confirmed. 255 prevents learning |
| `0x8091E` | 90 → 255 | `0xC2ABCC` uses the corresponding threshold (50 °C) under `0xFD6C.2` | Confirmed |
| `0x86914–0x8691D` | u8[10] 129…93 → 0 | 1D descriptor `0x82358`, RPM axis 1000…6000. At `0xC2AC16`, `cmpb rl4(T),0x120e; jmpr cc_c` allows learning only if `0x120E ≤ T(RPM)` | Confirmed. `T = 0` closes the window except at `0x120E = 0` |

`0x8016E` also caps a temperature weight (`0xC2AEE6…0xC2AF9C` → `0x1D1E`, multiplier for `0x238A`). No readers of `0x238A` appeared in analyzed code. Its effect is unknown.

With `0xFD56.12 = 0`, `FUN_c1de1c` clears `0xFD66.13` (`0xC1DFF4…0xC1DFFC`, unless `0xFD5C.3`). At `0xFD66.13 = 0`, `0x22AC` goes to `0x8000` (`0xC2B494…0xC2B502`). Suppression of the learned value is confirmed for `0x22AC` and unknown for `0x180E`.

### 3.3. Overtemperature protection in `FUN_c2da1e` (8 addresses)

Four consecutive hysteresis comparators occupy `0xC2DB52…0xC2DD20`.

```
c2db56  mov  r7,0x1eb2          ; temperature model
c2db5a  cmp  r7,0x4204          ; >= threshold [0x80204]  -> 0xFDAC.15 = 1
c2db64  mov  r7,0x4204
c2db68  cmp  r7,0x4206          ; threshold - hysteresis [0x80206] (0, if smaller)
c2db7e  cmp  r12,0x1eb2         ; <= -> 0xFDAC.15 = 0
```

| Variable | Threshold | Hysteresis | Stock |
|---|---|---|---|
| `0x1EB2` | `0x80204` | `0x80206` | 52188 / 427 |
| `0x11AE` | `0x80208` | `0x8020E` | 50176 / 1024 |
| `0x2128` | `0x8020C` | `0x8020E` | 48640 / 1024 |
| `0x1AB2` | `0x80202` | `0x8020E` | 48640 / 1024 |

Any trigger leads after delay `[0x80210]` = 70 to `0xFDAC.12`. Weight `0x1328` ramps toward `0x8000` (`[0x8020A]` = 145). Protection target λ becomes `0x201C = 0x8000 + (K(RPM, load) − 128)·256 + 0x22B0` (`0xC2DDEA…0xC2DE50`). Map `K` is `0x87E24` (descriptor `0x8245A`, 16×12, RPM 2240…6000 × load 180…2400, 128 = λ 1, minimum 107). `0x22B0` uses the average of four bytes `0x195D–0x1960` via table `0x87EED` (0…−10) × map `0x87EF5`. `FUN_c15964` takes the minimum of base target λ and `(0x201C − 0x4000)>>7` (`0xC15A32`), choosing the richer target.

**Hypothesis.** The models represent exhaust or catalyst temperatures in °C·64 (thresholds 760…815 °C, hysteresis 16 °C). Bytes `0x195D–0x1960` represent per-cylinder ignition retard.

| Address | Change | Confirmed effect |
|---|---|---|
| `0x80204–0x80205` | u16 52188 → 0 | Zero threshold makes the condition always true |
| `0x80206–0x80207` | u16 427 → 65535 | Threshold minus hysteresis goes to zero. The flag stays set |
| `0x80209` | 196 → 0 | High byte of u16 `0x80208`. Stock low byte is 0, giving threshold 0 |
| `0x8020D` | 190 → 0 | Same for `0x8020C` |
| `0x8020E–0x8020F` | u16 1024 → 65535 | Shared hysteresis keeps flags set |

The edit **permanently asserts overtemperature** and keeps protective enrichment active (§1 item 3). Threshold `0x80202` (`0x1AB2`) stays unchanged. Any of the other three is sufficient.

`FUN_c2da1e` also checks for a lean DK1 reading during enrichment. With `0x2112 < 0x80`, `0x11C2` (filtered `0x1896`) below `[0x800DE]` = 94 sets `0xFDAE.0`. An edge on `0xFD38.1` raises fuel multiplier `0x2004` up to `[0x80846]` = `0xA000` (×1.25). The set forces `0x1896 = 0` and thus a continuous lean reading. No bit writes to `0xFD38.1` were found, so actual application is unknown. Removing enrichment resets it to `0x8000` (`0xC2DC3A`).

### 3.4. Sensor configuration at `0x8022C` (1 address)

`0x8022C` changes from 255 to 0. Confirmed in `FUN_c30808`.

```
c3095e  movb RL7,0x422c
c30962  bmov r12.0xf,r7.0x0     ; bit 0
c3096a  jnb  r12.0xf,0xc30972
c3096e  mov  [r0],r9            ; DK1 (ADC 8)  ...or
c30972  mov  r7,#0x0            ;               ...0
c30994  mov  0x1896,r7
c3099c  jnb  r12.0xf,0xc309a4   ; same for DK2: 0x1BA2 = ADC 9 or 0
```

Reads at `0xC30BC0`, `0xC30F54` and `0xC31234` also use only bit 0. Clearing it zeros **both** processed signals (`0x1896` and `0x1BA2`) and related heater quantities `0x1C90` and `0x1D9A` (`FUN_c30d36`).

### 3.5. Heater diagnostics in `FUN_c2d246` (5 inactive edits)

Only `DK1Lin.java` decoded the complete routine. The C166 module stops at prediction-bit `JMPA` instructions (`EA 71 …`). Confirmed structure follows.

```
c2d25c  mov  r8,0x1790 ; cmp r8,0x43c6 (<= 679) ; cmp r8,0x43c8 (>= 468) -> r8.14
c2d282  movb RL6,0x43c4 ; bmov r8.12,r6.0 ; jmpa- cc_NN,0xc2d48a   ; section for DK2
c2d48a  movb RL6,0x43c5 ; bmov r8.13,r6.0 ; jmpa- cc_NN,0xc2d688   ; section for DK1
```

The DK2 section reads `0x3020` (idx 16, DK2 heater circuit) and writes `0x301E` (idx 15, P0141). DK1 reads `0x3024` (idx 18) and writes `0x3022` (idx 17, P0135). The `r8.14` window for `0x1790` (ADC channel 7, possibly vehicle supply voltage) gates **both** at `0xC2D40E` and `0xC2D60C`.

After `bmov`, `jmpa cc_NN` branches on a zero bit (`N` equals the source bit). The same sequence at `0xC34B8E` with `0x80304 = 1` enables the DK1 monitor. At `0xC31234` with `0x8022C` it agrees with explicit `jnb` at `0xC3096A`. Stock `0x803C4 = 0x803C5 = 0` skips **both sections**.

| Address | Change | Code | Finding |
|---|---|---|---|
| `0x803BB` | 140 → 0 | High byte of u16 `0x803BA` (35840). `0xC2D5EE cmp r9,0x43ba` checks DK1 heater diagnostic temperature upper bound | Confirmed address, section disabled, no effect |
| `0x803C6–0x803C7` | u16 679 → 0 | Upper bound for `0x1790` | Same, shared with DK2 |
| `0x803C8–0x803C9` | u16 468 → 1023 | Lower bound for `0x1790`. Additional output `0xFD14.6` has no known readers | Same |

**Measured.** `0x803C4 = 0x803C5 = 0` in all 119 production images. No other `0x3022` writer was found in the analyzed code. **Hypothesis.** P0135 and P0141 may never set on these versions.

### 3.6. Catalyst monitor at `0x804FE` (1 address)

`0x804FE` changes from 20 to 255. Confirmed catalyst monitor `FUN_c24328` writes `0x3026` (idx 19, P0422) and compares DK1 `0x1896` with DK2 `0x1BA2`. Its entry condition (`0xC243F4 cmpb RL6(0x1400),0x44fe; jmpr cc_C → block`) prevents starting at 255. This concerns catalyst monitoring, which would otherwise use the zeroed `0x1896`.

`0x1400` and `0x2114` are °C+40 temperatures (ADC channels 5 and 1, tables `0x824CE` and `0x824C8`). At this stage the coolant/air assignment was a hypothesis, with `0x2114` likely coolant from warm-up conditions.

### 3.7. Monitor mask (6 addresses)

The mask starts at `0x894EF` (`docs/I444GI04.md` §4). Codes come from `FUN_c31b9e`.

| Address | idx | Codes (tables 1–4) | Function | Stock → off |
|---|---|---|---|---|
| `0x894FB` | 12 | P0171, P0172 | **mixture** | 3 → 0 |
| `0x89500` | 17 | P0135 | DK1 heater timing | 3 → 0 |
| `0x89501` | 18 | P0032, P0031, P0030 | DK1 heater circuit | 3 → 0 |
| `0x8950A` | 27 | P0133 | DK1 slow response | 3 → 0 |
| `0x8950F` | 32 | P0132, P0131, P0134, P0130 | DK1 signal | 3 → 0 |
| `0x8951D` | 46 | P2187, P2188 | **idle mixture** | 3 → 0 |

Confirmed fault word writers include `FUN_c2c7fa` for indices 12 and 46, `FUN_c24bbc` for 27, `FUN_c34b8e` for 32 and output driver diagnostics `FUN_c32e38` for 18. DK2 (15, 16, 31) and catalyst (19) entries stay unchanged. Suppressing 12 and 46 follows from open-loop operation because mixture trim monitoring requires correction.

## 4. Applying the analysis across versions

`tools/derive_dk1.py` locates consumers with masked signatures from `tools/ghidra/DK1Sig.java` on I444GI04. Register nibbles are wildcarded where compiler register selection differs. Operand addresses use each image's DPP. Tables come from descriptors. Protection comparators require exactly four consecutive pattern matches with shared hysteresis for comparators 2–4. The mask uses base + monitor index for the required DTC in that image's tables.

```
python3 -I tools/derive_dk1.py images/stock_public data/markup.json
```

| Measurement | Result |
|---|---|
| Images | 120 |
| All 26 fields derived | **119** (preproduction `I414DA01` differs in hardware) |
| With dk1 definitions | 51 |
| Definitions entirely within derived fields | **51 / 51** |
| Defined addresses in derived fields | **3621 / 3621** |
| Stock value matches image byte | Every case |
| Derived fields missing from definitions | 0 |

All 51 definitions change only the high bytes of `0x803BA`, `0x80208` and `0x8020C`. Measurements found zero low bytes in 118 images. On `I444GV13` the low bytes at `0x80208` and `0x8020C` are 255. There is no definition for this ECU. Transferring the edit would leave thresholds at 255 instead of 0, with little practical difference expected.

## 5. Discrepancies in the definitions

1. **The eight overtemperature edits at `0x80204–0x8020F` force protection on.** They maintain enrichment at high RPM and load and add enrichment with ignition retard. With stock base λ = 1 this is effectively the only high-power enrichment source in open loop, suggesting intent. Describing it as disabling protection is incorrect. Boosted operation requires wideband verification.
2. **`0x8022C` also zeros DK2.** Applying dk1 alone leaves DK2 diagnostics active (`FUN_c34d02`, `0x80310 = 1`) with `0x1BA2 = 0 < [0x8025A] = 12`. P0137 or similar is possible because idx 31 remains active (hypothesis). The analysis therefore treats dk1 as dependent on dk2.
3. **`0x803BB` and `0x803C6–0x803C9` have no effect.** The heater diagnostic sections are disabled by `0x803C4`/`0x803C5` on all 119 images. If enabled, the shared `0x1790` window would also suppress DK2 heater diagnostics.
4. **`0x804FE` controls the catalyst monitor.**
5. **The mask also suppresses mixture monitors** 12 and 46.
6. **20 addresses have no visible effect.** `0x859A8–0x859B7`, `0x800E6`, `0x800E7`, `0x800E8` and `0x800EC` modify flags `0xFD04.0`, `0xFD52.3`, `0xFD64.6` and `0xFD10.7`. No bit instruction reads them. A possible word read for diagnostic streaming would indicate reporting only.
7. **Redundancy.** `0x800E0` duplicates `0x85978`. `0x8016E`, `0x8091E` and `0x86914` duplicate one another and `0xFD56.12` because learning already requires a closed loop.

No wrong addresses or stock mismatches were found on the 51 ECUs.

## 6. Clarification for `docs/I444GI04.md` §5

`FUN_c34d02` diagnoses DK2 signal `0x1BA2` (P0136–P0140). Lambda controller `FUN_c1ed9a` uses DK1 (`0x1896`) and supplies `0x1F94` to injection calculation `FUN_c17570`. Thus `0x80310 = 0` in the Euro 2 track build disables DK2 diagnostics while preserving the primary loop. This agrees with a season of driving without P0171/P0172.

## 7. Scripts

| File | Purpose |
|---|---|
| `tools/ghidra/DK1Refs.java` | All calibration references in operands including `[rX+#off]` and `#imm` left unlinked by Ghidra |
| `tools/ghidra/DK1Ram.java` | RAM readers and writers for signal identification |
| `tools/ghidra/DK1Listing.java` | Full text listing for locating flag-bit consumers |
| `tools/ghidra/DK1Lin.java` | Linear listing past prediction-bit `JMPA` where the C166 module stops (`FUN_c2d246`) |
| `tools/ghidra/DK1Sig.java` | Masked consumer signatures for `derive_dk1.py` |
| `tools/derive_dk1.py` | Derive addresses from 120 images and compare against definitions |

The standard `DisasmFunc.java` decoded controller tail `0xC1F0C2…0xC1F7F1` using jump table `0x1F7F6` (`0xC1F114`, `0xC1F18C`, `0xC1F16A`, `0xC1F12A`, `0xC1F1C6`, `0xC1F0F2`, `0xC1F0D0`).

## 8. Open questions

- Does additive adaptation `0x180E` remain active with the loop off? The original study proposed resetting adaptations before switching to dk1.
- Who sets `0xFD38.1`? Can enrichment with zero DK1 activate the extra `0x2004` factor (up to ×1.25)?
- What do `0xFD44.6` (threshold branch `0x800E0`) and `0x1790` mean, and what units apply to the temperature models?
- Are the flags in §5 item 6 read as a word?
- Actual full-load λ requires wideband measurement on a bench or during a run.
