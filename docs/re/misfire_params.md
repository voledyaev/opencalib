# M74 firmware analysis · misfires, fuel cutoff and cooling fan

English · [Русский](misfire_params.ru.md)

We independently checked the `misfire` set (14 addresses), `Ind_FuelOff` and `Ind_Vent` against `I444GI04` machine code, then extended the analysis to 120 stock files. As in `docs/I444GI04.md`, **confirmed** means traced in code, **measured** means checked on images or by calculation, **hypothesis** indicates indirect evidence and **unknown** marks an open question.

Reproduction command

```
uv run python -I tools/derive_misfire_params.py images/stock_public
```

Addresses are file offsets. Physical code addresses equal `0xC00000 + offset`. Calibration operands in listings are 16-bit DPP1 addresses (`0x44CA` corresponds to file offset `0x804CA`).

## Findings

| Addresses | Definition | Code | Verdict |
|---|---|---|---|
| `0x804CA–0x804CB` u16 | Cutoff “threshold” 6500 | **Hard injection cutoff**, unscaled RPM | Confirmed |
| `0x804CC–0x804CD` u16 | Cutoff “threshold” 6000 | **Soft limiter setpoint** (PI speed controller), unscaled RPM. Does not cut injection | Confirmed. Original interpretation incorrect |
| `0x80072` | Fan off 98 °C | Switch-off, °C + 40 | Confirmed |
| `0x80073` | Fan on 102 °C | Switch-on, °C + 40 | Confirmed |
| `0x801E4–0x801E7` u16 ×2 | 600 → 65535, 5600 → 0 | Misfire detector RPM window. An empty window suspends detection | Confirmed |
| `0x80658–0x80659` u16 | 3500 → 65535 | Adaptive correction window lower bound (upper bound `0x801E6`) | Confirmed |
| `0x8068C–0x8068D` u16 | 2200 → 0 | Second correction window upper bound (lower bound `0x801E4`) | Confirmed |
| `0x80656` | 3 → 0 | Bits 0 and 1 enable two corrections to the rotational irregularity signal | Confirmed |
| `0x89512–0x89516` | 3 → 0 | Monitor mask indices 35–39, P0300, P0301, P0303, P0304, P0302 | Confirmed |

The code confirms 20 of 20 addresses. None were refuted. The two u16 “cutoff” fields represent separate mechanisms. All three groups were derived on 119 of 120 images. Addresses matched all 51 images with definitions.

## Method and two tooling pitfalls

**Ghidra hides a reference to `0x804CA`.** Instruction `cmp r9,0x44ca` at `0xC3989C` immediately follows `extp 0x380,#1 ; mov r9,0x1c34`. The C166 module incorrectly assigns RAM `0xE004CA` to the comparison even though `extp #1` affects only `mov` (see `REVERSE.md`). Thus `data/re/I444GI04/e2_calib_xrefs.csv` contains `0x804CC` but omits `0x804CA`. `tools/ghidra/MFGrep.java` searches operand text and independently tracks `extp`.

**Prediction-bit JMPA is not decoded.** The second byte of C166SV2 `JMPA` is `cc<<4 | p`. The module understands only `p = 0` and stops at `EA x1 lo hi`, leaving subsequent and target code as data. On a project copy, `tools/ghidra/MFJmpa.java` marked each continuation and target. **Measured** coverage for `I444GI04` rose from 96,799 to 124,172 instructions. All 468 of 468 targets landed on instruction boundaries. The entire misfire detector (`0xC26DEC–0xC27FFD`) was in such a gap. The 4 bytes of `EA x1` remain undecoded. The high nibble of the second byte gives the condition.

The analysis below used a project copy with this coverage (`ghidra_work/MF/`).

## One count per RPM

**Confirmed.** `FUN_c1469c` at `0xC14B5C` writes engine speed to RAM `0x1C34` under `extp 0x380` using `37 497 600 / period`. The numerator combines byte `0x80004` = 40 with `0x000E4DE0` = 937,440. `calls 0xC4FFA2` multiplies 32×32. `0xC5EA16` divides by the period in RAM `0x214C/0x214E`. The same unscaled `0x1C34` supplies X to the interpolator on axis `0x84F2A` = 600…7750 (descriptor `0x81C88`, `0xC143E2`). Comparisons with `0x1C34` therefore use 1 RPM per unit.

**Hypothesis.** The constant fits a rotation-period timer running at 625 kHz (40 MHz / 64), since 37.5·10⁶ = 60 s × 625 kHz.

## Cutoff and governor at `0x804CA` and `0x804CC`

### Code

Periodic task `FUN_c07282` calls `FUN_c3976a` at `0xC073E6` to read both calibrations.

```
c397f2  jb   0xfd4e.0xa,…  /  jnb 0xfd4e.0xe,…   ; fault flags
c397fa  mov  r12,r9          ; flag set, fallback limit 2200…3700
c397fe  mov  r12,#0xffff     ; no flag, unlimited
c39802  cmp  r12,0x44cc      ; 0x804CC
c39806  jmpr cc_NC,…
c3980c  mov  0x18aa,r12      ; RAM 0x18AA = min(r12, [0x804CC])
c39812  mov  r9,0x44cc
c3981a  mov  0x18aa,r9
c3981e  add  r12,0x49d8      ; +400 (0x809D8), saturating
c39830  mov  0x1bc6,r12      ; second limit (fallback + 400)
…
c39886  jb   0xfdd2.0xd,set  ; external limit with hysteresis (below)
c3988e  cmp  r12,0x1c34      ; RPM > second limit → set
c39898  mov  r9,0x1c34
c3989c  cmp  r9,0x44ca       ; 0x804CA
c398a0  jmpr cc_ULE,clr      ; RPM <= 6500 → bit cleared
c398a2  bset 0xff10.6
c398a8  bmov 0xfd6e.5,0xff10.6   ; CUTOFF BIT
```

**`0x804CA` sets the hard injection cutoff.** Confirmed. Bit `fd6e.5` is set while RPM is **strictly above** the threshold. It clears as soon as RPM falls to or below it. The function recalculates it on each call without hysteresis for this threshold.

- Four interrupt handlers, `FUN_c05428`, `FUN_c05674`, `FUN_c058d0` and `FUN_c05b18`, serve one cylinder each. Before opening, `jb 0xfd6e.5` branches to a no-pulse path. It clears the output via `bclr` (`0xFFA4.4/.5/.6` and `0xFFA2.0`) and starts no pulse. The pulse path adds duration from RAM to the timer (`0x1334` for the first, `0x134E` for the second).
- At `0xC3D81A`, `FUN_c3d220` zeros RAM `0x195A` (cycle fuel) when `fd6e.5` is set. The handlers also withhold pulses for `0x195A < 20`.

**Strong hypothesis.** These are injector outputs. Fuel routine `FUN_c3d220` computes duration `0x1334` from a load/RPM map and zeros fuel on the same bit. This weighs against an ignition coil interpretation.

**`0x804CC` controls the soft limiter without cutting injection.** Confirmed. Only `FUN_c4356a` reads `0x18AA = min(limit, 6000)` at `0xC43576`.

```
c43576  mov r9,0x18aa
c4357e  sub r9,0x1c34        ; error = setpoint − RPM → RAM 0x13FE
c43590  movbz r10,0x49d3     ; P gain (0x809D3)
…                            ; integrator 0xC4C0/0xC4C2, I gain 0x809D2/0x809D6
c43744  mov 0x1458,r9        ; controller output
```

The controller activates when RPM exceeds the setpoint (error < 0). It disengages when speed drops more than 1000 (`0x809D4`) below the setpoint and the output reaches or exceeds the request (RAM `0x2360`), or when output saturates at `0xFFFF`. `FUN_c20000`, `FUN_c3a97e`, `FUN_c3e3b8` and handler `0xC41AD0` use output `0x1458` as an upper bound (`cmp …,0x1458` followed by minimum selection). The quantity could be torque, filling or throttle position. A torque/throttle request is a hypothesis.

On stock `I444GI04` the governor begins limiting above 6000 RPM. Injection cuts completely above 6500 RPM.

### Other injection cutoff paths in this routine

- **Fallback limit.** `FUN_c1d232` combines fault flags into `fd4e.a`/`fd4e.e`. The individual faults are unknown. In this mode, governor setpoint comes from table `0x82600` (2200…3700 RPM by RAM `0x2032`, limited by `0x80930` = 2500). Hard cutoff is setpoint + 400 (`0x809D8`). At standstill above 1450 RPM (`0x809FA` plus signed `0x80B3E`), one cylinder loses injection through `fd28.9`, checked only in the second handler. The code confirms the mechanism. A limp mode is a hypothesis.
- **External limit with hysteresis.** `fdd2.d` sets at RPM ≥ RAM `0x1B9E` and clears below `0x1B9E − 300` (`0x80AE2`). `FUN_c49eb8` at `0xC49F00` computes `0x1B9E = 50 × RAM byte 0x2317`. `FUN_c49d0a` and `FUN_c4b7c0` (`0xC4B84C`) write that byte from `0x80AC9` = 255 (12,750 RPM, effectively disabled). A third writer, `FUN_c49d90`, copies RAM `0x115C`. Its source is unknown, possibly stored configuration.

### Editing implications

- Consider **both** fields when raising limits. Increasing only `0x804CA` leaves the governor at `0x804CC`. Stock places the soft limit 500 below the hard limit (6000/6500). A third-party tune uses a 200 gap (6600/6800).
- A soft limit above the hard limit leaves no time for the governor to intervene before repeated cutoff.
- The original `opencalib` labels “threshold 1 / threshold 2” (`src/opencalib/params.py`) obscured the distinction between hard cutoff `0x804CA` and governor setpoint `0x804CC`.

## Fan thresholds `0x80072` and `0x80073`

### Code

`FUN_c07282` calls `FUN_c1d2d8` at `0xC0745A`.

```
c1d6d8  jnb  0xfd8a.4,…
c1d6dc  movb RL1,0x46e0       ; correction 2 °C (0x806E0), if fd8a.4
c1d6e2  movb RL1,#0           ; otherwise 0
c1d6e4  cmpb RL1,0x4072
c1d6ee  movb RL2,0x4072       ; RL2 = max([0x80072] − RL1, 0)  — OFF
c1d6f2  subb RL2,RL1
c1d6f4  cmpb RL1,0x4073
c1d6fe  movb RL3,0x4073       ; RL1 = max([0x80073] − RL1, 0)  — ON
c1d702  subb RL3,RL1
c1d704  movb RL1,RL3
…
c1d772  extp 0x380,#1
c1d776  cmpb RL1,0x2114       ; ON <= T ?
c1d77a  jmpr cc_UGT,…
c1d77c  bset 0xfd8a.1         ; switch on
c1d780  extp 0x380,#1
c1d784  cmpb RL2,0x2114       ; OFF < T ?
c1d788  jmpr cc_C,…
c1d78a  bclr 0xfd8a.1         ; switch off at T <= OFF
c1d78c  bmov 0xfd68.9,0xfd8a.1
```

**Confirmed.** `0x80073` switches on at T ≥ 142 = 102 °C. `0x80072` switches off at T ≤ 138 = 98 °C. The interval provides hysteresis. The definitions and `params.py` labels are correct.

With `fd8c.1` enabled, `fd8a.1`, sensor fault `fd60.7` or `fd8a.3` sets `fd28.2` after delay `0x8006F`. `FUN_c45ebe` at `0xC45ED4` activates the output through `FUN_c08caa(4, 0xFF)`.

Correction `0x806E0` = 2 °C is subtracted from both thresholds while `fd8a.4` is set (RAM `0x1400` > `0x806E4` and RAM `0x1FC4` < `0x806E1` for longer than `0x806E8`). A hot stationary vehicle is a hypothesis (`0x1400` air temperature and `0x1FC4` speed). The fan then switches 2 °C earlier than configured.

### Second stage

**Confirmed.** A second channel in the same function uses `0x806E3` = 144 (104 °C on) and `0x806E2` = 139 (99 °C off). Hysteresis on `fd8a.2` leads after a delay to `fd28.8` and `FUN_c08caa(6, …)` (`0xC45FF0`). `FUN_c20000` accounts for both loads (`0x805EA` and `0x806EE`). Whether this drives another fan or a second speed remains unknown. `Ind_Vent` edits only the first channel. Lowering its thresholds below those of the second stage retains the stock order of engagement.

Emergency activation at `0x80B51` (70 °C) under fault flags (`0xC1D2EC`) is disabled in stock. Enable byte `0x80B4C` = 1 fails the `> 1` condition.

<a id="смещение-40"></a>

### The −40 offset

**Confirmed.** The comparisons use RAM `0x2114` directly. This coolant temperature byte also supplies X for tables with axis codes 5…155 in steps of 10 (`0x85142`, temperature-dependent reference speeds associated with idle, descriptors `0x81D30` and `0x81D2A`). `FUN_c2f6d8` writes it at `0xC2F71A`. Table `0x85310` converts ADC 0…1023 to a byte. Outside 20…1000 the code substitutes `0x8063B` = 50, or 10 °C.

Call site `0xC2F700` loads pointer `0x64C8`. With working DPP1 `0x320` this selects descriptor `0x824C8`. It defines 33 u16 ADC points at `0x852CE` and 33 u8 temperatures at `0x85310`.

**Measured by calculation.** With a single pull-up of approximately 2.1 kΩ, the ADC-to-byte table reproduces the standard VAZ sensor curve (3520 Ω at 20 °C, 1459 Ω at 40 °C, 177 Ω at 100 °C) as bytes 60, 80 and 140 within ±1 °C using offset −40. The actual ECU resistor has not been measured.

## Misfires

### Detector operation

Analysis of `FUN_c26c76` and continuation `0xC26DEC–0xC27FFD` confirms the following sequence. `FUN_c06f3a` calls the routine at `0xC06FD2` once per cylinder, with cylinder number in RAM `0x22CD`.

- Crankshaft segment durations (RAM `0x15D8`, `0x15DA`, `0x15DE` and `0x15E0`) determine rotational irregularity.
- Two corrections apply. The set contains their window and enable fields.
- A result ≥ threshold RAM `0x1898` (`FUN_c239de` at `0xC24200`) indicates a misfire. Code at `0xC27CDA–0xC27DC8` uses bits 0–3 of RAM `0x1126` for individual cylinders and bit 4 for any cylinder.
- `FUN_c289c2` masks `0x1126` with byte `0x803F2` (= `0xFF`), counts per-cylinder misfires and handles diagnostics (`FUN_c2850a`, `FUN_c2883a`).

Flag `fd46.2` suspends detection. It forces a no-misfire decision (`0xC27C92`, `mov r12,#0`), prevents correction learning at `0xC27A6E`, `0xC27B06` and `0xC27B20` and skips evaluation in `FUN_c2850a` and `FUN_c29154`.

### Set addresses

**Detector RPM window `0x801E4` / `0x801E6`.** Confirmed in `FUN_c16792` (`0xC16816`, `0xC1682E`) and variant `FUN_c3b8c6` (`0xC3B95E`, `0xC3B976`).

```
c16812  mov r12,0x1c34
c16816  cmp r12,0x41e6     ; RPM < 5600 → r8.a
c1682a  mov r12,0x1c34
c1682e  cmp r12,0x41e4     ; RPM > 600  → r8.d
…
c1691a  jnb r8.a,c16978
c1691e  jnb r8.d,c16978
c16978  bset 0xfd84.0      ; outside window, detector suspended
c1697e  bmov 0xfd46.2,0xfd84.0
```

RAM `0x1654` selects the variant at `0xC06FF0`. Equality to 1 selects `FUN_c3d964` → `FUN_c3b8c6`, otherwise `FUN_c17b58` → `FUN_c16792`. Both read `0x801E4/0x801E6` and write `fd46.2`. Either replacement (65535 / 0) **independently** empties the window and suspends detection at all speeds. Byte search and `MFGrep` found no other readers. The change affects only misfire processing and status bits in RAM `0x20FA`.

**Adaptive correction window `0x80658`.** Confirmed at `0xC26CC2`.

```
c26cbe  mov r9,0x1c34
c26cc2  cmp r9,0x4658      ; RPM > 3500
c26cc6  jmpr cc_ULE,clr
c26ccc  mov r9,0x1c34
c26cd0  cmp r9,0x41e6      ; and < 5600 (0x801E6)
c26cdc  bmov r8.d,…        ; window 3500…5600
```

`r8.d` permits learning at `0xC27A76` and subtraction at `0xC27B54` together with `fd9e.1`. A value of 65535 empties the window.

**Second correction window `0x8068C`.** Confirmed at `0xC27C58`.

```
c27c46  jnb 0xfd9e.6,zero
c27c4e  mov r12,0x1c34
c27c52  cmp r12,0x41e4     ; RPM > 600 (0x801E4)
c27c58  cmp r12,0x468c     ; and < 2200
c27c5e  jb  0xfd10.b,zero
c27c62  mov r12,r9         ; add correction
c27c66  mov r12,#0
```

A value of 0 empties the window.

**Correction enable `0x80656`.** Confirmed. `movb RL7,0x4656 ; jnb r7.1` → `fd9e.6` (`0xC279DE`) and `movb RL7,0x4656 ; jnb r7.0` → `fd9e.1` (`0xC27A40`). Stock 3 enables both. Zero disables both.

**Monitor mask `0x89512–0x89516`, indices 35–39.** See `docs/I444GI04.md` §4 for the mechanism, which was not reanalyzed. Tables `0x89572`/`0x89616` give 35 → P0363/P0300, 36 → P1301/P0301, 37 → P1303/P0303, 38 → P1304/P0304 and 39 → P1302/P0302.

### Effect of the disable set

Code confirms redundancy. The `0x801E4/0x801E6` window suspends detection at all speeds. Misfires are no longer registered and adaptation stops learning. The mask suppresses P0300–P0304. Edits at `0x80656`, `0x80658` and `0x8068C` disable corrections on an already suspended detector without affecting the result.

### Does misfire detection cut injection?

**Unknown.** No such path appeared in the analyzed code. All pulse inhibition flags and their writers were identified for each of the four injector handlers.

| Flag | Writer | Meaning |
|---|---|---|
| `fd6e.5` (all four) | `FUN_c3976a` | RPM cutoff above |
| `fd76.4` (all four) | Multiple sites | Shared flag, possibly “engine stationary” |
| `fd6a.b`, `fd6a.7`, `fd6a.4`, `fd6e.6` | `FUN_c35880` from `fd26.x`/`fd22.8` | Cylinder shutoff via counters including `0x2184` with threshold `0x80888`. Handlers `FUN_c04d08`/`FUN_c04e4a` compare port output to command (`bcmp 0xff84.3,0xfd12.7`) to set inputs. Possible output stage open or short circuit |
| `fd74.8`, `fd74.3`, `fd74.0`, `fd78.1` | `0xC078B4` | Cylinder skip pattern from table `0x8AF68` enabled by `0x8092E` (0 in stock). Purpose unknown |
| `fd28.9` (second handler) | `FUN_c3976a` | Stationary fallback mode described above |

None is written by the misfire subsystem (`FUN_c26c76`, `0xC26DEC`, `FUN_c289c2`, `FUN_c2850a`, `FUN_c2883a`, `FUN_c29154`). No path was found from results `0x1126`, `0x1B3A` or bits `fd24`, `fd62` and `fd30.8` to fuel or these flags. P0363 (“misfire detected, fueling disabled”) appears in the code tables, so the design may have included such a response. Incomplete coverage prevents ruling it out.

## Other versions

`tools/derive_misfire_params.py` derives the common cutoff bit in four injector handlers, its writer and thresholds, fan thresholds and roles from temperature comparisons, misfire detector and correction windows, enable byte and mask and monitor indices for P0300–P0304. It compares each image's code-derived results against definitions.

Measured on 120 images from `images/stock_public`.

| Group | Derived | Defined | Matched | Mismatched |
|---|---|---|---|---|
| Cutoff and governor | 119 | 51 | 51 | 0 |
| Fan including roles | 119 | 51 | 51 | 0 |
| Misfire (8 fields + 5 mask bytes) | 119 | 51 | 51 | 0 |

Only preproduction `I414DA01` lacked the recognized layout. Its hardware differs (see `docs/CHECKSUM.md`).

- **Addresses vary.** Definitions reuse addresses for all 52 M74 ECUs, correctly for the 51 checked. Undefined `I465XX01` (21126, automatic) shifts by 2 bytes. Cutoff pair `0x804CC/0x804CE`, fan `0x80074/0x80075`, window `0x801E6/0x801E8`, `A` `0x8065A`, `B` `0x8068E` and `C` `0x80658`. Standard offsets there yield values such as 16 and −40/−8 °C. The P0300–P0304 mask is `0x8955C–0x89560` in 29 images and `0x8137F–0x81383` on `I464GJ06_NFR`.
- **Second cutoff pair.** On 29 images (`I455A*`, `I465AG*`, `I465AH06`, `I465XX01`, `I474*`, `I475*`), hard and soft limits come from one of two pairs, normally `0x804CA/0x804CC` and `0x82370/0x8236E` = 4200/4000. Selection depends on `fd76.4` (meaning unknown here) and byte `0x81322`. It equals 1 on 13 images (`I474*`, `I475M*`), including defined `I474DD05`. The definitions leave the second pair unchanged. Increasing `Ind_FuelOff` cannot override that mode if active while driving. Its actual operating conditions remain unknown.
- **Second misfire correction window.** On 90 images window `B` is followed by `[B2, B3]` (`0x81300/0x81302`, `0x81312/0x81314`, `0x8131E/0x81320` and others). Stock windows are 4000…5300 on 54 images and empty at 7000/7000 on 36. The definitions omit this window. The earlier `0x801E4/0x801E6` condition already suspends detection.
- **Stock values.** RPM pairs are 6200/6000 (30 images), 6500/6000 (59), 6600/6300 (19), 6500/6200 (8), 7000/7000, 7500/7200 and 7500/7300. Fan pairs are 98/102 °C (110), 95/99 (6) and 96/100 (3).
- The cutoff bit varies by version (`fd6e.5`, `fd6e.1`, `fd6e.f`, `fd7a.2` and others). Transfer only by matching code structure.

## Discrepancies in the definitions

1. **`Ind_FuelOff` semantics.** The original two “cutoff” labels obscured a hard injection cutoff without hysteresis (`0x804CA`) and a PI speed controller setpoint (`0x804CC`) that never cuts injection itself. Addresses and unscaled RPM units are correct.
2. **Missing fields.** The second pair (`0x82370/0x8236E`) on `I474*` and `I475M*` may affect cutoff edits under unknown conditions. Omitting the second misfire correction window on 90 versions does not affect suspension.
3. Shared M74 offsets work for 51 verified ECUs. `I465XX01` shows why extensions outside the database require stock verification, as enforced by the tool.
4. The older statement in `docs/I444GI04.md` §6 about computed access to `0x804CA` was incorrect. Ghidra's `extp` handling hid the direct reference at `0xC3989C`.

## Scripts

| Script | Purpose |
|---|---|
| `tools/ghidra/MFGrep.java` | Search operand text with active `extp` tracking to avoid incorrect Ghidra C166 references after `extp #1` |
| `tools/ghidra/MFJmpa.java` | Decode paths after unsupported prediction-bit `JMPA` (`EA x1`). Requires a project without `-readOnly` |
| `tools/derive_misfire_params.py` | Derive addresses across all images and compare with definitions |

Run Ghidra scripts on a project copy as described in `docs/REVERSE.md`.
