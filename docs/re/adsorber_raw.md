# Canister purge and raw groups · firmware verification

English · [Русский](adsorber_raw.ru.md)

This audit checked the 61-address canister purge set (`functions.adsorber` for `I444GI04`) and `raw` groups for immobilizer, brake, clutch, throttle, “throttle ADC” and pressure. It analyzed `I444GI04` machine code, derived addresses independently on 120 stock images and compared them with the definitions.

Evidence labels follow `docs/I444GI04.md`. **Confirmed** means traced in code, **measured** means checked on images, **hypothesis** indicates structural or indirect evidence, and **unknown** marks an unresolved question. Addresses are file offsets. DPP translates 16-bit operands as in `docs/I444GI04.md` §2, for example `0x44B7` → `0x804B7`, `0x1FA4` → `0x85FA4` and `0xA724` → `0x8A724`.

Reproduction command

```
uv run python -I tools/derive_adsorber_raw.py images/stock_public
```

`tools/ghidra/ADSListing.java` exports the complete text listing used for all excerpts below.

## Findings

| Group | I444GI04 addresses | Code interpretation | Address | Effect of defined replacement |
|---|---|---|---|---|
| Purge map | `0x85FAC–0x85FE3` (56) | Rows 1…7 of 8×8 purge valve duty map `0x85FA4` | Confirmed | Depends on `0x804B7`. Row 0 stays intact |
| Purge enable | `0x804B7` | Purge enable flag | Confirmed | 1 → 0 disables purge in code |
| Purge monitors | `0x89526`, `0x89527` | Mask idx 55 (P0441), 56 (P0443/0444/0458/0459) | Confirmed | 3 → 0 suppresses codes |
| Purge thresholds | `0x800EA`, `0x800EB` | Two temperature thresholds in `FUN_c29d0a` | Confirmed | **Disable interpretation refuted.** 255 removes a delay |
| Immobilizer | `0x8081B` | Immobilizer enabled | Confirmed | No replacement pair. Zero removes key authorization |
| | `0x804B6` | Includes immobilizer authorization in `FUN_c1ac48` | Read confirmed, interpretation hypothetical | — |
| | `0x8952C` ×2 | Mask idx 61, P1570 | Confirmed | Duplicate address |
| Brake | `0x80890` | Allows brake to zero accelerator request | Mechanism confirmed | — |
| | `0x8951E` | Mask idx 47, P0504 | Confirmed | — |
| Clutch | `0x8099C` | Clutch signal source selection | Read confirmed, meaning hypothetical | — |
| | `0x80A8A` | Clutch enable (0 holds flag clear) | Confirmed | — |
| | `0x89523` | Mask idx 52, P0830 | Confirmed | — |
| Throttle | `0x8A724–0x8A7A3` (128) | 2D 8×8 i16 throttle target rise step | Confirmed | — |
| “Throttle ADC” | `0x8992C–0x8994B` (32) | 1D 16×u16 pedal-to-throttle target curve, unrelated to ADC calibration | Confirmed | — |
| Pressure | `0x8952E` | Mask idx 63, P0522/P0523 (oil pressure sensor) | Confirmed for I444GI04 | — |

Code confirms all 230 unique addresses in `I444GI04` (61 + 169 in `raw`). No address was refuted. One replacement interpretation was refuted. `0x800EA/0x800EB = 255` relaxes a condition. Zeroing 56 map bytes alone cannot disable the function and leaves row 0 active on 16 defined images.

Across the 120 images (§4), addresses were derived for 119, excluding preproduction `I414DA01`. Every identified address with a definition matched. Two categories have definitions without identified consumers, pressure on 21 images and throttle tables on 15.

## 1. Canister purge

### Purge function `FUN_c1de1c`

Confirmed call from main loop `FUN_c07282` at `0xC07456`.

```
c1de28  jnb  0xfd66.0xd,0xc1de48       ; purge disabled -> 0
c1de2c  mov  r12,#0x5f50               ; descriptor 0x81F50
c1de34  mov  r13,0x1d68                ; X: load (RAM, axis as at 0x84752)
c1de3c  mov  r14,0x1c34                ; Y: RPM
c1de40  calls 0xc1642c                 ; 2D u16 axes / u8 values
c1de44  movb RL6,RL4
...
c1de48  movb RL6,#0x0
c1de4a  movbz r1,RL6
c1de4c  shl  r1,#0x7                   ; rate limiting follows
...                                    ; steps 0x80818 (up) / 0x80816 (down)
c1df70  mov  0x13a0,r7                 ; valve duty cycle
...
c1dfc0  movb RL6,0x44b7                ; 0x804B7
c1dfc4  jmpr cc_EQ,0xc1dfe8
...
c1dfe8  bclr 0xfd66.0xd                ; clear purge enable
c1dfea  mov  0xc104,ZEROS              ; reset timers
c1dfee  mov  0xc102,ZEROS
```

Descriptor `0x81F50` (`08 00 | 94 1F | 08 00 | 82 1F | A4 1F`) defines a 2D map. X has 8 points at `0x85F94` (330…2700), Y has 8 at `0x85F82` (1250…5370 RPM), and the 8×8 u8 data occupy `0x85FA4–0x85FE3`. This is the map in `data/maps/I444GI04.json`. RPM input `0x1C34` is confirmed by 17 interpolators using axis `0x84730` (600…7500). Load input `0x1D68` remains a hypothesis based on 7 calls with axis `0x84752` (`docs/I444GI04.md` §3).

There is no known reader of `0x13A0`. Neither direct references nor the 16-bit value occur elsewhere in code. Valve duty is a hypothesis based on the u8 load × RPM map, gradual rise and decay and separate enable.

### Map `0x85FA4` and the 56 bytes at `0x85FAC–0x85FE3`

Confirmed rows ix = 1…7 use `value[ix*8+iy]`. The last data byte is `0x85FE3`, with `0x85FE4` outside the map. Axes `0x85F82–0x85FA3` and the descriptor remain untouched. The set **excludes row ix = 0** (`0x85FA4–0x85FAB`, load ≤ 330).

With `0x804B7` enabled, zeroing these rows alone leaves purge active. On I444GI04 row 0 contains 8. Load up to 330 (idle and engine braking) gives 8. Up to 390 the result interpolates from 8 to 0. **Measured.** Row 0 is nonzero in 37 of 119 images. Of those, 16 have definitions (`I444GI04`, `GO09`, `GQ10` and `GS10` contain eights, `I464AD04 … GI05`, `GJ06` and `GK07` contain 20…67, `I464SG03` contains 21…44). With `0x804B7 = 0` the initial `jnb 0xfd66.0xd` prevents map calculation, making the map edits redundant.

### Enable `0x804B7`

A full code-bank byte search confirms the only read at `0xC1DFC0`. Zero clears `fd66.d`. The only `bset 0xfd66.0xd` is `0xC1E026` after the flag check in that branch. The next pass skips the map, targets zero duty and reduces output toward zero in steps of `0x80816`. The 1 → 0 transition disables the purge calculation.

### Monitor mask `0x89526` and `0x89527`

Earlier checks confirmed indices 55 and 56 of mask `0x894EF`. Tables starting at `0x89572` give P0441 for idx 55 and P0459, P0458, P0444 and P0443 for idx 56. This audit did not repeat those checks.

### Thresholds `0x800EA` and `0x800EB` in `FUN_c29d0a`

Confirmed reads follow.

```
c29e9a  movb RL2,0x1fa8                ; temperature A, °C+40
c29e9e  cmpb RL2,0x40eb                ; 0x800EB = 130 (90 °C)
c29ea2  jmpr cc_ULE,0xc29eb8
c29ea8  movb RL3,0x1400                ; temperature B, °C+40
c29eac  cmpb RL3,0x40ea                ; 0x800EA = 100 (60 °C)
c29eb0  jmpr cc_ULE,0xc29eb8
c29eb2  bmov r12.0xf,0xfda2.0x8        ; both above -> delay required
c29eb6  jmpr cc_UC,0xc29ebc
c29eb8  bmov r12.0xf,0xfd3e.0x3        ; otherwise -> immediate
```

`fda2.8` requires `fd3e.3` to persist for at least `0x800E9` = 92 cycles (`0xC29E76`–`0xC29E92`). Thus `fda2.8` is stricter. At `0x800EA/0x800EB = 255`, `u8 > 255` is impossible and `fd3e.3` always wins. **255 removes the hot-engine delay.** The disable interpretation is refuted.

**Strong hypothesis.** `0x1FA8` and `0x1400` are °C+40 temperatures written by sensor conversion routines `FUN_c2eea0` and `FUN_c2f722`. ADC `0x1488` feeds `0x1400` via thermistor table `0x824CE` (165…0). Which variable represents intake air temperature remains unknown here.

`FUN_c29d0a` outputs `fd56.c` (`0xC2A088`). `FUN_c1de1c` uses it to enable purge (`0xC1DFF4`). Mixture and idle routines `FUN_c14232`, `FUN_c144aa`, `FUN_c15876`, `FUN_c15964` and `FUN_c15ac4` substitute neutral `0x80` for a map when `fd30.d && fd56.c`. This may freeze adaptation during purge (hypothesis). Diagnostics `FUN_c31bde` also read the flag. Thus `0x800EA/EB` affects other paths by allowing the hot-engine condition 92 cycles earlier. The vehicle effect is unknown.

## 2. Immobilizer

### Authorization field `0x8081B`

Seven confirmed reads follow one pattern. Four are in analyzed code (`0xC4CA0A`, `0xC4CB6E` in `FUN_c4c9ec`, `0xC4D884` and `0xC4D92C`). `DisasmFunc.java` decoded the remaining three at `0xC4DED2`, `0xC4DFE2` and `0xC4E024` in state machine branches through jump table `jmpi [r12+#0x225a]`.

```
c4ca0a  movb RL1,0x481b                ; 0x8081B
c4ca0e  jmpr cc_EQ,0xc4ca1c            ; 0 -> immediate permission
c4ca14  movb RL2,0x113e                ; otherwise check attempt count
c4ca18  cmpb RL2,#0x5
c4ca1a  jmpr cc_NC,0xc4ca36            ; >= 5 -> deny (bclr fd6a.8)
c4ca1c  bset 0xfd6a.0x8                ; start authorization
```

`fd6a.8` is confirmed as start authorization. When clear, `FUN_c17570` at `0xC17AF4` and `FUN_c3d220` at `0xC3D816` zero fuel at `0x195A`. Normal authorization follows successful communication at `0xC4CB30`. **A zero at `0x8081B` removes the immobilizer start interlock.** Stock is 1. This field is for inspection only.

### `0x804B6`

Read confirmed in `FUN_c1ac48` at `0xC1AC4A`. At 1, the `fd6e.f` logic includes missing authorization (`!fd6a.8`) for over 300 cycles. Immobilizer routines also set `fd6e.f` on successful communication. Readers include diagnostics and `FUN_c45ebe`, which switches output 7 (`calls 0xc08caa` with 0xFF/0). Immobilizer status indication is a hypothesis. No effect on starting was found in code. Output 7's precise function remains unknown.

### `0x8952C`

Confirmed mask idx 61, P1570 (only in table three), class 5. The definitions duplicate the address (`Index_Immo = [525494, 526363, 562476, 562476]`).

## 3. Brake, clutch, throttle and pressure

### Brake · `0x80890` and `0x8951E`

`0x8951E` is confirmed mask idx 47, P0504 (brake switch contact disagreement).

`0x80890` has a confirmed mechanism in pedal routine `FUN_c3f164`, which writes `0x2032` and runs from the main loop at `0xC07360`.

```
c3fcc0  movb RL7,0x4890                ; 0x80890
c3fcc4  cmpb RL7,#0x0
c3fcc6  jmpr cc_ULE,0xc3fcd4           ; 0 -> keep pedal value
c3fcc8  jnb  0xfd7a.0xc,0xc3fcd4       ; brake released -> keep value
c3fccc  jnb  r8.0x6,0xc3fcd4
c3fcd0  mov  r12,#0x0                  ; pedal := 0
...
c3fd38  mov  0x2032,r14                ; pedal position 0…50000
```

`FUN_c35f2c` forms `fd7a.c` from two filtered discrete inputs (`fd30.a`, `fd24.8`, AND/OR selected by `0x80AB4`) and CAN bit `0x305E.0`. Two contacts and disagreement monitor P0504 strongly suggest the brake switch. Thus `0x80890 ≠ 0` gives brake priority over the accelerator, zeroing pedal request during braking subject to `r8.6`. This last condition (from `0xC3F684`, `r8.d | r8.c | fd3e.a`) is only partly understood.

### Clutch · `0x8099C`, `0x80A8A` and `0x89523`

`0x89523` is confirmed mask idx 52, P0830 (clutch pedal sensor circuit).

At `0x80A8A`, zero unconditionally clears the final flag (`bclr r12.15`, confirmed in `FUN_c3e868` at `0xC3F094`). The flag goes to `fd58.6` and `fd64.e`. Readers include the main loop near `0x80998`, `FUN_c1469c`, `FUN_c20000` and `FUN_c227d4`. Stock is 1.

The same routine reads `0x8099C` at `0xC3E878`. The confirmed test `r8.c = (0x8099C > 0)` affects source selection at `0xC3F05A`–`0xC3F084` between direct `r12.15`, `r8.a` when `0x80A62 ≠ 0`, and `fddc.3`. Stock is 0. The interpretation “clutch depressed” remains hypothetical.

### Throttle · `0x8A724–0x8A7A3`

Confirmed 2D 8×8 **i16** data. Descriptor `0x82554` (`08 00 | 14 A7 | 08 00 | 02 A7 | 24 A7`) references X `0x8A714` (1500…15000), Y `0x8A702` (600…3500) and 128 bytes of data matching the defined range exactly. `FUN_c3879a` reads through interpolator `FUN_c382f0` with u16 axes and signed data comparison.

```
c388d4  mov  r12,#0x656e               ; pedal curve (below)
c388dc  mov  r13,0x2032                ; pedal
c388e0  calls 0xc1908e                 ; -> target r9
...
c389f8  sub  r14,r7                    ; delta from previous target 0xC36A
c389fc  jmpr cc_N,0xc38a22
c38a02  mov  r12,#0x6554               ; rise table 0x8A724
c38a0a  mov  r13,0x1bec                ; X
c38a12  mov  r14,0x1c34                ; Y: RPM
c38a16  calls 0xc382f0
c38a26  mov  r12,#0x655e               ; fall table 0x8A7C8 (-500/-2500)
...
c38a52  cmp  r12,r1                    ; |delta| > step -> previous + step
...
c38ab0  mov  0x1206,r7                 ; limited target
```

This limits throttle target slew rate. `0x8A724` supplies opening steps (628…1811 in the first row, falling to 10…200 in the last rows). The closing table `0x8A7C8` is absent from the definitions. Y is confirmed RPM. X `0x1BEC` averages or selects between two channels with a ±5000 disagreement check (`FUN_c2f774`). Actual throttle position from two throttle position sensors is a hypothesis.

This table tunes response to rapid pedal movement. It contains no enable/disable flags.

### “Throttle ADC” · `0x8992C–0x8994B`

Confirmed 1D 16×u16 data. Descriptor `0x8256E` (`10 00 | 0C 99 | 2C 99`) uses axis `0x8990C` (0, 250, 400, 500, 1000…25000, 50000) and data `0x8992C` (0, 250, 400, 500, 669, 844…20000, 50000). Input `0x2032` is pedal position 0…50000 (`(ADC − 0x8074A)·50000/0x80608` in `FUN_c190f8`, ADC channels 3/4 from `FUN_c07282`). Output is the throttle target before rate limiting. This **pedal-to-throttle curve** lies below the diagonal. A pedal value of 30% (15000) gives 18.5% (9250). The “throttle ADC” label incorrectly suggests sensor calibration. The pedal interpretation is a strong hypothesis because the code uses this quantity to generate the throttle request.

**Measured storage formats.** The original `ADC_DZ` occupies 128 bytes as 16 doubles (0.0, 250.0, … 50000.0). Each matches a u16 at `0x8992C`. In `data/markup.json` this gives 32 addresses (16 × u16). Doubles are the definitions' internal stock storage format. Likewise `DZ_Stok` (64 × i32) matches 64 u16 values at `0x8A724` element by element.

### Pressure · `0x8952E`

I444GI04 has confirmed mask idx 63, P0523 (table 1), P0522 (table 2), class 5, oil pressure sensor. A usable pressure monitor is absent at the defined address in 21 images (§5).

## 4. Extending the analysis to other versions

For each image, `tools/derive_adsorber_raw.py` uses the following checks.

1. Derive DPP from initialization as in `verify_checksum.py`.
2. **Purge map and enable.** Match `FUN_c1de1c` structure (`mov r12,#descriptor; mov r13,[X]; mov r14,[Y]; calls; movb RL6,RL4; …; movbz rN,RL6; shl rN,#7`, N wildcarded). Recover descriptor, map and axes. Enable is the first `movb RL6,[calibration]; jmpr cc_EQ` after the call.
3. **EA/EB thresholds.** Two calibration `cmpb` and `jmpr cc_ULE` pairs under EXTP followed by `bmov r12.15`.
4. **Mask and code tables.** Match `FUN_c32918` (`movb RL1,[r12+#mask]`) and `FUN_c31b9e` (four `mov r4,[r13+#table]`). Select each mask index by matching its P-code (P0441, P0443/44/58/59, P1570, P0504, P0830, P0522/23).
5. **Immobilizer.** Identify reads matching `movb RL1,[x]`, `jmpr` and `bset <bit>`. The permission bit is wildcarded but must agree across reads. For `0x804B6` check `cmpb #1; jmpr cc_NE; bmovn r8.15,<same bit>`.
6. **Brake and clutch.** Match `FUN_c3f164` and `FUN_c3e868` patterns, requiring the same register for `movb RLn` and `cmpb RLn,#0`.
7. **Throttle.** Identify the limiter by `jmpr cc_N` and two identical branches with identical inputs. The pedal call is the last 1D call within `0x200` preceding bytes.

Measured across 120 images in `images/stock_public`, 51 with definitions.

| Item | In code | Checked against definitions | Matched | Defined without consumer |
|---|---|---|---|---|
| Purge map (set bounds) | 119 | 51 | 51 | 0 |
| Purge enable | 119 | 51 | 51 | 0 |
| Thresholds EA/EB | 119 | 51 | 51 | 0 |
| Masks P0441, P0443, P1570, P0504, P0830 | 119 | 51 | 51 | 0 |
| Mask P0522/23 | 96 | 30 | 30 | **21** |
| Immobilizer `0x8081B`, `0x804B6` | 119 | 51 | 51 | 0 |
| Brake `0x80890` | 119 | 51 | 51 | 0 |
| Clutch `0x8099C`, `0x80A8A` | 119 | 51 | 51 | 0 |
| Throttle 8×8 | 62 | 36 | 36 | **15** |
| Pedal curve | 60 | 36 | 36 | **15** |

Nothing matched preproduction `I414DA01`, which uses a different layout (see `docs/CHECKSUM.md`).

Addresses vary even though definitions use nearly constant offsets. Map starts include `0x85FAC`, `0x85FAA` and `0x85BAC`. Enable uses `0x804B7`/`0x804B9`, immobilizer `0x8081B`/`0x8081D` and mask `0x894EF` or `0x89539`, with `0x8135C` (DPP1) on `I464GJ06_NFR`. Variants differing from the templates occur outside the database. Every defined address with an identified consumer matched code.

97 images have 82 entries and 22 have 63. The shorter layout processes indices 0…61 (`cmpb RL1,#0x3d` after increment at `0xC31428` on `I444CB02`). The longer layout processes 0…80 (`cmp r8,#0x50` at `0xC329D8`).

## 5. Discrepancies in the definitions

1. **`0x800EA/0x800EB = 255` relaxes the hot-engine condition** (§1). Flag `fd56.c` also serves other paths. Purge is disabled by `0x804B7`, making the two threshold edits unnecessary.
2. **The map is only partly zeroed.** The set starts at the second row. On 16 defined images, row zero (load ≤ X₀, idle) remains nonzero and active. The map edit alone is insufficient and redundant with `0x804B7 = 0`.
3. **The pressure field falls outside the array on 20 defined images.** In 63-entry versions (`I414DB02…DE07`, `I444CB02…CE08`, `I444GF01`, `GG02`, `I484DD01`, `DE06`, `DE08`, `DG01`, `DH01`, `GF02` and `GG03`) the definitions give `0x8952E`, index 63. The array ends at 62 and code processes 0…61. The byte (2) belongs to other data. On `I444CI07` index 63 exists but has no codes and contains 0. Do not write to these locations as mask entries.
4. **No throttle table consumer was found on 15 defined images** (`I464AD04 … GK07`, `I464SG03`, `I474DD05`, `I484AC05`, `I484AD06`). No 16-bit pointer to the defined address or adjacent axes exists anywhere in these images, and the I444GI04 limiter pattern is absent. Table contents match I444GI04. Actual use remains unknown. On `I474DD05` the “throttle ADC” address `0x8992A` points at axis values (0, 250, 400, 500, 1000 …). The curve (… 669, 844 …) starts 32 bytes later, suggesting a 32-byte definition error.
5. **The “throttle ADC” label is incorrect.** This is the pedal curve (§3). The definitions omit axis `0x8990C` and paired closing table `0x8A7C8`.
6. The immobilizer group duplicates `0x8952C`.

## 6. Implications for the editor

- **Canister purge.** The study proposed a minimal purge-disable set of `0x804B7` 1 → 0 and P0441/P0443 masks (`0x89526`, `0x89527`) 3 → 0. Leave the map alone, omit `0x800EA/EB` and derive offsets separately per image (§4).
- **Immobilizer.** Inspection only. Warn that `0x8081B = 0` removes anti-theft protection by allowing fuel without normal key authorization. Leave `0x804B6` and P1570 untouched without a complete understanding.
- **Brake.** P0504 can use normal monitor handling. Keep `0x80890` (brake priority) read-only. The drag racing hypothesis that `0x80890 = 0` could preserve throttle under braking removes a protective function and has not been verified on a vehicle.
- **Clutch.** Treat P0830 as a monitor. Keep `0x80A8A` and `0x8099C` read-only. RPM and fuel functions depend on the flag and analysis remains incomplete.
- **Throttle and pedal curve.** Display as calibration maps with axes (`0x8A714`/`0x8A702`, `0x8990C`) and paired closing table `0x8A7C8`. Preserve the curve endpoints (0 → 0, 50000 → 50000).
- **Pressure.** Accept P0522/23 only when the image tables assign those codes to the index. The 63-entry layout lacks this field.

## 7. Open questions

- Which routine reads `0x13A0`, the proposed purge output?
- Which of `0x1FA8` and `0x1400` is intake air temperature? What supplies limiter X input `0x1BEC`?
- What does output 7 control (`fd6e.f`, `0x804B6`)?
- What does `r8.6` mean in the brake override, and what is the complete meaning of the clutch flag?
- Are the throttle and pedal tables used in the `I464` family, `I474DD05` and `I484AC05/AD06`?
