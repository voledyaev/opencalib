# M74 diagnostic monitors · deriving the layout from code and checking definitions

English · [Русский](monitors.ru.md)

The monitor mask, DTC tables and class property tables were derived from each firmware's machine code independently of the definitions. Every defined address inside the mask was checked against that layout.

Run this command to reproduce the analysis. Add `-v` to list all monitors per image.

```
python3 -I tools/derive_monitors.py images/stock_public
```

See `data/re/monitors_layout.csv` for per-image results.

## ECU behavior

The reference is `I444GI04`. Generate listings with `tools/ghidra/FuncDump.java` at `0xc32918 0xc31b9e 0xc31c10 0xc325cc 0xc327ea 0xc31d86 0xc30396`.

### Dispatcher, mask and monitor count

**Confirmed.** `FUN_c32918`, called from `FUN_c07d50`, runs two loops with RAM counters `0xA5E4` / `0xADA5`.

```
c32942  movbz r12,0x25e4            ; c2 fc e4 25
c32946  movb  RL1,[r12+#0x94ef]     ; f4 2c ef 94   mask, DPP2 -> 0x894EF
c3294a  jmpr  cc_EQ,0xc329cc        ; 2d 40         zero -> skip processing
...
c329cc  extp 0x2,#0x2 ; subb 0x25e4,ONES ; movbz r8,0x25e4
c329d8  cmp  r8,#0x50 ; jmpr cc_SLE  ; idx = 0..80
```

Each iteration compares current monitor status `0xE03000+2*idx` (r8) with the previous copy `0xAD00+2*idx` (r9). A rising edge of bit 0 calls `FUN_c32030` (fault appeared), a falling edge calls `FUN_c325cc` (fault cleared), and bit 1 calls `FUN_c327ea`. The second loop checks the same mask before processing bits 8–11. **The dispatcher processes 81 monitors (0…80).** Code tables have 82 entries, with index 81 outside the loop. All N=81 versions use counter `0xA5E4` and terminate with `cmp r8,#0x50`.

**A zero mask suppresses fault handling while the test continues.** Checks write status independently of the mask. The checksum routine `FUN_c03f6a` always sets the bit in `0xE03000+2*49`. Code confirms that `FUN_c31c10` and `FUN_c31d86`, called by the same dispatcher, read the mask class. For class 0 the class tables prevent confirmation and code storage. There are no confirmation counters, code or lamp for this case.

### Index-to-code translation and selector

`FUN_c31b9e` is confirmed through calls from `FUN_c3147e` and `FUN_c31d86`.

```
c31b9e  mov   r1,r12 ; movbz r12,RL1
c31ba2  extp  0x2,#1 ; movb RL2,[r12+#0x296b]   selector, RAM 0xA96B+idx
c31baa  jnb   r2.0 -> ... mov r4,[r13+#0x9572]  bit 0 -> table 0x89572
c31bb8  jnb   r2.1 -> ... mov r4,[r13+#0x9616]  bit 1 -> 0x89616
c31bc6  jnb   r2.2 -> ... mov r4,[r13+#0x96ba]  bit 2 -> 0x896BA
c31bd4                 mov r4,[r13+#0x975e]     else  -> 0x8975E
```

One RAM selector byte per monitor chooses the code within a group, such as open circuit, short to ground or short to supply. Static analysis cannot establish the runtime selection. The report lists all codes from the four tables for each monitor. The writer of `0xA96B+idx` is unknown and unnecessary for the definitions.

On confirmation, `FUN_c31d86` writes the translated code to `0xE02438` if that location is zero and the monitor index to `0xE023E3`. Listing `c31e02–c31e28` confirms this first confirmed code record.

### Eight class tables of 22 bytes each

A mask byte is the class index into eight 22-byte tables. On `I444GI04` these occupy page `0x31C` at file offset `0x70012` with stride `0x16`. Seven use `extp 0x31c,#1 ; movb Rb,[Rw+#off]` with `off` equal to `0x28`, `0x3E`, `0x54`, `0x6A`, `0x80`, `0x96` or `0xAC`. The eighth (`+0x12`) uses a register base (`mov r14,#0x12 ; add r14,r12 ; extp r15` in `c31e30`). Section 4 of `docs/I444GI04.md` lists five, omitting `+0x12`, `+0x6A` and `+0x80`.

**Measured. All eight tables are byte-identical across 119 analyzed images.** Later versions use page `0x31C`. Early versions store the same tables among calibrations at `0x8952E`, with reads `movb …,[Rw+#0x9544]` through `#0x95C8` and `mov r14,#0x952E`.

| Offset (page 0x31C) | Class 0 | Class 3 | Class 4 | Class 5 | Use |
|---|---|---|---|---|---|
| `+0x12` | 2 | 1 | 1 | 2 | On confirmation 1 or 3 sets bit 3 of `0xA7D1+idx`. Other values clear it (`c31e30–c31e82`) |
| `+0x28` | 0 | 2 | 1 | 2 | Confirmation counter `0xAF2C+idx` mode. 2 counts events within the cycle (`FUN_c325cc`, `FUN_c327ea`, `FUN_c31c10`). 1 counts driving cycles in `FUN_c31d86`. Zero count confirms the fault (bits 0 and 1 in `0xA7D1`, code stored). Mode 0 does neither |
| `+0x3E` | 255 | 3 | 5 | 3 | Initial value or limit of `0xAF2C+idx` |
| `+0x54` | 1 | 2 | 2 | 2 | Mode of `0xA540+idx` (2 by event, 1 by cycle). Reaching zero clears bit 3 of `0xA7D1` and reloads `0xAF2C` |
| `+0x6A` | 12 | 3 | 3 | 3 | `0xA540+idx` on confirmation |
| `+0x80` | 0 | 1 | 1 | 1 | Read at `0xC3247A`. Purpose unknown |
| `+0x96` | 2 | 3 | 3 | 3 | Auto-clear counter `0xA875+idx` mode. 2/3 load from `+0xAC` when a fault disappears. 2 counts and clears via `FUN_c31510` in `FUN_c31c10`. 1 does the same in `FUN_c31d86` |
| `+0xAC` | 2 | 40 | 40 | 40 | Auto-clear counter value |

- **Confirmed.** Classes 3 and 4 differ in `+0x28` and `+0x3E`. Class 3 takes 3 events to confirm and class 4 takes 5 driving cycles. Class 5 differs from 3 only in `+0x12`.
- **Strong hypothesis.** Bit 3 of `0xA7D1+idx` requests the check-engine lamp. `FUN_c30396` scans all 81 monitors. If any has bit 3 or 4 set, it sets `0xFDB2.3–5` and `0xFF10.6`. This resembles lamp control. It would mean **class 5 leaves the lamp off**. The class 5 codes in `I444GI04` fit this interpretation. P1602 (supply), P0627–29 (fuel pump), P1640 (EEPROM), P0615–17 (starter relay), P1570 (immobilizer) and P0522/23 (oil pressure) are unrelated to emissions.
- **Measured.** Classes 1, 2 and 6–21 exist in the tables but never appear in the 119 masks. Only 0, 3, 4 and 5 occur.

Restore the original class from the stock file for that version. Neighboring entries can mislead. Even the same monitor (idx 32, P0130–34) has class 3 in 60 versions and class 4 in 59.

## Layouts by version

`tools/derive_monitors.py` identifies these structures in every image.

1. **Mask.** Dispatcher pattern `C2 FC cc cc F4 2C mm mm 2D` (movbz r12,[counter], movb RL1,[r12+#mask], jmpr cc_EQ) occurs exactly twice per version, once per loop with identical mask. Translate the 16-bit address using the working DPP derived from initialization (`verify_checksum.dpp_layout`).
2. **Count.** The first loop ends with `25 8F cc cc` (subb [counter],ONES), followed by `C2 Fn cc cc 46 Fn NN 00 BD` on later versions (movbz, cmp Rw,#N, jmpr cc_SLE) or `F3 Fn cc cc 47 Fn NN 00 FD` on early versions (movb, cmpb RL,#N, jmpr cc_ULE). The count is N+1.
3. **Four code tables and selector.** Match the entire translation routine using `RE_TRANS`. All versions use identical registers and exactly one match per image.
4. **Class tables.** Locate the page referenced with all seven offsets, or seven addresses at stride `0x16` near the mask on early versions. The eighth starts `0x16` earlier.

| Mask | N | Code tables | Stride | Class tables | Images | With definitions |
|---|---|---|---|---|---|---|
| `0x894EF` | 81 | `0x89572` `0x89616` `0x896BA` `0x8975E` | `0xA4` | `0x70012` | 65 | 28 (+ `L464AF06`, see below) |
| `0x89539` | 81 | `0x89590` `0x89634` `0x896D8` `0x8977C` | `0xA4` | `0x70012` | 29 | 1 |
| `0x894EF` | 62 | `0x8960A` `0x89688` `0x89706` `0x89784` | `0x7E` | `0x8952E` | 22 | 20 |
| `0x894EF` | 81 | `0x89546` `0x895EA` `0x8968E` `0x89732` | `0xA4` | `0x70012` | 2 | 2 |
| **`0x8135C`** | 81 | `0x89520` `0x895C4` `0x89668` `0x8970C` | `0xA4` | `0x70012` | 1 (`I464GJ06_NFR`) | 0 |

Coverage is **119 of 120**. Preproduction `I414DA01` has different hardware. Neither the dispatcher nor translation routine occurs in this form. Its layout is unknown.

Family with N=62 includes `I414D*`, `I444C*` (except `I444CI07`), `I444GF01`,
`I444GG02`, `I484DD01`, `I484DE0x`, `I484DG01`, `I484DH01`, `I484GF0x`,
`I484GG03`. Family `0x89539`: `I455A*`, `I465AG*`, `I465AH06`,
`I465XX01`, `I474*`, `I475*`. `0x89546`: `I484AC05`, `I484AD06`.

On `I464GJ06_NFR` the mask is in DPP1 (16-bit `0x535C` → file `0x8135C`). Offset `0x894EF` holds unrelated data.

### Independent check using P0601

Read the P0601 monitor index from the checksum result store (`or [0x3000+2*idx],Rn` under `extp 0x380` in the routine identified by `tools/verify_checksum.py`), then look for 0x0601 in the derived tables.

**Measured. In 119 of 119 images, 0x0601 occurs exactly at index 49 and the checksum check writes that index.** The layouts agree across all five families.

### P0601 disabled in 15 versions

Confirmed from a zero byte at index 49 in the code-derived mask.

- All 10 versions originally listed in `docs/CHECKSUM.md`, namely `I464AC03`, `I464SG03`, `I464SG04`, `I464SN02_NFR`, `I465AH01`, `I465GH01`, `I465XX01`, `I474GG05`, `I484GW18` and `L464AF06`.
- **4 more with a matching checksum field**, namely `I444GV13`, `I455AEK3`, `I455GDT4` and `I475MA02`. `verify_checksum.py` only seeks a cause for mismatches.
- **`I464GJ06_NFR`** was originally unexplained in `docs/CHECKSUM.md` (field `3D34`, calculated `1609`). P0601 is also disabled here. The original `verify_checksum.p0601_monitor` only accepted `0x88000–0x8C000` and missed the mask at `0x8135C`. `I465AI01` and `I484DH01` remain unexplained with P0601 enabled (class 4).

## Definitions compared with code

51 images have definitions. A further entry `L646AF06` in `data/markup.json` has transposed digits in `L464AF06`. All 176 `stock` values match image `L464AF06` by measurement. The analysis below covers 52 ECUs.

Every function and raw group address in the derived mask was matched to the monitor index and code tables of the same version. Every `stock` value matches the image byte and every `off` is 0.

| Group | idx | Codes derived from firmware | ECUs | Verdict |
|---|---|---|---|---|
| dk2 | 15 | P0141 | 52 | Confirmed |
| dk2 | 16 | P0036/37/38 | 52 | Confirmed |
| dk2 | 19 | P0422 | 52 | Confirmed |
| dk2 | 31 | P0136/37/38/40 | 52 | Confirmed |
| dk1 | 12 | P0171/P0172 | 52 | Confirmed (fuel trim monitoring, see below) |
| dk1 | 17 | P0135 | 52 | Confirmed |
| dk1 | 18 | P0030/31/32 | 52 | Confirmed |
| dk1 | 27 | P0133 | 52 | Confirmed |
| dk1 | 32 | P0130/31/32/34 | 52 | Confirmed |
| dk1 | 46 | P2187/P2188 | 52 | Confirmed (idle trim) |
| misfire | 35 | P0300/P0363 | 52 | Confirmed |
| misfire | 36–39 | P0301–P0304 (+P1301–P1304) | 52 | Confirmed |
| adsorber | 55 | P0441 | 52 | Confirmed |
| adsorber | 56 | P0443/44/58/59 (in `I414DB02`, `I414DC03`, `I444CB02`, `I444CC03` without P0443) | 52 | Confirmed |
| raw brake | 47 | P0504 | 52 | Confirmed as this monitor's mask byte |
| raw clutch | 52 | P0830 | 52 | Confirmed as this monitor's mask byte |
| raw immo | 61 | P1570 | 52 (address appears twice) | Confirmed as this monitor's mask byte |
| raw pressure | 63 | P0522/P0523 | 31 | Confirmed as this monitor's mask byte |
| raw pressure | 63 | no codes, class 0 | 1 (`I444CI07`) | Unused monitor |
| raw pressure | — | **outside mask** | 20 (family N=62) | Refuted, see below |

Totals for function sets are 52 × 17 = 884 confirmed addresses. Raw groups contain 187 confirmed mask addresses with codes, 1 unused monitor and 20 refuted assignments. Definitions use the correct version-specific mask across all represented families (`0x894EF`, `0x89539`, N=62).

**All 52 dk2 sets affect exactly indices 15, 16, 19 and 31** (P0141, P0036–38, P0422, P0136–40). They leave unrelated monitors alone. Stock `I444GV13` (Granta 8V, 2023) already has zeros at those four indices plus 33, 34, 48, 49, 55 and 60. The Euro 2 build `I444GI04_EVRO2_track.bin` and a third-party tune differ from stock at precisely these four mask bytes.

## Errors and discrepancies in the definitions

1. **`raw.pressure` points outside the monitor mask in 20 early versions.** In the defined 62-monitor family (`I414D*`, `I444C*`, `I444GF01`, `I444GG02`, `I484D*`, `I484GF02`, `I484GG03`), `0x8952E` lies beyond the mask (`0x894EF + 63`). It is the first byte of class table `+0x12` (class 0), read by `mov r14,#0x952E ; add r14,r6 ; movb RL6,[r14]` (`0xC3005C` and `0xC3094E` on `I414DC03`). The offset was copied from later versions where idx 63 means P0522/P0523. The assignment is refuted.
2. **The dk2 set is incomplete for `I474DD05`.** Monitor 65 (P0421, warm-up catalyst efficiency) remains enabled at class 5. A trigger with the catalyst removed would store a code. Under the hypothesis above, class 5 leaves the lamp off. The mask byte and codes were measured. Actual triggering on the vehicle is unknown. Versions without definitions also need checks for idx 65 (P0420/P0421) and 66 (P2270/P2271, downstream signal stuck).
   - idx 65 enabled on `I465AGK4`, `I465AGK5`, `I465AH01` (P0420),
     `I465AH06`, `I465XX01`, `I474*`, `I475*`;
   - idx 66 enabled on `I464SN02_NFR`, `I465AGK4/5`, `I465AH01`,
     `I465AH06`, `I465AI01`, `I465GH01`, `I465XX01`, `I466AIK2`,
     `I466GIK2`, `I475DB04`, `I475DC06`, `I485GJ06`.
   Four indices are insufficient for those versions.
3. **`L646AF06` is a typo for `L464AF06`.** The entry carries `checked: false`.
4. **dk1 also suppresses fuel trim diagnostics** P0171/P0172 (idx 12) and P2187/P2188 (idx 46). This is consistent with disabled upstream regulation. If regulation stays active, mixture diagnostics are lost.

## Historical structural search failure in `src/opencalib/dtc.py`

**Measured** by running `find_layout(data, None)` on all images. The original structural search failed on every one. In 97 cases it found incorrect masks and tables. In 22 it found nothing (N=62 with stride `0x7E`). On `I444GI04` it returned tables at `0x89550…` and mask `0x894CD`, shifted by 17 entries. The heuristic requiring ≥25% `0xFFFF` and P-codes passed a window 34 bytes before the real table and subsequent shifted windows at stride `0xA4`. The assumption that mask = table − `0x83` also failed. The gap was `0x57` for the `0x89539` family and `I484AC05`, while `I464GJ06_NFR` used a different window entirely. `KNOWN["I444GI04"]["count"] = 82` exceeded the 81 monitors in the loop.

The proposed replacement derives the layout from code as in `tools/derive_monitors.py`.

1. Get the DPP layout from `dpp_layout` as in `verify_checksum.py`.
2. Find every match for `rb"\xc2\xfc(..)\xf4\x2c(..)\x2d"` in `data[:0x80000]`. Require the same mask at both sites and map through DPP pages 0x320–0x323.
3. Within `0x100` bytes after the mask match, derive `count = N + 1` from the dispatcher tail using this pattern.

```python
pattern = (rb"\x25\x8f"+cnt+
   rb"(?:\xc2[\xf0-\xff]"+cnt+rb"\x46[\xf0-\xff](..)\xbd|\xf3[\xf0-\xff]"+cnt+
   rb"\x47[\xf0-\xff](.)\x00\xfd)")
```

4. Require exactly one `RE_TRANS` match, translate the four addresses via DPP and check equal strides and `stride/2 == count+1`.
5. When the checksum check is identifiable, its P0601 index must yield 0x0601 in the tables. Reject the layout on mismatch.
6. Use “derived from code” confidence instead of EXPERIMENTAL. Return `None` with an explanation on failure. Remove the `0xFFFF` heuristic entirely because it never gave a correct result.
7. Set `count = 81` in `KNOWN` for `I444GI04` or remove that entry. Code derivation yields the same layout.

The same fix was required in `verify_checksum.p0601_monitor` because the `0x88000–0x8C000` window excluded `I464GJ06_NFR` (mask `0x8135C`).

## Open questions

- Which routine writes selector `0xA96B+idx`, and under which conditions does a monitor select each table?
- What does table `+0x80` do at `0xC3247A`?
- Does bit 3 of `0xA7D1+idx` request the lamp? The path from `0xFF10.6` to a lamp output has not been traced.
- The `I414DA01` layout remains unknown.
