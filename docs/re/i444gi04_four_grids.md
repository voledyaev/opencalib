# Four signed maps in I444GI04

English · [Русский](i444gi04_four_grids.ru.md)

| Cell start | Descriptors in file | CALLS addresses | X axis / Y axis | s8 values |
|---|---|---|---|---|
| 0x84772 | 0x81D04 | C14538 | 0x84C62 / 0x84C40 | −28…45 |
| 0x848B6 | 0x81CFA, 0x81DD2 | C14500, C158C8 | 0x84C62 / 0x84C40 | −28…45 |
| 0x849FA | 0x81CF0, 0x81DC8 | C144D8, C158A4 | 0x849DA / 0x849B8 | −20…39 |
| 0x84C82 | 0x81CE6, 0x81DBE | C1451C, C158E4 | 0x84C62 / 0x84C40 | −28…45 |

At each call R12 points to a ten-byte descriptor. Loads under EXTP 0x380 put working value 0x1D68 in R13 and [engine speed 0x1C34](misfire_params.md) in R14. The descriptor contains axis lengths at +0/+4, near axis pointers at +2/+6 and the cell pointer at +8. Runtime pages are DPP1=0x320 for the descriptor and DPP0=0x321 for its fields. All seven sites call 0xC16022. Proximity to the data can mislead. Although axis 0x84752 immediately precedes the cells at 0x84772, the code selects 0x84C62.

The axes are read as unsigned words. Sixteen X rows correspond to codes 450…2700 in steps of 150. The interpretation of 0x1D68 as load remains hypothetical. Sixteen Y columns correspond to 640…6000 rpm. During interpolation 0xC16072 multiplies the row index by the column count. The next byte holds the adjacent column. The cc_SGE comparisons at 0xC160AE, 0xC160DE and 0xC16114 and MOVBS sign extension in both directions establish that cells are signed. In the stock image 73 cells are negative. Arrays 0x848B6 and 0x84C82 are byte-identical in stock form but have separate addresses and selection branches.

Routines 0xC144AA and 0xC15876 keep the result in RL6. After other calculations both sign-extend it, add a correction, clamp against calibrations 0x80024 and 0x80036 and call 0xC145B8. They write the limited result to RAM 0x133A at 0xC145B0 and 0xC1595C. The path from this byte to four hardware phase events is described below.

For the exact stock SHA, the catalog displays four read-only tables with units only on the engine speed axis. The donor file changes all 1024 cells. Compared as s8, the differences are +2…6, +2…5, +1…6 and +2…6 raw units respectively. Donor comparison alone cannot establish a physical unit.

```sh
uv run python tools/audit_i444gi04_four_grids.py --donor images/I444GI04_donor_tune.bin
uv run opencalib map images/I444GI04_stock.bin 0x84772
```

For an independent instruction listing use `tools/ghidra/AuditI444FourGrids.java`. In Ghidra 12.1.4 with the C166 module import the stock BIN as `C166:LE:16:default` at base 0xC00000. The probe checks the SHA and decodes interpolator and consumer instructions without emulation or hardware.

## From the working byte to four phase events

The stock calculation at 0xC21EDC forms the signed difference `s8[0x133A] − s8[0x19EC]`, clamps it to −128…127 and stores it in local byte +0x11. At 0xC2252A a set FD12.14 selects byte 0x133A itself and a clear bit selects another value. At 0xC22542 the code stores the selection in 0x1CD2 and caps it at the value from +0x11. The result goes to 0x1933. After signed addition of 0x803FB (0 stock), saturation and mode-dependent limits, 0x2162 holds a common starting value for four channels.

The code then applies channel-specific corrections. When enabled, it loads bytes 0x195D…0x1960 into local fields. Otherwise the fields receive zeros. These unsigned values are subtracted from the corresponding individual requests. The [mixture control analysis](dk1.md) notes the same four bytes and hypothesizes a link to knock. At 0xC225C8…0xC22792 the direction is confirmed. A positive correction of this kind reduces the individual request.

| Individual s8 | Byte subtracted | Base phase | RAM result | Register address on transfer at 0xC05DCE |
|---|---|---:|---|---|
| 0x1C20 | 0x195D | 144 | 0x1FC6 | 0xFE60 |
| 0x1C02 | 0x195E | 384 | 0x1F92 | 0xFE64 |
| 0x1BE8 | 0x195F | 624 | 0x1FAA | 0xFE66 |
| 0x1BCE | 0x1960 | 864 | 0x1F62 | 0xFE62 |

Each phase word equals the base phase minus the individual signed byte minus the common term in local slot +2, also stored at 0x2160. For base 144 the code adds 960 if the result is negative. With corrections unchanged and no saturation, a one-unit increase in the individual request advances the hardware event by one phase unit. Register assignments apply to the specified branch. Other operating modes assign them differently.

**Angular scale.** Software counter 0x22C4 has two synchronization phases, 0 and 480 (0xC06414, 0xC06454). At 0xC06770…0xC06782 position counter 0x1840 advances by one and phase advances by eight. In the same handler a remainder of 3 when dividing position by 30 triggers updates to the rotation segment duration history and [cylinder number 0x22CD](misfire_params.md). The four phases are spaced 30 × 8 = 240 units apart over a complete cycle of 960. For a four-cylinder four-stroke engine, 720° of crankshaft rotation per cycle gives **0.75° per phase unit**. This scale applies to a phase change on this branch. Active limits may prevent a change in a map cell from affecting the final phase.

The code establishes that the four maps contribute to a request to advance a synchronized event. The specific coil controlled by the output, the edge that triggers the spark and the zero point relative to TDC remain unidentified. An individual cell therefore cannot be presented as the final ignition advance in degrees before TDC.

The static probe `tools/ghidra/AuditI444PhaseConsumer.java` checks the exact SHA and decodes selected instructions. Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
project_dir=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project_dir" phase -import images/I444GI04_stock.bin -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 -processor C166:LE:16:default -scriptPath tools/ghidra -postScript AuditI444PhaseConsumer.java
```

## Map selection

In the stock dispatcher at 0xC15D14…0xC15E40 byte 0x1CC6 receives a state code. Values 0, 4, 10 and 11 lead to 0xC144AA via 0xC1442C. Values 1, 5 and 7 lead to 0xC15876 via 0xC157D4. Codes 2, 3, 6, 8 and 9 lead to 0xC1416E. The table covers the first two routines. The first matching row takes priority.

| Condition at selection | 0xC144AA | 0xC15876 |
|---|---|---|
| FD12.14 set | Reuse previous byte 0x133A and proceed to limiter | Same |
| FD5E.10 or FD08.1 set | 0x849FA | 0x849FA |
| FD5C.3 set | 0x84772 | Continue to next row |
| FD30.13 and FD56.12 both set | 0x848B6 | 0x848B6 |
| Other combinations | 0x84C82 | 0x84C82 |

Each call interpolates only the selected map. The stock cells of 0x848B6 and 0x84C82 match, but their addresses and selection conditions differ. FD56.12 also participates in the [upstream oxygen sensor loop](dk1.md). Naming the map requires accounting for the second condition FD30.13 and higher-priority branches. The dispatcher alone cannot identify the physical meaning of every state. The flag combinations describe local logic. Their frequency and reachability on an engine were not measured.

**Correction after selection.** Every map branch computes two additional values. The branch reusing 0x133A skips both while retaining the common limiter. The auxiliary grids have separate cells and axes. Their descriptors in both routines point to the same respective data.

| Role and data | Row and column axes | Descriptors / direct calls |
|---|---|---|
| Weight 0x8A370, 8×8 u8, 0…255 | X 0x8A360, u16, working input 0x1D68. Y 0x8A34E, u16, engine speed | 0x81CDC, 0x81DB4 / 0xC14552, 0xC158FE |
| Correction term 0x8A3C2, 8×8 s8, −15…27 | X 0x8A3BA, u8 from 0x1400. Y 0x8A3B1, u8 from 0x2114 (coolant). The table stores raw temperature codes | 0x81D0E, 0x81DDC / 0xC1456E, 0xC1591A |

The code performs a signed multiplication of the two extended grid results followed by an arithmetic right shift by 8. This gives `floor(weight × term / 256)` even for a negative product. The result is added to the signed base value and the low byte goes to the limiter. Each of the eight stock weight rows is constant across engine speed, with values 0, 0, 0, 71, 163, 255, 255, 255. The interpolator handles positions between rows. The working input therefore affects the temperature term even at identical temperatures. The [temperature encoding](dk1.md) of the inputs is confirmed. Identifying the specific sensor for 0x1400 requires separate verification.

**X input.** The code contains four aligned direct writes to word 0x1D68 with an immediate EXTP 0x380 prefix. At 0xC037F4 and 0xC1572C the stock initial word 2700 comes from 0x8002C. At 0xC1727A the source is word 0x133C, R13 or R12. At 0xC3CCB4 bit R8.14 selects the calculated word stored at 0x1EC2 or another value in R14. This branch also copies the word to 0x1AA6. This calculated, mode-dependent input also appears in [load checks](dk2.md). These assignments leave its physical unit unknown.

Run `python3 tools/audit_i444gi04_grid_selection.py` from the project root. It checks the exact SHA, decodes branches and seven map references, compares all 128 combinations (64 per routine) against the priority table and checks the additional arithmetic. A negative control inverts one branch in a copy of the bytes and must fail the same selection check. The script also checks state code routing, axes, data addresses, the four direct X writes and overlaps between the two correction grids and other entries in the current catalog. Run `AuditI444GridCorrections.java` with the preceding Ghidra command by replacing the postScript name. It checks instruction width and signedness inside the interpolators and result handling at both calls.
