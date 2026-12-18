# I444GI04 · Per-cylinder misfire weighting and limits of the adjacent map analysis

English · [Русский](i444gi04_cylinder_weights.ru.md)

**The verified label for `0x887F4` is “Event weight in the per-cylinder misfire accumulator”.** Cylinder number and event mask determine which of four accumulators receives the interpolation result. For `0x87446` the evidence supports “Result passed to E01797 inside the detector”. The next read of this RAM cell remains unknown. Both maps use calculated signal `E01D68` on the X axis, with mode-dependent selection. Its physical meaning and scale remain open.

## 0x887F4 · From map to accumulators

At `C23A04…C23A20` the code passes descriptor `0x821D6` and coordinates from `E01D68` and `E01C34` to interpolator `C1642C`. The 16×16 grid contains bytes 19…254. Byte RL4 is stored in `E01499`. At `C28CCA…C28CE2` the program combines detector event byte `E01126` with `E01A72`, applies the ROM mask at `0x803F2` and stores the resulting mask in `E01B3A`. A zero mask skips the addition. The [misfire analysis](misfire_params.md) explains how `E01126` relates to the detector's per-cylinder decision.

| Number in E022CD | Required mask bit | Read E01499 (CPU) | Add (CPU) | RAM word |
|---:|---:|---|---|---|
| 0 | 0 | C28CFE | C28D06 | E01584 |
| 1 | 1 | C28D38 | C28D40 | E01A5E |
| 2 | 2 | C28D66 | C28D6E | E01D56 |
| 3 | 3 | C28D98 | C28DA0 | E02118 |

All four branches also check their own enable conditions. On a passing branch `MOVBZ` zero-extends the map byte and `ADD` adds it to the 16-bit word. There is no saturation or carry into a separate high word. The accumulator therefore increases by the event weight, which can differ from one. After the addition `C28DA4` calls `C2883A`, which sums the four words using 16-bit operations. Overflow discards the upper bits. The low word then goes to `E0209C`. This chain alone cannot establish that any specific accumulator value sets a fault code.

## 0x87446 · Why a similar ROM address refers to another table

At `C26CE0…C26CFC` the same interpolator uses descriptor `0x822A0`. Its result is written as one byte under `EXTP 0x380` to `E01797`. The only other even-aligned occurrence of literal `0x1797` in the entire stock file is at offset `0x82386`. This is a field in another curve's descriptor. `C2C3AC` loads address `0x6384` and `C2C3B6` calls `C35794`. The descriptor specifies length 6 and near pointers `0x1797` and `0x179D`. With DPP0=0x321 they resolve to ROM `0x85797` (nodes 20, 70, 80, 90, 95, 100) and `0x8579D`. This reference does not read the 16×16 result.

The search covered all four high-bit combinations of the 16-bit address for offsets `0x1797` and `0x1796`. A word read starting one byte earlier could include the target as its high byte. The extra matches `0x5796` and `0x9796` occur in the operand of far call `C155D4` and in ROM bytes at `0x8A186`. Code up to file offset `0x70000` was also checked for `MOV/MOVB [Rw+#off]` in both directions and `MOV Rw,#imm` with bases from `0x1780` through `0x1797`, including high-bit variants. This window yielded no candidates. More distant bases, computed pointers, block transfers and external observers remain outside the search.

### What happens to R4 after the E01797 write

`C26CFC` reads RL4 to write RAM. From the next instruction to the first full overwrite of R4, the analysis covered 475 reachable instructions. Every path ends at `C26E7A` (MOV R4,R14), `C27434` or `C27700` (both MOV R4,R7). Coverage includes the jump `C26DE8 → C26FB4` and continuation from `C276F6`. Before the overwrite no path reads the remaining bytes of R4, even via RL4 or RH4, calls another routine or exits with the original R4. Subsequent use of the RAM copy remains unresolved.

The [Ghidra script](../../tools/ghidra/VerifyI444CylinderR4.java) follows both paths of conditional branches, accounts for the prediction bit in two JMPA instructions and checks p-code inputs and outputs per register byte. The store at `C26CFC` itself serves as the control read. Run from the project root.

```sh
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" cylr4 -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444CylinderR4.java -deleteProject
```

## Shared X input

At `C3CC64…C3CCA2` a working word is multiplied by a factor from the stack. The code extracts product bits 15…30, subtracts a correction with a lower bound of zero, multiplies the difference by a second factor and extracts bits 17…31. It stores the result in `E01EC2`. At `C3CCA6` a set R8.14 routes it to `E01D68` and `E01AA6`. When clear, the bit selects another word from R14.

Elsewhere, `C17250…C1727A` selects `E0133C` whenever it differs from `0xFFFF`. At `0xFFFF` the choice depends on byte `0x803FA` and bit `FD54.3`. This stock image has a byte value of one. A set bit preserves `0xFFFF` itself, while a clear bit selects R13. This refines the conditions for two previously identified [writes to the input](i444gi04_four_grids.md). The formula, mode selection and link to the map scale are verified. The trace has yet to reach a physically identified sensor or calibrated measurement. There is no basis for labeling this axis in percent, pressure or mass units.

## Verification

`python3 tools/audit_i444gi04_cylinder_weights.py` checks the full stock SHA, two descriptors, four read/add pairs, eight decoded ranges and address variants. On image copies, 13 negative controls modify specific operands, branches, a descriptor or calibration, or add a false reference. A separate positive control injects an indexed load with base `0x5790` into memory and verifies that the scanner finds it.

Reproduce listings in Ghidra 12.1.4 with C166 at base `0xC00000` via `tools/ghidra/ListAt.java` using `0xc23a04 8 0xc28cca 62 0xc2883a 20 0xc26ce0 8 0xc2c3ac 8 0xc1724c 17 0xc3cc64 28`. Every address here applies to this one stock I444GI04 image.
