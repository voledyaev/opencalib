# M74K · Execution of the DK1 curve and bit switches

English · [Русский](m74k_dk1_followup.ru.md)

Continue with [controller enable conditions and coefficient F40C4](m74k_permission.md).

Tests ran on 2026-10-21 with `I428RF09` and `I429RF02`. Results are in `data/re/m74k_dk1_followup/`. Run `tools/verify_m74k_followup.py` to reproduce them. Before execution the runner verifies SHA-256, compares all imported image memory with the local `.bin` and checks the `C166:LE:16:default` language.

Each image had 1048 cases covering 8 BMOV/BMOVN tests, 8 diagnostic branch tests, 8 signal switch outputs and 1024 interpolator runs. The tests execute isolated machine instructions via Ghidra p-code. They omit the engine, ADC, scheduler and peripherals. The full set remains unverified on a physical ECU.

## BMOV/BMOVN model error

In the installed module C166, the N/Z flags were calculated from the previous destination bit. According to the Siemens manual, they depend on the source bit, including that of BMOVN before the inversion. Source: [C166 Instruction Set Manual v1.2, pages 45–46](https://docs.rs-online.com/da93/0900766b8002e07f.pdf#page=45).

Both instructions are tested on all four combinations of the source bit and previous destination bit. The result of the transfer and preservation of all other bits are also checked. The patch raised the pass count from 4/8 to 8/8. The initial failure is saved as `module_before_patch.txt`. Correction is `tools/ghidra/c166-bitmove.patch`. It is applied to the installed module, SLEIGH is recompiled. The retests are performed in the new Ghidra processes.

Without a fix, you cannot trust the p-code branch immediately after BMOV/BMOVN. The text of the instructions and the bytes of the firmware themselves do not change from this patch.

## Three curves of the DK1 set

| Cell data | Format | Stock | After applying the original set |
|---|---|---|---|
| `0x71978` | 8×u16, axis u8 `0x7196F` | eight values of 2700 | `0,0,0,0,0,0,2560,0` |
| `0x719A8` | 8×u16, axis u16 | eight values of 420 | zeros |
| `0x72914` | 10×u8, axis u16 | `129,129,153,153,153,153,153,115,97,97` | zeros |

The formats are derived from the loading of the descriptors and the code of the respective interpolators. `tools/audit_st10_sets.py` now distinguishes between all three formats and shows not only the axes, but also the final values of the curves.

The original set clears **15 of the 16 bytes** in the first curve. The high byte of the seventh point `0x71985 = 0x0A` does not change, the low `0x71984` becomes zero, so `0x0A00 = 2560` remains. Simultaneously, the set changes `0x71971`, the axis node, from 41 to 0. These are two separate effects of the definition.

## Execution of the first curve across the entire u8 range

The probe ran the actual `0x4B2BE`/`0x4B26A` interpolator with descriptor `0x3FFB8`/`0x3FF64`. It tested four variants for each of the 256 inputs.

| Variant | Axis | Data | Result |
|---|---|---|---|
| Stock | stock | stock | 2700 for every input |
| Original set | node 41→0 | 15 bytes cleared | maximum 2560 at input 125 |
| Restore axis only | stock | same 15 bytes cleared | same as the original set for all 256 inputs |
| Clear all curve data | stock | all 16 bytes cleared | 0 for every input |

For the corrected axis variant, all results are also checked against an independent integer linear interpolation. For example, 139 yields 170 and 125 yields 2560. Correcting the axis alone does not remove the remaining peak.

**Axis order.** The original set breaks the ordering of the nodes. Restoring the axis gave identical results across the entire u8 range for this curve. These tests provide no basis for attributing measured engine effects to the axis change. The remaining data byte causes the peak.

The all-zero variant is an experimental control only. Its effect on the main lambda loop and the other DK1 changes remains unverified. The original set remains blocked. The experiment left the source definition and application recipes unchanged.

The emulator resolves EXTP addresses from the instructions actually executed. It allows direct SFR access to MDH/MDL when DPP3=3 and rejects other unqualified accesses without substituting zero. An unknown instruction, model error or step limit stops the check.

## Diagnostic branches at `0x77304`

Each image contains two sequences that load the byte and execute BMOV and JMPA NN. A zero source bit skips a large block of checks. The end of each block updates state word `0xF0440`. The dispatcher supplies state array base `0xF0400`. This places the word at index 32, mapped to **P0130, P0131, P0132, P0134**.

| Software | Switches | Bypass targets |
|---|---|---|
| I428RF09 | `0x48A8E`, `0x4B3AE` | `0x4931C`, `0x4BC94` |
| I429RF02 | `0x48A3A`, `0x4B34A` | `0x492C8`, `0x4BC30` |

Each branch executes real BMOV/JMPA for the original 0/1 bit and both previous destination states. The input is injected into r1 after the byte is loaded to isolate the testable pair of instructions. The initial bit determines the transition regardless of the previous state of r8.

These sites control diagnostic checks. The tests do not establish whether writing 0 to `0x77304` alone disables the main lambda controller or all adaptive learning. Other effects of this byte remain possible.

## Values 0 and 2 at `0x7722C` produce the same observed output

Executed section `0x2A45C–0x2A473` / `0x2A418–0x2A42F`. Bit 0 chooses between writing r13 and writing zero in RAM `0xF428A`. The source is injected into r7 after reading the byte. r13=0x1234 is a reference value, not a sensor measurement.

| byte | Output `F428A` |
|---:|---:|
| FF (stock) | 1234 |
| 02 (set DK2) | 0000 |
| 00 (set DK1) | 0000 |
| 01 (Control) | 1234 |

Both previous states of the BMOV destination bit have been checked. Differences in bits 1…7 do not affect this particular choice. The conclusion relates to the found site: the full purpose of bits and the independence of other consumers have not yet been established. You should not transfer to M74k the meaning of the mask from another firmware.

## Complete canister purge listing and alternative output source

Both unchanged images were re-imported without autoanalysis into `ghidra_work/M74K_followup/audit`. Fresh imports disassembled the section starting at `0x4BFFE` that the earlier I428RF09 project could not decode. The cause of the difference in the earlier project's saved context remains unknown. This discrepancy alone indicates neither missing code nor faulty firmware bytes.

Each `*_purge.txt` listing contains 209 consecutive instructions from `0x4BE78`/`0x4BE14` through RETS. All machine bytes matched the images. This routine writes its result to RAM `0xF4122` and also stores `0xF4898` nearby.

At `0x4BFAC`/`0x4BF48` the code checks `FD3C.6`. A clear bit selects the usual r6 store to `F4122`. A set bit selects an alternative path that reads byte `0xF0F19`, shifts by 8, multiplies by `0x28F` and writes the value from `0xFE0C` to **the same** `F4122`, bypassing the usual r6 store. Both paths then converge. The alternative branch itself needs no read from the purge map.

The code allows an override. Whether normal operation can reach that path remains unknown, as do the source of `FD3C.6` and the meaning of `F0F19`. The actuator test mode hypothesis needs separate verification. Neither the physical output nor a guaranteed way to disable it in all modes has been established.

The listing run arguments are in `fresh_purge_runs.json`. To repeat, you need fresh imports with a 0 base and the specified language. The import procedure is described in `docs/REVERSE.md`. The new project does not replace the old base of analysis.

## Reproduction of DK1 checks

Apply both module patches as described in [the reproduction guide](../REVERSE.md), then run the following command.

```sh
python3 -I tools/verify_m74k_followup.py \
  --headless "$GH/support/analyzeHeadless"
```

The runner expects a `ghidra_work/C166FAM/c166fam` project with two imported images. Other paths are given through `--project`, `--project-name`, `--images`, and `--out`. The arguments of the individual Ghidra scripts, hashes, observations, and all 256 results of each variant are stored in JSON. Ghidra runs read-only. Curve changes exist only in EmulatorHelper memory, and no image is saved.

It remains to trace the final enable conditions for the main lambda loop and adaptations, the other flags of the DK1 set, the effect of the `0x7716E` threshold, the conditions of the alternative purge branch and its physical output. No complete DK1 set has been validated for M74K.
