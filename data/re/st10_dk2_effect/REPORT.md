# ST10 consumers of the existing DK2 edit set

English · [Русский](REPORT.ru.md)

## Result

On both M74K and all six M73 images the DK2 set changes four diagnostic
masks and additional fields. The probe executed consumers of the threshold,
window, switches and local output.

- The edited LOW/HIGH values close the F4062 windows examined.
- Threshold 0236/3236=FFFF **still admits** u16 input F40B4=FFFF when
  the other conditions allow it.
- 02B9/32B9=0 clears a specific runtime flag and its RAM counter.
- 0310/3310=0 clears FD22.15 and bypasses two identified sections.
- 022C/322C=02 zeroes F428A in the identified consumer.
- Monitor masks alone preserve stock behavior in these consumers.
  Disabled monitors cannot establish that the remaining effects took
  place. Overall physical DK2 deactivation was outside this test.

The findings apply only to the executed machine code. The full roles
of local flags and F428A in ECU operation remain open. Zeros at these
outputs cannot establish complete deactivation of the heater, catalyst
monitoring or all corrections.

## Reproduction

```sh
python3 -I tools/verify_st10_dk2_effect.py
```

The test requires eight local images and Ghidra 12.1.4 with the existing
C166 fixes. Each temporary import is read-only with autoanalysis disabled.
Checks cover the SHA-256 of imported memory, original bytes of all 13 edits
and every instruction in the saved listing. Each image also runs 42 MOV/PSW
and 8 BMOV/BMOVN controls.

`--software I428RF09 I303CE05` restricts the run to representatives.
`--inventory-only` saves listings only. A missing image or unknown signature
aborts the test to prevent partial success.

Each variant has separate EmulatorHelper memory.

| Variant | Edits applied |
|---|---|
| stock | None |
| full_recipe | All 13 |
| monitor_masks_only | Only monitor masks 15/16/19/31 |
| non_monitor_edits_only | The remaining nine |

The probe excludes checksum calculation, applying and saving through the
editor, and whole-ECU diagnostics. Earlier byte checks remain separate.
No disk image changes and no output firmware is produced.

## Test matrix and verified write scope

| Consumer | Tests per site | Read/write scope |
|---|---|---|
| Threshold 0236/3236 | 4 variants × 6 F40B4 boundaries × 4 incoming r8.15/FD22.2 combinations = 96 | Native reads of F40B4 and threshold. Writes one r8 bit and FD22.6 |
| LOW/HIGH 0238/023E | 4 variants × 7 F4062 values = 28 | Reads F4062 twice. Clears local r8.14 on failure, stops before curves on success |
| Option 02B9/32B9 | 4 variants × 2 F4062 values × 2 F412C values × 2 counter states × 2 prior bit states = 64 | Reads F4062/F412C, two more ROM calibrations and a counter. Writes only counter and one flag |
| Switch 0310/3310 | 4 variants × 2 previous states = 8 | Reads calibration, writes FD22.15 and a local bit, stops at branch selection |
| Output 022C/322C | 4 variants × 3 r13 inputs × 2 previous F428A values = 24 | Reads actual calibration byte and injected r13. Writes only F428A |

Each native probe compares **every** byte of XRAM F0000…F7FFF, local RAM
A000…A3FF and flag words FD00…FDFF against expected buffers. Only the
corresponding listed outputs may change. Coverage is limited to these
regions. The check makes no guarantee about unchanged PSW, GPR or active
EXTP, nor about reachability of the input context.

The isolated procedures execute no CALL/RETS. A call, computed branch,
unknown addressing mode or exceeded step limit aborts the probe. Interrupts
and the scheduler are outside the model. RAM inputs remain stable during
each probe.

## F40B4 threshold admits equality

Execution begins eight bytes before the comparison at the original
`EXTP 3D; MOV r12,[00B4]`. A distinct BEEF initial value in r12
distinguishes the RAM load from any preloaded input.

The resulting FD22.6 condition is

```text
F40B4 >= calibration_0236
AND NOT FD22.2
AND incoming_local_r8.15
```

Stock threshold 25600 is common to all images. Inputs were
0, 25599, 25600, 25601, 65534 and 65535. The full set raises the threshold
to 65535. Input 65535 still yields 1 when both other conditions pass.
This establishes equality behavior only. Reachability of F40B4=FFFF
or permissive local r8.15 on a running engine and the physical meaning
of F40B4 remain unknown.

The probe found and ran two sites per M74K and one per M73 under the
current candidate catalog. A missing second signature match cannot
exclude other readers.

## F4062 window

The original first F4062 load runs before comparison with the register
initialized to BEEF. Stock accepts `LOW<=F4062<=HIGH`. Tests covered
0, LOW−1, LOW, midpoint, HIGH, HIGH+1 and FFFF.

| Family | Stock LOW…HIGH | Full set |
|---|---:|---:|
| I428RF09/I429RF02 | 1790…3750 | FFFF…0, empty |
| All six I/A303 | 1200…2720 | FFFF…0, empty |

Two windows per M74K and one per M73 were executed. On success the probe
stops **before** the first curve access, proving entry to the next check
only. Failure executes the actual local r8.14 reset. Mask-only changes
preserve the stock window including both boundaries.

## Flag and counter at 02B9/32B9

Execution covers the switch read through the common exit. A zero byte
clears flag and counter without reading later conditions. Stock requires
F4062<=3500 and F412C>=2500. When both pass, counter>=T sets the flag.
Below T the counter increments by one and the flag clears. Failed input
conditions clear both. Tests include exact equality, adjacent values
and both initial flag states.

| Software | Start | Counter | Flag | T |
|---|---|---|---|---:|
| I428RF09 | 3A368 | A200 | FD9C.10 | 150 |
| I429RF02 | 3A314 | A200 | FD9C.10 | 150 |
| I/A303CD04 | 3B80E | A250 | FDA0.13 | 240 |
| I/A303CE05 | 3B87E | A250 | FDA0.15 | 240 |
| I/A303CF06 | 3C3BC | A256 | FDA2.14 | 240 |

Each image's code supplies addresses and bits verified by execution.
Flag meaning cannot be transferred automatically between versions.
Timing, input units, physical effects and call frequency remain unknown.

## Why monitor masks alone are insufficient

With `monitor_masks_only`, stock 02B9/32B9=1 still sets its runtime flag
on ready inputs. Stock 0310/3310=1 sets FD22.15 and takes the enabled
branch. Stock 022C/322C=FF propagates nonzero r13 to F428A. Both the
full set and the variant applying only non-monitor edits clear flag and
counter, take the bypass and write zero respectively.

This establishes a difference in executed code even with the same
disabled monitors. The earlier catalog associates idx15 with P0141,
idx16 with P0036/37/38, idx19 with P0422 and idx31 with P0136/37/38/40.
The diagnostic dispatcher was outside this experiment. Scanner responses
and physical outputs remain unverified.

## Coverage and remaining work

| Software | Native cases | Threshold / window / option / switch / signal |
|---|---:|---|
| I428RF09 | 352 | 192 / 56 / 64 / 16 / 24 |
| I429RF02 | 352 | 192 / 56 / 64 / 16 / 24 |
| I/A303CD04, CE05, CF06, each | 228 | 96 / 28 / 64 / 16 / 24 |

The run covered 2072 native cases in total plus 50 CPU controls per
image across eight images. Nothing was skipped. JSON records hashes,
probe sites, exact counts, results and `whole_DK2_effect_verified=false`.

A complete functional conclusion still requires consumers of FD22.6,
version-specific option flags and F428A, execution of the large bypassed
procedures and their actual call contexts. The next task is to trace
one output to a final calculation or command or establish a diagnostic-only
role. An empty local window and resets cannot establish global deactivation
until alternative writers and paths are known.

Product code, definitions, general documentation, Ghidra and images
stayed unchanged. No hardware tests ran.
