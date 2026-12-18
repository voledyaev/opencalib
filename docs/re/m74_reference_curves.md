# M74 · Reference engine speed from coolant temperature

English · [Русский](m74_reference_curves.ru.md)

The analysis checked 231 curves and their result paths in 119 stock files. In 112 files the code [selects one of two curves](m74_rpm_selection.md) with a common axis. Seven files have a single curve. I414DA01 has no matching reference. Both I444GI04 curves already appear in its main catalog. The index for the remaining 118 files adds 229 view-only curves.

Each curve supplies one starting value for calculating reference engine speed. Corrections, comparisons and source selection follow. The table value alone cannot determine engine speed. The specific idle mode and physical meaning of the selection flags remain unknown.

## Verified behavior

1. `derive_fan_channels` identifies the temperature variable from fan control code. At each call R13 receives that same byte. As in the [threshold calculation](misfire_params.md#the-40-offset), the encoding is °C + 40. Both curves of a pair share the same nodes, but spacing varies between versions.
2. The immediate R12 argument identifies a descriptor with 16 u8 nodes and 16 u16 values. Each CALLS target matches all 124 bytes of the C165C4 body from [I444GI04](i444gi04_idle_pair.md). In the paired variant conditional jumps precede the two calls. The second branch joins the first via R9. In the single-curve variant the correction is added to R4.
3. Checks cover the local word offset, its write and subsequent reload into R12. Before the reload no second direct write of the form `MOV [R0+#offset],Rw` to that slot was found. This limited search leaves indirect writes possible.
4. One branch stores its result in RAM via R13 or R14. In the same part of the program this word is subtracted from measured engine speed without rescaling. The governor code independently identifies the measured speed variable. In program order the subtraction precedes the reference update.

## Checking value propagation

Separate fragments were prepared for each image in Ghidra, preserving relative branches when relocating the code. The probe supplies 840 and 1300 independently in R4 after each call and executes the first fragment through the local store. Before the second fragment it clears R1…R15, preserving the local variable. It then executes the code from the reload through the RAM write of the reference. A separate check supplies measured speed 1100 and the stored reference to the subtraction instruction. Expected signed differences are 260 and −200.

Across all 462 checks both control values reached RAM and yielded the expected differences. External calls inside the fragments returned a simulated zero in R4. Initial corrections and flags were cleared. These tests omit the interpolator, the gap between fragments and the rest of the program. They check propagation under supplied inputs. Reachability on a vehicle and behavior with other corrections remain unmeasured.

## Reproduction

Use the local 120-file inventory, Ghidra 12.1.4 and the C166 module. Run from the repository root. Fragments contain machine code and must stay in the temporary directory.

```sh
work=$(mktemp -d)
uv run python tools/audit_m74_rpm_curves.py --fixtures "$work/cases.bin"
"$GHIDRA_HOME/support/analyzeHeadless" "$work" reference -import "$work/cases.bin" \
  -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 \
  -processor C166:LE:16:default -scriptPath tools/ghidra -postScript VerifyM74Reference.java
```

Expect 30 negative controls and `REFERENCE_CHECKS 462`. The builder `tools/build_m74_grids.py` checks the combined SHA-256 of the fragments against the same fingerprint. A layout change requires reverification.
