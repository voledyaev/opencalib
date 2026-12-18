# M74 · Misfire threshold multiplier and addend

English · [Русский](m74_threshold_terms.ru.md)

Across 119 stock images the analysis traced two distinct roles in the calculation of the threshold against which the detector compares rotational irregularity. Checks used the descriptors, call sites and threshold word address of each image. The group of seven grids in [I414DA01](m74_prototype_grids.md) uses a different function. These roles were not checked on the prototype in this study.

| Label | Key | Cell address and image count |
|---|---|---|
| Misfire detector threshold multiplier | `factor` | 0x86FD6 — 86, 0x86BD6 — 30, 0x86FD4 — 2, 0x86BF2 — 1 |
| Addend in the misfire detector threshold calculation | `addition` | 0x87546 — 86, 0x87146 — 30, 0x87544 — 2, 0x87162 — 1 |

**Multiplier.** When the map is selected, the program stores the interpolation result in a byte of the current stack frame. Other paths write 255 or a calibration value (230 in all 119 images) to the same slot. The threshold calculation loads the saved byte M before releasing the frame. The program computes `floor(working_word × M / 256)`, writes the intermediate word, shifts it right by one more bit and stores the final threshold. On the map branch all 256 stock nodes equal 51 in all 119 images. The multiplier at this stage is therefore 51/256. The two other paths use different values of M.

Verification covers the entire range from storing the byte to retrieving it. Two instruction sequences, found in 22 and 97 images, were independently decoded in Ghidra on I414DB02 and I444GI04. Matching checks instruction lengths, registers, direct branch displacements and indexed stack offsets. The comparison excludes variable absolute data addresses, mode bit positions and function addresses. Called routines are checked separately, including the nested division routine in the one-dimensional interpolator. Byte M stays in its frame along these paths. Final checks cover the source, multiplication, both shifts and loading the same threshold address in the decision routine.

**Addend.** Implementations differ before the saturating addition. In 22 images the code adds interpolated byte T directly. In 97 images it adds `min(255, floor(T × K / 128))`. K is either the immediate constant 128 or a stock calibration byte. This byte equals 128 in 73 images, 141 in 16 and 147 in 8. In the latter 24 images the branch using calibrated K can increase the addend above T.

On the traced path another one-dimensional curve contributes to the sum with saturation. The resulting byte is shifted left by 8. On a decrease the code subtracts a step from the previous working word and clamps at zero. The word then enters the multiplication described above. Verification follows the same RAM address from the final threshold write to comparison with the working signal and formation of a 0/1 result. Some branches skip the map call or replace the sum with an alternative calculation. A cell in the additive map stores the raw code for a term whose physical unit remains unknown. [Original I444GI04 addend analysis](i444gi04_misfire_grids.md) · [I444GI04 multiplier analysis](i444gi04_detector_coefficients.md).

**Usage.** The function `tools/audit_m74_threshold_terms.py:roles(rom, shared)` accepts stock bytes and seven `(cell address, CALLS address)` pairs sorted by data address. Both addresses are file offsets. The caller verifies the SHA and the group's map references. The order merely selects two candidates. A role appears in the result as `{cell_address: "factor"}` or `{cell_address: "addition"}` once its path to the threshold is confirmed.

Run `uv run python tools/audit_m74_threshold_terms.py` from the project root to reproduce the results. The standalone run checks 120 individual SHA digests, extracts the shared axes and seven addresses again, prints both roles per image and verifies stock values. Copies of I414DB02 and I444GI04 underwent 26 negative controls, including substitutions of the stack slot, addend scale, summation, result shift and final comparison address. The summary is `factor=119, addition=119, direct=22, Q7=97, controls=26`.
