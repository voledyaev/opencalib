# Pre-production I414DA01 · Base for factor selection and additive term threshold term

English · [Русский](i414_terms.ru.md)

| Cells | Display label | Stock values | Descriptor and call |
|---|---|---|---|
| 0x84F4C | Basis of selection of threshold multiplier | 34…254 | 0x82EC2, C285E4 |
| 0x8564C | Addition to the calculation of the threshold of the four-channel detector | 24…76 | 0x82ED6, C288AA |

Both 16×16 matrices use the u16 axes over 0x87232 and 0x87392, the u8 cells and the C474C8 interpolator. Their participation in specific branches has been established. This arithmetic alone cannot identify the current RPM, the probability of an event or the physical units of a cell. Addresses of the type `2:3D2A` denote the offset in the EXTP 2 page (physical address 0xBD2A). [How the final threshold affects the four-channel decision](i414_factors.md).

## 0x84F4C · Multiplier selection

C285E8 copies the map result to RH6. With FD54.12 clear, the code adds the byte returned by descriptor 0x836F6 for input 2:3BDC. With the flag set it adds zero. Next it adds the result of curve 0x836FC for input E00C1B. Both sums saturate at 255. C2862E…C28654 shifts the sum left by eight to obtain the target for word 2:3D2A. If the target strictly exceeds the previous state, the code stores the target. In all other cases it stores `max(0, previous − 126)`. **Equality triggers subtraction.** An earlier branch can also derive the base from two other curves instead of the matrix.

With FDBC.10 clear, C28662…C28694 compares the high byte of the new state with byte 2:3D29. A strictly smaller value selects the coefficient from matrix 0x84B4C (51 in this image). Equality or a larger value selects 255. With FDBC.10 set, byte 0x802BA supplies the coefficient (230). RH7 receives the coefficient and E00CC4 holds a copy.

When selecting the first nodes of both axes, the value of the matrix is equal to 38. In the test with the previous state of 0, the first addition of 0, the second 10 and the threshold of 30, the 255 coefficient was obtained: the high byte of the state is 48. Replacing one node 38 with 1 only in the emulator memory gave 11 and switched the coefficient to 51. The same reference case with the former word 12,288 and an equal target gave the new word 12,162.

## 0x8564C · Addition to the Threshold

C288AE…C288C2 directly adds a map byte to RH6 with saturation to 255. The sum remains in RH6 and is copied to E00C64. There is no additional multiplier before the first addition. With FDBC.6 = 0 the code adds another byte from curve 0x8372C using input E00C1B, again with saturation. When FDBC.6 is set, the other two curves form a new sum regardless of the result of the matrix.

C28922…C2894C shifts the selected byte left by eight and updates the 2:3D20 working word. A goal equal to or greater than the previous word is accepted immediately. Otherwise, it's `max(0, previous − 180)`. In C28944…C2896A, the code multiplies the updated word by the previously selected RH7 and after two shifts writes `floor(word × RH7 / 512)` to the final threshold 2:3E78 (0xBE78).

In the first nodes, the factory byte is equal to 28. With the initial RH6=0, the next addition 20, and the former word 12,288, the goal and the former value coincided. The working word remained 12,288, and at RH7=51 the threshold was 1224. In a separate test, replacing this node with a zero in the emulator memory changed the final threshold on the branch with FDBC.6 = 0. On the path that replaces the sum, the same inputs left the final threshold unchanged.

## Verification

```sh
uv run python tools/audit_i414_terms.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```

Complete SHA-256 `dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce`, own descriptors, calls of both maps, axis order, branch arithmetic and bound path of the final threshold are checked. Without headless, structural checks and 17 negative controls are performed without SHA checking on modified copies. For integration, `roles(rom)` returns `{0x84F4C: "selection", 0x8564C: "addition"}` on an exact stock image.

Ghidra 12.1.4 with C166 executes C285D0…C28698 and C28896…C2896E with controlled source registers and memory. The bodies of all three called interpolators are executed from factory BIN. The probe handles CALLS/RETS transitions. For various nodes, additional curves, flags, state, saturation, and in-memory tags, the choice word, coefficient, byte sum, working word, and final threshold are checked. Both cases of exact equality in updating the state have been checked. The criterion for successful completion is `I414_TERMS_OK 332`. The test does not establish whether a particular vehicle can reach all combinations.
