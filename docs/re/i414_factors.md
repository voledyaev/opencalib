# Pre-production I414DA01 · Two factors in the four-channel detector threshold

English · [Русский](i414_factors.ru.md)

Both roles are traced back to I414DA01's own calls. The first matrix is involved in the creation of the threshold, the second uses the already saved threshold to update the individual value.

| Cells | Display label | Factory values | Descriptor and call |
|---|---|---|---|
| 0x84B4C | Multiplier of the threshold of a four-channel detector | 51 in each of the 256 nodes | 0x82ECC, C2868A |
| 0x85C4C | Factor applied to the detector threshold | 128…255 | 0x82C88, C304DA |

The descriptors of both matrices point to the axes 0x87232 and 0x87392. R3 and R4 receive words from page 2 at offsets 0x3C02 and 0x3BDC. C474C8 returns u8 to RL2. The geometry and order of the indexes are checked in [the prototype study](m74_prototype_grids.md). The evidence traces the path from the calculated threshold to the four-channel mask. It is impossible to determine the physical cause of a particular event.

## 0x84B4C · Computing the threshold

C28650 saves the working word on page 2 at offset 0x3D2A. With FDBC.10 set, the program takes a byte of 0x802BA (230) calibration. Otherwise, it compares the high byte of the working word with the byte from page 2 at offset 0x3D29. If the first one is smaller, 0x84B4C is called. 255 is used at a greater or equal value.

In C2868E, the result RL2 goes to RH7. In C28694, a copy of it is saved in E00CC4. Prior to C28944, there are no other references to R7 or its halves in this section. The complete bodies of the three functions called at the nine intermediate sites have also been checked. By C28944, the code extends RH7 as unsigned and multiplies by the working word R12. 2:3D1E retains `floor(R12 × RH7 / 256)`, and after a one-bit shift in 2:3E78, `floor(R12 × RH7 / 512)`. For example, with R12=4096, the branch of the factory map gives 816 and 408, respectively. 2:3E78 is the physical address of 0xBE78 at EXTP 2.

According to C0E086…C0E09E, the signed working word from the local +0xA slot is compared to this unsigned threshold after expansion. A smaller value yields 0. Equality or a larger value yields 1. The value of E00CE2 then selects the channel 0…3. In E00CC3, the corresponding bit is set or reset, as well as bit 4 for the current overall decision. The channel number and the named physical cylinder are not matched by this test.

## 0x85C4C · Derived value

When FDC0.14 is clear, C304DA receives a coefficient from the map, when set, 255 is used. C304DE…C304FC computes `S = floor(word 2:3E78 × factor / 256)`. If the previous E00798 is less than or equal to S, E00798 is written S. Otherwise, `max(0, previous E00798 − 26)` is written; The step is taken from the factory word 0x8008E. In this section, the 2:3E78 threshold is only read. For example, at 1000, 128, and the old state of 600, the update yields 574. No further physical use of E00798 has been established.

## Reproduction

Run from the project root with Ghidra 12.1.4 and the C166 module.

```sh
uv run python tools/audit_i414_factors.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```

The probe checks the full SHA-256 `dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce`. Without headless, descriptors, both bindings, constants, matching threshold addresses, fingerprints of seven regions, and 17 negative controls are checked. Substitutions are checked without pre-screening for SHA. The native part decodes the entire RH7 save region and intermediate functions, then executes selected regions with register and RAM checkpoints: 20 threshold formation checks, 27 derived value updates, four threshold comparisons, and eight mask update options. Successful result: `I414_FACTORS_OK 59`. Controls establish arithmetic and branching at specified inputs, they do not measure the frequency of occurrence of these inputs on the vehicle.
