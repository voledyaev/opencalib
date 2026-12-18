# I414DA01 · Three maps that set byte E00BEC

English · [Русский](i414_gains.ru.md)

Three matrices are involved in selecting a target for a state at **0xBC12**. The program writes its high byte to **E00BEC**. The role of each map is determined by its own I414DA01 calls and branches.

| Cells | Role in code | Factory nodes | Descriptor → call |
|---|---|---|---|
| 0x86B04 | Base target for E00BEC | 128 in all 64 cells | 0x82C9C → C44B88, 0x82C92 → C527C8 |
| 0x86B44 | Target when E00C45 exceeds the upper limit | 103…121 | 0x82CA6 → C44BA2 |
| 0x86C44 | E00BEC target on a separate mode branch | 91…128 | 0x82CB0 → C44C40 |

In all four calls, R3 gets the word **0xBC02**, and R4 gets the word **0xBBDC**. The second input coincides with the checked engine speed input. The first map has two references to the same axes and the same cells. Each matrix has 8×8 cells u8. The physical unit X and the designation of E00BEC as a specific engine parameter remain open. [Prototype RPM](i414_rpm.md)

## Target selection

C44B88 returns the first result A. C44B8C stores it in RH6. C44BA2 returns the second B result to RL2. If FDF8.13 is reset, the base branch retains A or substitutes 128 for a combination of FD70.1 and FD6E.6. Both possibilities give 128 on the original constant matrix. The other caller at C527C8 uses A as its target. With FD70.1 and FD6E.6 set, it bypasses the interpolator and sets 128 directly. These options are distinguished by replacing a single cell only in the emulator memory.

When FDF8.13 is set, the E00C45 byte is used. Two RPM curves supply the bounds. C44B5A returns width W from the descriptor 0x832F4 (cells 0x87C7E, stock value 13). C44B6C returns lower bound L from 0x832FA (cells 0x87C1E). C44B72 gets the upper U by adding L + W in the byte. If E00C45 is higher than U, C44BD4 chooses B. Otherwise, C44BE0…C44BF4 uses the difference in bytes of the base target and B, the distance U − E00C45 and the division by W. Here too, 128 can replace the base target. E00C45 is transmitted as [throttle](i414_air_temperature.md) in 01/11. The physical meaning of the mode has not yet been established.

**Stock example for X=2400 and 6000 rpm.** A=128, B=103, L=51, W=13 and U=64. With downstream limits inactive the emulator produced these targets.

| E00C45 | 40 | 51 | 58 | 64 | 65 |
|---|---:|---:|---:|---:|---:|
| Target | 149 | 128 | 114 | 103 | 103 |

Thus, when E00C45 is below L, it is this region that allows a result higher than A. For the internal points of the example shown, the code is `103 + floor(25 × (64 − E00C45) / 13)`. The E00C45=40 sample was conducted with RAM-controlled inputs. The frequency or reachability of such a combination on the vehicle was not measured.

C44BF6…C44C24 forms two minimum options with other limiters. One includes E00CFD and E00D56. In the example above, they have separately reduced the target to 98 and 90. With FD86.9 or FD8A.9 set, a third matrix is called: C44C40 receives 91 from node X=2400 and 6000 rpm, and C44C44 passes directly to the overall processing of the result. In the trial, this path replaced the previous limited target 90 with 91. With both bits clear, there are also minimum selection branches and E00CFE substitutions instead of 128.

## From target to output byte

C527E0 compares the target to the high byte of the word 0xBC12. An increase adds byte 0x8074F to the word. A decrease subtracts byte 0x80718. Both factory steps are equal to 250. When the target high byte is equal, the fractional low byte is zeroed. For example, the target 103 at 0x6800 gives 0x6706 and output 103. The target 114 at 0x7180 gives 0x727A and output 114. C44C6C and C527D8 record the high byte in E00BEC.

C2F482…C2F496 converts the output byte to the word E008B0 by the formula `2048 + 16 × E00BEC`. For 128 output, it's 4096. The formula shows an internal numerical representation. The relationship to the physical quantity or units of the mixture composition in the tested chain has not been established.

## Reproduction

Run from the project root.

```sh
python3 tools/audit_i414_gains.py
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" gains -import images/stock_public/I414DA01.bin \
  -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0xC00000 \
  -processor C166:LE:16:default -scriptPath tools/ghidra -postScript VerifyI414Gains.java
```

In the C166 model, the R0 comparison reads the untranslated address. In the emulator memory in 0x340A…0x3439, both axes from 0x8740A…0x87439 are duplicated. All nodes of both curves are separately checked in [the selector study](i414_selectors.md).

Python compares factory SHA-256, four bindings and 20 negative controls. Ghidra performs DPP standard initialization, calling procedures, interpolators, word updates, and downstream conversions. Of the 16 runs, 11 use factory cells, five more distinguish the sources of the result after changing the cells in the memory of the emulator. Expected output is `I414_GAINS_OK cases=16 stock=11 differential=5`.
