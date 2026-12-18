# I444GI04 · Two temperature curves used to calculate reference engine speed

English · [Русский](i444gi04_idle_pair.ru.md)

In `FUN_c1469c` curves `0x8505E` and `0x85152` provide alternative base terms in rpm. The unit follows from how the firmware combines the result with measured engine speed. The specific idle mode, physical meaning of the selection bits and conditions that produce them on a vehicle remain hypothetical.

| Bit `FD28.6` | Bit `FD34.11` | Descriptor | Data | Value at 45 °C |
|---|---|---|---|---:|
| 1 | Either | `0x81D30` | `0x8505E` | 1000 |
| 0 | 1 | `0x81D30` | `0x8505E` | 1000 |
| 0 | 0 | `0x81D2A` | `0x85152` | 1030 |

At `0xC1472C…0xC14749` R6 receives the maximum of byte `0x1F18` and word `0x1E34` (both under EXTP `0x380`, unsigned comparison). At `0xC1474A…0xC14777` the code tests two bits and calls interpolator `0xC165C4` once with the selected descriptor and current coolant temperature byte `0x2114`. At `0xC14778` it adds R6 to the interpolated value and stores the low 16 bits of the sum in local variable `[R0+0xA]`. Both curves return 1300 at −35 °C and 840 at 115 °C.

**Evidence for the unit.** At `0xC150CA/0xC150D4` the function reads the local variable again. One branch can add a further correction. Before `0xC150FC` the code takes the maximum of this value, R7, word `0x18A4` and local word `[R0+8]`. The path through `0xC15122` and `0xC15142` copies the result without scaling to R15 and R14. The code saves and restores R14 around the next call (`0xC15190/0xC151B6`). On the path through `0xC151F6` the value reaches `0xC1527C` and is written to RAM `0x21FE` on the same page. Other conditions can select another source or limit, so the interpolated result alone does not determine the final RAM value.

At `0xC14858…0xC1486A` the same function calculates `RAM[0x1C34] − RAM[0x21FE]` without rescaling. The first variable is [measured engine speed in rpm](misfire_params.md#one-count-per-rpm). This read precedes the write of the new value. It provides static evidence that reference and measured speed share a unit. Activation of a given branch on a vehicle was not measured.

## Reproduction

Run from the project root. The first command checks descriptors, curve bytes and axes. The second uses Ghidra with the C166 module installed. Set `GHIDRA_HOME` to the installation directory.

```sh
python3 tools/audit_i444gi04_coolant_axes.py
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" idle -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444IdlePair.java -deleteProject
```

Look for `I444_IDLE_PAIR_OK`. The script checks the full SHA-256 of the input file and the decoded instructions at the specified locations.
