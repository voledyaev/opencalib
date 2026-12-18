# I444GI04 · Two curve pairs in signed correction calculations

English · [Русский](i444gi04_signed_roles.ru.md)

The pair `0x86742 / 0x86748` supplies a **correction factor based on a smoothed signal**. The pair `0x88D74 / 0x88D80` supplies **a term in a limited correction based on a smoothed signal**. In the stock image each pair is weighted by its own separate curve. All six cells of each weight curve are zero. The four selected tables therefore contribute zero at all eight sites examined. Other terms in the sum remain active.

| Cells | Selection in first / second implementation | Value |
|---|---|---|
| `0x86742` | `FD76.9 = 1` / `R8.14 = 1` | Byte multiplier B, scaled as B/8 |
| `0x86748` | `FD76.9 = 0` / `R8.14 = 0` | Same multiplier, stock B is 62 |
| `0x88D74` | `FD76.9 = 0` / `FD40.12 = 0` | Signed word Z, physical scale unknown |
| `0x88D80` | `FD76.9 = 1` / `FD40.12 = 1` | Same term, stock Z is zero |

The [type and axis verification](i444gi04_signed_curves.md) lists all eight calls and corresponding descriptors.

## Arguments and selection

Both implementations of both pairs read the same signed source word `RAM[0x1168]` under EXTP `0x380`. Inputs come from smoothed 32-bit results. The first pair uses a local byte weight and writes its X to `0x2228` before selecting a curve. The second uses the weight in stock byte `0x80474 = 2` and its own filter state. A set `FD7A.8` forces the argument to zero in both implementations of this pair. The later write to `0x219C` stores X itself. A shared source and type do not guarantee equal X values.

At `0xC400F4…0xC40110` the second implementation combines three conditions to set `R8.14`, namely `FD64.14 = 0`, `FD40.12 = 1` and `FD42.2 = 0`. It copies the result to `FD76.9`. Selection for the second pair at `0xC412F0` depends directly on `FD40.12`. The two selection rules can yield different results.

## How the cell values are used

**Byte coefficient B.** Both variants compute `Q = s16((X × A) >> 8)`, where A is the unsigned output of `0x8672D`. They then write `−((Q × B) >> 3)` truncated to 16 bits to `RAM[0x13D6]`. The shift preserves the product's integer rounding behavior. B=4 therefore gives a factor of 0.5 and B=62 gives 7.75. Stock `0x8672D` yields A=0 for every input, so both branches write zero to `0x13D6`.

**Signed term Z.** Both implementations calculate `(Z × C) >> 8`, where C is the unsigned output of `0x88D5F`. They add this term to `(u8 × s8) >> 1`. The machine code operates on the low word of the second product and the word-sized sum. It then takes the signed minimum against a separate local limit. Stock `0x88D5F` gives C=0 for every input. For example, with a second term of 12 and a limit of 32767, the result is 12 even at Z=328. The value at `0x219C` reflects the argument and can remain nonzero.

These consumers establish the operations and dimensionless scale of B. The physical quantity behind source word `0x1168` and the units of the axis and Z remain unknown. The editor therefore retains raw signed nodes and Z values. The B/8 label applies specifically to the stated product.

## Verification

Run from the opencalib root with Ghidra 12.1.4 and the C166 module.

```sh
python3 tools/audit_i444gi04_signed_curves.py
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" roles -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444SignedRoles.java -deleteProject
```

Expect `I444_SIGNED_ROLES_OK 44`. The checks cover the exact SHA-256, four source signal loads, input/output writes, both sets of zero weights and the stock filter byte. Eight runs cover the three selection bits and four cover X inhibition and enablement for the second pair. A further 32 runs trace descriptor selection through native interpolation, multiplication and limiting to the observed result in each implementation.

The negative control compares two weight table variants in **emulator memory**, the stock zeros and six identical weights of 128. At inputs −2048 and 2048 the latter distinguishes the two selection branches and the sign of the correction. Tests cover local fragments with supplied input states. Scheduler operation and vehicle state were outside the model.
