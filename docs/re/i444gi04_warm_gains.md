# I444GI04 · Coolant temperature base value and fuel calculation multipliers

English · [Русский](i444gi04_warm_gains.ru.md)

## Alternative coolant temperature base `0x85CE4`

Calls at `0xC176A6` and `0xC3D33C` select the same curve via different descriptors `0x81E7A` and `0x827BC`. The curve is used when `FD6E.0 = 0` and `FD40.1 = 1`. Setting `FD6E.0` selects [`0x898CA`](i444gi04_warm_curve.md) regardless of the second bit. With both bits clear a local word supplies the base. The curves share axis `0x8529C`, where X is coolant temperature in °C and nodes span −35…115. The stock u16 values of the alternative base at −35, 45 and 115 °C are 65250, 3330 and 2070 respectively. At each site both curves feed the same calculation after selection. The physical unit of the base words remains unknown.

On one path through `FUN_c15442` bit `FD40.1` receives the result of comparing measured engine speed to the stock 400 rpm threshold (`0x80044`). The code sets the bit below the threshold and clears it otherwise (`0xC154DC…0xC154EE`). Separate conditions and branches precede this fragment. A single threshold therefore cannot describe the full operating mode in which the vehicle uses the curve.

## Engine speed coefficient `0x84FEE`

Three descriptor copies associate 16 bytes with u16 axis `0x84FCE` (0…1200 in steps of 80). At the call at `0xC176BE` descriptor `0x81E62` is used with measured engine speed from `0x1C34`. After computing the first multiplier A the code calculates `floor(B × floor(V × A / 256) / 256)`, where B is the byte result of this curve. In this product 192 means 0.75 and 255 means 255/256. Stock B values at 0, 720 and 1200 rpm are 255, 192 and 154.

The other two calls at `0xC175CE` and `0xC3D27A` use the same curve via `0x81E56` and `0x82794` with input from `0x15F0`. The direct write at `0xC154D8` stores R9. This register receives a temperature-dependent reference value and is compared directly against measured engine speed at `0xC15486` without rescaling. The axis unit is therefore rpm, with a source that varies by call site. The B/256 relationship was measured specifically at `0xC176BE`. On the branch containing call `0xC3D324` a different table with a different shift supplies the second coefficient.

## First multiplier A, `0x8A514`

Both paths multiply the selected base V by the result of the same table and apply integer division by 256. A is a dimensionless multiplier encoded as u8/256. The base retains its units.

| Field | Stock mapping |
|---|---|
| Interpolator and calls | `0xC1E272` from `0xC176DA` and `0xC3D376` |
| Respective descriptors | `0x81E80`, `0x827C2` |
| X rows | 8 u8 nodes at `0x8A50C`, argument from byte `0x1FA8` |
| Y columns | 8 u8 nodes at `0x8A503`, argument from byte `0x1312` |
| Cells | 64 bytes `0x8A514…0x8A553`, index `8 × ix + iy` |
| Example | At X=20, Y=13 the cell is 52 and the multiplier is 52/256. |

An earlier analysis proposed that [X may be a temperature signal](adsorber_raw.md). The sensor type and physical input scale remain unknown. For Y the RAM address and byte nodes are confirmed. Both axes can be shown in raw units. The cells, axes and cataloged descriptors of the other 212 maps do not overlap the specified regions of this grid. This finding applies to the structures in the I444GI04 catalog.

## Reproduction

```sh
python3 tools/audit_i444gi04_warm_gains.py
project=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$project" gains -import images/I444GI04_stock.bin \
  -noanalysis -loader BinaryLoader -loader-baseAddr C00000 -processor C166:LE:16:default \
  -scriptPath "$PWD/tools/ghidra" -postScript VerifyI444WarmGains.java -deleteProject
```

Python checks SHA-256, pointers, calling code, dimensions, argument selection and overlaps. Negative controls modify the second descriptor's data address, the second argument address and the register consuming the result in memory. All three changes must be rejected.

On Ghidra 12.1.4 with the C166 module expect `I444_WARM_GAINS_OK 504`. At each of two sites the tests cover 64 nodes, 49 interior points between adjacent nodes and one out-of-range input on both the stock grid and an asymmetric control grid in emulator memory. The latter detects swapped axes even where stock cells match. Another 48 runs check 16 nodes of curve `0x84FEE` at all three sites. The native test starts at the call instruction with supplied arguments. Argument selection and result handling are checked separately against ROM bytes.
