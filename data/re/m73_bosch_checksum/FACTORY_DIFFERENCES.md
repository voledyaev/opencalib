# M73 Bosch — factory differences in cells and the application CRC window

English · [Русский](FACTORY_DIFFERENCES.ru.md)

The 30 factory files contain 5299 known tables. All cells lie between `0x70000` inclusive and
the first byte of the image's application CRC field exclusive. They occupy 732324 bytes counted
by (SHA, offset) pair. The same intervals contain another 3095540 bytes outside known cells. No
cells overlap known axes, axis copies or descriptors. In 3046 tables, additional unconditional
reads past the last cell reach cells of other tables (32180 distinct SHA and offset pairs).
This describes memory access. The effect of the value read depends on the computation and input
coordinates.

## Cell differences across factory files

The comparison across IDs covered all 12 pairs matching on the SHA-256 of the region before
`0x70000` combined with the tail after the CRC, the SHA-256 of the calculation code, and the
CRC field and table addresses. Matching a table within a pair requires agreement on data
address, shape, axis addresses and lengths, and the full set of call sites, indices and
descriptor addresses. Four pairs showed cell differences.

| Version pair (A and I checked separately) | Shared bindings per pair | Tables with differing cells | Differing cell bytes | Differing bytes outside cells, including CRC |
|---|---:|---:|---:|---:|
| 308DB03 → 308DB04 | 178 | 1 | 32 | 35 |
| 317DA02 → 317DA03 | 174 | 11 | 1029 | 1135 |

Table data starts at `0x8AB24` in the first case. Examples in the second case start at
`0x85E0A` and `0x8D806`. Full lists are in JSON. All four pairs have identical axis, axis copy
and descriptor bytes. These factory variants show cell differences with the binding structure
preserved. All four pairs also differ in other application CRC input bytes.

## What a shared ID tells us

None of the four pairs sharing an ID had changed cells with the same binding. The two A3028RA01
files differ in 384764 bytes, CRC field address and every binding. Of those bytes, 13571 fall
inside cells on both sides of the comparison. Matching offsets alone cannot justify
transferring data here.

The A373DA02 and I373DA02 pairs differ in one counted application CRC input byte at `0x72962`
and four bytes of the field itself. The A pair also differs in all 65536 bytes of the
`0x8000..0x17FFF` window that the calculation replaces with a constant. For both pairs the
bytewise XOR of the factory CRC fields in file order is `39 55 41 67`, providing a natural
control for the calculation. The input byte lies outside known cells and axes. The I373DB04
pair differs in eight counted input bytes outside cells and four CRC bytes.

Justifying saves still requires checking full boot integrity requirements and the consequences
of changing shared read regions. None of the factory pairs examined changed only known cells
and the CRC field while preserving bindings.

## Reproduction

Run from the opencalib root with the standard local corpus.

```sh
.venv/bin/python tools/audit_m73_bosch_factory_differences.py
```

The command checks actual bytes, SHA-256 and application CRC for each file, catalog data and
native descriptor records, then compares the recomputed results with
[factory_differences.json](factory_differences.json).
