# M73 and M74K firmware inventory (ST10F27x)

[Русский](README.ru.md)

This inventory identifies the images used by the tests and the
[M73 and M74K analysis](../../docs/re/m74k_m73.md). The set covers
production software and one preproduction version. It excludes tuned
images. The `.bin` files stay outside Git.

## Files

- `<ID>.bin` names each of the 47 images by software ID. Additional
  variants of the same ID carry suffixes listed below.
- [inventory.csv](inventory.csv) gives the filename, family, size, SHA-256
  and official checksum where available.
- [SHA256SUMS](SHA256SUMS) can be checked from this directory with
  `shasum -a 256 -c SHA256SUMS`.
- [official_checksums.csv](official_checksums.csv) includes 33 rows from
  the M73 section of the VAZ checksum table and 2 M74K rows listed under
  M74 (`I428RF09` and `I429RF02`). The columns are
  `sw_id,controller,vaz_number,engine,standard,checksum`. Hyphens are normalized.

## Coverage

Each image contains 589824 bytes (0x90000) starting at physical address
zero. The 0x8000–0x17FFF window lies outside flash and contains FF or 00.

| Family identified from code | Images | Count |
|---|---|---|
| **M74K**, Classic 21067 | I428RF09, I429RF02 | 2 |
| **M73, Itelma family** (same `NOTSUPPORT` block as M74) | I303CD04, I303CE05, I303CF06, A303CD04, A303CE05, A303CF06, I327RA01, I327RA02, I327RB06, I327RC07, I327RD08, A327RA02, A327RB06, A327RC07, A327RD08 | 15 |
| **M73, Bosch family** (markers `0261204999`, `M73A_Generic_n_MT`) | I308DA02, I308DB03, I308DB04, I317DA02, I317DA03, I317DB04, I373CA01, I373CA02, I373DA01, I373DA02 (+`_2`), I373DB03, I373DB04 (+`_alt`), A308DA01 (preproduction), A308DA02, A308DB03, A308DB04, A317DA02, A317DA03, A317DB04, A373CA01, A373CA02, A373DA01, A373DA02 (+`_31`), A373DB03, A373DB04, A3028RA01 (+`_v2`) | 30 |

The inventory covers all six M73 IDs and both M74K IDs in the original
definition database.

## Variants sharing an ID

- `A3028RA01` and `A3028RA01_v2` are versions 1 and 2 (E2, OPP).
- `A373DA02` and `A373DA02_31` cover one-fan and two-fan configurations.
- `I373DA02` and `I373DA02_2` differ at 0x72962 and in 4 bytes starting at 0x8FBAC.
- `I373DB04` and `I373DB04_alt` differ within 0x72952–0x72961 and 0x8E26C–F.
  In the first interval only 0x72952–0x72957 and 0x72960–0x72961 differ.

Both variants of each pair share a VAZ part number. Where an official
checksum is available, `inventory.csv` assigns it to the primary variant only.

## Gaps in the reference data

- The table lists `A317DA01` (CEA7) and `I317DB03` (C04A) without matching images.
- Images without a checksum entry include A303CD04, A308DA01–DB04, A327RA02,
  A373CA01, I317DA03, I373DB03, both A3028RA01 variants and the
  `_2`, `_31` and `_alt` variants.
- For `A303CE05/CF06` and `I303CD04/CE05/CF06`, the engine column retains
  the truncated value `1119` from the table.
