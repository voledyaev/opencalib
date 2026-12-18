# 797 · offline coverage of all 46 declared IDs

English · [Русский](REPORT.ru.md)

Catalog links and matching archives were available for **all 40 remaining IDs**. The archives
totaled **7 814 517 bytes** against a 150 MB limit. Together with the six earlier images this
completes the inventory of all 46 database entries. The inventory establishes neither support
for all 46 ECUs nor correct operation of each image on hardware.

Source details, links, original pages and terms remain private. The repository contains only
normalized IDs, CRC/SHA values, byte-level results and offline audit code. BIN/RAR files and
working inventories reside in an ignored directory. The audit neither extracted nor examined
EEPROM. It added no production profiles and left the database, source and registry unchanged.

## Reproduction and matrix

```sh
.venv/bin/python tools/audit_797_coverage.py
```

The audit runs offline without extracting archives or writing images. It reads `manifest.json`,
local BIN/RAR files, the database and prior reference and guard artifacts. It checks sizes,
SHA-256 for archives and BIN files, and BIN entry CRC32 and size via `7zz l`. All 46 archive
entry CRCs and SHA values matched. The initial extraction used `unar` with a single explicitly
selected firmware BIN entry. Size metadata distinguishes EEPROM entries even with a BIN
extension.

The [full matrix of 46 IDs](matrix.md) includes the previous six and serves as the coverage
index. See `coverage.json` for every recipe mismatch, table record, address hypothesis and
fingerprint. `groups.json` groups candidates for the next native checks. `manifest.json` lists
normalized public identities without URLs.

## Independent checks

| Check | Result |
|---|---|
| Archive and file integrity | 46/46 CRC+size+SHA |
| Unique BIN SHA values | 44 across 46 declared names |
| All database stock bytes matched | 41/46 |
| One stock byte differed | 3/46 |
| Database addresses outside available file | 2/46 |
| Complete primary table match | 35 × 48/48 |
| One table mismatch | 2 × 47/48 |
| Four table mismatches | 7 × 44/48 |
| Legacy external-image layout | 28/32 available sums matched, 2 ranges missing |
| Unresolved container mapping | 1 |

Counts refer to database rows. Multiple rows can describe one physical unit or firmware
variant. Archive CRC confirms the bytes extracted. It cannot establish payload format,
independent ID status or mandatory ECU rejection of a mismatch.

The 40 new files were never executed in the emulator. Grouping uses strict byte patterns of
previously analyzed C166-compatible helpers and their links to each image's selector constants
and tables. Exact MCU, complete memory map, runtime DPP, calling context, sensors and hardware
execution remain unverified.

## Sizes and formats

- 44 database entries correspond to files of hex size `D0000`, with 48 table records at `B7800`
  and the same BOUNDS as B120EQ16. These comprise 6 previous and 38 new files.
- B1C02Q05 has hex size `80000`, a separate EXTP routine and a 34-record table.
- B174DR04 contains 267854 bytes with the exact marker `SMS-SoftBschM797oc`.

B174DR04 checks covered magic bytes, full text decoding, standard archive recognition by 7zz,
Intel HEX/S-record and ZIP/RAR/gzip/bzip/xz signatures. The file did not decode entirely as
ASCII/UTF-8/UTF-16 or match any tested signature or standard archive format. The marker
identifies a vendor container. Its decoder and payload address map remain unknown, so **no
usable address ranges were derived**. The 154 out-of-file database addresses do not establish
invalid firmware. The marker cannot identify the MCU. No decryption or speculative conversion
was attempted.

## Two pairs of identical BIN files

- **B122HR01 / 22XC052S** share a BIN SHA. The primary software slot `B8337` contains B122HR01
  and the 22XC052S string occurs at `B8397`. Both IDs belong to one payload. They do not
  establish two independent versions.
- **B120ER17 / 33XCO305** also share a BIN SHA. The primary slot contains B120ER17. No 33XCO305
  string was found. The catalog association remains an **unverified alias** without silent
  correction or registration as a separate guarded profile.

The matrix separates package validity, presence of the declared ID and code anchor group.
Archive names alone cannot identify the payload.

## Exact stock byte mismatches

| DB ID | Function | File offset | DB stock | File value |
|---|---|---:|---:|---:|
| B119DR02 | adsorber | B9A31 | 0 | 3 |
| B119DQ01 | adsorber | B9A31 | 0 | 3 |
| B109DR02 | adsorber | B9A31 | 0 | 3 |

The remaining 153 bytes matched in each of these three sets. Database entries remain unchanged.
A mismatch blocks automatic application of the adsorber recipe and cannot establish the
physical effect of 0/3.

All 154 database addresses lie outside the supplied files for B174DR04 and B1C02Q05. The first
lacks a decoded container address map and the second uses a different external addressing
scheme. Neither result means 154 incorrect bytes.

## Checksums and mismatched fields

In 44 D0000 files the primary helper sums LE16 words into u32. Each has its own RAM operands,
selector pointer, table, exact helper pattern and nearby native comparison against 48. Each
table confirms the same 48 BOUNDS. The startup DPP bytes match the reference exactly. Runtime
DPP remains unverified.

| Result | ID |
|---|---|
| 47/48 | B174DR03, B103CU03 |
| 44/48 | B173CR03, B114ER17, B126ES01, B120ER17, 33XCO305, B133ER17, B121ER17 |

The 47/48 files differ at record 42 (`B8000..BBFFF`). The 44/48 files differ at records 40..43
(`B0000..B3FFF`, `B4000..B7F03`, `B8000..BBFFF`, `BC000..BFFFF`). The sum/~sum pairs are
intact. See `coverage.json` for stored values, calculations and deltas. All files remain
unchanged with no automatic stock repair.

The entry gate, tables and calling path may limit execution. Previous native tests identified
the logical0341=55 predicate on the tested representatives. This batch audit cannot establish
full hardware behavior for other versions. A mismatch between a file and a table field alone
does not indicate invalid hardware or an unexpected failure.

### B1C02Q05

This EXTP helper uses the same verified arithmetic pattern as the earlier B103 reference with
its own RAM operands. The selector points to physical `81FC00` (file `1FC00` under the `800000`
base hypothesis). Of the available ranges, 28 sums matched and four external sums differed at
indices 6..9. Records 0/1 require physical `0..7FFF`, absent from the external file. Agreement
on the remaining ranges supports this mapping but cannot supply the missing internal ROM. Keep
the 34-record table separate from the B120 profile. Full checksum verification remains open.

## Groups for the next native checks

Four measured helper/selector/caller windows define **8 strict DPP0 fingerprint groups**.
Helper/selector bytes define **1 legacy EXTP group**. These groups describe sections of
routines, leaving whole images and ECU operating conditions outside their scope. Normalization
yields two known arithmetic byte patterns while preserving RAM operands, selector/caller
fingerprints and stored checksum consistency separately. Normalization grants no profile
support.

The audit records matches to previous guard anchors **without replacing the ID guard**. Four
identical code fragments alone cannot authorize a new name. `groups.json` lists previous native
representatives separately from known code profiles. The production registry and five existing
reports remain unchanged.

| Fingerprint | Kind | Group IDs | Prior native representative |
|---|---|---|---|
| 01d2f0237d17 | DPP0 | 22YC041S, 22YB072S | none in this group |
| dbf67f5f9823 | DPP0 | B105DQ09, B105DR09, B108DQ09, B108DR09 | none in this group |
| 19ef21b1cc42 | DPP0 | B114ER17, B119DR02, B119DQ01, B120ER19, B122HR01, 22XC052S, B114ER18, B102CR06, B101CR01, B101CR02, B104CR01, B104CR02, B103CU03, B120ER17, 33XCO305, B133ER17, B121ER17, B11KSS01, B13KSS02 | B120ER19, B122HR01 |
| 042b7b153d7c | DPP0 | B120EQ16, B103ER12, B103EQ12, B104DQ17, B104DR17, B120ER16 | B120EQ16, B120ER16 |
| cfafeac83a0f | DPP0 | B122HR91 | none in this group |
| 085f31eb170a | DPP0 | B126ER02 | B126ER02 |
| 9c6803395c1b | DPP0 | B126ES01 | B126ES01 |
| 921a8a09812d | DPP0 | B174DT07, B174DT06, B174DT05, B174DR03, B173CR03, B174CT04, B174CR03, B173DR01, B105DR10, B109DR02 | none in this group |
| 200c32ac207d | EXTP | B1C02Q05 | none in this group |

The next native review can prioritize groups B174DT07 (10 IDs), B105DQ09 (4 IDs), 22YC041S (2
IDs) and B122HR91 (1 ID). Choosing representatives grants no save access to the remaining IDs.
B1C02Q05 still lacks internal ROM. B174DR04 requires a verified decoder and payload map.
Collection stopped at the targeted 40 archives, well below the download cap.
