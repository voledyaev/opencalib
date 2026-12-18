# 797 — remaining paired load and the source of the far wrapper address

English · [Русский](STORED_GRID_ORIGIN.ru.md)

In each of 42 factory ROMs the [previous check](REFERENCES.md) left one paired load with no
corresponding write of two immediate constants. Under normal initial DPP setup both words are
addressed through DPP3, outside calibration window 0xB0000…0xBFFFF. The load address alone
cannot establish that the words originate in a factory calibration descriptor.

Each SHA was checked separately to determine whether copying adjacent fields directly from ROM
could yield its own far s8/u8 wrapper address. Checks covered every byte position of the
complete file including odd addresses, plus a separate calibration window scan. The target
sequence consists of two little-endian IP bytes and a segment byte. The fourth byte is
unrestricted. In B120EQ16 the search for address 0x231B6 looked for B6 31 02. **None of the 42
images contained a match.** A positive control found an independent full pointer to a routine
start from the [code boundary check](SEGMENT_ENTRIES.md) in each corresponding window.

Searching for writes to the same pair in code below 0xB0000 produced the following local
findings.

- All 42 SHAs contain a sequence clearing both words. Another sequence copies two adjacent
  words from a register-addressed record and advances the pointer. Identifying a specific
  factory source address requires the pointer value at that point.
- On 39 SHAs there are also two sequences reading adjacent words of one record using a register
  page with EXTP, and one write with separately prepared values. These extra forms were absent
  within the specified window and patterns on three images, B122HR91, 22YC041S and 22YB072S.

This is a static comparison of short sequences. The known zero and the fields read cannot
determine which write preceded a given call. Absence of the three target bytes rules out
transferring the complete address from adjacent factory file fields. Separate fields and
runtime calculation remain possible. No link to the far calibration wrapper was established.
[Comparison by SHA and positive controls](stored_grid_origin.json)

```sh
uv run python tools/audit_797_stored_grid_origin.py
```
