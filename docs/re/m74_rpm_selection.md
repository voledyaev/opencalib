# M74 · Selecting between two reference speed curves indexed by temperature

English · [Русский](m74_rpm_selection.ru.md)

All 112 stock images with a pair of curves follow the same rule. **Either bit set selects the first curve. Both bits clear select the second.** The table gives file addresses of the first cells. Selection was verified against each file's operands. In 24 images the paired curves match at all 16 values. The remaining 88 differ at one or more nodes.

| Bit A | Bit B | Selected address in 79 images | In 31 images | In 2 images |
|---:|---:|---|---|---|
| 0 | 0 | 0x85152 | 0x84D52 | 0x85150 |
| 0 | 1 | 0x8505E | 0x84C5E | 0x8505C |
| 1 | 0 | 0x8505E | 0x84C5E | 0x8505C |
| 1 | 1 | 0x8505E | 0x84C5E | 0x8505C |

Bits reflect the state on entry to the local branch. Word addresses are hexadecimal and bit numbers decimal.

| Bit A | Bit B | Images |
|---|---|---:|
| FD28.0 | FD34.6 | 28 |
| FD28.4 | FD34.12 | 2 |
| FD28.5 | FD34.13 | 7 |
| FD28.6 | FD34.11 | 15 |
| FD28.6 | FD34.14 | 22 |
| FD28.7 | FD34.14 | 23 |
| FD2C.13 | FD3A.13 | 15 |

In I444GI04 the bits are FD28.6 and FD34.11. Either set selects 0x8505E and both clear select 0x85152. At 45 °C coolant temperature these curves yield 1000 and 1030 rpm respectively. The script prints the mapping for each version. Seven images previously yielded a single curve. No matching reference was found in I414DA01. [I444GI04 instructions and values](i444gi04_idle_pair.md) · [Full image survey](m74_reference_curves.md).

## Verifying selection

The first instruction `JB A` jumps to the first descriptor load when A is set. Otherwise `JNB B` jumps to the second descriptor load when B is clear. Both branches supply the verified temperature input, call the interpolator and copy its returned word from R4 to R9. The first branch unconditionally jumps over the second. Each pass therefore selects a single starting term. Corrections and limits on reference speed apply after the branches merge. The physical names of the modes and conditions that set the bits on a vehicle remain unknown.

The probe checks 120 full SHA-256 digests and reconfirms temperature input references and reference speed calculation paths. Ghidra 12.1.4 with the C166 module independently executed four A/B combinations on the unchanged branch bytes of each paired image. Checks cover the selected pointer in R12, the branch and the common result in R9. This short probe replaces the temperature load and call with distinct results of 1000 and 2300. These markers distinguish the branches even when curve nodes match. Nine mutations per image corrupt a condition, branch target or result transfer. A tenth control swaps the descriptors and confirms that the verified addresses swap with them.

## Reproduction and interface

```sh
uv run python tools/audit_m74_rpm_selection.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```

Expect 112 pairs, 7 single curves, 24 pairs with identical values, 1120 controls and `RPM_CHOICE_OK 448`. Without `--headless` or the `GHIDRA_HEADLESS` environment variable, only the static checks run. The temporary set of fragments is created only for Ghidra.

The function `selection(rom, reference)` from `tools/audit_m74_rpm_selection.py` accepts an existing `reference` entry with the temperature operand and file offsets of the descriptor loads. For a confirmed pair it returns `{"flags": [[address_A, bit_A], [address_B, bit_B]], "any_set": first_cell_address, "both_clear": second_cell_address}`. A single curve returns `None`. An unconfirmed pair structure raises `ValueError`. The calling builder remains responsible for checking full image identity.
