# Byte matrices in B103EQ09 and B1C02Q05

English · [Русский](MIXED_CONSUMERS.ru.md)

Inputs and result writes to RAM were confirmed for six calls in two 512 KiB factory images. One
call in B1C02Q05 selects between two matrices. The other five use fixed addresses. The table
gives physical code addresses and logical C166 addresses for RAM operands. Initialization in
both images sets DPP2 = `0xE0` and DPP3 = `3`.

| Image | Call | Row × column | Row coordinate | Column coordinate | Result |
|---|---:|---|---|---|---:|
| B103EQ09 | 0x8536A8 | 8×8, u8/u16 | byte 0x8B5B | word 0x9C10 | 0x95C9 |
| B1C02Q05 | 0x855FCC | 8×8, u8/u16 | byte 0x8BF3 | word 0x9CB4 | 0x965D |
| B103EQ09 | 0x84908E | 5×3, u16/u8 | word 0x92DA | high byte of previous R4 result, saved at 0x898A | 0x898C |
| B103EQ09 | 0x84927E | 5×3, u16/u8 | word 0x92D6 | same method, 0x8989 | 0x898B |
| B1C02Q05 | 0x84AFCC | 5×3, u16/u8 | word 0x9392 | same method, 0x8A06 | 0x8A08 |
| B1C02Q05 | 0x84B18A | 5×3, u16/u8 | word 0x938E | same method, 0x8A05 | 0x8A07 |

In B1C02Q05 routine `0x8517AE` writes the selector to `0xF899`. The section starting at
`0x8517BC` read byte `0xB048` (physical `0x383048` under active DPP2). Ghidra tested all 256
inputs. Zero gives index 0 and every nonzero value gives index 1. Three direct calls to this
routine were identified at `0x8517DE`, `0x8517E4` and `0x8517EA`. The index selects a four-byte
pointer from vector `0x816152`. Both factory matrices at `0x81C162` and `0x81C1BC` match byte
for byte. Distinct markers in separate emulator memory verify address selection despite equal
factory data. The source of input byte `0x383048` and caller execution order on the ECU remain
open.

The 8×8 sites also have their own gate. A set low bit in byte `0x8AA2` in B103EQ09 or `0x8B35`
in B1C02Q05 bypasses calculation. Downstream reads at `0x85393C` and `0x856298` respectively
zero-extend the result byte and shift it left by 7. For two 5×3 sites in each image, separate
bits `0x40` and `0x80` were checked in word `0x8BC2` or `0x8C5A`. A clear bit skips the
corresponding branch. After each 5×3 calculation the code passes the byte through R12 and a
second interpolation result through R13, then calls `0x006A44`. This address lies outside both
files. JSON records four occurrences of full pointers to the enclosing functions containing the
six sites. Traversal of those pointer tables and physical signal meanings remain unknown.

**Checking for a link to the s8/u8 wrapper.** For each of seven descriptors the search across
42 source images covered the contiguous dimensions, axes and all cells. Three identical
external 8×8 matrices give 42 full matches in 21 images. The two distinct 5×3 matrices from
B1C02Q05 give 10 each, and the two from B103EQ09 give none. All 62 unique SHA/address pairs
have a previously confirmed call to a mixed unsigned wrapper. This comparison found no caller
of the original s8/u8 wrapper. Other data and computed pointers lay outside scope. [Original
bindings](layouts.json)

The probe runs site argument preparation, stock interpolators, stack restoration and the result
write. All 504 node checks passed with factory cells and distinct markers. For 5×3 a controlled
previous R4 value is supplied at slice entry. Both 8×8 sites separately run the bypass branch.
Four bit combinations were checked for the four 5×3 sites. The emulator's software stack links
far calls and returns. NOP has an empty implementation. [Checks and addresses by
image](mixed_uses.json)

```sh
uv run python tools/verify_797_mixed_grid_uses.py --headless PATH/TO/analyzeHeadless
```
