# Two roles of 16×16 grids in 119 stock M74 images

English · [Русский](m74_grid_roles.ru.md)

The local inventory `images/stock_public/inventory.csv` contains 120 distinct SHA-256 digests, all checked. A group of seven 16×16 grids with shared axes and a stock byte interpolator appears in 119 images. This report covers two roles. [I414DA01](m74_prototype_grids.md) has seven grids with the same axes and values as I444GI04 but uses its own interpolator. Transfer of these roles to I414DA01 remains unverified.

| Viewer label | Key | Stock cell addresses and image counts |
|---|---|---|
| Event weight in the per-cylinder misfire accumulator | `weight` | 0x887F4 — 119 |
| Scale factor for a value derived from the misfire threshold | `scale` | 0x87226 — 86, 0x86E26 — 30, 0x87224 — 2, 0x86E42 — 1 |

**Weight.** The code stores one byte from interpolation result RL4 in RAM. Exactly four direct reads zero-extend this byte into R8. Each immediately adds it to a distinct 16-bit accumulator. The branches read one cylinder number, distinguish values 0…3 and check corresponding bits 0…3 in a common event mask. Branch displacements verify the targets that skip addition. A far call immediately follows the fourth addition. Its body begins by summing the same four words in the same order. See the [I444GI04 analysis](i444gi04_cylinder_weights.md) for the complete reference path.

**Scale factor.** On the map branch the code zero-extends the byte result and multiplies it by the threshold word. The result is `floor(threshold × byte / 256)`. The threshold address is extracted from each image's own code and checked at two other sites. The stock sequence after the first of seven map calls stores an intermediate result and, after another shift, writes the threshold to the same address. A separate detector sequence compares a signed result with that word and produces 0/1. The scaled value contributes to updating another word whose rate of decrease is limited. The derived quantity's unit and ultimate physical purpose remain unknown. [Calculation in I444GI04](i444gi04_misfire_grids.md#what-map-0x87226-computes).

**Integration.** The module `tools/audit_m74_grid_roles.py` provides `roles(rom, shared)`. The caller verifies the image SHA, map dimensions and references. `shared` contains seven `(cell file address, CALLS file address)` pairs sorted by ascending cell address. The function returns a dictionary mapping cell addresses to `weight` or `scale`. It checks roles independently, omitting each role whose required instruction relationships are missing. Ordering identifies candidates only. It cannot confirm their purpose.

**Reproduction.** Run `uv run python tools/audit_m74_grid_roles.py` from the project root. The standalone run locates the interpolator body again, decodes descriptors and groups grids by both axes in each image. It prints one line per image and the summary `images=120, seven=119, weight=119, scale=119, negative_controls=15`. Fifteen independent substitutions on copies of the I444GI04 bytes changed read or write addresses, selection branches, multiplication and shift operands, a call target or a word in the summation routine. In each case only the affected role disappeared.
