# Bosch 797 — direct calls to the unsigned interpolator with table addresses in code

English · [Русский](LITERAL_GRID_NODES.ru.md)

Each of the 42 full source images contains exactly one copy of the interpolator body
corresponding to 0x22C46 in B120EQ16. All aligned CALLS targeting it in code below 0xB0000 were
checked. Of 1092 sites, 240 select a pointer from [previously verified ROM
vectors](UNSIGNED_VECTORS_NATIVE.md). At the remaining 852 sites, caller instructions directly
specify descriptor offset and page. These sites pass 766 distinct SHA/address pairs. None
overlaps the 400 indexed descriptors on the same SHA. In total the direct calls studied confirm
1166 SHA/address pairs for this interpolator.

At 126 sites argument preparation goes beyond the previous indexed and literal load pattern.
Code either explicitly sets the second coordinate to zero or uses an extra page when loading a
coordinate. For example, in B120EQ16 at 0x3E9B4 the caller passes a 4×6 table at 0xB1EF3 with
second coordinate zero. Calls at 0x440E2 and 0x4412A both use the same 4×4 table at 0xB2019.
The inventory retains both calls.

## Execution

At each site the C166 emulator ran stock preparation instructions and checked the resulting
R12/R13 and return value. Coordinates from R14/R15 and original cells supplied an independent
integer interpolation calculation. Every node on both axes ran separately for each unique
descriptor, totaling 37 196 checks of the result and stack pointer restoration. Checks also
cover page bounds, dimensions and strict increase of both axes as u8. These node runs supply
coordinates at interpolator entry. They verify table format without establishing whether the
caller uses all nodes during real engine operation. Physical units remain unknown.

The `shapes` field records address, row count and column count. Each `sites` row contains
preparation start, CALLS address, descriptor address, actual coordinates and result of the
control call, and number of nodes checked. Repeated calls to a shared table reuse its verified
geometry. [Inventory and tool fingerprints](literal_grid_nodes.json)

```sh
uv run python tools/verify_797_literal_grid_nodes.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3
```
