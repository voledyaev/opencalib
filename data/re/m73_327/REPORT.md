# I/A327 inventory and structural audit

English · [Русский](REPORT.ru.md)

All nine local factory images are readable, match inventory SHA values and pass the current
checksum check using parameters derived from their own code. **None of the nine IDs appears in
the markup source or current product database.** The four sets and scalar parameters therefore
lack markup for these versions. There is no I303 copy to verify. Similarity alone cannot
justify transferring confidence or applying an I303 recipe.

## Measurements

| Software | Size | Checksum | Descriptor/caller candidates | Exact I303 listing slices |
| --- | --- | --- | --- | --- |
| I327RA01 | 589824 | match | 199 | 2/17 |
| I327RA02 | 589824 | match | 199 | 2/17 |
| I327RB06 | 589824 | match | 199 | 2/17 |
| I327RC07 | 589824 | match | 200 | 4/17 |
| I327RD08 | 589824 | match | 203 | 4/17 |
| A327RA02 | 589824 | match | 199 | 2/17 |
| A327RB06 | 589824 | match | 199 | 2/17 |
| A327RC07 | 589824 | match | 200 | 4/17 |
| A327RD08 | 589824 | match | 203 | 4/17 |

Each image contains exactly its own ID among the nine tested. Other known IDs may exist. JSON
provides individual SHA values, stored and expected checksums, field and routine locations,
per-image descriptor/caller/helper addresses and candidate axis/data references. No new CPU
execution took place. Checksums use the current Python implementation of the routine derived
from code. See `docs/re/m74k_m73.md` for previous analysis of this algorithm.

## Matches with I303CE05

Check the reference SHA against three earlier native reports,
`data/re/m73_consumers/I303CE05.json`, `data/re/m73_permission/I303CE05.json`,
`data/re/st10_aux_sets/I303CE05.json`. Verify archived listing bytes against the reference.
Compare 17 complete contiguous listing runs of at least 16 bytes without masking operands or
branch displacements. A mismatch can reflect changed code or absolute addresses with equivalent
semantics. A short match cannot establish a complete consumer or input reachability.

All nine images contain two exact matches for the 46-byte I303CE05 map helper run `0x32BFE`, so
choosing the first is unsafe. All contain the 30-byte I303CE05 downstream run `0x4A26E`. RC07/RD08 also
match the 26-byte downstream run `0x49242` and 56-byte misfire window run `0x2E01E`.

### I327RA01 example

- I303 helper `0x4C314` matches the 128-byte window at `0x55150`.
- Map helper `0x32BFE` matches `0x30ED8` and `0x4E2DC`.
- I303 helpers `0x321E0/0x323DE/0x3246C/0x324FC` match windows
  `0x2FBF0/0x2FDEE/0x2FE7C/0x2FF0C`.

Call sites and descriptor operands come directly from each I/A327. The structural parser
`audit_st10_sets.tables` uses previously studied helper prefixes and size/pointer constraints.
It returns **candidates** for further verification. An editable catalog would require full
helper checks, all axis bounds and call site semantics. A separate comparison uses exactly 128
bytes per helper against I303 with each window's SHA. This length says nothing about full
function size. RA01/RA02/RB06/RC07 match all eight windows. Both RD08 variants match 6/8. For
example, I327RD08 windows `0x2FF60` and `0x4B1C8` matched no reference helper window. Even a
shared engine requires more binding evidence than a single prefix across all versions.

This audit **does not establish** complete helper boundaries or full byte equality between I303
and I/A327. Existing native probes ran helpers through RETS but their JSON/listings lack an
explicit full-body layout for all nine 327 images. Treating the first RETS byte sequence as the
end would require decoding every path first. The 128-byte windows and 46-byte listing run
remain bounded comparisons.

## Open questions

1. All nine versions lack original addresses and stock/off specifications for
   DK1/DK2/misfire/adsorber and Ind_FuelOff/Ind_Vent. Similar code cannot supply off values or
   verify a nonexistent recipe.
2. Start with I327RC07. Its exact misfire window run (`0x2C41C`) requires binding actual ROM
   operands to calibrations, identifying lower and upper branches and tracing other consumers.
   This match alone cannot establish a master gate, a complete set or required changes. A
   justified stock/off specification and separate native stock/control comparison would follow.
   This audit did not perform them.
3. Maps require full helper body, caller, descriptor, axis/data bounds and per-image guards.
   Matching 128-byte windows cannot establish a checked catalog. Analyze the differing RD08
   helpers separately.
4. Fixed addresses or matching downstream runs cannot transfer scalars or DK1/DK2. Initial
   conditions and physical scales remain unknown.

The audit leaves product trust, source, database, shared core, images and Ghidra installations
unchanged. It makes no hardware or disable-effect claims.

## Reproduction

```sh
uv run python tools/audit_m73_327.py
```

Output goes to `data/re/m73_327/audit.json`. Only local images and existing native evidence are
used, without downloads, Ghidra or new CPU test matrices.

## I327RC07 follow-up

Separate work covered [exact ROM operands, alternative consumers and conditional
window-to-joint composition](MISFIRE_I327RC07.md). All 220 native stock/control cases and 42
CPU controls passed. No product recipe is proposed. The [continuous path and state
transitions](../m73_327_composed/REPORT.md) ran separately for RC07/RD08. External enable
sources and scheduling remain unknown. The inventory above remains a structural audit.
