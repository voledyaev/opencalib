# M73 Bosch indexed tables: 30 factory snapshots

English · [Русский](REPORT.ru.md)

See the [report on 5299 tables](../m73_bosch_catalog/REPORT.md) for the current catalog and all
verified call sites.

## Measured result

All **30 files** from the application CRC registry were checked with native canonical software,
full factory SHA256 and matching application CRC. **Seven groups with identical complete
bytes** were found for initializer/lookup/dispatch/word-axis/1D/2D helpers. Each representative
ran actual axis CALLS and map CALLS for 9 1D cases and 81 2D cases, using first/middle/last
inputs and ±1. All **630 native composition cases**, **14 separate source discrimination
cases** and **294 move/PSW controls** passed. This provides offline evidence for structure and
selected arithmetic paths. Hardware verification remains outside scope.

| Exact group | Files | Native representative | Selected base | Lookup / dispatch / word axis | 1D / 2D |
|---|---:|---|---|---|---|
| 49df517641f007b2 | 15 | I373DB03 | 59038 | 5A3A / 6BC0 / 6002 | 669A / 6736 |
| e554afb8bc9090b2 | 6 | A308DA02 | 62548 | 2D3FC / 2E1EC / 2D7F8 | 2DD1A / 2DD9E |
| 58aa3209418f8ea0 | 1 | A3028RA01 | 62118 | 2D9C2 / 2E7B2 / 2DDBE | 2E2E0 / 2E364 |
| b7a2b6c533079987 | 1 | A3028RA01_v2 | 620C8 | 2D4D6 / 2E2C6 / 2D8D2 | 2DDF4 / 2DE78 |
| e2a36fd9295a5469 | 1 | A308DA01 | 62548 | 2D3EA / 2E1DA / 2D7E6 | 2DD08 / 2DD8C |
| 524c477b67f5fbdb | 4 | A308DB03 | 62118 | 2D45A / 2E24A / 2D856 | 2DD78 / 2DDFC |
| 665f93d015ca294e | 2 | A317DB04 | 59038 | 3D06E / 3E1F4 / 3D636 | 3DCCE / 3DD6A |

Groups are based on complete bodies **without normalizing CALLS/RAM operands**. Different CALLS
addresses produce different groups even with similar calculations. The initializer is also part
of the key. For each remaining file, all six bodies matched its native representative byte for
byte at the same addresses. Independent checks per file covered its base/index/slot,
descriptor/count/type/stride, actual caller slices, axis cache binding, inline/LUT/mirror,
values/lookahead, CRC field and opaque tail. There were **seven individual native
representatives and strict transfer to 23 files**, with no separate native runs for those 23.

## Axis source and corrected scope of the evidence

The word-axis helper actually reads points **inline** at `axis_descriptor + u16(axis_descriptor+6)`. In the records examined the offset is 26 hex. The pair at +22 hex
holds a pointer to a separate ROM copy of the same points. The copies match byte for byte
across all 90 selected axis records (three per file). All coarse byte LUT buckets were checked
statically. Header extrema match signed16 endpoints, and each bucket points to the correct
interval without crossing an internal point boundary. Guards protect both copies and the LUT.

Each of the seven representatives ran two additional RAM-only probes with the actual axis
caller. Changing the first **mirror** point leaves the packed result unchanged. Changing the
first **inline** point changes the packed fraction exactly as predicted by the independent
model. Only emulator memory changed. BIN files stayed intact. Current catalogs therefore use
the actual inline address and retain the external pointer/mirror as a separate equality and
byte guard.

Axis values for the four original tables are unchanged. Actual inline addresses are 5BCC2 /
5CBE6 / 5CC6E for I373DB04 and 6835C / 685EC / 68674 for A308DA01. Equal external copies are at
7160A / 71B3A / 71B4A and 81A18 / 81ADC / 81AEC respectively. In older JSON files in
`m73_bosch_maps/`, `axes.values` denotes the external mirror. Here `manifest.json` records the
actual source used by the consumer. Verified factory byte equality preserves earlier native
numerical results. Those results alone cannot establish that this helper reads the external
pointer.

## Native execution boundary

The initializer actually runs before each composition case, followed by a check of the selected
table base in RAM. Lookup uses `base+4*r8`. Pointer pairs encode segment:offset, so page<<14
would be incorrect. Map descriptor +4 was observed to equal 2. Field +6 selects 1D/2D dispatch
and +E/+10 supply counts. Values are raw16 LE. In 2D, X is contiguous at
`values+2*(nativeY*nX+nativeX)`, with row stride 16 bytes. Axes are read as signed16. Physical
purpose and units remain unknown.

Input r9 is injected before each actual axis caller. Explicit PC gaps separate producer slices
from the map slice. Full helper bodies run with a controlled PC bridge for CALLS/RETS, a
bounded logical pair for PUSH/POP and callbacks using actual SFRs for EXTS/DPP. Special MOV
callbacks are allowed only at checked sites. This leaves hardware stack, interrupts and cold
boot unverified. Across all 64 KiB of high RAM only four 1D cache bytes or eight bytes of two
2D caches differ. ROM matches before and after native execution outside SFRs FE00..FFFF.
Returned r4 matches an independent integer interpolation model using signed differences,
including negative raw16 values. Source control overlays have a separate explicit scope.

The terminal packed index uses fraction=0, but the helper reads adjacent words in advance. The
guarded consumer read range includes an extra 2 bytes for 1D and 18 bytes for 8×8 2D. These
bytes have no status as additional displayed cells or calibration data. The CRC tail remains
opaque protected data. A prior audit established code above 70000. This work grants no
permission to write to 70000..CRC.

## Canonical variants and distribution

The 30 files have **26 canonical software IDs**. A3028RA01, A373DA02, I373DA02 and I373DB04
each have two distinct factory SHA hashes. The two A3028 files even belong to different full
layout groups. Combining them into a single JSON keyed only by filename would overwrite
variants.

`manifest.canonical_variants` stores all 30 `(canonical software, whole SHA)` pairs.
`default_reference_files` explicitly chooses a reference for each canonical ID. **The filename
establishes no primary hardware variant.** The product builder creates 26 canonical JSON
containers with 52 base maps and eight additional map views in `_variants[fullSHA]` (60 views /
30 factory snapshots total). Each variant is a separate normal catalog with its own
factory_only, read_only, canonical metadata and required expected_image_sha256 on each Map.
Only an exact hash selects a variant. An unknown hash permits neither reading nor writing. With
no argument the default reference remains in effect.

For 2D, display X = native Y and display Y = native X. This follows the normal Map row/column
contract without transposing source bytes. `native_axis_order` and interp_note make the mapping
explicit. Purpose is unknown and units are blank.

The builder pins hashes of the manifest and all seven native inventories/source controls. It
checks canonical ReadOnlyCRC, factory SHA/CRC, full CFG guards and each file's
pointers/layouts/axes/mirrors/LUTs/callers/data/field/tail. It neither recalculates nor changes
anything in the images. The product checks full SHA and source guards before read-only display.
The plan/set_map/fix/save operations stay disabled, and --force does not enable writes.

## Reproduction and remaining scope

`uv run python tools/verify_m73_bosch_map_groups.py` inventories all 30 files and runs seven
representative probes in temporary read-only Ghidra projects. `--nearest-only` runs
I373DB03/A308DA02. `--reuse` checks and reuses saved native listings/guards, running missing
probes. Each listing row is checked against the current factory image. The manifest contains
six full CFG bodies with CALL edges per representative, their SHA hashes, individual/transfer
status and a separate source control hash.

`uv run python tools/build_m73_bosch_maps.py` reproduces product catalogs from the frozen
manifest without changing source BIN files. Tests cover all 30 hash selections, typed inline
axes, mirror equality and write rejection. Separate cases cover an unknown hash and a real
A3028 variant with a different layout group.

Actual physical inputs, scheduling and coherence of axis cache words, interrupt interference
and an alternative runtime table base remain unknown. Hardware effects, complete startup
verification and safe edit scope remain unproven. For I373DB04 the [continuous initialization
and scheduler path](../m73_bosch_map_flow/REPORT.md) runs both axis tasks without a PC gap
between them. The normal gate F0CF4=0 skips the selected 2D consumer. The next queued path
waits for FF62.7. The positive scheduler→both axes→2D store path remains unverified. PRIOR
requires an explicit verified model bridge. The model excludes watchdog, timing and
peripherals. Further work needs the sources of the enabling gate and actual I/O completion,
using native runtime inputs and checking cache freshness. These gaps allow an exact-factory raw
read-only view while leaving editing outside scope.
