# M73 Bosch — factory catalog of indexed tables

English · [Русский](REPORT.ru.md)

Across 30 images with 26 IDs, 7411 direct call sites confirmed 5299 tables. Each image exposes
173–184 tables. The full SHA-256 and value address form the table key, keeping tables separate
in four pairs of variants sharing an ID. There are 1284 tables with multiple call sites. All
196 sites for the previous sample of 60 tables were checked, including 136 additional sites.
Another 5239 tables were confirmed at 7215 sites. The set has no geometry or axis conflicts and
no blocked sites.

| Measurement | Result |
|---|---:|
| One-dimensional tables | 3310 |
| Two-dimensional tables, including 292 rectangular ones | 1989 |
| Distinct geometries | 27 |
| Constant tables | 1309 |
| Factory nodes | 518966 |
| Interior points of intervals and cells | 437261 |
| Points outside axis bounds | 20402 |
| Index checks with distinguishable words in emulator memory | 14822 |
| Total table checks | 991451 |

## Criteria and execution

Addresses for seven implementations came from the [base and subroutine
analysis](../m73_bosch_map_groups/REPORT.md). The search covered direct calls to the known
dispatcher in code below 0x70000 with an immediate index load into r8. The current base slot
points to a type 2 descriptor in 1D or 2D mode. For each axis the descriptor reference, cache
pointer, computation site, size, ascending signed16 nodes in the descriptor and their external
ROM copy must agree. Checks cover a positive LUT step, data bounds including the routine's read
past the last node, and location relative to the CRC field. An eight-bit index limits each axis
to 256 nodes. Observed sizes include 1D tables of 125, 165 and 256 points and 2D tables of
47×6, 31×20, 16×27, 8×16 and 16×8.

Each site runs the initializer, index load, axis handlers with cache writes, dispatcher and
interpolator. The result register r4 is checked on return to the caller. Checks cover every
original node, the midpoint of every interval with a representable interior point (both axes
for 2D), and points outside the bounds within signed16 range. Two trials per site use
distinguishable words in emulator memory to check indexing even for constant tables. Table
words are displayed as raw u16. A [separate experiment on 732
tables](../m73_bosch_word_order/REPORT.md) checked the sign of the 16-bit interpolation
difference and cell order. In native order, index Y × nX + X specifies row Y and column X.
Existing UI axis names follow array dimension order. For 2D, field x specifies rows (native Y)
and field y specifies columns (native X).

Each headless run checked imported image length and SHA-256 along with 42 move/PSW controls.
The two series passed another 2520 such controls. The Java probe supplies RAM inputs and models
intersegment calls, returns and C166 addressing. Reachability under normal scheduling, units,
physical purpose, hardware responses and other descriptor formats remain outside these
measurements.

## Reproduction

The runs used Ghidra 12.1.4 and C166 v1.2.0 with four project patches. See [decoder build and
fingerprints](../st10_factory_maps/REPORT.md). The table gives full SHA-256 hashes of the
components executed.

| Component | SHA-256 |
|---|---|
| c166.sla | `5315e7cdb409c02eeb8128bb707baf0dd7bed6d314e60dd9a9fafbccc73cf366` |
| VerifyImage.java | `eadda79ef9798501688f2a5838597ede3614a966fe11b51c855dad741a797537` |
| ProbeMoveFlags.java | `c97da93c58f6e1c5a848f1470df9c04765de37a4aac650756e802820303f399b` |
| ProbeM73BoschMapGroups.java (base model) | `5c3e7a713cb62f4b9727bcee3c2cfb6ac99d627503f307a58b889c983c5e7cce` |
| ProbeM73BoschCatalog.java | `a1ade469c89573390924c7d97367736194a514860bf0247a4fd26bd6a4daf048` |

```sh
uv run python tools/verify_m73_bosch_catalog.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
uv run python tools/verify_m73_bosch_catalog.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --previous
uv run python tools/build_m73_bosch_maps.py
uv run pytest -q tests/test_m73_bosch_maps.py tests/test_map_variants.py
```

For each file, the report directory stores executed tuples of call site, descriptor, array
address and check count. The `previous/` subdirectory contains all bindings for the previous 60
tables. Selective mode `--only14` saves results in a separate subdirectory. The build rechecks
each tuple against the source image. Rejection of even one site for a shared array excludes the
entire array.
