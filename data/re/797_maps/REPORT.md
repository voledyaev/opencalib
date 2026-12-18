# Compact 1D catalogue safety report for 42 word profiles

English · [Русский](REPORT.ru.md)

The 42 canonical word profiles yielded **2745 compact 1D maps** from **3420 profile-specific call sites**. Each source file contains exactly one full **116-byte helper** before `B0000`, byte-identical to the natively verified B120EQ16 helper. Checks cover the entire body and SHA.

## Conditions of acceptance

`tools/build_797_maps.py` requires a matching factory SHA and canonical ID from `guardmanifest_all.json`, a confirmed word profile and a complete helper match. Each caller supplies its own descriptor offset/page, a valid argument-preserving input load and a call to this exact helper. Code guards protect the complete helper and corresponding call site. Instruction proximity alone cannot establish r12/r13 preservation.

Only inline u8 count/axis/values with count 2..48 and known EXTP pages qualify. Checks cover dimensions, image limits, EXTP page boundaries and absence of overlap with checksum descriptors `B7800..B7AFF`. Stock points increase strictly on every published axis. Across 42 inputs there were **0 page crossings, 0 checksum overlaps, 0 omitted candidates**. Unknown arguments, ranges or sizes are excluded with an explicit reason.

Structural `trust=checked` covers the byte binding only. Physical purpose remains `purpose_trust=unknown` and confirmation (`maps.needs_confirm`) remains required. Static caller checks do not establish native execution on each new image.

## Separate reference checksum status

Original checksum tables match calculations in 34 files and differ in eight. For those eight, `_meta.reference_checksum_matches` explicitly equals `False`. The fields `reference_checksum_status` and `reference_checksum_differences` retain original indices and actual stored/calculated values. The builder verifies those results without normalizing the original BIN or treating host repair as native stock verification. Input checksum status and runtime warnings remain independent of structural checks.

## Scope and saved catalogues

This stage extended only 1D coverage across 42 profiles. The previously verified B120EQ16 map remained the sole 2D map. Additional 2D coverage for the other 41 profiles was outside this stage. The original five catalogs retained arrays, formats and guards with added reference checksum metadata. Aliases 22XC052S/33XCO305 do not create separate canonical versions. Family names alone cannot qualify B1C02Q05/B174DR04.

New regression tests cover 37 additional profiles. Mutating a helper tail or caller pointer blocks editing before data or log changes. Normal edit/save/reopen retains the canonical ID and produces a consistent checksum. Stock files remain unchanged. Rebuilding reproduces the JSON.

### Targeted run

```sh
uv run pytest tests/test_all_word_profile_maps.py tests/test_additional_797_maps.py tests/test_b120_maps.py -q -rs
```

**151 passed, 0 skipped (7.48 s).** Code, tests and catalogs were unchanged after this run. The coordinator's full suite had 440 passes and 0 skips. Build/wheel inspection found 51 catalogs and 4186 maps with no BIN or private artifacts.

Hardware correctness, units, physical effects and input reachability remain unverified. Shared core/README/DB/registry were unchanged. No new external data was used or written to original images.
