# Factory ST10 2D maps

English · [Русский](REPORT.ru.md)

The catalogs expose 222 additional tables across eight exact images.
The catalog identifies each table by its data array. Some arrays have
two call sites, giving 238 report rows. The main canister purge map
on each ECU has a [separate analysis](../st10_aux_sets/REPORT.md).

| Images | Tables per image | Sites per image | Table checks per image |
|---|---:|---:|---:|
| I428RF09, I429RF02 | 27 | 29 | 4153 |
| I303/A303 CD04, CE05, CF06 | 28 | 30 | 4232 |

For each file, `VerifyImage.java` checks the entire loaded memory range
against the original size and SHA-256. Each import then undergoes 42
MOV/PSW controls. Totals were 33 698 table checks and 336 separate CPU
controls.

The probe executes the original loads of the descriptor address into
r12/r13 and inputs into r14/r15. It supplies input numbers in RAM or r8
before those loads. It checks the registers before CALLS, verifies the
CALLS operand and moves the PC to the specified interpolator. Execution
stops at RETS to check the low byte of r4 and restoration of r0. This PC
transfer models the CALLS/RETS pair. The physical input sources, scheduler
reachability and units remain unknown.

Each site was tested at every factory grid node, one point just outside
each representable boundary and nine cell midpoints. Both axes of the 4×4
table start at zero, leaving only the two upper edges for out-of-range u16
tests. For midpoints, the independent calculation interpolates two rows
along Y with integer rounding down, then interpolates along X. Two extra
controls temporarily replace each cell with its linear index in emulator
memory. Results at (1, 2) and (2, 1) verify X and Y strides even for a
constant factory map. Each site's emulator is discarded after use.
Image files are opened read-only.

Each version has two arrays with multiple descriptors. Paired descriptors
are byte-identical. One pair uses different interpolators. Each site was
checked with its own call address. The display groups references to the
same array. Dimensions are 4×4, 6×6, 6×7, 7×8, 8×8, 12×12, 16×12 and
16×16. The survey includes every 2D site identified by
`audit_st10_sets.tables` in these images. The scanner depends on specific
byte signatures, so full software coverage remains unproven.

## Reproduction

Use factory images and Ghidra 12.1.4 with C166 v1.2.0 and the four
[documented patches](../../../docs/REVERSE.md). The builder matches
every report row to independently decoded call bytes and geometry.

```sh
uv run python tools/verify_st10_factory_maps.py --headless "$GH/support/analyzeHeadless"
uv run python tools/build_st10_maps.py
uv run pytest tests/test_st10_maps.py tests/test_st10_map_code_guards.py
```

| Component | SHA-256 |
|---|---|
| Ghidra 12.1.4 PUBLIC, 20260921 archive | `ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db` |
| c166-ghidra-module v1.2.0, archive for Ghidra 12.1 PUBLIC | `f185c00e8f3d05eee51357819e3b500ab6129998f7c3badead68fdb7783418ce` |
| Built c166.sla | `5315e7cdb409c02eeb8128bb707baf0dd7bed6d314e60dd9a9fafbccc73cf366` |
| ProbeSt10FactoryMaps.java | `c1b03ac407e93e5610830156f6cae3a6a75b3a707a3467016d4ad8e3cdf2a597` |
| ProbeSt10AuxSets.java, inherited addressing and stepping model | `4cb796468dba688c37d46091c764e23d363a18d5ecfb56c5a4dd7e62a70abccc` |
| ProbeMoveFlags.java | `c97da93c58f6e1c5a848f1470df9c04765de37a4aac650756e802820303f399b` |
| VerifyImage.java | `eadda79ef9798501688f2a5838597ede3614a966fe11b51c855dad741a797537` |
