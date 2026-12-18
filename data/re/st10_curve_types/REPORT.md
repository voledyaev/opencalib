# Signedness of ST10 one-dimensional curves

English · [Русский](REPORT.ru.md)

Across eight stock images, the audit covered every interpolator recognized
by four 1D table prefixes. For each function address in each image it
selected one of that function's own descriptors. This gave 46 image and
function combinations. Each JSON file records full SHA-256 digests for
the image, decoder and both Java programs, function and descriptor addresses,
width, measurements and addresses of executed byte-extension instructions.
Matching file addresses alone play no role in associating maps across versions.

Each experiment replaces only the current axis and value arrays in emulator
memory and supplies arguments in registers at the interpolator entry. Two
adjacent nodes hold values 4 below and above the sign boundary. The test
then swaps them. For byte tables, codes 124 and 132 represent either 124
and −124 or 124 and 132. Signed interpolation gives 0 at the midpoint in
both directions, unsigned interpolation gives 128. The word test distinguishes
0 and 32768. Node controls check the low 8 or 16 result bits.

For a separate axis check, all nodes were shifted above the sign boundary
and the table ends given distinct values. Lower and upper controls returned
the left and right edge values in unsigned order. The audit ran 368
interpolator calls and 336 independent CPU controls.

Two byte functions use signed cells, one with a byte axis and one with a
word axis. On I428RF09 these are `0x309C2` and `0x30A52`. Of 1220 tables
in the earlier eight-image catalog, the tested functions serve 120 signed
byte tables, 614 unsigned byte tables and 486 unsigned word tables. The
high bit is set in 274 cells across 50 of the 120 signed tables. Cell 4
of I428RF09 table `0x70F4A`, for instance, contains −3. Every axis examined
is unsigned.

On A303CF06 and I303CF06, interpolator `0x3250C` calls arithmetic routine
`0x4FEF8`. The probe executed its own body, modeling the nested `CALLS`
and `RETS` at the boundary. For indirect word loads, `c166_switch_load`
permits reads only from the current table's arrays on the active `EXTP`
page. Reachability from a running task, physical units and ECU behavior
remain unverified.

Reproduction requires headless Ghidra, a compatible C166 module and stock
images matching the SHA-256 values in the reports.

```sh
uv run python tools/verify_st10_curve_types.py --headless PATH/TO/analyzeHeadless
```
