# I/A327 RA01/RA02/RB06 · continuous paths in early versions

English · [Русский](EARLY_REPORT.ru.md)

Native probes and individual control flow graphs (CFGs) covered the remaining five images,
I327RA01, I327RA02, I327RB06, A327RA02 and A327RB06. They **do not use** the RC07/RD08 window
bits→gap→joint pattern. Early code groups conditions differently and updates the barrier inside
the studied span. The four RC07/RD08 results and their schema remain separate in `REPORT.md`
and the earlier JSON files.

Each of the five passed **237 native cases and 42 CPU controls**, totaling 1395. A combined
rerun of all nine passed **2925 native + 378 CPU = 3303**. Product markup and recipes remain
absent. The result establishes no off recipe, checked trust, physical units or hardware effect.

## Complete bodies and relocations

| Software | Source entry | Direct window | Stop, exclusive | Source curve helper | Gap curve helper | Inhibit / barrier | Counter |
| --- | --- | --- | --- | --- | --- | --- | --- |
| I327RA01 | 2C502 | 2C5F6 | 2C660 | 2FDEE | 55150 | FD8E.2 / FD8E.3 | A150 |
| I327RA02 | 2C5F2 | 2C6E6 | 2C750 | 2FEDE | 5518C | FD8E.5 / FD8E.6 | A150 |
| A327RA02 | 2C5F2 | 2C6E6 | 2C750 | 2FEDE | 5518C | FD8E.5 / FD8E.6 | A150 |
| I327RB06 | 2C7A2 | 2C896 | 2C900 | 3086C | 5540C | FD8E.5 / FD8E.6 | A150 |
| A327RB06 | 2C7A2 | 2C896 | 2C900 | 3086C | 5540C | FD8E.5 / FD8E.6 | A150 |

Addresses are hexadecimal. Each main CFG covers **350 bytes, 108 instructions**. All static
branches decode to the stop without computed flow. Both helpers decode through **all three
RETS**, including paths beyond the first RETS. The source helper contains 142 bytes/62
instructions and the gap helper 150 bytes/66 instructions. At the listed relocations their
**complete bodies** match byte for byte across all five images. A short prefix alone would be
insufficient.

Main bodies match exactly between I/A pairs of the same version. Compared with RA01, RA02
differs in 13 bytes and RB06 in 15, covering descriptor/CALL operands and inhibit/barrier bits.
`early_body_comparison.json` lists every offset, both bytes and the relocation or bit change
role. No normalized pattern authorizes unfamiliar images. `native_layouts.json` requires exact
SHA for **each image's main/helper/secondary/arithmetic body**, descriptors, axes, values,
calibration fields and complete factory image.

| Software | Factory SHA256 |
| --- | --- |
| I327RA01 | f140d79c8a4c5733a35ca4cdd604c3ed5cbe00665d298f0aef58aa131bf73724 |
| I327RA02 | aea14a16b2e7092fa13b047aa10dfc243d2a8704caf4a0a5fd27ed04839d6150 |
| A327RA02 | bc172716c5a607348e0bc2b5d98e4884f811c85c9ee18fe1596af6d8261ac7d9 |
| I327RB06 | 37126b0c75c8c34636598ef5ff576bfb2d5426afc01f077e2b6b0c06e22243a1 |
| A327RB06 | 5e34b5d38b930a72ec5625e9b7c9a58ce81ec9649f8dc0139b9bcf3d49040672 |

All SHA values matched local inventory. Every native listing is checked against its own image
byte for byte. CALLS/RETS use explicit verified bridges. The model excludes the hardware call
stack and full ECU. `c166_switch_load` uses the same precise opcode/suffix/PC/EXTP guard
described for RC07 in `REPORT.md`. Installed Ghidra remains unchanged.

## Per-image calibrations and gate order

Each image's operands, descriptors and CALLs determine addresses and layouts. The five share
stock values. Addresses and bit assignments were verified independently of RC07.

- ROM `601E4=600`, `601E6=5500` are u16 thresholds checked directly against RAM F4062. For
  `F4062>=5500` or `F4062<=600` code branches directly to inhibit. It never computes the RC07
  r8.14/.15 window bits here.
- Initially r8.14=`old FD1C.11 || FD44.10`.
- The source curve calls a u16-axis/u16-value helper with count 16, axis 64730 and values
  66EB6. Descriptors are RA01=2B15E, RA02=2B24E, RB06=2B3FE. `lookup(F4062)<F4068` determines
  r8.13 and FD64.0. Individual JSON files record values and axes.
- Next, r8.15 depends on signed r6, ROM `601EA=630`, signed r9, ROM `601EC=1200`, RAM F415E and
  **old** FD1C.11/FD44.10. FD1A.1 stores the first signed check result. Code sign-extends r6
  before subtraction. Nine boundary controls traced r6=-1/629/630 and r9=-1/1199/1200 through
  the actual inhibit output.
- The gap curve uses count 16, u8 axis 65239, u16 values 692E6, descriptors RA01=2B154,
  RA02=2B244, RB06=2B3F4 and input F402A. The lookup and RAM/flags update current FD1C.11
  **after** r8.15 is computed. The new flag therefore cannot replace the old input to the
  existing decision.
- Code loads ROM byte `601F6=10` before bypass/joint. Other immediate gates include ROM byte
  601F7=5, F4016, FD04.7, FD44.10, r8.13 and F0456.0.

Other consumers may exist. These code conditions do not establish temperature, RPM or a monitor
switch.

## Bypass from previous state and barrier update

For `saved old OR=1 && old barrier=0` the code writes A150=10, jumps directly to clearing its
inhibit and copies the result to FD1C.12, bypassing the direct window and several gates. Unlike
the studied RC07 span, **each path ends by setting barrier=saved old OR**. RA01 uses .3 and the
others .6. On the next call this barrier blocks repeated bypass while the old OR remains set.
The RC07 model would miss that assignment.

A 192-case matrix combines input 600/601/5500, sample 1230/1801, old FD1C.11, FD44.10, old
barrier, FD04.7 and F415E. Set old flags **before entry** and let actual code compute
r8.14/.13/.15 and current FD1C.11. Each image had 88 locally enabled cases and 48 bypasses
outside the window in this limited matrix. These positive controls provide no hardware
reachability statistics. Checks covered all 256 flag bytes against an independent expectation,
unchanged high RAM and stack pointer ABI. The whole main→helpers→stop path ran without
intermediate injections.

Three consecutive calls start with old FD1C.11/FD44.10 and barrier clear. Only F4062/F4068 and
FD04.7 change between visits. State persists.

| Visit | F4062 | F4068 | FD04.7 | New FD1C.11 | A150 | Inhibit | New barrier |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 601 | 1801 | 0 | 1 | 20 | 0 | 0 |
| 1 | 600 | 1230 | 1 | 0 | 10 | 0 | 1 |
| 2 | 600 | 1230 | 1 | 0 | 0 | 1 | 0 |

The previous execution creates the bypass input without manually injecting saved r8.14. The
transition reflects calls. Neither execution period nor physical monitor state was measured.

## Secondary consumers of the same ROM fields

Each image also ran 33 separate native controls.

- The upper consumer `5006E..50082` (20 bytes) compares r9 against ROM 601E6=5500. Its own bit
  operands select r8.13 for RA01/RA02 and r8.14 for RB06.
- Alternative arithmetic uses ROM 601E4=600, ROM 6066A=1800 and FD10.4 at RA01/RA02
  `5104A..51070` (38 bytes) and RB06 `510C8..510EC` (36 bytes). For `600<F4062<1800 && FD10.4=0`, r13 retains the supplied contribution of 123. Otherwise the result is 0. RA uses a
  different intermediate register and move, so its own CFG defines the bounds independently of
  RC07 length.

Inputs were 0,599,600,601,1799,1800,1801,5499,5500,5501,65535 with both FD10.4 states. JSON
stores explicit EXTP references. Computed references may exist. Subsequent consumers of r13
were outside execution.

## Limits and reproduction

External inputs set before entry were r6/r9 (including signed -1 in boundary controls),
F4062/F4068, F402A=75, F402D=0, F445E.0=1, F4016=255, F0456=0, F415E=0/1, FD10.4/FD12.6=0,
r15=1 and counter=20. A [downstream study](../m73_327_downstream/REPORT.md) executed I327RA01's
own FD44.10 writer and inhibit consumer. The upstream origins of r6/r9 and other RAM inputs,
caller and scheduling, raw event producers and DTC storage/reporting remain unverified. These
inputs confirm the ROM/old-state mechanism without establishing a complete off recipe or
hardware effect.

```sh
uv run python tools/verify_m73_327_composed.py --software I327RA01 I327RA02 I327RB06 A327RA02 A327RB06
```

Omitting `--software` runs all nine. `--inspect` writes separate `*.inspect.json` files,
preserving native evidence. All factory images and shared product/source/docs remain intact. No
new images, agents or downloads were used.
