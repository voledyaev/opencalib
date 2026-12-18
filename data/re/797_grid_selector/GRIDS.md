# 797 axes for 400 arrays selected by a byte

English · [Русский](GRIDS.ru.md)

Across 40 stock images, both axes and bounds are known for both matrix variants at each of 200 indexed sites. There are **400 distinct (SHA-256, value start address) pairs**. At 162 of 200 sites both variants contain identical values despite distinct pointers. Native [lookup entry pointer checks](REPORT.md) distinguish them. Each image contains ten non-overlapping arrays. Their addresses differ from cataloged tables, [1248 direct matrices](../797_grid_axes/REPORT.md) and [333 wrapper matrices](../797_wrapper_axes/REPORT.md).

| Rows × columns | Call sites | Arrays |
|---|---:|---:|
| 12×12 | 80 | 160 |
| 9×7 | 80 | 160 |
| 8×6 | 40 | 80 |

Axis points and values are unsigned bytes. Each axis header holds its point count. The load and corresponding stack instruction identify each Q8 coordinate address. Writers to these RAM words in the same image call a specific helper with a constant axis and save the r4 result. All recognized writers for each word agree on axis address, type and size. Complete bytes and code structure are checked for each binding. The column header matches the lookup stride pointer at every site. Both arrays pass increasing point, 16 KiB page and calibration window checks. See [addresses, shapes, writers and axis/array SHA-256 digests](grids.json).

In B120EQ16 call 38530 reads the row from F41DE (header B0083, 12 points) and column from F09D4 (header B84B9, 12 points). Row writers call 221F6 at 275CC and 276B4. The column writer calls 22022 at 275B0. Selector 0 chooses B1213..B12A2 and selector 1 chooses B12A3..B1332. For call 3858A, the row axis at B84D3 has eight points. The column axis and stride at B84B2 specify six. Values start at B136D and B139D. Addresses are hexadecimal.

## Emulation

Each image runs the complete selector writer with input byte 0 or 80h for each selector value. Registers for each axis receive the local ROM address, numeric input and initial cache 0 for cached ABIs. The actual writer CALLS, axis helper and RAM store execute. Where equivalent writers exist the first recorded one is used. The runner then executes stock RAM coordinate loads, stack pushes, ROM indexing by selector byte, stride loading and the full two-dimensional lookup. Both Q8 words in RAM and on the stack and the r4 result are checked against independent integer calculations with signed differences and floor rounding. An explicit emulator software stack links CALLS and RETS.

Tests covered 36 960 factory nodes, 29 840 cell midpoints with representable interior values on both axes and 1600 pairs of extreme inputs 0/255. The **68 400 combined runs** were accompanied by 1680 separate move/PSW processor checks. The probe supplies numeric inputs. Sensor reads, timing and physical table purposes remain unverified.

## Other coordinate stores

There are 360 confirmed direct Q8 writes to local RAM addresses. The conservative search for additional aligned encodings in the [direct matrix audit](../797_grid_axes/REPORT.md) leaves 204 windows affecting 20 of 200 sites. Each falls on an operand of the preceding four-byte instruction in linear decoding. No aligned direct jump to these windows or suitable linear page prefix appeared in the chosen code range. The other 180 sites had no additional direct store encodings under this method. Static searches cannot establish the final writer before a particular call, indirect writes or other runtime DPP values.

```sh
uv run python tools/verify_797_selected_grids.py
uv run python tools/verify_797_selected_grids.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3 --out /tmp/797-grids.json
cmp /tmp/797-grids.json data/re/797_grid_selector/grids.json
```
