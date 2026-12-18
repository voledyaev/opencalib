# 797 second 12×16 matrix on shared axes

English · [Русский](SHARED_AXES.ru.md)

Each of 42 D0000 source images has a separate 192-byte array immediately before the known 12×16 matrix. Each array fits within a single page inside B0000..B77FF. The ranges do not overlap and all 42 pairs contain distinct data. In B120EQ16 the additional array starts at B1B3E and the main matrix at B1BFE. See [shared_axes.json](shared_axes.json) for addresses, fingerprints and counts per image.

In a separate 40-byte segment the second consumer reads the same two Q8 coordinates from RAM, passes them in the same order, loads its own data pointer and the same column count pointer and calls the same complete interpolator. Only the array pointer operands differ. The editor verifies both axis interpolator calls in the common writer, their stored results and both consumer RAM operands, data and stride pointers, complete interpolator body SHAs and original values. The display has 12 rows and 16 columns. Byte offset equals `row * 16 + column`. Both axes and values display as u8.

| Byte evidence in `[0, B0000)` | Sites across 42 images |
|---|---:|
| Aligned four-byte direct CALLS signature targeting the local complete lookup helper | 1742 |
| Both array and stride offset/page pairs loaded immediately before the call | 1416 |
| Exact binding to two known RAM coordinates, their shared writer and 12×16 axes | 84 |
| Of these 84, previously published / added for viewing | 42 / 42 |

The 1416 sites contain 1332 distinct array addresses counted separately per SHA. At the remaining 1332 direct pointer sites, tracing both Q8 producers yielded 1248 distinct matrices. See the [axis audit](../797_grid_axes/REPORT.md) for limits. The remaining 326 direct call signatures use [indirect arguments](../797_indirect_map_sites/REPORT.md). The 200 indexed calls have [axes and dimensions for 400 arrays](../797_grid_selector/GRIDS.md). Of 126 wrapper calls, 84 were linked to [333 arrays](../797_wrapper_axes/REPORT.md).

Evidence for interpolation comes from 6660 previous emulator checks across 10 representatives plus local argument bytes, axes, complete helper bodies and values in each image. This audit did not emulate the second consumer separately. Its output after lookup returns, physical units, engine operating mode and ECU execution remain unmeasured.

With an exact factory SHA-256 match the 42 catalogs provide 2745 one-dimensional and 84 two-dimensional maps. The 42 additional 2D maps are view-only and disappear when the image changes. After permitted axis edits and reopening, the main map's shared axes warning shows the second matrix address. The editor revalidates both matrix bindings against the open image.

```sh
uv run python tools/audit_797_grid_calls.py
uv run python tools/build_797_maps.py
uv run pytest tests/test_797_shared_axes.py tests/test_797_maps_2d.py -q
```


## Ranges of all analyzed two-dimensional arrays

Pointers to specific factory data are known under tested inputs for 1700 of 1742 call sites. Counting separately per SHA yields 2065 value ranges. These include 84 catalog matrices, [1248 with direct addresses](../797_grid_axes/REPORT.md), [400 for two selector values](../797_grid_selector/GRIDS.md) and [333 from wrapper descriptors](../797_wrapper_axes/REPORT.md). Original stock descriptors for 42 remaining wrappers are still unknown.

Comparing endpoints across all four groups yielded 1968 distinct axis point ranges. Value ranges are pairwise disjoint within each image and do not overlap axis points. After merging identical axes, their ranges are also disjoint. Counts include only axis points. Separate checks found that size headers and descriptor alignment bytes do not overlap points or values. Stock ROM checks also covered headers, points and values of all 2745 cataloged one-dimensional curves. None overlapped the tested two-dimensional table ranges, including headers and padding. Physical quantities and units require separate confirmation.

```sh
uv run python tools/audit_797_grid_ranges.py
```

In the same 42 images another interpolator reads 84 matrices with 16-bit values. Each entire span from header to final cell was checked. These 84 ranges are mutually disjoint and overlap neither the 2065 previously checked byte matrices and their axes nor the 2745 cataloged curves. See [stock calls and descriptors](../797_wrapper_axes/relatives.json).
