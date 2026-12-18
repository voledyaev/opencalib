# Comparing 2759 s8/u8 candidates with measured data regions

English · [Русский](CANDIDATE_COVERAGE.ru.md)

For each of 42 original factory images, structural candidate intervals were compared with data
having an identified consumer on the same SHA. Each SHA and candidate start pair counts once.
Bounds cover all bytes of the proposed table including header and axes. The JSON end address is
exclusive.

| Coverage of the candidate interval | Total | Of which the axis reaches or crosses zero |
| --- | ---: | ---: |
| Both bounds coincide with those of a studied object | 859 | 42 |
| Fully covered without an exact object boundary match | 525 | 55 |
| Partially covered | 241 | 0 |
| No overlap with included objects | 1134 | 0 |
| **Total** | **2759** | **97** |

Of the 859 exact matches, 593 belong to the u8 cell interpolator, 140 to the s8 cell
interpolator, 84 to step lookup and 42 to 5×4 tables with a near pointer. Partial coverage
records include addresses and known byte counts. The tool counts each covered byte once even if
several sources overlap.

The comparison combines objects from the earlier [interval comparison](NEAR_SIGNED.md), direct
and indexed byte grids, signed cell grids, step grids, arrays indexed by the high byte of Q8
and their axes, previously analyzed seven-point word arrays, adjacent 14-byte records and two
groups of 18-byte records. A separate full coverage check applies to all 97 cases whose axis
reaches or crosses zero. [Interval inventory by SHA](candidate_coverage.json)

The 1134 addresses remain unexplained by this comparison. Byte patterns may match by chance.
This count applies only to the sources listed above and cannot estimate the number of tables
actually used. Even an exact match with a known object's bounds cannot link it to the second
procedure taking a far pointer.

```sh
uv run python tools/audit_797_candidate_coverage.py
```
