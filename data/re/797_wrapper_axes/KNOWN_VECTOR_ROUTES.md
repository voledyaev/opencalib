# Calibration ROM vectors and 1470 unmatched preparation sites

English · [Русский](KNOWN_VECTOR_ROUTES.ru.md)

Across 42 source SHAs, checks covered 560 normal calibration calls with indexed references,
including 200 matrix lookups, 120 mixed wrappers and 240 unsigned axis searches. At indices 0
and 1 both words in each slot were checked against the associated matrix or descriptor address.
The 1120 accesses yielded 1040 distinct (SHA, slot address) pairs. The second word equals
`0x2C` in 880 slots and `0x2D` in 160. Using the same words directly as IP and code segment
would never give the target wrapper address in segment 2. The full unsigned axis inventory
includes all bindings of the previous sample for each of 42 SHAs. [Direct
matrices](../797_indirect_map_sites/sites.json) · [Mixed wrappers](layouts.json) · [Unsigned
axes](unsigned_vectors.json)

For the earlier group of 1470 sites the calls were located again in each respective image and
the last instructions supplying input words were analyzed. No site coincides with the 560
normal calls above.

| Immediate source of input words | Sites | Finding |
|---|---:|---|
| Two words via a register pointer, post-increment after the first | 798 | Array address depends on incoming pointer value |
| Two values passed from registers | 336 | Final moves specify no ROM slot address |
| Two words via R0 as stack pointer | 84 | Stack transfer confirmed. Original source unknown |
| Indexed adjacent words with byte-derived index | 210 | Both words stay in RAM for all 256 source values under the respective startup DPPs |
| Indexed adjacent words without a local register bound | 42 | Final instructions leave the set of index values unknown |

For exactly 210 sites the full source range thus rules out calibration ROM reads. For the
remaining 1260, final operand preparation cannot establish the pair's original source. An
unknown pointer may have been computed earlier and values may pass through RAM with
transformations. Traversal of arbitrary handlers and reconstruction of their possible targets
lay outside this check. [Counts and comparisons by SHA](known_vector_routes.json)

```sh
uv run python tools/audit_797_known_vector_routes.py
```
