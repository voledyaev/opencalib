# Base sources for 798 register-indirect reads

English · [Русский](INDIRECT_GRID_BASES.ru.md)

All 19 sites from the [source inventory](KNOWN_VECTOR_ROUTES.md) reading two words through one
post-incremented pointer were checked in each of 42 images. In all 798 cases the nearest
preparation reads the base from working memory under the image's startup DPPs. The location
holding the pointer and the location supplying the two words were examined separately.

| Preparation before reading the pair | Sites | Evidence for the data address |
|---|---:|---|
| Load a near pointer from a working word | 210 | The local sequence assigns no constant calibration address to this register before the read. |
| Load a shared near base from a working word and add an index | 378 | All 42 images contain writes of two constants to the same logical base address. Both address ROM under startup DPPs. Pointers and corresponding zero-index read addresses were checked against known slots. |
| Load offset and page from adjacent working words with EXTP before the read | 210 | For 84 sites, written constant pairs include a calibration page. For 126 the literal pairs found specify other pages. |

The comparison covered 1040 verified ROM slots of known calibration vectors, separately for
each SHA. No identified literal base in the calibration region matched the start of such a
slot. No zero-index read address in the near indexed group matched a slot either. Base and
input index can come from different sources. Numeric constants alone cannot establish which
write reached a given read. Nonzero indices and DPP changes in external flow fall outside this
conclusion.

For **none of these 798 sites** was it established that the final pair comes from a known
calibration vector or must lie in RAM. The 210 earlier reads proven to access RAM for any byte
index belong to a different group with immediate addresses encoded in instructions. This study
was limited to static data origins. Indirect branch targets were not executed. [Results for 42
SHAs](indirect_grid_bases.json)

```sh
uv run python tools/audit_797_indirect_grid_bases.py
```
