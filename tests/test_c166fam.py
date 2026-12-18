"""Checksums and monitors in related families (M74K and Itelma M73).

The tests skip missing images because Git excludes them. The IDs cover 17 Itelma and
M74K images (docs/re/m74k_m73.md). Bosch M73 has a separate application CRC32 check
with saving disabled.
"""

from __future__ import annotations

import os

import pytest

from opencalib import checksum, dtc
from _images import C166_DIR

IDS = [
    "I303CD04", "I303CE05", "I303CF06", "A303CD04", "A303CE05", "A303CF06",
    "I327RA01", "I327RA02", "I327RB06", "I327RC07", "I327RD08",
    "A327RA02", "A327RB06", "A327RC07", "A327RD08",
    "I428RF09", "I429RF02",
]


def _present():
    return [i for i in IDS if os.path.exists(os.path.join(C166_DIR, i + ".bin"))]


@pytest.mark.skipif(not _present(), reason="нет образов C166-семейств")
@pytest.mark.parametrize("sw", _present())
def test_c166_checksum_and_monitors(sw):
    d = open(os.path.join(C166_DIR, sw + ".bin"), "rb").read()
    # The checksum derived from code matches the stored field.
    p = checksum.find_params(d)
    assert p.page_base == 0x000, sw
    assert checksum.verify(d, p), sw
    # The derived monitor layout places P0601 at index 49.
    lay = dtc.find_layout(d)
    assert lay is not None, sw
    assert lay.count == 62, sw
    p0601 = dtc.by_code(d, lay, "P0601")
    assert p0601 and p0601[0].index == 49, sw


@pytest.mark.skipif(not os.path.isdir(C166_DIR), reason="нет каталога C166")
def test_bosch_line_m73_is_readonly_checksum_scope():
    """Application CRC is known; it must not enable an unimplemented save path."""
    for name in ("I308", "I317", "I373", "A308", "A317", "A373"):
        for f in sorted(__import__("glob").glob(os.path.join(C166_DIR, name + "*.bin"))):
            d = open(f, "rb").read()
            p = checksum.find_params(d)
            assert isinstance(p, checksum.ReadOnlyCRCParams)
            assert checksum.verify(d, p), f
            staged = bytearray(d)
            with pytest.raises(checksum.UnsupportedECU, match="только проверка"):
                checksum.fix(staged, p)
            assert staged == d
            return  # One sample suffices to exercise this behavior.
    pytest.skip("нет образов M73 с application CRC32")
