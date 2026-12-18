"""A missing diagnostic table or mask is unknown, never a zero/off value."""
from pathlib import Path
import struct

import pytest

from opencalib import dtc, trust
from _images import STOCK


@pytest.mark.parametrize('mask,tables', [(12, [0] * 4), (-1, [0] * 4),
                                        (0, [0, 0, 0, 12]), (0, [-1, 0, 0, 0])])
def test_incomplete_layout_refuses_read_and_code_lookup(mask, tables):
    layout = dtc.Layout(mask, tables, 1, trust.EXPERIMENTAL)
    data = bytes.fromhex('0106')
    with pytest.raises(ValueError, match='неполная раскладка'):
        dtc.read(data, layout)
    with pytest.raises(ValueError, match='неполная раскладка'):
        dtc.by_code(data, layout, 'P0601')


def stock():
    if not Path(STOCK).exists():
        pytest.skip('нет заводского образа')
    return Path(STOCK).read_bytes()


def test_truncated_factory_cannot_verify_only_one_of_four_tables():
    data = stock()
    layout = dtc.find_layout(data)
    cutoff = max(layout.mask + layout.count, layout.tables[0] + 2 * layout.count)
    truncated = data[:cutoff]
    assert sum(t + 2 * layout.count > len(truncated) for t in layout.tables) == 3
    assert dtc.find_layout(truncated) is None
    with pytest.raises(ValueError, match='таблица кодов'):
        dtc.read(truncated, layout)


def test_two_p0601_indexes_are_not_an_independent_unique_anchor():
    data = bytearray(stock())
    original = dtc.find_layout(data)
    assert original.trust == trust.VERIFIED
    struct.pack_into('<H', data, original.tables[0] + 2 * 50, dtc.P0601)
    current = dtc.find_layout(data)
    assert len(dtc.by_code(data, current, 'P0601')) == 2
    assert current.trust == trust.EXPERIMENTAL


def test_st10_each_translation_table_uses_its_own_extp_page():
    from _images import C166_DIR
    path = Path(C166_DIR) / 'I327RC07.bin'
    if not path.exists():
        pytest.skip('нет заводского образа I327RC07')
    data = bytearray(path.read_bytes())
    original = dtc.find_layout(data)
    trans = dtc._RE_TRANS_C166.search(data)
    page_location = trans.start(9)
    assert data[page_location] == 0x1a
    data[page_location] = 0x19
    current = dtc.find_layout(data)
    assert current.tables[:3] == original.tables[:3]
    assert current.tables[3] == original.tables[3] - 0x4000
    # The reported code comes from the actual fourth native EXTP, not page1A.
    offset = current.tables[3] + 2 * 49
    actual = struct.unpack_from('<H', data, offset)[0]
    if actual != dtc.NO_CODE:
        assert actual in dtc._codes_at(data, current, 49)
