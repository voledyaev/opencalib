"""Compact headers and their code associations must survive validation."""
from pathlib import Path

import pytest

from opencalib import core, maps
from _images import DIR


@pytest.fixture
def firmware():
    path = Path(DIR) / "stock_public_797/B120EQ16.bin"
    if not path.exists():
        pytest.skip("нет заводского образа B120EQ16")
    return core.Firmware.load(str(path))


def test_all_compact_catalogue_entries_match_native_tested_layout(firmware):
    cat = maps.load("B120EQ16")
    assert len(cat.maps) == 66
    for m in cat.maps:
        assert m.descriptor_format in ("compact_u8_1d", "separate_u8_2d")
        assert not firmware.map_problems(m)
        assert m.read(firmware.data) == m.stock
        assert m.x.read(firmware.data) == m.x.stock
        assert m.trust == "checked" and m.purpose_trust == "unknown"
        assert maps.needs_confirm(m)
        assert m.x.addr == m.desc + 1
        if m.kind == "1D":
            assert m.data == m.desc + 1 + firmware.data[m.desc]
        else:
            assert firmware.data[m.y.addr - 1] == m.shape[1]
            assert m.y.read(firmware.data) == m.y.stock


def test_compact_map_save_reopen_and_checksum(firmware, tmp_path):
    m = firmware.find_map("0xB1046")
    firmware.set_map(m, {"data": {0: 194}}, {"data": {0: 255}})
    output = tmp_path / "map.bin"
    firmware.save(str(output))
    reopened = core.Firmware.load(str(output))
    assert reopened.verify_checksum()
    assert m.read(reopened.data)[0] == 194
    assert not reopened.map_problems(m)


def test_separate_axis_grid_and_edits_roundtrip(firmware, tmp_path):
    m = firmware.find_map("0xB1BFE")
    assert m.shape == (12, 16)
    assert len(m.grid(firmware.data)) == 12
    assert len(m.grid(firmware.data)[0]) == 16
    firmware.set_map(m, {"data": {0: 129}, "y": {15: 156}})
    output = tmp_path / "grid.bin"
    firmware.save(str(output))
    reopened = core.Firmware.load(str(output))
    assert reopened.verify_checksum()
    assert m.grid(reopened.data)[0][0] == 129
    assert m.y.read(reopened.data)[15] == 156
    assert not reopened.map_problems(m)


def test_separate_axis_count_and_code_changes_block_edit(firmware):
    m = firmware.find_map("0xB1BFE")
    for address in (m.y.addr - 1, 0x278DA):
        old = firmware.data[address]
        firmware.data[address] ^= 1
        before = bytes(firmware.data)
        with pytest.raises(ValueError):
            firmware.set_map(m, {"data": {0: 129}})
        assert bytes(firmware.data) == before and not firmware.log
        firmware.data[address] = old


@pytest.mark.parametrize("target", ["header", "helper", "callsite"])
def test_changed_compact_contract_blocks_atomic_edit(firmware, target):
    m = firmware.find_map("0xB1046")
    address = (m.desc if target == "header" else m.code_guards[0 if target == "helper" else 1]["addr"])
    firmware.data[address] ^= 1
    before = bytes(firmware.data)
    with pytest.raises(ValueError):
        firmware.set_map(m, {"data": {0: 194}})
    assert bytes(firmware.data) == before and not firmware.log
