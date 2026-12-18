"""Byte-accurate cross-map dependencies and no mutation during preview."""
from pathlib import Path

import pytest
from _images import C166_DIR

from opencalib import core, maps


def test_inverse_map_data_is_a_live_axis():
    path = Path(C166_DIR) / "I303CE05.bin"
    if not path.is_file():
        pytest.skip("нет I303CE05")
    fw = core.Firmware.load(path)
    m = fw.find_map("0x68FCC")
    old = m.read(fw.data)[1]
    snapshot = bytes(fw.data)
    changes = {"data": {1: old + 1}}
    hits = fw.preview_map(m, changes, {"data": {1: old}})
    assert hits[m.id]["data"] == hits["0x68FF5"]["x"] == (1,)
    assert "0x68FF5 · узлы X 2" in maps.impact_lines(hits)
    assert not fw.preview_map(m, {"data": {1: old}})
    with pytest.raises(ValueError, match="связанная карта 0x68FF5"):
        fw.preview_map(m, {"data": {0: 65535, 1: old + 1}})
    with pytest.raises(core.ApplyError):
        fw.preview_map(m, changes, {"data": {1: old - 1}})
    assert fw.data == snapshot and fw.log == []
    fw.set_map(m, changes)
    assert fw.find_map("0x68FF5").x.read(fw.data)[1] == old + 1


def test_offset_overlaps_half_words_and_deduplicates_logical_indices():
    axis = {"addr": 99, "dtype": "u16", "n": 2, "stock": [4, 5]}
    row = {"data": 100, "kind": "1D", "dtype": "u16", "shape": [2],
           "desc": 12, "stock": [2, 3], "x": axis}
    cat = maps.Catalog("TEST", {"maps": [row]})
    assert cat.affected_fields([101, 101, 102], bytes(128)) == {
        "0x00064": {"data": (0, 1), "x": (1,)}}
