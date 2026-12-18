"""Count differences once and keep addresses specific to each software version."""
from pathlib import Path

import pytest
from _images import DIR, PROD, STOCK

from opencalib import cli, core
from opencalib.compare import compare


def load(path):
    if not Path(path).is_file():
        pytest.skip(f"нет {Path(path).name}")
    return core.Firmware.load(path)


def test_shared_axis_and_word_count_only_changed_bytes():
    a = load(STOCK)
    b = core.Firmware(a.data)
    m = b.find_map("0x8505E")
    b.set_map(m, {"x": {0: m.x.stock[0] + 1}, "data": {0: m.stock[0] ^ 1}})
    before = (a.sha256(), b.sha256(), list(b.log))
    r = compare(a, b)
    assert r.changed == 2 and not r.unassigned
    assert len(r.groups["Узлы осей"]) == 1
    assert "0x85152" in r.groups["Узлы осей"][0]
    assert "0x8505E" in r.groups["Ячейки карт"][0]
    pair = r.maps[m.id]
    value, axis = pair.changes
    assert value.address == m.data and axis.address == m.x.addr
    assert pair.coordinates(value) == "X = -35 → -34 °C"
    assert r.maps["0x85152"].changes[0].part == "x"
    assert r.links["Ячейки карт", 0] == (m.id, "data")
    assert "НЕ СОВПАДАЕТ" in r.files[1]
    assert before == (a.sha256(), b.sha256(), b.log)


def test_production_overlap_and_placeholder_are_not_extra_bytes(capsys):
    a, b = load(STOCK), load(PROD)
    r = compare(a, b)
    assert r.changed == sum(x != y for x, y in zip(a.data, b.data))
    assert not r.unassigned
    assert "Совпадения с наборами правок" in r.groups
    assert "Классы мониторов диагностики" in r.groups
    assert cli.main(["compare", STOCK, PROD, "--cells"]) == 0
    text = capsys.readouterr().out
    assert "Строка 8   585 → 0 u16   Δ -585" in text
    assert "заглушка VIN" in text and "заводские байты → все байты набора" in text
    for fw in (a, b):
        assert bytes(fw.data[0x70000:0x70011]).decode("ascii") not in text


def test_same_id_different_program_rejects_interpretation():
    a = load(STOCK)
    b = core.Firmware(a.data)
    b.data[0x10000] ^= 1
    b.data[0x8505E] ^= 1
    assert a.sw_id == b.sw_id
    r = compare(a, b)
    assert r.unassigned == 2 and not r.groups
    assert "побайтовое" in r.notes[0]


def test_changed_descriptor_excludes_map_even_with_same_program():
    a = load(STOCK)
    b = core.Firmware(a.data)
    m = a.find_map("0x8505E")
    b.data[m.desc] ^= 1
    b.data[m.data] ^= 1
    r = compare(a, b)
    assert r.unassigned == 2
    assert m.id not in r.maps
    assert any(m.id in note for note in r.notes)


def test_changed_selector_in_readonly_profile_keeps_shifted_address():
    a = load(Path(DIR) / "stock_public" / "I465XX01.bin")
    b = core.Firmware(a.data)
    b.data[0x81324] = 1
    b.data[0x80074] += 1
    r = compare(a, b)
    details = " ".join(r.groups["Пороги М74 по коду программы"])
    assert "0x81324" in details and "98 → 99 °C" in details
    assert not r.unassigned and not a.params() and not b.params()


def test_raw_comparison_preserves_tail_and_limits_ranges():
    a = core.Firmware(b"abcdef")
    b = core.Firmware(b"bbcxyfZ")
    r = compare(a, b)
    assert r.changed == r.unassigned == 3 and r.tail == 1
    assert list(r.ranges(None)) == ["0x00000", "0x00003–0x00004  (байтов: 2)"]
    assert "Ещё участков: 1" in list(r.ranges(1))[-1]
    assert compare(b, a).tail == -1
    assert "совпадает" in compare(a, a).summary()
