"""Файловое смещение из CSV должно находить все поля, включая второй байт слова."""
from pathlib import Path

import pytest
from _images import DIR, STOCK

from opencalib import cli, core, maps


@pytest.fixture
def image():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.is_file():
        pytest.skip("нет заводского I414DA01")
    return str(path)


@pytest.mark.parametrize("value", ["", "0x", "@", "@0x", "123456789", " 1", "1 ", "+1", "-1",
                                   "0x1_0", "@@1", "8G", "1\n", "٠"])
def test_offset_syntax_is_strict(value, capsys):
    assert cli.main(["maps", "absent.bin", "--at", value]) == 2
    assert "--at" in capsys.readouterr().out


def test_offset_bounds_and_zero_results(image, capsys):
    assert cli.main(["maps", image, "--at", f"{Path(image).stat().st_size:x}"]) == 2
    assert "вне файла" in capsys.readouterr().out
    assert cli.main(["maps", image, "--at", "0"]) == 0
    assert "нет ячейки или узла оси" in capsys.readouterr().out


def test_shared_word_and_coordinate_units(image, capsys):
    for query in ("0x00087B31", "87b31", "@0X00087b31", "@87b31"):
        assert cli.main(["maps", image, "--at", query, "--kind", "1d"]) == 0
        out = capsys.readouterr().out
        assert out.count("начало 0x87B30 · байт 2 из 2 · ось X, узел 1 · значение 80") == 7
        assert "X = " in out and "код BC36" in out and "2.22" in out
        assert "0x87DDB" in out and "0x87DCD" in out
    for flags in (["--kind", "2d"], ["--changed"], ["--unnamed"]):
        assert cli.main(["maps", image, "--at", "0x00087B31", *flags]) == 0
        assert "нет ячейки или узла оси" in capsys.readouterr().out


def test_matrix_cell_and_y_axis_positions(image, capsys):
    assert cli.main(["maps", image, "--at", "89B59"]) == 0
    out = capsys.readouterr().out
    assert "0x89B56" in out
    assert "начало 0x89B58 · байт 2 из 2 · строка 1, столбец 2 · значение 547" in out
    assert "код BC02" in out and "15.69" in out and "Y = 1240 об/мин" in out
    assert cli.main(["maps", image, "--at", "87BB5"]) == 0
    out = capsys.readouterr().out
    assert "начало 0x87BB4 · байт 2 из 2 · ось Y, узел 2 · значение 300" in out
    assert "код BC36" in out and "8.33" in out


def test_changed_filter_reports_value_from_selected_file(tmp_path, capsys):
    if not Path(STOCK).is_file():
        pytest.skip("нет заводского I444GI04")
    fw = core.Firmware.load(STOCK)
    m = fw.find_map("0x8505E")
    i = m.size - 1
    value = m.stock[i] + 1
    fw.set_map(m, {"data": {i: value}})
    path = tmp_path / "changed.bin"
    fw.save(path)
    offset = m.data + m.width * i + 1
    assert cli.main(["maps", str(path), "--kind", "1D", "--changed", "--at", hex(offset)]) == 0
    output = capsys.readouterr().out
    assert m.id in output and f"байт 2 из 2 · строка {i+1} · значение {value}" in output
    assert f"X = {m.x.stock[i] - 40} °C" in output


def test_regions_cover_both_bytes_and_all_overlapping_fields():
    axis = {"addr": 100, "dtype": "u16", "n": 2, "stock": [1, 2]}
    m = maps.Map({"kind": "2D", "shape": [2, 2], "data": 102, "desc": 8, "dtype": "u16",
                  "stock": [1, 2, 3, 4], "x": axis, "y": axis})
    assert m.fields_at(99) == []
    assert m.fields_at(103) == [("data", 0), ("x", 1), ("y", 1)]
    assert m.fields_at(104) == [("data", 1)]
    assert m.fields_at(109) == [("data", 3)]
    assert m.fields_at(110) == []
