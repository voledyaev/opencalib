"""Byte-range boundaries from the loader export and navigation to shared fields."""
from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli, maps


@pytest.fixture
def image():
    path = Path(DIR) / "stock_public" / "I414DA01.bin"
    if not path.exists():
        pytest.skip("нет I414DA01")
    return path


@pytest.mark.parametrize("flag", ["--at", "--search"])
def test_shared_word_span(image, flag, capsys):
    assert cli.main(["maps", str(image), flag, "@0x00087B31-0x00087B34"]) == 0
    out = capsys.readouterr().out
    assert out.count("Затронуто полей: 3") == 7
    assert out.count("начало 0x87B30 · байт 2 из 2 · ось X, узел 1") == 7
    assert cli.main(["maps", str(image), flag, "@87b31-87b34", "--kind", "2d"]) == 0
    assert "нет ячейки или узла оси" in capsys.readouterr().out


@pytest.mark.parametrize("expr", ["@1-", "@-2", "@3-2", "@1-@2", "@1-2-3", "@1-FFFFFFFF"])
def test_bad_span(image, expr, capsys):
    assert cli.main(["maps", str(image), "--search", expr]) == 2
    assert capsys.readouterr().out.startswith("--search")


def test_first_field_in_file_order_and_exact_endpoints():
    axis = {"addr": 100, "dtype": "u16", "n": 2, "stock": [1, 2]}
    m = maps.Map({"kind": "2D", "shape": [2, 2], "data": 102, "desc": 8, "dtype": "u16",
                  "stock": [1, 2, 3, 4], "x": axis, "y": axis})
    assert m.range_hit(2, 99) is None
    assert m.range_hit(99, 104) == (6, ("x", 0, 100))
    assert m.range_hit(103, 103) == (3, ("data", 0, 103))
    assert m.range_hit(109, 0xFFFFFFFF) == (1, ("data", 3, 109))
