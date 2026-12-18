from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli


@pytest.mark.parametrize("selector", [[], ["Ind_FuelOff"]])
def test_get_displays_raw_units_confidence_and_limits(selector, capsys):
    image = Path(DIR) / "stock_public_797" / "B120EQ16.bin"
    if not image.exists():
        pytest.skip("нет заводского образа B120EQ16")
    assert cli.main(["get", str(image), *selector]) == 0
    output = capsys.readouterr().out
    assert "гипотеза" in output
    assert "ед. кода" in output
    assert "24960" in output
    assert "Физическое назначение и масштаб не установлены" in output
    if selector:
        assert "(0xBAD86)" in output
        assert "(0xBAD88)" in output
    else:
        assert "Ind_FuelOff" in output
        assert "Ind_Vent" in output


def test_get_reports_empty_scalar_catalog(capsys):
    image = Path(DIR) / "stock_public_c166" / "I373DB04.bin"
    if not image.exists():
        pytest.skip("нет заводского образа I373DB04")
    assert cli.main(["get", str(image)]) == 0
    assert "Для I373DB04 в разметке нет скалярных параметров" in capsys.readouterr().out
