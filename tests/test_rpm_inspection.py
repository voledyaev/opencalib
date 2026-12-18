"""Read-only role and ordering of the two actual RPM calibration words."""
import struct
from pathlib import Path

import pytest
from _images import C166_DIR, DIR

from opencalib import cli, m74


def image(name):
    path = Path(DIR) / "stock_public" / (name + ".bin")
    if not path.is_file():
        pytest.skip("нет заводского образа " + name)
    return path


@pytest.mark.parametrize("name,checks", [
    ("I444GI04", ["6500 об/мин (0x804CA)", "6000 об/мин (0x804CC)", "ниже на 500", "таблицы 0x82600"]),
    ("I465XX01", ["6600 об/мин (0x804CC)", "6300 об/мин (0x804CE)", "всегда выбирается основная"]),
    ("I474GH05", ["Байт выбора в файле: 1", "флаге FD76.4 выбирается вторая", "0x82370"]),
    ("I414DA01", ["6000 об/мин (0x808D8)", "6500 об/мин (0x808DA)", "0x8B4CA", "двух верхних пределов"]),
])
def test_profile_meaning_and_output(name, checks, capsys):
    path = image(name)
    original = path.read_bytes()
    assert cli.main(["rpm", str(path)]) == 0
    report = capsys.readouterr().out.strip()
    assert report == m74.rpm_inspection(original) and path.read_bytes() == original
    assert all(part in report for part in checks)


def test_uses_changed_words_gate_and_order_without_granting_other_profiles(tmp_path, capsys):
    data = bytearray(image("I465XX01").read_bytes())
    _, layout = m74.inspection_profile(data)
    for address, value in zip(layout["rpm"], [5000, 5500, 4555, 4555]):
        struct.pack_into("<H", data, address, value)
    data[layout["rpm_gate"]] = 7
    path = tmp_path / "changed.bin"
    path.write_bytes(data)
    assert cli.main(["rpm", str(path)]) == 0
    report = capsys.readouterr().out
    assert "Порог отсечки впрыска ниже на 500" in report and "порог отсечки равны" in report
    assert "Байт выбора в файле: 7" in report and "флага по файлу неизвестно" in report
    assert path.read_bytes() == data
    data[0x10000] ^= 1
    assert m74.rpm_inspection(data) is None
    data = bytearray(image("I444GI04").read_bytes())
    slot = m74.profile(data)["offset"]
    data[slot:slot + 8] = b"UNKNOWN!"
    assert m74.rpm_inspection(data) is None
    proto = bytearray(image("I414DA01").read_bytes())
    proto[0x808DA] ^= 1
    assert m74.rpm_inspection(proto) is None
    path.write_bytes(bytes(512))
    assert cli.main(["rpm", str(path)]) == 1
    assert "профиль М74 для этого файла не подтверждён" in capsys.readouterr().out

def test_foreign_st10_with_a_real_fueloff_parameter_has_no_m74_report(capsys):
    path = Path(C166_DIR) / "I303CE05.bin"
    if not path.is_file():
        pytest.skip("нет I303CE05")
    assert cli.main(["rpm", str(path)]) == 1
    output = capsys.readouterr().out
    assert "профиль М74 для этого файла не подтверждён" in output
    assert "об/мин" not in output
