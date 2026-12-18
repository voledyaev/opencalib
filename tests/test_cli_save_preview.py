from pathlib import Path

import pytest
from _images import STOCK

from opencalib import cli, core


@pytest.fixture
def source(tmp_path):
    stock = Path(STOCK)
    if not stock.exists():
        pytest.skip("нет заводского образа I444GI04")
    path = tmp_path / "source.bin"
    path.write_bytes(stock.read_bytes())
    return path


@pytest.mark.parametrize(("command", "options"), [
    ("disable", ["dk2"]),
    ("dtc", ["--off", "P0422"]),
    ("raw", ["0x8099c", "1", "--expect", "0", "--force"]),
    ("map", ["0x898CA", "--set", "0+=1", "--force"]),
    ("passport", ["--vin", "TST00000000000001"]),
])
def test_preview_matches_real_copy(source, tmp_path, capsys, command, options):
    original = source.read_bytes()
    dest = tmp_path / "output.bin"
    dest.write_bytes(b"existing output")
    args = [command, str(source), *options, "-o", str(dest)]
    assert cli.main(args + ["--dry-run"]) == 0
    text = capsys.readouterr().out
    assert dest.read_bytes() == b"existing output" and source.read_bytes() == original
    assert "КС копии проверена" in text and "TST00000000000001" not in text
    if command == "map":
        assert "Затронутые карты и поля" in text and "ячейки" in text
    assert cli.main(args) == 0
    capsys.readouterr()
    result = core.Firmware.load(dest)
    assert result.verify_checksum()
    changed = sum(a != b for a, b in zip(original, result.data))
    fields = sum(original[i] != result.data[i] for i in result._csum_params().pos)
    assert f"Изменено байтов: {changed} " in text
    assert f"Из них в полях КС: {fields}." in text


def test_denied_raw_does_not_prepare_or_write(source, tmp_path, monkeypatch):
    monkeypatch.setattr(cli.save_preview, "prepare", lambda *args: pytest.fail("preview before checks"))
    dest = tmp_path / "denied.bin"
    assert cli.main(["raw", str(source), "0x80073", "143", "--dry-run", "-o", str(dest)]) == 2
    assert not dest.exists()


@pytest.mark.parametrize("kind", ["same", "symbolic", "hard"])
@pytest.mark.parametrize(("command", "options"), [
    ("fix", []), ("set", ["Ind_Vent", "-", "103"]), ("disable", ["dk2"]),
    ("dtc", ["--off", "P0422"]), ("raw", ["0x8099c", "1", "--expect", "0", "--force"]),
    ("map", ["0x898CA", "--set", "0+=1", "--force"]),
    ("passport", ["--vin", "TST00000000000001"]),
])
def test_copy_output_cannot_alias_source(source, tmp_path, capsys, kind, command, options):
    original = source.read_bytes()
    output = source if kind == "same" else tmp_path / "alias.bin"
    if kind == "symbolic":
        output.symlink_to(source)
    elif kind == "hard":
        output.hardlink_to(source)
    assert cli.main([command, str(source), *options, "-o", str(output)]) != 0
    assert "Выбран исходный файл" in capsys.readouterr().out
    assert source.read_bytes() == original and output.samefile(source)


def test_fix_in_place_warning_and_explicit_copy(source, tmp_path, capsys):
    assert cli.main(["fix", str(source), "--dry-run"]) == 0
    assert "заменит входной файл" in capsys.readouterr().out
    assert cli.main(["fix", str(source), "--dry-run", "-o", str(tmp_path / "new.bin")]) == 0
    assert "заменит входной файл" not in capsys.readouterr().out
    with pytest.raises(SystemExit) as done:
        cli.main(["fix", "--help"])
    assert done.value.code == 0
    assert "заменит входной файл" in capsys.readouterr().out


def test_empty_explicit_output_never_falls_back_to_in_place(source, capsys):
    original = source.read_bytes()
    assert cli.main(["fix", str(source), "-o", ""]) != 0
    assert "Пустой путь" in capsys.readouterr().out
    assert source.read_bytes() == original


def test_copy_path_with_missing_component_cannot_overwrite_input(source, capsys):
    before = source.read_bytes()
    output = source.parent / "missing" / ".." / source.name
    assert cli.main(["set", str(source), "Ind_Vent", "-", "103", "-o", str(output)]) != 0
    assert "Выбран исходный файл" in capsys.readouterr().out
    assert source.read_bytes() == before


def test_default_copy_path_link_to_source(source, capsys):
    original = source.read_bytes()
    alias = Path(cli._default_out(str(source), "ind_vent"))
    alias.symlink_to(source)
    assert cli.main(["set", str(source), "Ind_Vent", "-", "103"]) != 0
    assert "Выбран исходный файл" in capsys.readouterr().out
    assert source.read_bytes() == original and alias.is_symlink()


def test_passport_output_cannot_replace_donor(source, tmp_path, capsys):
    original = source.read_bytes()
    donor = tmp_path / "donor.bin"
    donor.write_bytes(original)
    assert cli.main(["passport", str(source), "--eep-from", str(donor),
                     "--vin", "TST00000000000001", "-o", str(donor)]) != 0
    assert "Выбран исходный файл" in capsys.readouterr().out
    assert source.read_bytes() == donor.read_bytes() == original


def test_set_warns_only_for_changed_values_in_known_units(source, capsys):
    args = ["set", str(source), "Ind_Vent", "-", "111", "--dry-run"]
    assert cli.main(args) == 0
    assert "111 °C вне рекомендуемого" in capsys.readouterr().out
    args[-2] = "103"
    assert cli.main(args) == 0
    assert "вне рекомендуемого" not in capsys.readouterr().out


def test_set_checks_the_parameter_trust_even_for_checked_recipes(tmp_path, capsys):
    from _images import C166_DIR

    path = Path(C166_DIR) / "I303CE05.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I303CE05")
    output = tmp_path / "changed.bin"
    args = ["set", str(path), "Ind_Vent", "-", "103", "-o", str(output)]
    assert cli.main(args) == 2
    assert "--force" in capsys.readouterr().out and not output.exists()
    assert cli.main(args + ["--force", "--dry-run"]) == 0
    assert "не проверено" in capsys.readouterr().out and not output.exists()
