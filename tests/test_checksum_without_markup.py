"""Checksum derivation does not depend on a calibration database entry."""
from pathlib import Path

import pytest

from opencalib import cli, core
from _images import C166_DIR


def test_known_native_checksum_without_markup_can_be_checked_and_fixed(tmp_path, capsys):
    path = Path(C166_DIR) / "I327RB06.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I327RB06")
    fw = core.Firmware.load(str(path))
    assert not fw.candidates()
    assert fw.verify_checksum()
    assert cli.main(["info", str(path)]) == 0
    assert "Разметка недоступна" in capsys.readouterr().out
    assert cli.main(["check", str(path)]) == 0
    fw.data[fw._csum_params().field] ^= 1
    damaged = tmp_path / "damaged.bin"
    damaged.write_bytes(fw.data)
    output = tmp_path / "fixed.bin"
    assert cli.main(["fix", str(damaged), "-o", str(output)]) == 0
    assert output.read_bytes() == path.read_bytes()


def test_no_markup_and_no_native_checksum_still_refuses_output(tmp_path, capsys):
    path = tmp_path / "unknown.bin"
    path.write_bytes(bytes(64))
    output = tmp_path / "must-not-exist.bin"
    assert cli.main(["fix", str(path), "-o", str(output)]) == 2
    assert not output.exists()
    assert path.read_bytes() == bytes(64)
    assert "ОШИБКА" in capsys.readouterr().out
