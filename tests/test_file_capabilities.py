"""Один снимок, одинаковое объяснение в CLI и Tk и обновление при смене байтов."""
from pathlib import Path

import pytest
from _images import DIR

from opencalib import capabilities, cli, core


def image(name):
    path = Path(DIR) / "stock_public" / f"{name}.bin"
    if not path.is_file():
        pytest.skip(f"нет {name}")
    return path


@pytest.mark.parametrize("name,count,can_save,ok", [
    ("I444GI04", 220, True, True),
    ("I414DA01", 132, False, False),
    ("I464SG03", 27, True, False),
])
def test_file_modes_and_cli(name, count, can_save, ok, capsys):
    path = image(name)
    fw = core.Firmware.load(path)
    before = bytes(fw.data)
    state = capabilities.inspect(fw)
    assert state.map_count == count and state.can_save is can_save and state.checksum_ok is ok
    assert fw.data == before and fw.log == []
    if name == "I444GI04":
        assert "параметры: 2" in state.edit and "защитой доверия" in state.edit
        assert "карты: 209" in capabilities.inspect(fw, protected=False).edit
    elif name == "I464SG03":
        assert "параметры оборотов и охлаждения только для просмотра" in state.edit.casefold()
        assert "мониторы" in state.edit and "даже без правок" in state.save
        after, _ = fw.prepare_save()
        reopened = capabilities.inspect(core.Firmware(bytes(after.data)))
        assert reopened.map_count == 0 and reopened.checksum_ok and reopened.can_save
        assert "даже без правок" not in reopened.save
    else:
        assert not state.can_edit and "только проверку" in state.save
    assert cli.main(["info", str(path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert all(line in lines for line in state.lines)


def test_unknown_file_can_compare(tmp_path, capsys):
    path = tmp_path / "unknown.bin"
    path.write_bytes(bytes(512))
    state = capabilities.inspect(core.Firmware.load(path))
    assert not state.can_edit and not state.can_save and state.checksum_ok is None
    assert state.map_count == 0 and "сравнение файлов" in state.view
    assert cli.main(["info", str(path)]) == 1
    output = capsys.readouterr().out.splitlines()
    assert all(line in output for line in state.lines)


def test_checksum_only_preview_loses_exact_catalog_without_writing(tmp_path, capsys):
    from opencalib import save_preview

    source = tmp_path / "input.bin"
    original = image("I464SG03").read_bytes()
    source.write_bytes(original)
    assert cli.main(["fix", str(source), "--dry-run"]) == 0
    text = capsys.readouterr().out
    assert "27 → 0" in text and "в полях КС: 4" in text
    assert source.read_bytes() == original
    fw = core.Firmware.load(source)
    expected = save_preview.prepare(fw, original)
    assert fw.data == original and not fw.log
    link = tmp_path / "alias.bin"
    link.symlink_to(source)
    for path in (link, source):
        with pytest.raises(ValueError, match="исходный файл"):
            save_preview.check_copy(source, path, original)
    fw.data[0x80111] ^= 1
    target = tmp_path / "copy.bin"
    with pytest.raises(ValueError, match="предпросмотра"):
        fw.save(target, expected=expected.data)
    assert not target.exists()
