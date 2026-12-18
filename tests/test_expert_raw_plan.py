from pathlib import Path

import pytest
from _images import DIR, STOCK

from opencalib import cli, core


def open_image(path):
    if not Path(path).exists():
        pytest.skip("нужен заводской образ")
    return core.Firmware.load(path)


def test_before_and_current_bytes_revalidated_atomically():
    f = open_image(STOCK)
    addr = 0x8099c
    before = bytes(f.data)
    plan = f.preview_raw(addr, 1, 0, original=before)
    assert plan.blockers == () and any("clutch" in line for line in plan.lines)
    plan.apply(f)
    log = list(f.log)
    for wrong in [plan, f.preview_raw(addr, 2, 0, original=before)]:
        with pytest.raises(ValueError):
            wrong.apply(f)
    assert f.data[addr] == 1 and f.log == log
    fresh = f.preview_raw(addr, 0, 1, original=before)
    assert "В открытом файле: 00." in fresh.lines and fresh.current == 1
    assert fresh.apply(f) == 1 and f.data == before


def test_structures_block_both_plan_and_direct_write():
    f = open_image(STOCK)
    baseline = bytes(f.data)
    for addr, field in [(0x8951e, "Таблица мониторов"), (0x80073, "Ind_Vent"),
                        (f._csum_params().field, "полю КС"), (0xc4000, "EEPROM")]:
        old = f.data[addr]
        plan = f.preview_raw(addr, old ^ 1, old)
        assert plan.blockers and any(field in line for line in plan.lines)
        with pytest.raises(ValueError):
            f.poke(addr, old ^ 1, expect=old)
    assert f.data == baseline and not f.log


def test_byte_shared_between_two_maps_is_identified():
    f = open_image(Path(DIR) / "stock_public_c166/I303CE05.bin")
    addr = 0x68fce
    plan = f.preview_raw(addr, f.data[addr] ^ 1, f.data[addr])
    text = "\n".join(plan.lines)
    assert plan.blockers and "0x68FCC · ячейки 2" in text and "0x68FF5 · узлы X 2" in text


def test_confirmed_unknown_address_and_readonly_limits():
    f = open_image(STOCK)
    addr = len(f.data) - 0x10001
    old = f.data[addr]
    plan = f.preview_raw(addr, old ^ 1, old)
    assert not plan.blockers and any("вне размеченных" in line for line in plan.lines)
    other = open_image(Path(DIR) / "stock_public/I414DA01.bin")
    plan = other.preview_raw(addr, 0, other.data[addr])
    assert any("только проверку" in line for line in plan.blockers)


@pytest.mark.parametrize("expect", [[], ["--expect", "2"]])
def test_cli_demands_exact_expected_byte(tmp_path, capsys, expect):
    open_image(STOCK)
    dest = tmp_path / "result.bin"
    assert cli.main(["raw", STOCK, "0x8099c", "1", "--force", *expect, "-o", str(dest)]) != 0
    assert not dest.exists()
    text = capsys.readouterr().out
    assert "--expect" in text or "отличается" in text


def test_inspect_without_edit_or_profile(tmp_path, capsys, monkeypatch):
    def no_save(*args):
        pytest.fail("При чтении не должно быть пробного сохранения")

    monkeypatch.setattr(core.Firmware, "prepare_save", no_save)
    file = tmp_path / "unknown.bin"
    file.write_bytes(bytes(512))
    assert cli.main(["raw", str(file), "1"]) == 0
    text = capsys.readouterr().out
    assert "0x00001 = 00" in text and "правка недоступна" in text
    assert cli.main(["raw", str(file), "1", "-o", str(tmp_path / "copy")]) == 2
    assert list(tmp_path.iterdir()) == [file] and file.read_bytes() == bytes(512)
    path = Path(DIR) / "stock_public_c166/I303CE05.bin"
    open_image(path)
    assert cli.main(["raw", str(path), "0x68FCE"]) == 0
    text = capsys.readouterr().out
    assert "0x68FCC · ячейки 2" in text and "0x68FF5 · узлы X 2" in text


@pytest.mark.parametrize("sw", ["I428RF09", "I429RF02"])
def test_only_out_of_range_groups_cannot_unlock_expert_changes(sw):
    f = open_image(Path(DIR) / f"stock_public_c166/{sw}.bin")
    groups = f.raw_groups()
    assert groups and not any(g["values"] for g in groups.values())
    before = bytes(f.data)
    with pytest.raises(ValueError, match="экспертная правка недоступна"):
        f.poke(0, before[0] ^ 1, expect=before[0])
    assert f.data == before and not f.log


def test_inspect_includes_read_only_thresholds_without_write_access():
    f = open_image(Path(DIR) / "stock_public/I464AC03.bin")
    assert not f.params()
    for addr, name in ((0x80073, "Ind_Vent"), (0x804CB, "Ind_FuelOff")):
        assert any(name in line and "только просмотр" in line for line in f.inspect_raw(addr))
    prototype = open_image(Path(DIR) / "stock_public/I414DA01.bin")
    for addr, name in ((0x808DB, "отсечки"), (0x80740, "вентилятора")):
        assert any(name in line and "только просмотр" in line for line in prototype.inspect_raw(addr))
    prototype.data[-1] ^= 1
    assert not any("I414DA01" in line for line in prototype.inspect_raw(0x808DB))
