"""Заводской просмотр не должен переносить разметку на изменённые файлы."""

from pathlib import Path

import pytest
from _images import DIR

from opencalib import checksum, cli, core, m74grids, maps


def image(name):
    path = Path(DIR) / "stock_public" / f"{name}.bin"
    if not path.is_file():
        pytest.skip(f"нет образа {name}")
    return path


def test_m74_inventory_disambiguates_primary_ids_and_secondary_helpers():
    index = m74grids.index()
    assert len(index) == 118 and len({row["sw"] for row in index.values()}) == 116
    assert sum(row["count"] for row in index.values()) == 3032
    assert sum(len(row["helpers"]) == 2 for row in index.values()) == 29
    for name in ("I464SG03", "L464AF06"):
        fw = core.Firmware.load(image(name))
        assert not fw.sw_id and not fw.available()
        cat = fw.map_catalog()
        assert cat.sw_id == "I464SG03" and cat.meta["image_sha256"] == fw.sha256()
        assert cat.find("0x887F4").read(fw.data) == list(fw.data[0x887F4:0x888F4])
    second = core.Firmware.load(image("I474DD05"))
    grid, = [m for m in second.map_catalog().maps if m.desc == 0x82FBA]
    assert grid.shape == (8, 8) and grid.callers == ["0xC1E3E4"]
    assert grid.interp == "FUN_c1df80" and not grid.read_problems(second.data)


def test_readonly_grids_do_not_expand_limited_profile(tmp_path, capsys):
    path = image("I474GH05")
    fw = core.Firmware.load(path)
    assert not fw.sw_id and not fw.available() and len(fw.params()) == 2
    cat = fw.map_catalog()
    assert cat.meta["read_only"] and len(cat.maps) == 28
    assert all(m.read_only and m.read(fw.data) == m.stock for m in cat.maps)
    m = cat.find("0x887F4")
    assert m.y.unit == "об/мин" and not m.x.unit
    assert cat.find("0x86E26").group == m.group == "пропуски"
    assert cli.main(["maps", str(path)]) == 0
    assert "I474GH05" in capsys.readouterr().out
    assert cli.main(["map", str(path), m.id]) == 0
    out = capsys.readouterr().out
    assert "Вес пропуска" in out and "0x86E26" in out and "только просмотр" in out
    target = tmp_path / "result.bin"
    target.write_bytes(b"keep")
    assert cli.main(["map", str(path), m.id, "--set", "0,0=42", "--force", "-o", str(target)]) != 0
    assert target.read_bytes() == b"keep"
    with pytest.raises(ValueError, match="только просмотр"):
        fw.set_map(m, {"data": {0: 12}})
    m.read_only = False
    with pytest.raises(ValueError, match="только просмотр"):
        maps.plan(m, fw.data, "data", {0: 12})
    with pytest.raises(ValueError, match="только просмотр"):
        fw.set_map(m, {"data": {0: 12}})
    m.read_only = True
    m.caller_descriptors[-1] += 2
    assert m.read_problems(fw.data)
    assert not cat.find("0x86E26").read_problems(fw.data)


def test_factory_grid_does_not_follow_checksum_or_id_after_reopen(tmp_path, capsys):
    path = image("I474GH05")
    fw = core.Firmware.load(path)
    m = fw.find_map("0x887F4")
    saved = tmp_path / "changed.bin"
    assert cli.main(["set", str(path), "Ind_Vent", "93", "101", "-o", str(saved)]) == 0
    changed = core.Firmware.load(saved)
    assert changed.verify_checksum() and len(changed.params()) == 2 and not changed.map_catalog()
    assert not maps.load(None, fw.sha256(), data=changed.data)
    assert maps.load("I444GI04", fw.sha256(), data=fw.data) is None
    with pytest.raises(ValueError, match="заводским эталоном"):
        m.read(changed.data)
    assert cli.main(["maps", str(saved)]) != 0
    assert "точном заводском файле" in capsys.readouterr().out


def test_signed_contributions_track_actual_weights_and_copies():
    fw = core.Firmware.load(image("I444GI04"))
    cat = fw.map_catalog()
    assert "E022AA" in cat.find("0x899DA").note and not cat.find("0x899DA").x.unit
    assert "E01797" in cat.find("0x87446").note and not cat.find("0x87446").name
    assert {m.data for m in cat.maps if m.group == "знаковые поправки"} == {
        0x8672D, 0x86742, 0x86748, 0x88D5F, 0x88D74, 0x88D80}
    weight = cat.find("0x8672D")
    assert "нулевые" in weight.note
    fw.set_map(weight, {"data": {0: 1}})
    assert "ненулевые" in fw.find_map(weight.id).note and not fw.map_catalog().find("0x86748")
    fw.data[0x82808] ^= 1
    assert not fw.find_map(weight.id).name


def test_reference_curves_use_their_own_nodes_and_are_not_writable(tmp_path, capsys):
    path = image("I474GH05")
    fw = core.Firmware.load(path)
    m = fw.find_map("0x84C5E")
    peer = m.rpm_peer
    assert peer.id == "0x84D52" and m.unit == peer.unit == "об/мин"
    assert m.x.stock[:3] == [5, 20, 30] and m.x.read(fw.data)[8] - 40 == 45
    assert m.read(fw.data)[8] == 950 and peer.read(fw.data)[8] == 869
    assert cli.main(["map", str(path), m.id]) == 0
    shown = capsys.readouterr().out
    assert "Температура ОЖ" in shown and "до поправок" in shown and "Z2" in shown
    assert "--set-x" not in shown
    out = tmp_path / "unchanged.bin"
    out.write_bytes(b"existing")
    assert cli.main(["map", str(path), m.id, "--set-x", "0=1", "--force", "-o", str(out)]) != 0
    assert out.read_bytes() == b"existing"
    for field in (m.desc, m.data, m.x.addr, peer.desc, int(m.callers[0], 16) - maps.FLASH):
        fw.data[field] ^= 1
        assert m.read_problems(fw.data) and not fw.map_catalog()
        fw.data[field] ^= 1
    single = core.Firmware.load(image("I414DB02")).find_map("0x85152")
    assert single.coolant_x and not single.rpm_peer and single.unit == "об/мин"


def test_detector_roles_distinguish_scaled_paths_and_unknown_destination():
    early = core.Firmware.load(image("I414DB02")).map_catalog()
    late = core.Firmware.load(image("I484AC05")).map_catalog()
    for cat in (early, late):
        family = [m for m in cat.maps if m.group == "пропуски"]
        assert len(family) == 7 and sum(m.traced_role for m in family) == 6
        unknown, = [m for m in family if not m.name]
        assert "не установлено" in unknown.note and not unknown.traced_role
    assert "напрямую" in early.find("0x87546").note
    assert "141/128" in late.find("0x86CD6").note
    assert "147/128" in late.find("0x87146").note
    assert "51/256" in late.find("0x86BD6").note


def test_prototype_conditional_grid_bindings_require_exact_file(tmp_path, capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    assert not fw.sw_id and not fw.params() and not fw.available()
    cat = fw.map_catalog()
    assert cat.sw_id == "I414DA01" and cat.meta["read_only"] and len(cat.maps) == 132
    grids = [m for m in cat.maps if m.y and m.dtype == "u8" and m.x.dtype == m.y.dtype == "u16"]
    assert len(grids) == 25 and cat.meta["count_2d"] == 72 and cat.meta["count_1d"] == 60
    assert sum(bool(m.factory_match) for m in cat.maps) == 46
    assert cat.find("0x85D4C").factory_match == "0x87446"
    assert not cat.find("0x85A4C").factory_match
    assert len({pc for m in grids for pc in m.callers}) == 26
    assert sum(len(m.caller_descriptors) for m in grids) == 28
    assert {m.data for m in cat.maps if not m.traced_role} == {0x85D4C}
    assert "E00D24" in cat.find("0x85D4C").note and not cat.find("0x85D4C").name
    weight = cat.find("0x88BA2")
    assert "Вес события" in weight.title and weight.factory_match == "0x887F4"
    assert "накопител" in weight.note and "0x887F4" in weight.note
    assert {m.data for m in grids if m.x.unit == "об/мин"} == {0x86265, 0x86325, 0x86D44}
    assert sum(m.pid04_x for m in cat.maps) == 34
    assert {m.id for m in cat.maps if m.pid04_y} == {"0x86265", "0x86325"}
    assert cat.find("0x85D4C").pid04_x and cat.find("0x86E9A").pid04_x
    assert not cat.find("0x847EC").pid04_x  # only two of four calls use BC02 directly
    assert all({m.x.unit, m.y.unit} in ({"", "об/мин"}, {"код BC02", "об/мин"}, {"код BD5A", "об/мин"}) and m.read_only
               and m.read(fw.data) == m.stock for m in grids)
    first, second = cat.find("0x84E4C"), cat.find("0x85A4C")
    assert first.callers == second.callers == ["0xC25F2C", "0xC33CBC"]
    assert first.caller_descriptors == [0x82B70, 0x82B34]
    assert second.caller_descriptors == [0x82B7A, 0x82B3E]
    rect = cat.find("0x86EF4")
    assert rect.shape == (6, 7) and rect.grid(fw.data)[1][0] == fw.data[0x86EF4+7]
    renamed = tmp_path / "renamed.bin"
    renamed.write_bytes(fw.data)
    assert cli.main(["maps", str(renamed)]) == 0
    assert "I414DA01 по описи SHA-256" in capsys.readouterr().out
    assert cli.main(["info", str(renamed)]) == 0
    info = capsys.readouterr().out
    assert "Заводских таблиц: 132" in info and "0x8BD58" in info and "только проверка" in info
    assert "check/fix" not in info
    with pytest.raises(ValueError, match="только просмотр"):
        fw.set_map(first, {"data": {0: 1}})
    assert maps.load("I444GI04", fw.sha256(), data=fw.data) is None
    for i in (0x25F12, 0x82B70, 0x474C8, 0x84000, -1):
        fw.data[i] ^= 1
        assert not fw.map_catalog() and first.read_problems(fw.data)
        fw.data[i] ^= 1


def test_prototype_transition_and_packed_inputs(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    assert cli.main(["maps", str(path), "--unnamed"]) == 0
    text = capsys.readouterr().out
    assert "0x85D4C" in text and "показано: 1." in text
    start = cat.find("0x87C1E")
    assert start.caller_descriptors == [0x8333C, 0x83306, 0x832FA]
    assert start.caller_helpers == [0xC5081E] * 3
    assert cat.find("0x87C7E").stock == [13] * 12
    assert cat.find("0x87DBE").stock == [0, -3, -5, -6, -7, -8, -9, -10]
    curve = cat.find("0x8A1A8")
    assert curve.dtype == "u16" and curve.shape == (26,) and curve.stock[-1] == 1500
    assert len(curve.caller_descriptors) == 2
    grid = cat.find("0x865F1")
    assert grid.shape == (12, 12) and grid.x.dtype == grid.y.dtype == "u8"
    assert grid.coolant_y and grid.coolant_x and max(grid.read(fw.data)) == 57
    assert all(m.read_only and not m.read_problems(fw.data) for m in cat.maps)
    first = cat.find("0x8574C")
    assert first.factory_twins == ("0x8584C", "0x8594C")
    assert first.x.addr != cat.find("0x8584C").x.addr or first.y.addr != cat.find("0x8584C").y.addr
    assert {m.id for m, reason in cat.related(first)
            if "одинаковые заводские оси" in reason} == set(first.factory_twins)
    assert not start.factory_twins


def test_rpm_selector_summary_follows_the_profile_and_actual_values(capsys):
    fw = core.Firmware.load(image("I455AC03"))
    m = fw.find_map("0x84C5E")
    assert "Совпадают все 16 узлов" in m.rpm_summary(fw.data)
    assert "FD34.14" in m.rpm_summary(fw.data)
    path = image("I474GH05")
    for key in ("0x84C5E", "0x84D52"):
        assert cli.main(["map", str(path), key]) == 0
        text = capsys.readouterr().out
        assert "175 об/мин при 25 °C" in text
        assert "FD28.5 или FD34.13" in text and "выбирается 0x84C5E, иначе 0x84D52" in text
    fw = core.Firmware.load(image("I444GI04"))
    m = fw.find_map("0x8505E")
    assert "FD28.6 или FD34.11" in m.rpm_summary(fw.data)
    fw.data[m.data+1] ^= 2
    assert m.rpm_summary(fw.data) != m.rpm_summary(fw.data, stock=True)
    fw.data[0x1474A] ^= 1
    assert not fw.find_map(m.id).rpm_summary(fw.data)


def test_prototype_checksum_compares_one_word_without_repair(tmp_path, capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    before = bytes(fw.data)
    profile = fw._csum_params()
    assert isinstance(profile, checksum.PrototypeParams) and profile.read_only
    assert profile.pos == (0x8BD58, 0x8BD59) and fw.sw_id is None
    assert checksum.stored(before, profile) == bytes.fromhex("2b86")
    assert checksum.expected(before, profile) == bytes.fromhex("f92a")
    assert not fw.verify_checksum()
    assert cli.main(["check", str(path)]) == 1
    text = capsys.readouterr().out
    assert "НЕ СОВПАДАЕТ" in text and "0x862B" in text and "0x2AF9" in text
    assert "заводском образе" in text and "P0601" not in text
    out = tmp_path / "existing.bin"
    out.write_bytes(b"original")
    for recalc in (True, False):
        with pytest.raises(checksum.UnsupportedECU, match="только проверка"):
            fw.save(out, recalc=recalc)
    assert cli.main(["fix", str(path), "-o", str(out)]) != 0
    assert out.read_bytes() == b"original" and fw.data == before and not fw.log
    for i in (0x49D4E, 0x8BD58, 0x8BD60, 0xF000, -1):
        fw.data[i] ^= 1
        for op in (checksum.calc, checksum.expected, checksum.stored, checksum.verify, checksum.fix):
            with pytest.raises(checksum.UnsupportedECU):
                op(fw.data, profile)
        with pytest.raises(checksum.UnsupportedECU):
            fw.verify_checksum()
        fw.data[i] ^= 1
    assert fw.data == before

def test_prototype_rpm_limits_are_read_only_and_bound_to_exact_file(tmp_path, capsys):
    path = image("I414DA01")
    assert cli.main(["get", str(path), "Ind_FuelOff"]) == 0
    result = capsys.readouterr().out
    assert "только просмотр" in result and "6000 об/мин (0x808D8)" in result
    assert "6500 об/мин (0x808DA)" in result and "более низкий" in result
    assert "Ind_Vent" not in result
    assert cli.main(["get", str(path), "Ind_Vent"]) == 0
    fan = capsys.readouterr().out
    assert "Ind_FuelOff" not in fan and "только просмотр" in fan
    assert "при 101 °C, отключение при 98 °C" in fan and "при 103 °C" in fan
    assert "при 99 °C, отключение при 96 °C" in fan
    assert cli.main(["get", str(path), "unknown"]) != 0
    out = tmp_path / "target.bin"
    out.write_bytes(b"unchanged")
    assert cli.main(["set", str(path), "Ind_Vent", "95", "98", "-o", str(out)]) != 0
    assert cli.main(["set", str(path), "Ind_FuelOff", "6300", "5900", "-o", str(out)]) != 0
    assert out.read_bytes() == b"unchanged"
    altered = bytearray(path.read_bytes())
    altered[0x808DA] ^= 1
    out.write_bytes(altered)
    capsys.readouterr()
    assert cli.main(["get", str(out)]) != 0
    assert "об/мин" not in capsys.readouterr().out


def test_prototype_limit_curve_has_raw_input_and_no_coolant_pair(tmp_path, capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    m = fw.find_map("0x8B4CA")
    assert m.read_only and m.traced_role and not m.coolant_x and m.curve_peer is None
    assert m.desc == 0x834B6 and m.callers == ["0xC4D8F8"] and m.dtype == "u16"
    assert m.x.unit == "код E00732" and m.x.addr == 0x8B2EA and m.x.stock == list(range(0, 60000, 10000))
    assert m.unit == "об/мин" and m.read(fw.data) == [1216, 2200, 3200, 3700, 3700, 3700]
    assert cli.main(["map", str(path), m.id]) == 0
    shown = capsys.readouterr().out
    assert "E00732" in shown and "2400 об/мин" in shown and "°C" not in shown
    out = tmp_path / "target.bin"
    out.write_bytes(b"unchanged")
    assert cli.main(["map", str(path), m.id, "--set", "1=1000", "--force", "-o", str(out)]) != 0
    assert out.read_bytes() == b"unchanged"
    fw.data[m.data] ^= 1
    assert not fw.map_catalog() and m.read_problems(fw.data)


def test_prototype_grids_keep_signed_bytes_words_and_every_descriptor():
    fw = core.Firmware.load(image("I414DA01"))
    cat = fw.map_catalog()
    extra = [m for m in cat.maps if m.y and m.dtype != "u8" and m.x.dtype == m.y.dtype == "u16"]
    for dtype, count, callers in (("s8", 9, 11), ("u16", 10, 14), ("s16", 2, 2)):
        group = [m for m in extra if m.dtype == dtype]
        assert len(group) == count and sum(len(m.callers) for m in group) == callers
        assert all(m.read_only and m.read(fw.data) == m.stock for m in group)
        assert all(m.y.unit == ("код E00AE4" if m.data == 0x8900A else "об/мин") for m in group)
    assert cat.find("0x8534C").factory_match == "0x849FA"
    assert cat.find("0x86F90").factory_match == "0x85310"
    thermal = cat.find("0x89D70")
    assert thermal.coolant_y and thermal.intake_x and not thermal.coolant_x and not thermal.factory_match
    assert thermal.y.dtype == thermal.x.dtype == "u8" and thermal.y.stock[-1] == 155
    assert thermal.grid(fw.data)[0][-1] == -11 and thermal.read_only
    signed = cat.find("0x864A5")
    assert signed.caller_descriptors == [0x82B84, 0x82B48] and min(signed.stock) == -2
    assert max(cat.find("0x847EC").stock) == 55417
    assert len(cat.find("0x847EC").callers) == 4
    assert "960" in cat.find("0x86D44").note
    assert cat.find("0x87CFA").stock[:3] == [-1, -2, -3]
    assert cat.find("0x8BB3F").coolant_x and not cat.find("0x87CFA").coolant_x
    signed.caller_descriptors.pop()
    assert signed.read_problems(fw.data)


def test_prototype_signed_steps_share_one_call_but_have_different_axes(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    up, down = fw.find_map("0x89272"), fw.find_map("0x893F2")
    assert up.callers == down.callers == ["0xC2DCD4"]
    assert up.caller_descriptors == [0x82C1A] and down.caller_descriptors == [0x82C24]
    assert up.x.stock[0] == 1500 and down.x.stock[0] == 2500
    assert up.y.stock[0] == 600 and down.y.stock[0] == 1000
    assert up.grid(fw.data)[0][0] == 628 and down.grid(fw.data)[5][0] == -2500
    assert cli.main(["maps", str(path), "--at", "@0x000893F3"]) == 0
    text = capsys.readouterr().out
    assert "байт 2 из 2" in text and "значение -500" in text and "Y = 1000 об/мин" in text


def test_prototype_sensor_output_is_temperature_only_in_absolute_views(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    m = fw.find_map("0x86F90")
    assert m.coolant_output and not m.coolant_x and m.read_only
    assert m.caller_descriptors == [0x8322E, 0x8323A]
    assert m.x.stock[2] == 64 and m.read(fw.data)[2] == 146
    assert cli.main(["map", str(path), m.id]) == 0
    assert "175   130   106" in capsys.readouterr().out
    assert cli.main(["map", str(path), m.id, "--diff"]) == 0
    assert "  °C:" not in capsys.readouterr().out
    fw.data[0x80740] ^= 1
    assert not fw.map_catalog() and m.read_problems(fw.data)

def test_prototype_channel_five_and_two_coolant_coordinates(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    channel = cat.find("0x86FB1")
    assert channel.caller_descriptors == [0x8320A, 0x83210]
    assert channel.callers == ["0xC35C10", "0xC50FCE"]
    assert channel.factory_match == "0x85640" and channel.x.unit == "код АЦП"
    assert not channel.coolant_output and channel.read(fw.data)[-1] == 0
    assert cli.main(["map", str(path), channel.id]) == 0
    text = capsys.readouterr().out
    assert "1001…1023" in text and "код 73 (+33 °C)" in text
    assert "125   115   110" in text and channel.temperature_output
    assert cli.main(["map", str(path), channel.id, "--diff"]) == 0
    assert "  °C:" not in capsys.readouterr().out
    thermal = cat.find("0x89D70")
    for a, b in ((channel, thermal), (thermal, channel)):
        assert any(other is b and "E00C1C" in reason for other, reason in cat.related(a))
    assert cli.main(["map", str(path), "0x865F1"]) == 0
    text = capsys.readouterr().out
    assert "X код  X °C" in text and "сохранённая" in text
    first = next(line.split() for line in text.splitlines() if line.strip().startswith("10 ") and "|" in line)
    assert first[:3] == ["10", "-30", "|"] and first[3 + 5] == "36"

def test_prototype_mixed_grids_keep_axis_widths_and_two_reader_modes(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    grid = cat.find("0x85B4C")
    assert grid.x.dtype == "u8" and grid.y.dtype == "u16" and grid.throttle_x
    assert grid.caller_helpers == [0xC4FE78, 0xC46F4E]
    assert grid.caller_descriptors == [0x82B20, 0x82B16]
    assert grid.x.stock[-1] == 255 and grid.y.stock[-1] == 6000
    reverse = cat.find("0x86E9A")
    assert reverse.x.dtype == "u16" and reverse.y.dtype == "u8" and reverse.coolant_y
    assert reverse.read(fw.data) == [128] * 48
    assert cat.find("0x89768").callers == ["0xC3A122", "0xC3C5C2"]
    assert cat.find("0x87092").stock == [800] * 12 + [815, 830, 830, 830]
    assert cat.find("0x87ABE").stock[:4] == [-8, -8, -8, -6]
    assert cat.find("0x87A8E").caller_descriptors == [0x83366]
    assert cli.main(["map", str(path), grid.id]) == 0
    assert "255 100.0 |" in capsys.readouterr().out
    for addr, scale, value in (("0x87C1E", "%", "20.0"), ("0x87C7E", "п.п.", "5.1")):
        assert cli.main(["map", str(path), addr]) == 0
        assert any(line.strip().startswith(scale + ":") and line.strip().endswith(value)
                   for line in capsys.readouterr().out.splitlines())
        assert cli.main(["map", str(path), addr, "--diff"]) == 0
        assert scale + ":" not in capsys.readouterr().out


def test_prototype_flow_bindings_and_air_corrections():
    fw = core.Firmware.load(image("I414DA01"))
    cat = fw.map_catalog()
    gain = cat.find("0x88F42")
    assert (gain.x.dtype, gain.y.dtype, gain.dtype) == ("u8", "u16", "u16")
    assert gain.caller_descriptors == [0x82D50, 0x82D64, 0x82D1E]
    assert gain.grid(fw.data)[1][0] == 32768 and not gain.throttle_x
    fallback = cat.find("0x87BE2")
    assert fallback.caller_descriptors == [0x8346E, 0x833D2]
    assert fallback.x.unit == "об/мин" and fallback.read(fw.data) == [340] * 3 + [375] * 3
    add, sub = cat.find("0x86F48"), cat.find("0x86F6C")
    assert add.y.unit == sub.y.unit == "код BC36" and add.y.stock != sub.y.stock
    assert add.grid(fw.data)[1][0] == 12 and sub.grid(fw.data)[1][0] == 6
    assert cat.find("0x87EFA").intake_x and cat.find("0x8B6E2").stock == [43520] * 5
    byte, word = cat.find("0x87DDB"), cat.find("0x87AEA")
    weights = [m for m in cat.maps if m.group == "смешивание по BC36"]
    assert {m.x.addr for m in weights} == {0x87B30}
    assert {m.id: m.read(fw.data)[2] for m in weights} == {
        "0x87DDB": 146, "0x87AEA": 728, "0x87B22": 1310, "0x87ACE": 187, "0x87AF8": 312}
    assert byte.read(fw.data)[1] == 121 and word.read(fw.data)[1] == 436
    assert all(m.read_only and not m.read_problems(fw.data) for m in cat.maps)


def test_prototype_thresholds_preserve_packed_axes_and_curve_roles():
    fw = core.Firmware.load(image("I414DA01"))
    cat = fw.map_catalog()
    first, second = cat.find("0x869B8"), cat.find("0x86972")
    assert first.x.addr == second.x.addr == 0x87EAC and first.coolant_x and second.coolant_x
    assert first.y.addr == second.y.addr == 0x87DE2 and first.y.unit != second.y.unit
    assert first.shape == second.shape == (5, 7)
    assert first.grid(fw.data)[0][6] == 154 and second.grid(fw.data)[0][6] == 440
    floor = cat.find("0x86E38")
    assert floor.coolant_y and not floor.coolant_x and floor.read(fw.data) == [24576] * 25
    assert all(m.caller_helpers == [0xC48192] and m.x.dtype == m.y.dtype == "u8" and m.dtype == "u16"
               for m in (first, second, floor))
    assert {m.id for m in cat.maps if m.x.unit == "код BD5A"} == {"0x86C84", "0x8786E"}
    assert cat.find("0x87D76").coolant_x and not cat.find("0x87ECA").coolant_x
    assert cat.find("0x87E69").caller_descriptors == [0x830C0]
    assert cat.find("0x8BA58").read(fw.data)[2] == 194 and cat.find("0x8BA9A").read(fw.data)[2] == 238
    assert cat.find("0x8B1DA").read(fw.data)[0] == 3584 and cat.find("0x87DCD").read(fw.data)[0] == 15


def test_prototype_crossed_axes_and_signed_blend_input(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    lower, upper = cat.find("0x867A2"), cat.find("0x86822")
    assert lower.throttle_y and upper.throttle_y and lower.y.addr == upper.y.addr == 0x87D86
    assert lower.grid(fw.data)[0][0] == 19 and upper.grid(fw.data)[0][0] == 200
    assert cli.main(["maps", str(path), "--at", "0x00087D86"]) == 0
    text = capsys.readouterr().out
    assert text.count("дроссель 3.5 %") == 2
    base, add = cat.find("0x89D28"), cat.find("0x8B4D6")
    assert base.intake_y and not base.coolant_y and base.x.addr == add.x.addr
    assert base.grid(fw.data)[0][0] + add.read(fw.data)[0] == 5015
    assert cli.main(["map", str(path), base.id]) == 0
    assert "Впуск °C" in capsys.readouterr().out
    assert cat.find("0x8BB12").x.read(fw.data) == [-2949, -1311, 0, 200, 1966, 3604]
    sample = cat.find("0x86AC3")
    assert len(sample.callers) == 5 and sample.x.read(fw.data) == list(range(65))
    assert cat.find("0x87DE9").factory_match == "0x85087"
    for key in ("0x8A31A", "0x8A2C6", "0x8A398"):
        grid = cat.find(key)
        assert grid.x.read(fw.data) == list(range(6)) and grid.shape == (6, 7)
        assert len(grid.callers) == 2 and grid.read_only and not grid.read_problems(fw.data)


def test_prototype_holds_share_knots_but_use_different_units(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    rpm, delay = cat.find("0x8B326"), cat.find("0x8B28A")
    assert rpm.caller_descriptors == [0x831C8, 0x831E0, 0x83198]
    assert delay.caller_descriptors == [0x831DA, 0x831EC, 0x831AA]
    assert rpm.unit == "об/мин" and not delay.unit
    assert rpm.read(fw.data)[2] == 1000 and delay.read(fw.data) == [0] * 6
    assert cli.main(["maps", str(path), "--at", "@0x0008BA8A"]) == 0
    out = capsys.readouterr().out
    assert rpm.id in out and delay.id in out and out.count("0 °C (код 40)") == 2
    assert cat.find("0x8A534").caller_descriptors == [0x831F2, 0x831B0, 0x831FE, 0x831F8]
    assert cat.find("0x8A594").read(fw.data)[12] == 4750
    assert cat.find("0x8A8F8").x.unit == "об/мин"
    assert cat.find("0x8B610").x.stock[-1] == 7500
    tolerance = cat.find("0x8B638")
    assert tolerance.x.stock == [116, 175, 176, 295, 296] and tolerance.x.unit == "код АЦП"
    assert tolerance.read(fw.data) == [37, 37, 67, 67, 154] and tolerance.read_only
    assert cat.find("0x890CA").x.unit == cat.find("0x8AF60").x.unit == "код E00DC9"
    assert cat.find("0x890CA").y.unit == "код E00B78"
    assert cat.find("0x890CA").grid(fw.data)[0][:3] == [53, 42, 31]
    assert cat.find("0x89372").grid(fw.data)[1][:3] == [3000, 1800, 1800]


def test_pedal_factor_shares_data_across_readers_and_alternative_inputs(capsys):
    path = image("I414DA01")
    fw = core.Firmware.load(path)
    cat = fw.map_catalog()
    m = cat.find("0x87A9E")
    assert m.caller_helpers == [0xC4FBE8, 0xC4FBE8, 0xC50D70] and m.read_only
    assert m.caller_descriptors == [0x83474, 0x833D8, 0x832D6]
    assert m.x.stock[9:11] == [74, 77] and m.read(fw.data)[9:11] == [255, 0]
    assert not m.x.projection_label and m.x.unit == "код E00C18"
    assert not cat.find("0x877DE").coolant_x and cat.find("0x877DE").x.stock[-1] == 1200
    assert cat.find("0x879BE").x.unit == "код BC9C или об/мин"
    assert cat.find("0x87292").read(fw.data)[0] == 3053
    assert cli.main(["maps", str(path), "--search", "C2BA08"]) == 0
    text = capsys.readouterr().out
    assert "0x828A2" in text and "0x87072" in text and "показано: 2." in text
    assert cat.find("0x828A2").read(fw.data)[0] == 25088
    assert cat.find("0x87072").read(fw.data)[0] == 65250


def test_prototype_bounds_keep_filtered_speed_separate_and_unsigned():
    fw = core.Firmware.load(image("I414DA01"))
    cat = fw.map_catalog()
    grid, curve = cat.find("0x88002"), cat.find("0x8A8E0")
    pedal, floor = cat.find("0x8900A"), cat.find("0x892F2")
    for m in (grid, curve, pedal, floor):
        assert m.read_only and m.dtype == "u16" and not m.read_problems(fw.data)
    assert grid.grid(fw.data)[-1][0] == 8000 and max(grid.stock) == 36000
    assert curve.caller_descriptors == [0x831D4, 0x834E0] and curve.stock[0] == 7700
    assert grid.y.unit == curve.x.unit == "об/мин" and pedal.y.unit == "код E00AE4"
    assert pedal.x.stock[6] == 25000 and pedal.grid(fw.data)[6][0] == 47253 and max(pedal.stock) == 50000
    assert floor.coolant_y and floor.x.stock == [77, 103, 128, 131] and floor.stock[0] == 7000
    assert floor.caller_helpers == [0xC4829C] and floor.x.dtype == floor.y.dtype == "u8"
