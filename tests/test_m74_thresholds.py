"""Keep inspection of factory M74 variants separate from edit permissions."""
from pathlib import Path

import pytest
from _images import DIR

from opencalib import cli, core


def image(name):
    path = Path(DIR) / "stock_public" / (name + ".bin")
    if not path.is_file():
        pytest.skip(f"нет заводского образа {name}")
    return path


@pytest.mark.parametrize("name", ["I464SG04", "I464SN02_NFR", "I465AH01", "I465GH01", "I464GJ06_NFR"])
def test_single_embedded_markup_id_does_not_grant_edits(name, tmp_path, capsys):
    path = image(name)
    fw = core.Firmware.load(path)
    assert len(fw.candidates()) == 1 and fw.sw_id is None
    assert not fw.available() and not fw.params()
    assert cli.main(["info", str(path)]) == 0
    assert "только просмотр" in capsys.readouterr().out
    output = tmp_path / "refused.bin"
    assert cli.main(["set", str(path), "Ind_Vent", "97", "101", "-o", str(output)]) != 0
    assert not output.exists()


def test_shifted_layout_is_read_from_live_calibrations_and_bound_to_program():
    fw = core.Firmware.load(image("I465XX01"))
    view = fw.m74_thresholds()
    assert view.rpm == (6600, 6300, 4200, 4000)
    assert view.fan == (98, 102) and view.second == (99, 103)
    fw.data[0x80074] += 1
    assert fw.m74_thresholds().fan == (99, 102)
    fw.data[0x10000] ^= 1
    assert fw.m74_thresholds() is None
    assert core.Firmware.load(image("I414DA01")).m74_thresholds() is None


def test_independent_lower_correction_and_primary_read_only_selector(capsys):
    assert cli.main(["get", str(image("I474GH05")), "Ind_Vent"]) == 0
    out = capsys.readouterr().out
    assert "включение 90 °C" in out and "отключение 86 °C" not in out
    assert "рассчитывается отдельно" in out and "об/мин" not in out


def test_reference_pair_comparison_needs_both_descriptors(capsys):
    path = image("I444GI04")
    fw = core.Firmware.load(path)
    assert fw.find_map("0x8505E").rpm_peer.id == "0x85152"
    assert fw.find_map(fw.find_map("0x8505E").title).id == "0x8505E"
    assert cli.main(["map", str(path), "0x8505E"]) == 0
    out = capsys.readouterr().out
    assert "1030" in out and "до поправок" in out
    fw.data[0x81D2A] ^= 1
    assert fw.find_map("0x8505E").rpm_peer is None


def test_scalar_profile_reopens_without_enabling_markup(tmp_path):
    path = image("I474GH05")
    fw = core.Firmware.load(path)
    assert fw.sw_id is None and [p.key for p in fw.params()] == ["Ind_FuelOff", "Ind_Vent"]
    first = tmp_path / "first.bin"
    assert cli.main(["set", str(path), "Ind_Vent", "93", "101", "-o", str(first)]) == 0
    fw = core.Firmware.load(first)
    assert fw.sw_id is None and not fw.available()
    assert fw.read_param("Ind_Vent")[1] == [93, 101]
    assert fw.verify_checksum()
    before = bytes(fw.data)
    fw.set_param("Ind_FuelOff", [6400, 6100])
    assert fw.verify_checksum()
    assert fw.read_param("Ind_FuelOff")[1] == [6400, 6100]
    # The GUI records all changed bytes, including the freshly computed checksum.
    reverse = [core.Edit(i, new, old) for i, (old, new) in enumerate(zip(before, fw.data))
               if old != new]
    fw.apply(reverse)
    assert fw.data == before and fw.verify_checksum() and len(fw.params()) == 2
    # A valid sum cannot extend the edit allowance to unrelated ROM changes.
    fw.data[-1] ^= 1
    fw.fix_checksum()
    assert fw.params() == []
    with pytest.raises(ValueError, match="профиля параметров.*байты файла отличаются"):
        fw.save(first)
    assert core.Firmware.load(first).read_param("Ind_Vent")[1] == [93, 101]


def test_bad_checksum_and_noncanonical_markers_do_not_grant_scalar_profile():
    fw = core.Firmware.load(image("I474GH05"))
    prm, _ = fw.read_param("Ind_Vent")
    fw.data[prm.slots[0].addr] ^= 1
    assert not fw.params()
    with pytest.raises(KeyError):
        fw.set_param("Ind_Vent", [93, 101])
    fw.fix_checksum()
    assert fw.params()
    fw.data[-16:-8] = b"I444GI04"
    fw.fix_checksum()
    assert fw.sw_id is None and not fw.params()

    for name in ("I465XX01", "I464SG03", "L464AF06", "I464GJ06_NFR"):
        fw = core.Firmware.load(image(name))
        fw.fix_checksum()
        assert not fw.params()


@pytest.mark.parametrize(("name", "gate", "stock"), [
    ("I474GH05", 0x81322, 1),
    ("I465XX01", 0x81324, 0),
])
def test_selector_reads_current_image_without_granting_edits(name, gate, stock):
    fw = core.Firmware.load(image(name))
    assert bool(fw.params()) == (name == "I474GH05")
    assert fw.m74_thresholds().rpm_gate == stock
    for value in (0, 2, 255):
        fw.data[gate] = value
        fw.fix_checksum()
        view = fw.m74_thresholds()
        assert view.rpm_gate == value
        note = view.rpm_note()
        assert f"Байт выбора в файле: {value}" in note
        assert ("всегда выбирается основная" in note) == (value == 0)
        assert ("FD76.4" in note) == (value != 0)
        assert not fw.params()
    assert core.Firmware.load(image("I444GI04")).m74_thresholds().rpm_note() == ""


def test_limited_scalar_profile_distinguishes_size_code_and_primary_id():
    from opencalib import m74

    fw = core.Firmware.load(image("I474GH05"))
    profile, reason = m74.check_scalar_profile(fw.data)
    assert profile and reason is None
    assert "Размер" in m74.check_scalar_profile(fw.data[:-1])[1]
    wrong_code = fw.data.copy()
    wrong_code[0x12345] ^= 1
    assert "Код программы" in m74.check_scalar_profile(wrong_code)[1]
    wrong_id = fw.data.copy()
    start = m74.profile(wrong_id)["offset"]
    wrong_id[start:start+8] = b"UNKNOWN!"
    assert "Первичный ID" in m74.check_scalar_profile(wrong_id)[1]


@pytest.mark.parametrize(("scenario", "expected_text"), [
    ("missing", "нет отдельного профиля записи"),
    ("foreign_byte", "байты файла отличаются"),
    ("checksum", "Контрольная сумма файла не совпадает"),
])
def test_real_readonly_reason_in_info_get_and_set(scenario, expected_text, tmp_path, capsys):
    from opencalib import m74

    fw = core.Firmware.load(image("I465XX01" if scenario == "missing" else "I474GH05"))
    if scenario == "foreign_byte":
        fw.data[-1] ^= 1
        fw.fix_checksum()
    if scenario == "checksum":
        fw.data[fw._csum_params().field] ^= 1
    profile, reason = m74.check_scalar_profile(fw.data)
    assert profile is None and expected_text in reason
    assert fw.m74_thresholds() and not fw.params()
    path = tmp_path / "input.bin"
    path.write_bytes(fw.data)
    output = tmp_path / "out.bin"
    for args, code in ((["info", str(path)], 0), (["get", str(path), "Ind_Vent"], 0),
                       (["set", str(path), "Ind_Vent", "96", "102", "-o", str(output)], 1)):
        assert cli.main(args) == code
        assert reason in capsys.readouterr().out
    assert not output.exists()


def test_gui_displays_live_refusal_for_mismatched_checksum():
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk

    from opencalib import gui, m74

    fw = core.Firmware.load(image("I474GH05"))
    fw.data[fw._csum_params().field] ^= 1
    _, reason = m74.check_scalar_profile(fw.data)
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk недоступен: {error}")
    try:
        root.withdraw()
        app = gui.App(root)
        app.fw = fw
        app._fill_params()
        labels = [widget.cget("text") for widget in app.tab_par.winfo_children()
                  if isinstance(widget, ttk.Label)]
        assert any(reason in label for label in labels)
    finally:
        root.destroy()
